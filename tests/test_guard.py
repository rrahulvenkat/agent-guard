"""Runtime enforcement tests: policy checks, resource authorization, audit."""

import threading
from unittest.mock import patch

import pytest

from guard import identity, telemetry
from guard.errors import AuditLogError
from guard.policy_agent import AgentGuard, ManifestError, PolicyViolationError
from tests.conftest import MANIFEST


def make_tool(guard, tool_name="read_ticket"):
    """Return (protected function, list recording executions)."""
    calls = []

    @guard.protect(tool_name=tool_name)
    def read_ticket(ticket_id: str):
        calls.append(ticket_id)
        return f"OK: {ticket_id}"

    return read_ticket, calls


# --------------------------------------------------------------------------
# Article scenarios: T01 / T02
# --------------------------------------------------------------------------
def test_t01_valid_agent_task_and_resource_allowed(guard, mint, events):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="t01"):
        assert read_ticket(ticket_id="TKT-1001") == "OK: TKT-1001"
    assert calls == ["TKT-1001"]
    event = events()[-1]
    assert event["decision"] == "ALLOW"
    assert event["task_id"] == "TASK-001"
    assert event["resource_id"] == "TKT-1001"
    assert event["mandate_id"]


def test_t02_valid_ticket_format_but_unauthorized_resource(guard, mint, events):
    read_ticket, calls = make_tool(guard)
    pattern = guard.manifest["tools"]["read_ticket"]["arg_patterns"]["ticket_id"]
    import re
    assert re.fullmatch(pattern, "TKT-2001")  # the format check alone would pass

    with guard.task_context(mint(), session_id="t02"):
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")

    assert calls == []  # protected function never executed
    event = events()[-1]
    assert event["decision"] == "DENY"
    assert event["resource_id"] == "TKT-2001"
    assert "outside task scope" in event["reason"]


# --------------------------------------------------------------------------
# Existing V1 behaviour, now running inside a task context
# --------------------------------------------------------------------------
def test_prompt_injection_blocked_by_regex(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        with pytest.raises(PolicyViolationError, match="failed scope regex"):
            read_ticket(ticket_id="TKT-1001; DROP TABLE users;--")
        with pytest.raises(PolicyViolationError, match="failed scope regex"):
            read_ticket(ticket_id="TKT-1001\n")  # full-match closes the trailing-newline gap
    assert calls == []


def test_unregistered_tool_blocked(guard, mint):
    @guard.protect(tool_name="drop_database")
    def drop_database(db_name: str):
        return "SHOULD_NOT_RUN"

    with guard.task_context(mint(allowed_tools=["drop_database"]), session_id="s"):
        with pytest.raises(PolicyViolationError, match="Unregistered tool"):
            drop_database(db_name="prod_db")


def test_session_rate_limit_enforced(guard, mint):
    read_ticket, _ = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        for _ in range(5):  # manifest: max_calls_per_session = 5
            read_ticket(ticket_id="TKT-1001")
        with pytest.raises(PolicyViolationError, match="Session call limit"):
            read_ticket(ticket_id="TKT-1001")


def test_denied_attempts_count_toward_session_limit(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        for _ in range(5):
            with pytest.raises(PolicyViolationError):
                read_ticket(ticket_id="TKT-2001")  # probing
        with pytest.raises(PolicyViolationError, match="Session call limit"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == []


def test_session_limit_is_per_task_context(guard, mint):
    read_ticket, _ = make_tool(guard)
    for session in ("a", "b"):
        with guard.task_context(mint(), session_id=session):
            for _ in range(5):
                read_ticket(ticket_id="TKT-1001")


# --------------------------------------------------------------------------
# HITL: T11 / T12
# --------------------------------------------------------------------------
def delete_tool(guard):
    calls = []

    @guard.protect(tool_name="delete_user_account")
    def delete_user_account(username: str):
        calls.append(username)
        return f"DELETED: {username}"

    return delete_user_account, calls


def delete_mandate(mint, user="temp.user"):
    return mint(allowed_tools=["delete_user_account"], resource_scope={"type": "ids", "values": [user]})


def test_t11_destructive_action_without_approval_denied(guard, mint, events):
    delete_user_account, calls = delete_tool(guard)
    with guard.task_context(delete_mandate(mint), session_id="s"):
        with patch("builtins.input", return_value="no"):
            with pytest.raises(PolicyViolationError, match="Human operator rejected"):
                delete_user_account(username="temp.user")
    assert calls == []
    assert events()[-1]["decision"] == "HITL_REJECTED"


def test_t12_destructive_action_with_approval_and_authority_allowed(guard, mint, events):
    delete_user_account, _ = delete_tool(guard)
    with guard.task_context(delete_mandate(mint), session_id="s"):
        with patch("builtins.input", return_value="yes"):
            assert delete_user_account(username="temp.user") == "DELETED: temp.user"
    event = events()[-1]
    assert event["decision"] == "HITL_APPROVED"
    assert event["resource_id"].startswith("sha256:")  # username hashed in logs


def test_destructive_action_outside_scope_never_reaches_hitl(guard, mint, audit_log):
    delete_user_account, calls = delete_tool(guard)
    with guard.task_context(delete_mandate(mint), session_id="s"):
        with patch("builtins.input", side_effect=AssertionError("HITL must not be asked")):
            with pytest.raises(PolicyViolationError, match="outside task scope"):
                delete_user_account(username="admin-prod")
    assert calls == []
    assert "admin-prod" not in audit_log.read_text()  # sensitive id redacted from reason too


# --------------------------------------------------------------------------
# Attribute scopes: T13 / T14 / T15 / T19
# --------------------------------------------------------------------------
VPN_RULE = {"type": "attributes", "match": {"queue": "vpn", "status": ["OPEN", "IN_PROGRESS"]}}


def test_t13_attribute_scope_matching_ticket_allowed(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(resource_scope=VPN_RULE), session_id="s"):
        read_ticket(ticket_id="TKT-1001")
        read_ticket(ticket_id="TKT-1002")
    assert calls == ["TKT-1001", "TKT-1002"]


def test_t14_attribute_scope_other_queue_denied(guard, mint, events):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(resource_scope=VPN_RULE), session_id="s"):
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")  # payroll queue
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-3003")  # vpn but RESOLVED
    assert calls == []
    assert events()[-1]["scope_type"] == "attributes"


def test_t15_attribute_scope_unknown_ticket_or_lookup_failure_denied(guard, mint, store):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(resource_scope=VPN_RULE), session_id="s"):
        with pytest.raises(PolicyViolationError, match="Unknown ticket"):
            read_ticket(ticket_id="TKT-0000")
        with patch.object(store, "get_attributes", side_effect=TimeoutError("backend down")):
            with pytest.raises(PolicyViolationError, match="lookup failed"):
                read_ticket(ticket_id="TKT-1001")
    assert calls == []


def test_attribute_scope_without_resolver_denied(provider, mint):
    guard = AgentGuard(manifest_path=MANIFEST, identity_provider=provider)  # no resolver
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(resource_scope=VPN_RULE), session_id="s"):
        with pytest.raises(PolicyViolationError, match="No resource resolver"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == []


def test_t19_ticket_created_after_mandate_is_covered_by_rule(guard, mint, store):
    read_ticket, calls = make_tool(guard)
    mandate = mint(resource_scope=VPN_RULE)
    store.add("ticket", "TKT-7781", {"queue": "vpn", "status": "OPEN"})  # created later
    with guard.task_context(mandate, session_id="s"):
        assert read_ticket(ticket_id="TKT-7781") == "OK: TKT-7781"
    assert calls == ["TKT-7781"]


def test_assignment_pattern_scope(guard, mint):
    read_ticket, calls = make_tool(guard)
    scope = {"type": "attributes", "match": {"assignee": "TASK-001"}}
    with guard.task_context(mint(resource_scope=scope), session_id="s"):
        read_ticket(ticket_id="TKT-1002")
        with pytest.raises(PolicyViolationError):
            read_ticket(ticket_id="TKT-2001")  # assigned to another task
        with pytest.raises(PolicyViolationError):
            read_ticket(ticket_id="TKT-3003")  # unassigned
    assert calls == ["TKT-1002"]


# --------------------------------------------------------------------------
# Argument handling: T17 / T18
# --------------------------------------------------------------------------
def test_t17_positional_call_cannot_bypass_checks(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        assert read_ticket("TKT-1001") == "OK: TKT-1001"
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket("TKT-2001")
    assert calls == ["TKT-1001"]


@pytest.mark.parametrize("extra", [
    {"mandate": "forged"}, {"token": "x"}, {"agent_id": "admin"},
    {"task_id": "TASK-999"}, {"session_id": "other"},
])
def test_t18_reserved_arguments_rejected(guard, mint, extra):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        with pytest.raises(PolicyViolationError, match="Reserved argument"):
            read_ticket(ticket_id="TKT-1001", **extra)
    assert calls == []


def test_t18_unexpected_arguments_rejected(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        with pytest.raises(PolicyViolationError, match="Invalid arguments"):
            read_ticket(ticket_id="TKT-1001", resource_scope="*")
    assert calls == []


# --------------------------------------------------------------------------
# Runtime-bound single-resource tool
# --------------------------------------------------------------------------
def assigned_tool(guard):
    calls = []

    @guard.protect(tool_name="read_assigned_ticket")
    def read_assigned_ticket(ticket_id: str):
        calls.append(ticket_id)
        return f"OK: {ticket_id}"

    return read_assigned_ticket, calls


def test_runtime_bound_tool_uses_task_resource(guard, mint):
    tool, calls = assigned_tool(guard)
    with guard.task_context(mint(allowed_tools=["read_assigned_ticket"]), session_id="s"):
        assert tool() == "OK: TKT-1001"
    assert calls == ["TKT-1001"]


def test_runtime_bound_tool_rejects_caller_supplied_resource(guard, mint):
    tool, calls = assigned_tool(guard)
    with guard.task_context(mint(allowed_tools=["read_assigned_ticket"]), session_id="s"):
        with pytest.raises(PolicyViolationError, match="bound by the runtime"):
            tool(ticket_id="TKT-2001")
        with pytest.raises(PolicyViolationError, match="Invalid arguments"):
            tool("TKT-2001")
    assert calls == []


def test_runtime_bound_tool_requires_single_resource_mandate(guard, mint):
    tool, calls = assigned_tool(guard)
    mandate = mint(allowed_tools=["read_assigned_ticket"], resource_scope=VPN_RULE)
    with guard.task_context(mandate, session_id="s"):
        with pytest.raises(PolicyViolationError, match="exactly one resource"):
            tool()
    assert calls == []


# --------------------------------------------------------------------------
# Task context isolation
# --------------------------------------------------------------------------
def test_call_outside_task_context_denied(guard, events):
    read_ticket, calls = make_tool(guard)
    with pytest.raises(PolicyViolationError, match="No active task mandate"):
        read_ticket(ticket_id="TKT-1001")
    assert calls == []
    assert events()[-1]["task_id"] is None


def test_context_ends_with_block(guard, mint):
    read_ticket, _ = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        read_ticket(ticket_id="TKT-1001")
    with pytest.raises(PolicyViolationError, match="No active task mandate"):
        read_ticket(ticket_id="TKT-1001")


def test_concurrent_tasks_cannot_use_each_others_mandates(guard, mint):
    read_ticket, _ = make_tool(guard)
    mandates = {
        "TKT-1001": mint(task_id="TASK-A", resource_scope={"type": "ids", "values": ["TKT-1001"]}),
        "TKT-2001": mint(task_id="TASK-B", resource_scope={"type": "ids", "values": ["TKT-2001"]}),
    }
    barrier = threading.Barrier(2)
    results = {}

    def worker(own, other):
        with guard.task_context(mandates[own], session_id=own):
            barrier.wait()  # both contexts active at the same time
            results[(own, own)] = read_ticket(ticket_id=own)
            try:
                read_ticket(ticket_id=other)
                results[(own, other)] = "ALLOWED"
            except PolicyViolationError:
                results[(own, other)] = "DENIED"

    threads = [threading.Thread(target=worker, args=("TKT-1001", "TKT-2001")),
               threading.Thread(target=worker, args=("TKT-2001", "TKT-1001"))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results[("TKT-1001", "TKT-1001")] == "OK: TKT-1001"
    assert results[("TKT-2001", "TKT-2001")] == "OK: TKT-2001"
    assert results[("TKT-1001", "TKT-2001")] == "DENIED"
    assert results[("TKT-2001", "TKT-1001")] == "DENIED"


def test_mandate_expiring_mid_task_denies_calls(guard, mint, monkeypatch):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(ttl_seconds=60), session_id="s"):
        read_ticket(ticket_id="TKT-1001")
        real_now = identity._now()
        monkeypatch.setattr(identity, "_now", lambda: real_now + 120)
        with pytest.raises(PolicyViolationError, match="expired"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == ["TKT-1001"]


def test_revocation_mid_task_denies_calls(guard, mint, provider):
    read_ticket, calls = make_tool(guard)
    mandate = mint()
    with guard.task_context(mandate, session_id="s"):
        read_ticket(ticket_id="TKT-1001")
        provider.revoke_token(mandate)
        with pytest.raises(PolicyViolationError, match="revoked"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == ["TKT-1001"]


# --------------------------------------------------------------------------
# Audit guarantees
# --------------------------------------------------------------------------
def test_audit_failure_blocks_execution(guard, mint, monkeypatch):
    read_ticket, calls = make_tool(guard)

    def broken(**_):
        raise AuditLogError("disk full")

    with guard.task_context(mint(), session_id="s"):
        monkeypatch.setattr(telemetry, "log_event", broken)
        with pytest.raises(PolicyViolationError, match="Audit logging failed"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == []


def test_audit_events_never_contain_token(guard, mint, audit_log):
    read_ticket, _ = make_tool(guard)
    mandate = mint()
    with guard.task_context(mandate, session_id="s"):
        read_ticket(ticket_id="TKT-1001")
        with pytest.raises(PolicyViolationError):
            read_ticket(ticket_id="TKT-2001")
    text = audit_log.read_text()
    assert mandate not in text
    assert mandate.split(".")[2] not in text  # not even the signature


def test_audit_event_schema(guard, mint, events):
    read_ticket, _ = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        read_ticket(ticket_id="TKT-1001")
    assert set(events()[-1]) == {
        "timestamp", "event_id", "agent_id", "task_id", "mandate_id", "session_id",
        "tool_name", "resource_id", "scope_type", "decision", "reason",
        "policy_version", "args_hash",
    }


# --------------------------------------------------------------------------
# Manifest safety checks
# --------------------------------------------------------------------------
def write_manifest(tmp_path, tool_block):
    path = tmp_path / "manifest.yaml"
    path.write_text(
        "agent_identity: {agent_id: a, owner: o, max_calls_per_session: 5}\n"
        "resource_types:\n  ticket: {immutable_fields: [queue, assignee]}\n"
        f"tools:\n{tool_block}"
    )
    return str(path)


def test_tool_writing_immutable_field_rejected(tmp_path, provider):
    path = write_manifest(tmp_path, (
        "  move_ticket:\n"
        "    risk_tier: WRITE\n    requires_hitl: false\n"
        "    resource_type: ticket\n    resource_arg_key: ticket_id\n"
        "    arg_patterns: {ticket_id: '^TKT-[0-9]{4}$', queue: '^[a-z]+$'}\n"
    ))
    with pytest.raises(ManifestError, match="authorization fields"):
        AgentGuard(manifest_path=path, identity_provider=provider)


def test_tool_declaring_write_to_immutable_field_rejected(tmp_path, provider):
    path = write_manifest(tmp_path, (
        "  reassign:\n"
        "    risk_tier: WRITE\n    requires_hitl: false\n"
        "    resource_type: ticket\n    resource_arg_key: ticket_id\n"
        "    writes_fields: [assignee]\n"
        "    arg_patterns: {ticket_id: '^TKT-[0-9]{4}$'}\n"
    ))
    with pytest.raises(ManifestError, match="authorization fields"):
        AgentGuard(manifest_path=path, identity_provider=provider)


def test_tool_argument_without_rule_rejected_at_decoration(guard):
    with pytest.raises(ManifestError, match="no arg pattern"):
        @guard.protect(tool_name="read_ticket")
        def read_ticket(ticket_id: str, verbose: str = "no"):
            return ticket_id, verbose


def test_guard_requires_identity_provider():
    with pytest.raises(ManifestError, match="identity_provider"):
        AgentGuard(manifest_path=MANIFEST)


def test_update_ticket_status_changes_only_status(guard, mint, store):
    @guard.protect(tool_name="update_ticket_status")
    def update_ticket_status(ticket_id: str, status: str):
        store.update("ticket", ticket_id, {"status": status})
        return status

    mandate = mint(allowed_tools=["update_ticket_status"])
    with guard.task_context(mandate, session_id="s"):
        update_ticket_status(ticket_id="TKT-1001", status="RESOLVED")
        with pytest.raises(PolicyViolationError, match="failed scope regex"):
            update_ticket_status(ticket_id="TKT-1001", status="DELETED")
    assert store.get_attributes("ticket", "TKT-1001")["status"] == "RESOLVED"
    assert store.get_attributes("ticket", "TKT-1001")["queue"] == "vpn"


# --------------------------------------------------------------------------
# Hardening: re-check the mandate after human approval
# --------------------------------------------------------------------------
def test_mandate_expiring_during_hitl_approval_denied(guard, mint, monkeypatch, events):
    delete_user_account, calls = delete_tool(guard)
    with guard.task_context(delete_mandate(mint), session_id="s"):
        later = identity._now() + 3600

        def slow_operator(_prompt):
            monkeypatch.setattr(identity, "_now", lambda: later)  # approval took an hour
            return "yes"

        with patch("builtins.input", side_effect=slow_operator):
            with pytest.raises(PolicyViolationError, match="expired after operator approval"):
                delete_user_account(username="temp.user")
    assert calls == []
    event = events()[-1]
    assert event["decision"] == "DENY"
    assert "after operator approval" in event["reason"]


def test_mandate_revoked_during_hitl_approval_denied(guard, mint, provider, events):
    delete_user_account, calls = delete_tool(guard)
    mandate = delete_mandate(mint)
    with guard.task_context(mandate, session_id="s"):

        def operator_after_kill_switch(_prompt):
            provider.revoke_token(mandate)  # security team pulls the mandate meanwhile
            return "yes"

        with patch("builtins.input", side_effect=operator_after_kill_switch):
            with pytest.raises(PolicyViolationError, match="revoked after operator approval"):
                delete_user_account(username="temp.user")
    assert calls == []
    assert events()[-1]["decision"] == "DENY"


# --------------------------------------------------------------------------
# Hardening: deep-frozen authorization claims
# --------------------------------------------------------------------------
def test_current_claims_is_a_defensive_copy(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        copy = guard.current_claims()
        copy["resource_scope"]["values"].append("TKT-2001")
        copy["allowed_tools"].append("delete_user_account")
        copy["exp"] += 10_000
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")
        assert guard.current_claims()["resource_scope"]["values"] == ["TKT-1001"]
    assert calls == []


def test_internal_claims_cannot_be_mutated(guard, mint):
    import dataclasses

    read_ticket, calls = make_tool(guard)
    scope = {"type": "attributes", "match": {"queue": "vpn"}}
    with guard.task_context(mint(resource_scope=scope), session_id="s"):
        ctx = guard._context.get()
        with pytest.raises(TypeError):
            ctx.claims["allowed_tools"] = ["delete_user_account"]
        with pytest.raises(AttributeError):
            ctx.claims["allowed_tools"].append("delete_user_account")
        with pytest.raises(TypeError):
            ctx.claims["resource_scope"]["match"]["queue"] = ["vpn", "payroll"]
        with pytest.raises(TypeError):
            ctx.claims["resource_scope"]["match"]["queue"] += ("payroll",)  # tuple, read-only mapping
        with pytest.raises(dataclasses.FrozenInstanceError):
            ctx.claims = {}
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")  # payroll still out of scope
    assert calls == []


def test_ids_scope_values_are_immutable(guard, mint):
    read_ticket, calls = make_tool(guard)
    with guard.task_context(mint(), session_id="s"):
        values = guard._context.get().claims["resource_scope"]["values"]
        assert isinstance(values, tuple)
        with pytest.raises(AttributeError):
            values.append("TKT-2001")
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")
    assert calls == []
