"""Identity, mandate and delegation tests."""

import time

import jwt
import pytest

from guard import identity
from guard.identity import AUDIENCE, ISSUER, AgentIdentityProvider, IdentityError
from guard.policy_agent import PolicyViolationError
from tests.conftest import AGENT_ID

VPN = {"type": "attributes", "match": {"queue": "vpn"}}


def read_tool(guard):
    calls = []

    @guard.protect(tool_name="read_ticket")
    def read_ticket(ticket_id: str):
        calls.append(ticket_id)
        return "OK"

    return read_ticket, calls


def forge(key, **overrides):
    now = int(time.time())
    payload = {
        "jti": "forged-1", "sub": AGENT_ID, "task_id": "TASK-001", "sponsor": "security-ops",
        "delegation_chain": ["security-ops", AGENT_ID], "allowed_tools": ["read_ticket"],
        "resource_scope": {"type": "ids", "values": ["TKT-1001"]},
        "iat": now, "nbf": now, "exp": now + 300, "iss": ISSUER, "aud": AUDIENCE,
    }
    payload.update(overrides)
    payload = {k: v for k, v in payload.items() if v is not None}
    return jwt.encode(payload, key, algorithm="HS256")


# --------------------------------------------------------------------------
# Signing key handling
# --------------------------------------------------------------------------
def test_missing_signing_key_fails(monkeypatch):
    monkeypatch.delenv("AGENTGUARD_SIGNING_KEY")
    with pytest.raises(IdentityError, match="not set"):
        AgentIdentityProvider()


def test_short_signing_key_fails(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SIGNING_KEY", "too-short")
    with pytest.raises(IdentityError, match="at least 32 bytes"):
        AgentIdentityProvider()


def test_minted_mandate_has_required_claims(provider, mint):
    claims = provider.verify_token(mint())
    for claim in identity.REQUIRED_CLAIMS:
        assert claim in claims
    assert claims["delegation_chain"] == ["security-ops", AGENT_ID]
    assert claims["iss"] == ISSUER and claims["aud"] == AUDIENCE


# --------------------------------------------------------------------------
# T03 – T06, T10: runtime denials
# --------------------------------------------------------------------------
def test_t03_unauthorized_agent_identity_denied(guard, mint):
    read_ticket, calls = read_tool(guard)
    with guard.task_context(mint(agent_id="rogue-agent"), session_id="s"):
        with pytest.raises(PolicyViolationError, match="Identity mismatch"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == []


def test_t04_expired_mandate_denied(guard, signing_key, events):
    now = int(time.time())
    token = forge(signing_key, iat=now - 120, nbf=now - 120, exp=now - 60)
    with pytest.raises(PolicyViolationError, match="expired"):
        with guard.task_context(token, session_id="s"):
            pass
    assert events()[-1]["decision"] == "DENY"
    assert "Mandate validation failed" in events()[-1]["reason"]


def test_t05_revoked_mandate_denied(guard, mint, provider):
    token = mint()
    provider.revoke_token(token)
    with pytest.raises(PolicyViolationError, match="revoked"):
        with guard.task_context(token, session_id="s"):
            pass


def test_t06_tool_not_permitted_by_mandate_denied(guard, mint):
    read_ticket, calls = read_tool(guard)
    with guard.task_context(mint(allowed_tools=["update_ticket_status"]), session_id="s"):
        with pytest.raises(PolicyViolationError, match="not granted"):
            read_ticket(ticket_id="TKT-1001")
    assert calls == []


@pytest.mark.parametrize("make_token", [
    lambda key: forge("a-completely-different-signing-key-0123456789"),      # wrong key
    lambda key: forge(key, iss="evil-issuer"),                                # wrong issuer
    lambda key: forge(key, aud="some-other-service"),                         # wrong audience
    lambda key: jwt.encode(jwt.decode(forge(key), options={"verify_signature": False}),
                           None, algorithm="none"),                           # alg=none
    lambda key: forge(key)[:-4] + "AAAA",                                     # tampered signature
    lambda key: forge(key, task_id=None),                                     # missing claim
    lambda key: forge(key, nbf=int(time.time()) + 600),                       # not yet valid
    lambda key: forge(key, resource_scope="*"),                               # wildcard scope
    lambda key: forge(key, resource_scope={"type": "ids", "values": ["*"]}),  # wildcard id
    lambda key: forge(key, allowed_tools=["*"]),                              # wildcard tool
    lambda key: forge(key, delegation_chain=["someone-else", AGENT_ID]),      # broken lineage
], ids=["wrong-key", "wrong-iss", "wrong-aud", "alg-none", "tampered", "missing-claim",
        "nbf-future", "wildcard-scope", "wildcard-id", "wildcard-tool", "broken-chain"])
def test_t10_invalid_tokens_denied(guard, signing_key, make_token):
    with pytest.raises(PolicyViolationError):
        with guard.task_context(make_token(signing_key), session_id="s"):
            pass


def test_mint_rejects_wildcard_scope(mint):
    with pytest.raises(IdentityError, match="wildcard"):
        mint(resource_scope={"type": "ids", "values": ["*"]})
    with pytest.raises(IdentityError, match="must be an object"):
        mint(resource_scope="*")


# --------------------------------------------------------------------------
# Delegation: T07, T08, T09, T16
# --------------------------------------------------------------------------
@pytest.fixture
def parent(mint):
    return mint(
        allowed_tools=["read_ticket", "update_ticket_status"],
        resource_scope={"type": "ids", "values": ["TKT-1001", "TKT-1002"]},
        ttl_seconds=300,
    )


def test_valid_child_mandate(provider, parent):
    child = provider.mint_task_mandate(
        agent_id="triage-subagent", allowed_tools=["read_ticket"],
        resource_scope={"type": "ids", "values": ["TKT-1001"]},
        ttl_seconds=60, parent_token=parent,
    )
    claims = provider.verify_token(child)
    assert claims["delegation_chain"] == ["security-ops", AGENT_ID, "triage-subagent"]
    assert claims["task_id"] == "TASK-001" and claims["sponsor"] == "security-ops"


def test_t07_child_requests_unauthorized_tool(provider, parent):
    with pytest.raises(IdentityError, match="not held by parent"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["delete_user_account"],
            resource_scope={"type": "ids", "values": ["TKT-1001"]}, parent_token=parent,
        )


def test_t08_child_requests_resource_outside_parent_ids(provider, parent):
    with pytest.raises(IdentityError, match="outside parent scope"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"],
            resource_scope={"type": "ids", "values": ["TKT-9999"]}, parent_token=parent,
        )


def test_t08_child_cannot_turn_ids_into_rule(provider, parent):
    with pytest.raises(IdentityError, match="cannot turn"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"], resource_scope=VPN, parent_token=parent,
        )


def test_t08_child_ids_must_match_parent_rule(provider, mint, store):
    rule_parent = mint(resource_scope=VPN)
    ok = provider.mint_task_mandate(
        agent_id="sub", allowed_tools=["read_ticket"],
        resource_scope={"type": "ids", "values": ["TKT-1001"]}, parent_token=rule_parent,
        resource_resolver=store, resource_type="ticket",
    )
    assert provider.verify_token(ok)
    with pytest.raises(IdentityError, match="outside parent scope"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"],
            resource_scope={"type": "ids", "values": ["TKT-2001"]}, parent_token=rule_parent,
            resource_resolver=store, resource_type="ticket",
        )


def test_t09_child_expiry_beyond_parent(provider, parent):
    with pytest.raises(IdentityError, match="expiry exceeds parent"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"],
            resource_scope={"type": "ids", "values": ["TKT-1001"]},
            ttl_seconds=3600, parent_token=parent,
        )


def test_t16_child_narrows_rule(provider, mint):
    rule_parent = mint(resource_scope={"type": "attributes", "match": {"queue": ["vpn", "network"]}})
    child = provider.mint_task_mandate(
        agent_id="sub", allowed_tools=["read_ticket"], parent_token=rule_parent,
        resource_scope={"type": "attributes", "match": {"queue": "vpn", "status": "OPEN"}},
    )
    assert provider.verify_token(child)["resource_scope"]["match"] == {"queue": ["vpn"], "status": ["OPEN"]}


@pytest.mark.parametrize("child_match, reason", [
    ({"queue": ["vpn", "payroll"]}, "widens"),
    ({"status": "OPEN"}, "drops condition"),
])
def test_t16_child_widens_or_drops_rule_condition(provider, mint, child_match, reason):
    rule_parent = mint(resource_scope=VPN)
    with pytest.raises(IdentityError, match=reason):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"], parent_token=rule_parent,
            resource_scope={"type": "attributes", "match": child_match},
        )


def test_child_cannot_override_task_or_sponsor(provider, parent):
    for override in ({"task_id": "TASK-999"}, {"sponsor": "attacker"}):
        with pytest.raises(IdentityError, match="cannot override"):
            provider.mint_task_mandate(
                agent_id="sub", allowed_tools=["read_ticket"],
                resource_scope={"type": "ids", "values": ["TKT-1001"]},
                parent_token=parent, **override,
            )


def test_revoked_or_invalid_parent_fails_closed(provider, parent):
    provider.revoke_token(parent)
    with pytest.raises(IdentityError, match="revoked"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"],
            resource_scope={"type": "ids", "values": ["TKT-1001"]}, parent_token=parent,
        )
    with pytest.raises(IdentityError, match="Invalid task mandate"):
        provider.mint_task_mandate(
            agent_id="sub", allowed_tools=["read_ticket"],
            resource_scope={"type": "ids", "values": ["TKT-1001"]}, parent_token="not-a-jwt",
        )


def test_child_mandate_enforced_at_runtime(guard, provider, parent):
    read_ticket, calls = read_tool(guard)
    # The guard serves one agent id, so the child here is the same agent with a narrower task.
    child = provider.mint_task_mandate(
        agent_id=AGENT_ID, allowed_tools=["read_ticket"],
        resource_scope={"type": "ids", "values": ["TKT-1002"]}, ttl_seconds=60, parent_token=parent,
    )
    with guard.task_context(child, session_id="child"):
        read_ticket(ticket_id="TKT-1002")
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-1001")  # held by parent, not delegated
    assert calls == ["TKT-1002"]


def test_verify_mandate_convenience(provider, mint):
    token = mint()
    assert provider.verify_mandate(token, AGENT_ID, "read_ticket")["task_id"] == "TASK-001"
    with pytest.raises(IdentityError, match="Identity mismatch"):
        provider.verify_mandate(token, "other-agent", "read_ticket")
    with pytest.raises(IdentityError, match="not granted"):
        provider.verify_mandate(token, AGENT_ID, "delete_user_account")
