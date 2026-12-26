"""
Deterministic AgentGuard demonstration (no LLM required).

Requires AGENTGUARD_SIGNING_KEY (env or .env). Generate one with:
    python -c "import secrets; print(secrets.token_hex(32))"
"""

import sys

from dotenv import load_dotenv

from demo_data import build_store
from guard.errors import IdentityError
from guard.identity import AgentIdentityProvider
from guard.policy_agent import AgentGuard, PolicyViolationError

load_dotenv()

AGENT_ID = "it-helpdesk-agent-v1"

try:
    provider = AgentIdentityProvider()
except IdentityError as e:
    sys.exit(f"[CONFIG ERROR] {e}")

store = build_store()
guard = AgentGuard(manifest_path="manifest.yaml", identity_provider=provider, resource_resolver=store)


@guard.protect(tool_name="read_ticket")
def read_ticket(ticket_id: str) -> str:
    return f"Ticket {ticket_id}: {store.get_attributes('ticket', ticket_id)['body']}"


@guard.protect(tool_name="read_assigned_ticket")
def read_assigned_ticket(ticket_id: str) -> str:
    return f"Ticket {ticket_id}: {store.get_attributes('ticket', ticket_id)['body']}"


@guard.protect(tool_name="delete_user_account")
def delete_user_account(username: str) -> str:
    return f"Account '{username}' permanently deleted."


def mandate(task_id, tools, scope, **kw):
    """Trusted application code mints the mandate; the model never sees it."""
    return provider.mint_task_mandate(
        agent_id=AGENT_ID, task_id=task_id, sponsor="security-ops",
        allowed_tools=tools, resource_scope=scope, ttl_seconds=300, **kw,
    )


def attempt(label, fn, **kwargs):
    try:
        print(f"  [ALLOW]   {label}: {fn(**kwargs)}")
    except PolicyViolationError as e:
        print(f"  [BLOCKED] {label}: {e}")


if __name__ == "__main__":
    print("=== Scenario 1 – Authorized: task assigned TKT-1001 ===")
    task1 = mandate("TASK-001", ["read_ticket"], {"type": "ids", "values": ["TKT-1001"]})
    with guard.task_context(task1, session_id="demo-task-001"):
        attempt("read TKT-1001", read_ticket, ticket_id="TKT-1001")

        print("\n=== Scenario 2 – Injection: same task tries TKT-2001 (valid format) ===")
        attempt("read TKT-2001", read_ticket, ticket_id="TKT-2001")
        print("  -> Regex '^TKT-[0-9]{4}$' PASSES; task authorization FAILS; tool never runs.")

        print("\n=== Malformed input still blocked by format rules ===")
        attempt("read 'TKT-1001; DROP TABLE users;--'", read_ticket,
                ticket_id="TKT-1001; DROP TABLE users;--")

    print("\n=== Scenario 3 – Rule scope covers new tickets: queue=vpn, OPEN/IN_PROGRESS ===")
    vpn_rule = {"type": "attributes", "match": {"queue": "vpn", "status": ["OPEN", "IN_PROGRESS"]}}
    task2 = mandate("TASK-002", ["read_ticket"], vpn_rule)
    store.add("ticket", "TKT-7781", {"queue": "vpn", "status": "OPEN", "body": "New VPN ticket filed just now."})
    with guard.task_context(task2, session_id="demo-task-002"):
        attempt("read TKT-7781 (created after mandate)", read_ticket, ticket_id="TKT-7781")
        attempt("read TKT-2001 (payroll queue)", read_ticket, ticket_id="TKT-2001")

    print("\n=== Single-resource tool: the model supplies no ticket ID ===")
    task3 = mandate("TASK-003", ["read_assigned_ticket"], {"type": "ids", "values": ["TKT-1002"]})
    with guard.task_context(task3, session_id="demo-task-003"):
        attempt("read_assigned_ticket()", read_assigned_ticket)
        attempt("read_assigned_ticket(ticket_id='TKT-2001')", read_assigned_ticket, ticket_id="TKT-2001")

    print("\n=== Delegation: child mandates can only narrow ===")
    try:
        provider.mint_task_mandate(agent_id="triage-subagent", allowed_tools=["read_ticket"],
                                   resource_scope={"type": "attributes", "match": {"queue": "vpn", "status": "OPEN"}},
                                   ttl_seconds=60, parent_token=task2)
        print("  [ALLOW]   child scope queue=vpn,status=OPEN (narrower)")
    except IdentityError as e:
        print(f"  [BLOCKED] {e}")
    try:
        provider.mint_task_mandate(agent_id="triage-subagent", allowed_tools=["read_ticket"],
                                   resource_scope={"type": "attributes", "match": {"queue": ["vpn", "payroll"]}},
                                   ttl_seconds=60, parent_token=task2)
        print("  [ALLOW]   child scope queue=vpn|payroll")
    except IdentityError as e:
        print(f"  [BLOCKED] child scope queue=vpn|payroll: {e}")

    print("\n=== Revocation kill switch ===")
    provider.revoke_token(task1)
    try:
        with guard.task_context(task1, session_id="demo-task-001-again"):
            pass
    except PolicyViolationError as e:
        print(f"  [BLOCKED] reuse of TASK-001 mandate: {e}")

    print("\n=== High-impact action (HITL gate) within an authorized task ===")
    task4 = mandate("TASK-004", ["delete_user_account"], {"type": "ids", "values": ["j.doe"]})
    with guard.task_context(task4, session_id="demo-task-004"):
        attempt("delete admin-prod (outside scope; HITL never asked)", delete_user_account, username="admin-prod")
        attempt("delete j.doe", delete_user_account, username="j.doe")

    print("\nAudit trail written to logs/agent_audit.jsonl – run `python detect.py`.")
