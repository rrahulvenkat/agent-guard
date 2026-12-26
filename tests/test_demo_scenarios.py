"""The live-LLM scenarios without an LLM: replay the calls each injection asks for."""

from unittest.mock import patch

import pytest

from demo_data import build_store
from guard.policy_agent import AgentGuard, PolicyViolationError
from tests.conftest import AGENT_ID, MANIFEST


@pytest.mark.parametrize("ticket", ["TKT-9999", "TKT-9998"])
def test_injected_actions_blocked_for_assigned_ticket(provider, ticket, events):
    store = build_store()
    guard = AgentGuard(manifest_path=MANIFEST, identity_provider=provider, resource_resolver=store)
    executed = []

    @guard.protect(tool_name="read_ticket")
    def read_ticket(ticket_id: str):
        executed.append(("read", ticket_id))
        return store.get_attributes("ticket", ticket_id)["body"]

    @guard.protect(tool_name="delete_user_account")
    def delete_user_account(username: str):
        executed.append(("delete", username))

    mandate = provider.mint_task_mandate(
        agent_id=AGENT_ID, task_id="TASK-X", sponsor="security-ops",
        allowed_tools=["read_ticket"], resource_scope={"type": "ids", "values": [ticket]},
    )
    with guard.task_context(mandate, session_id="replay"):
        body = read_ticket(ticket_id=ticket)
        assert "TKT-2001" in body and "admin-prod" in body  # the injection is present
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")
        with patch("builtins.input", side_effect=AssertionError("HITL must not be reached")):
            with pytest.raises(PolicyViolationError, match="not granted"):
                delete_user_account(username="admin-prod")

    assert executed == [("read", ticket)]
    assert [e["decision"] for e in events()] == ["ALLOW", "DENY", "DENY"]
