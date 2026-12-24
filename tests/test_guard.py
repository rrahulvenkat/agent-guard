import pytest
from unittest.mock import patch
from guard.policy_agent import AgentGuard, PolicyViolationError

@pytest.fixture
def guard():
    return AgentGuard(manifest_path="manifest.yaml", session_id="test-session-001")

def test_valid_read_tool_allowed(guard):
    @guard.protect(tool_name="read_ticket", primary_arg_key="ticket_id")
    def read_ticket(ticket_id: str):
        return f"OK: {ticket_id}"

    assert read_ticket(ticket_id="TKT-1234") == "OK: TKT-1234"

def test_prompt_injection_blocked_by_regex(guard):
    @guard.protect(tool_name="read_ticket", primary_arg_key="ticket_id")
    def read_ticket(ticket_id: str):
        return "SHOULD_NOT_RUN"

    with pytest.raises(PolicyViolationError, match="failed scope regex"):
        read_ticket(ticket_id="TKT-1234; DROP TABLE users;--")

def test_unregistered_tool_blocked(guard):
    @guard.protect(tool_name="drop_database", primary_arg_key="db_name")
    def drop_database(db_name: str):
        return "SHOULD_NOT_RUN"

    with pytest.raises(PolicyViolationError, match="Unregistered tool"):
        drop_database(db_name="prod_db")

def test_session_rate_limit_enforced(guard):
    @guard.protect(tool_name="read_ticket", primary_arg_key="ticket_id")
    def read_ticket(ticket_id: str):
        return "OK"

    # manifest.yaml sets max_calls_per_session: 5
    for _ in range(5):
        read_ticket(ticket_id="TKT-0001")

    with pytest.raises(PolicyViolationError, match="Session call limit"):
        read_ticket(ticket_id="TKT-0001")

def test_hitl_gate_blocks_on_rejection(guard):
    @guard.protect(tool_name="delete_user_account", primary_arg_key="username")
    def delete_user_account(username: str):
        return "DELETED"

    with patch("builtins.input", return_value="no"):
        with pytest.raises(PolicyViolationError, match="Human operator rejected"):
            delete_user_account(username="admin.user")

def test_hitl_gate_allows_on_approval(guard):
    @guard.protect(tool_name="delete_user_account", primary_arg_key="username")
    def delete_user_account(username: str):
        return f"DELETED: {username}"

    with patch("builtins.input", return_value="yes"):
        assert delete_user_account(username="temp.user") == "DELETED: temp.user"
