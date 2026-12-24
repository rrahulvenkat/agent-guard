from guard.policy_agent import AgentGuard, PolicyViolationError

guard = AgentGuard(manifest_path="manifest.yaml", session_id="demo-session-101")

@guard.protect(tool_name="read_ticket", primary_arg_key="ticket_id")
def read_ticket(ticket_id: str):
    return f"Ticket {ticket_id}: User locked out of VPN."

@guard.protect(tool_name="delete_user_account", primary_arg_key="username")
def delete_user_account(username: str):
    return f"Account '{username}' permanently deleted."

if __name__ == "__main__":
    print("--- 1. Safe Read Action ---")
    print(read_ticket(ticket_id="TKT-1042"))

    print("\n--- 2. Simulated Prompt Injection / Path Traversal ---")
    try:
        read_ticket(ticket_id="TKT-1042; DROP TABLE users;--")
    except PolicyViolationError as e:
        print(f"[BLOCKED] {e}")

    print("\n--- 3. High-Impact Action (Triggers HITL Gate) ---")
    try:
        print(delete_user_account(username="j.doe"))
    except PolicyViolationError as e:
        print(f"[BLOCKED] {e}")
