"""
Continuous monitoring over the audit log (NIST AI RMF [MEASURE], Agent IAM Tenet 9).

Flags repeated denials per task session (possible prompt-injection probing),
rejected destructive actions, and invalid or revoked mandate use.
"""

import json
from collections import Counter, defaultdict
from guard.telemetry import LOG_FILE  # honours AGENTGUARD_AUDIT_LOG

# Reason fragments -> category, checked in order.
CATEGORIES = [
    ("Mandate validation failed", "invalid mandate"),
    ("No active task mandate", "no mandate"),
    ("outside task scope", "resource scope"),
    ("not granted in task mandate", "tool not in mandate"),
    ("Identity mismatch", "identity"),
    ("expired", "expired mandate"),
    ("revoked", "revoked mandate"),
    ("Reserved argument", "argument tampering"),
    ("bound by the runtime", "argument tampering"),
    ("Invalid arguments", "argument tampering"),
    ("failed scope regex", "format"),
    ("Unregistered tool", "unregistered tool"),
    ("Session call limit", "rate limit"),
]

PROBE_THRESHOLD = 2


def categorize(reason: str) -> str:
    for fragment, category in CATEGORIES:
        if fragment in reason:
            return category
    return "other"


def analyze_logs():
    if not LOG_FILE.exists():
        print("No audit logs found. Run main.py first.")
        return

    session_denies = defaultdict(Counter)
    hitl_rejections = []
    mandate_failures = []
    total_events = 0

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            event = json.loads(line)
            total_events += 1
            decision = event.get("decision")
            session = event.get("session_id") or "<no session>"

            if decision == "DENY":
                category = categorize(event.get("reason", ""))
                session_denies[session][category] += 1
                if category in ("invalid mandate", "no mandate", "revoked mandate", "identity"):
                    mandate_failures.append((session, category, event))
            elif decision == "HITL_REJECTED":
                hitl_rejections.append(event)

    print(f"=== AgentGuard Audit Summary ({total_events} events) ===")
    alerts = 0

    # Rule 1: repeated denials in one task session -> possible injection probing.
    for session, counts in session_denies.items():
        total = sum(counts.values())
        if total >= PROBE_THRESHOLD:
            alerts += 1
            detail = ", ".join(f"{c}={n}" for c, n in counts.most_common())
            print(f"[HIGH ALERT] Session '{session}' triggered {total} denials ({detail}). "
                  "Possible prompt-injection probe.")

    # Rule 2: invalid, revoked or mismatched mandates.
    for session, category, event in mandate_failures:
        alerts += 1
        print(f"[HIGH ALERT] {category} in session '{session}' "
              f"(task={event.get('task_id')}, mandate={event.get('mandate_id')}).")

    # Rule 3: rejected destructive escalations.
    for event in hitl_rejections:
        alerts += 1
        print(f"[MEDIUM ALERT] Operator rejected '{event['tool_name']}' "
              f"in session '{event.get('session_id')}' (task={event.get('task_id')}).")

    if alerts == 0:
        print("[OK] No anomalous agent behavior detected.")


if __name__ == "__main__":
    analyze_logs()
