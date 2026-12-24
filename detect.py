"""
NIST AI RMF [MEASURE] & NIST Agent IAM Tenet 9 (Continuous Monitoring):
Analyzes runtime telemetry to detect anomalous agent behavior, including
repeated policy denials (prompt-injection probing) and HITL rejections.
"""

import json
from collections import defaultdict
from pathlib import Path

LOG_FILE = Path("logs/agent_audit.jsonl")

def analyze_logs():
    if not LOG_FILE.exists():
        print("No audit logs found. Run main.py first.")
        return

    session_denies = defaultdict(int)
    hitl_rejections = []
    total_events = 0

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            event = json.loads(line)
            total_events += 1
            session_id = event["session_id"]
            decision = event["decision"]

            if decision == "DENY":
                session_denies[session_id] += 1
            elif decision == "HITL_REJECTED":
                hitl_rejections.append(event)

    print(f"=== AgentGuard SIEM Telemetry Summary ({total_events} events) ===")
    
    # Rule 1: Detect Potential Prompt Injection / Tool Probing
    alerts_triggered = 0
    for session, count in session_denies.items():
        if count >= 2:
            alerts_triggered += 1
            print(f"[HIGH ALERT] Session '{session}' triggered {count} policy denials (Possible Prompt Injection Probe).")

    # Rule 2: Detect Blocked Destructive Escalations
    for event in hitl_rejections:
        alerts_triggered += 1
        print(f"[MEDIUM ALERT] Operator rejected destructive tool '{event['tool_name']}' in session '{event['session_id']}'.")

    if alerts_triggered == 0:
        print("[OK] No anomalous agent behavior detected.")

if __name__ == "__main__":
    analyze_logs()
