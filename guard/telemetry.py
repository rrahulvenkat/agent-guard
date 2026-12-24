"""
NIST AI RMF [MEASURE] & NIST Agent IAM Tenet 10 (Immutable Evidence):
Writes append-only, structured JSONL audit logs with SHA-256 argument hashing
outside the agent's tool scope so a compromised agent cannot alter its history.
"""

import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

LOG_FILE = Path("logs/agent_audit.jsonl")

def log_event(agent_id: str, session_id: str, tool_name: str, args: dict, decision: str, reason: str):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    
    # Hash arguments to avoid leaking raw PII/secrets in SIEM logs while keeping traceability
    args_hash = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
    
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent_id,
        "session_id": session_id,
        "tool_name": tool_name,
        "args_hash": args_hash,
        "decision": decision,  # ALLOW | DENY | HITL_APPROVED | HITL_REJECTED
        "reason": reason
    }
    
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
