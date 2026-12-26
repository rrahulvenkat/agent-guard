"""
Structured security audit logging (NIST AI RMF [MEASURE], Agent IAM Tenet 10).

Writes one JSON line per authorization decision. Arguments are stored only as a
SHA-256 hash; sensitive resource IDs (for example usernames) are hashed too.
Raw tokens and keys are never logged.

This log is append-only by convention only. It is NOT immutable or
tamper-proof; hash chaining and signed storage are planned for V2.
"""

import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from guard.errors import AuditLogError

POLICY_VERSION = "1.1"
LOG_FILE = Path(os.environ.get("AGENTGUARD_AUDIT_LOG", "logs/agent_audit.jsonl"))

_write_lock = threading.Lock()


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def log_event(
    *,
    agent_id: str | None,
    session_id: str | None,
    tool_name: str | None,
    decision: str,
    reason: str,
    args: dict | None = None,
    task_id: str | None = None,
    mandate_id: str | None = None,
    resource_id: str | None = None,
    scope_type: str | None = None,
    sensitive_resource: bool = False,
) -> dict:
    """Append one audit event. Raises AuditLogError if it cannot be written."""
    if resource_id is not None and sensitive_resource:
        resource_id = "sha256:" + _sha256(resource_id)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event_id": str(uuid.uuid4()),
        "agent_id": agent_id,
        "task_id": task_id,
        "mandate_id": mandate_id,
        "session_id": session_id,
        "tool_name": tool_name,
        "resource_id": resource_id,
        "scope_type": scope_type,
        "decision": decision,  # ALLOW | DENY | HITL_APPROVED | HITL_REJECTED
        "reason": reason,
        "policy_version": POLICY_VERSION,
        "args_hash": _sha256(json.dumps(args or {}, sort_keys=True, default=str)),
    }

    try:
        with _write_lock:
            LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
                f.flush()
    except OSError as exc:
        raise AuditLogError(f"Audit log write failed: {exc}") from exc
    return event
