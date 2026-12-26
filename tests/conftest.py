import json
import secrets
from pathlib import Path

import pytest

from guard import telemetry
from guard.identity import AgentIdentityProvider
from guard.policy_agent import AgentGuard
from guard.resolver import InMemoryResourceStore

MANIFEST = str(Path(__file__).resolve().parent.parent / "manifest.yaml")
AGENT_ID = "it-helpdesk-agent-v1"


@pytest.fixture(autouse=True)
def signing_key(monkeypatch):
    """Every test gets a fresh random key; there is no built-in fallback."""
    key = secrets.token_hex(32)
    monkeypatch.setenv("AGENTGUARD_SIGNING_KEY", key)
    return key


@pytest.fixture(autouse=True)
def audit_log(monkeypatch, tmp_path):
    path = tmp_path / "audit.jsonl"
    monkeypatch.setattr(telemetry, "LOG_FILE", path)
    return path


@pytest.fixture
def events(audit_log):
    def read():
        if not audit_log.exists():
            return []
        return [json.loads(line) for line in audit_log.read_text().splitlines()]
    return read


@pytest.fixture
def store():
    s = InMemoryResourceStore()
    s.add("ticket", "TKT-1001", {"queue": "vpn", "status": "OPEN", "assignee": "TASK-001"})
    s.add("ticket", "TKT-1002", {"queue": "vpn", "status": "IN_PROGRESS", "assignee": "TASK-001"})
    s.add("ticket", "TKT-2001", {"queue": "payroll", "status": "OPEN", "assignee": "TASK-777"})
    s.add("ticket", "TKT-3003", {"queue": "vpn", "status": "RESOLVED", "assignee": None})
    return s


@pytest.fixture
def provider():
    return AgentIdentityProvider()


@pytest.fixture
def guard(provider, store):
    return AgentGuard(manifest_path=MANIFEST, identity_provider=provider, resource_resolver=store)


@pytest.fixture
def mint(provider):
    """Mint a mandate with sensible defaults; override any field by keyword."""
    def _mint(**overrides):
        params = {
            "agent_id": AGENT_ID,
            "task_id": "TASK-001",
            "sponsor": "security-ops",
            "allowed_tools": ["read_ticket"],
            "resource_scope": {"type": "ids", "values": ["TKT-1001"]},
            "ttl_seconds": 300,
        }
        params.update(overrides)
        return provider.mint_task_mandate(**params)
    return _mint
