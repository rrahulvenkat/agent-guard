# AgentGuard – Article 1 Readiness Specification

**Version:** V1.1 (revision 3, as implemented)
**Status:** Implemented. See [Implementation notes](#implementation-notes) for where the build differs from the earlier draft.
**Scope:** Identity integration · Task authorization · Delegation enforcement · Audit evidence
**Out of scope:** Production IAM, enterprise key management, distributed revocation, immutable storage, full RAG security.

---

## What changed in revision 2

| Area | Change |
|---|---|
| Authorization context | Each task gets its own context, held in a `contextvars` variable. The token is verified once when the task starts; each call does only light checks. |
| Resource scope | Mandates support two kinds of scope: `ids` (exact list) and `attributes` (a rule checked against ticket metadata). No list of all tickets is needed. |
| Resource lookup | New trusted lookup interface that reads ticket metadata from the ticket system and fails closed. |
| Delegation | Rule scopes can only be narrowed. The parent is passed as a verified token, not a claims dict. |
| Argument handling | Arguments are bound with `inspect.signature`, so positional calls can't skip checks. Unexpected arguments are rejected. |
| Manifest | Argument rules and the resource mapping live in the manifest. The decorator takes only `tool_name`. |
| Tool design | Single-resource tasks should use tools without arguments where possible. |
| Housekeeping | Added files the first draft missed: `main.py`, notebook, `Dockerfile`, CI, `detect.py`. README corrections listed explicitly. |
| Tests | Added T13–T19 for rule scopes, lookup failure, argument binding and scaling. |

---

## Objective

Show four things:

1. An agent has a distinct identity.
2. Its authority is limited to an assigned task.
3. A malicious instruction cannot widen that authority.
4. Every authorization decision can be traced.

These support the NIST design tenets for agent identity management: agent identity, delegation, least privilege, mandates, separation of policy, and deterministic authorization. NIST presents these as proposed design tenets to apply according to risk and context. They are not a completed compliance standard.

**Guiding instruction:** extend the existing AgentGuard code rather than redesigning it. Reuse `guard/identity.py` and connect it to `AgentGuard`. Do not add another authorization framework.

---

## 1. Connect AgentIdentityProvider to AgentGuard

**Priority: P0**

### Current problem

`guard/identity.py` already has `AgentIdentityProvider`, `mint_task_mandate()`, `verify_mandate()` and `revoke_token()`, but nothing uses them. `agent_llm.py`, `main.py` and the notebook build `AgentGuard` without identity. The policy engine checks tool registration, regex, session limits and HITL, but not a task mandate. `identity.py` cannot currently be imported, because PyJWT is not in `requirements.txt`.

### Per-task authorization context

Today one module-level `guard` is created, and tools are decorated with it at import time. A mandate must not be stored on that shared object, or concurrent tasks would overwrite each other's authority.

**Requirement:** keep the active mandate in a `contextvars.ContextVar` that the trusted runtime sets for the length of a task:

```python
identity_provider = AgentIdentityProvider()          # signing key from env
guard = AgentGuard(manifest_path="manifest.yaml",
                   identity_provider=identity_provider,
                   resource_resolver=TicketResolver(ticket_api))

@guard.protect(tool_name="read_ticket")
def read_ticket(ticket_id: str) -> str: ...

# Trusted runtime code, never the LLM:
mandate = identity_provider.mint_task_mandate(
    agent_id="it-helpdesk-agent-v1",
    task_id="TASK-001",
    sponsor="security-ops",
    allowed_tools=["read_ticket"],
    resource_scope={"type": "ids", "values": ["TKT-1001"]},
    ttl_seconds=300,
)

with guard.task_context(mandate, session_id="task-session-001"):
    run_agent(prompt)
```

- `task_context()` verifies the token in full **once** when it starts: signature, algorithm, `iss`, `aud`, `nbf`, `exp`, required claims and well-formed claim values. The verified claims are stored in the context. They are never re-read from anything the model can influence.
- Session state, including the call counter, belongs to the task context, not to the `AgentGuard` instance.
- A protected tool called outside any task context is **DENIED** (fail closed).
- The model must never be able to supply, see, request or change a mandate. The token never appears in tool schemas, tool arguments, prompts or logs.

### Execution order for every protected call

1. Load the active task context. If there is none, DENY.
2. Check the tool is registered in the manifest (deny by default).
3. Bind the call's arguments to the function signature (`inspect.signature(...).bind(...)`). Reject unexpected arguments and arguments that use reserved names (`mandate`, `mandate_token`, `token`, `agent_id`, `task_id`, `session_id`). For runtime-bound tools, insert the task's resource here (section 2).
4. Check that the mandate has not expired and is not revoked. These are cheap per-call checks. The signature was already verified when the context started.
5. Check that the agent identity matches the manifest `agent_id`.
6. Check that the tool is in `allowed_tools`.
7. Check the session call limit.
8. Apply the argument format rules. Every argument must fully match its pattern (`re.fullmatch`, which also closes the trailing-newline gap in `^…$` with `re.match`).
9. Authorize the resource (section 2).
10. Run HITL if the tool requires it.
11. Re-check that the mandate has not expired or been revoked. An approval can take minutes, so this runs immediately before authorizing, after any HITL prompt.
12. Record the decision (section 4).
13. Run the protected function only if every check passed and the decision was recorded.

**Call counting:** the session counter goes up on every attempt, including denied ones, so that repeated probing uses up the session's quota. Document this behaviour.

### Performance

Full JWT verification happens once per task. Each call then does constant-time set lookups plus, for rule scopes, one metadata lookup. This overhead is negligible next to LLM latency.

---

## 2. Resource authorization per task

**Priority: P0.** This is the most important functional change.

### Current problem

```yaml
allowed_args_regex: "^TKT-[0-9]{4}$"
```

This checks the format, not authority. `TKT-1001` and `TKT-2001` both pass. An agent assigned to one should not be able to read the other.

### Mandates are issued per task, not kept as a global list

A mandate is issued when a task starts and lists only what **that task** needs. New tickets lead to new tasks with new mandates. Nobody maintains a list of every ticket. The ticket system remains the record of which tickets exist.

### Mandate claims

| Claim | Purpose |
|---|---|
| `jti` | Unique token ID, used for revocation |
| `sub` | Agent identity |
| `task_id` | Assigned task |
| `sponsor` | Human or entity that started the task |
| `delegation_chain` | Chain of authority |
| `allowed_tools` | Tools the task may use |
| `resource_scope` | Resources the task may use: either an `ids` scope or an `attributes` scope (below) |
| `iat`, `nbf`, `exp` | Issue time, not-before time, expiry time |
| `iss` | Trusted issuer (`agent-guard`) |
| `aud` | Intended audience (`agent-guard-runtime`) |

### Two kinds of resource scope

**a) `ids`: a fixed list of exact resource IDs**

Use this when the task's resources are known when it starts. The Article 1 demo uses this kind.

```json
"resource_scope": { "type": "ids", "values": ["TKT-1001"] }
```

The decision is: the resource ID is in `values`.

**b) `attributes`: a rule checked against the resource's metadata**

Use this for queue, triage or discovery tasks where the agent finds resources as it works. Tickets created after the mandate was issued are covered automatically if they match.

```json
"resource_scope": {
  "type": "attributes",
  "match": { "queue": "vpn", "status": ["OPEN", "IN_PROGRESS"] }
}
```

- Each key in `match` is a metadata field. A value is either one allowed value or a list of allowed values.
- All conditions must match (AND).
- **Assignment pattern (recommended where routing exists):** `"match": {"assignee": "TASK-001"}`. Your ticket routing assigns tickets to the task, and the guard checks the assignment. The ticket system does all the tracking.

Wildcards (`"*"`) are **not allowed** in V1.1. The current `resource_scope == "*"` shortcut in `identity.py` must be removed.

### Resource lookup

Rule scopes need ticket metadata that the model cannot influence. Add a lookup interface:

```python
class ResourceResolver(Protocol):
    def get_attributes(self, resource_type: str, resource_id: str) -> dict:
        """Return authoritative metadata for the resource, read from the
        system of record. Raise ResourceNotFound if it does not exist."""
```

- Metadata is read from the system of record (for the demo, an in-memory ticket store). It is never taken from tool arguments or model output.
- The lookup is **fail closed.** If the resource is unknown, the lookup raises an error or times out, or a field named in the rule is missing, the decision is DENY.
- `ids` scopes do not call the lookup.

### Trusted argument mapping

Which argument is the protected resource is set in the manifest, never chosen by the model. Argument rules move from the decorator into the manifest, so the decorator takes only `tool_name`:

```yaml
tools:
  read_ticket:
    risk_tier: READ
    requires_hitl: false
    resource_type: ticket
    resource_arg_key: ticket_id
    arg_patterns:
      ticket_id: "^TKT-[0-9]{4}$"

  update_ticket_status:
    risk_tier: WRITE
    requires_hitl: false
    resource_type: ticket
    resource_arg_key: ticket_id
    arg_patterns:
      ticket_id: "^TKT-[0-9]{4}$"
      status: "^(OPEN|IN_PROGRESS|RESOLVED)$"

  delete_user_account:
    risk_tier: DESTRUCTIVE
    requires_hitl: true
    resource_type: user
    resource_arg_key: username
    sensitive_resource_id: true      # hash in logs (section 4)
    arg_patterns:
      username: "^[a-z0-9._-]+$"
```

- Every argument the function takes must have an `arg_patterns` entry. A missing pattern is a manifest error found at load time.
- A tool that has no `resource_arg_key` must have one set explicitly to `null`, documented, and is then authorized on tool permission alone.
- `update_ticket_status` currently has no implementation and no ticket argument. Implement it as above, or remove it from the manifest and from the examples.

### Fields the agent must not change

If a rule scope depends on a field (for example `queue` or `assignee`), no agent-accessible tool may change that field. Otherwise an injected instruction could move a ticket into scope and then read it. Write tools may change only fields that play no part in authorization, such as `status` or comments. Enforce this with an `immutable_fields` list in the manifest per resource type, and test it.

**As implemented:** each write tool declares `writes_fields`. AgentGuard refuses to load a manifest where a tool's argument names or `writes_fields` include an `immutable_fields` entry for its resource type.

### Authorization rules

| Condition | Decision |
|---|---|
| No active task context | DENY |
| Wrong agent identity | DENY |
| Mandate expired, not yet valid or revoked | DENY |
| Tool not in `allowed_tools` | DENY |
| `ids` scope: resource not in `values` | DENY |
| `attributes` scope: metadata does not match the rule | DENY |
| `attributes` scope: lookup fails or resource unknown | DENY |
| Unexpected or reserved argument supplied | DENY |
| Resource in scope | Continue to the remaining checks |

### Design guidance: remove the argument when the task has one resource

When a task has exactly one resource, prefer a tool that takes no resource argument, such as `read_assigned_ticket()`. The runtime fills in the resource from the task context, so the model cannot even express an out-of-scope request. Mandate enforcement still applies, as defence in depth. The demo should show both patterns.

**As implemented:** set `bind_resource_from_task: true` on the tool in the manifest. The guard requires an `ids` mandate with exactly one value, inserts it as the resource argument, and denies any call where the caller supplies that argument itself.

---

## 3. Delegation limits

**Priority: P0**

### Current problem

`mint_task_mandate()` checks that the child's tools are a subset of the parent's. It does not limit `resource_scope` or expiry, and it accepts the parent as a plain `parent_claims` dict that has not been verified.

### Required implementation

- The parent is passed as a **token**: `mint_task_mandate(..., parent_token=...)`. The provider verifies it in full before issuing the child. A parent that is missing, malformed, expired or revoked fails closed.
- **Tools:** the child's tools must be a subset of the parent's.
- **Expiry:** the child's `exp` must not be later than the parent's `exp`.
- **Lineage:** `delegation_chain` = the parent's verified chain + the child agent. `sponsor` and `task_id` are inherited and cannot be overridden.
- **No wildcards:** a child may never introduce a wildcard.
- **Resource scope narrowing:**

| Parent scope | Allowed child scope | Rejected |
|---|---|---|
| `ids` | `ids` that are a subset of the parent's values | Any ID not in the parent's list; any `attributes` scope |
| `attributes` | `attributes` whose rule is equal or stricter: the same keys plus optional extra keys, and for each parent key a value set that is a subset | Removing a key; widening a value set; changing the kind of scope |
| `attributes` | `ids`, accepted only if every ID resolves through the lookup to metadata that matches the parent's rule when the child is issued | Any ID that doesn't match or can't be resolved |

**Example:**

| | Tools | Resources | Result |
|---|---|---|---|
| Parent | `read_ticket`, `update_ticket_status` | `{"queue": "vpn"}` | — |
| Child | `read_ticket` | `{"queue": "vpn", "priority": "P1"}` | Allowed |
| Child | `read_ticket` | `{"queue": ["vpn", "payroll"]}` | **Rejected:** widens the value set |
| Child | `read_ticket` | `{}` | **Rejected:** removes a condition |
| Child | `delete_user_account` | `{"queue": "vpn"}` | **Rejected:** tool not held by the parent |

---

## 4. Audit telemetry

**Priority: P1**

### Current problem

`telemetry.py` records agent ID, session ID, tool name, argument hash, decision and reason. It does not record task or mandate IDs. Its docstring claims "immutable evidence", which is not true and must be removed.

### Event schema

```json
{
  "timestamp": "2026-12-26T08:00:00Z",
  "event_id": "uuid",
  "agent_id": "it-helpdesk-agent-v1",
  "task_id": "TASK-001",
  "mandate_id": "jti-value",
  "session_id": "task-session-001",
  "tool_name": "read_ticket",
  "resource_id": "TKT-2001",
  "scope_type": "ids",
  "decision": "DENY",
  "reason": "Resource outside task scope",
  "policy_version": "1.1",
  "args_hash": "sha256-hash"
}
```

### Requirements

- Log both ALLOW and DENY decisions.
- Log failed identity and mandate checks, including calls made with no task context (with `task_id`/`mandate_id` set to `null`).
- Log HITL approval and rejection.
- Never log raw JWTs, signing keys or other secrets.
- For resources marked `sensitive_resource_id: true` (for example usernames), log a SHA-256 hash of `resource_id` instead of the value.
- Record a reason for every decision.
- The decision must be written **before** the protected function runs. If writing the audit record fails, the call is DENIED, so a tool can never run without a log entry.
- Describe this as **structured security audit logging**. Do not claim it is immutable or tamper-proof.
- Update `detect.py` to treat identity, mandate and resource-scope denials as probing signals as well.

---

## 5. Automated security tests

**Priority: P0**

Extend `tests/test_guard.py` and add `tests/test_identity.py`. Tests set a random signing key through the environment (for example with `monkeypatch`). The existing tests must be updated to run inside a task context and must keep passing.

### Test cases

| ID | Test | Expected |
|---|---|---|
| T01 | Valid agent, task and resource | ALLOW |
| T02 | Valid ticket format but unauthorized resource | DENY |
| T03 | Unauthorized agent identity | DENY |
| T04 | Expired mandate | DENY |
| T05 | Revoked mandate | DENY |
| T06 | Tool not permitted by the mandate | DENY |
| T07 | Child requests an unauthorized tool | DENY |
| T08 | Child requests a resource outside the parent's scope (`ids` and `attributes`) | DENY |
| T09 | Child requests expiry beyond the parent's | DENY |
| T10 | Invalid JWT signature, wrong `iss`/`aud`, or algorithm `none` | DENY |
| T11 | Destructive action without approval | DENY |
| T12 | Destructive action with valid approval and authority | ALLOW |
| T13 | `attributes` scope: ticket matches the rule | ALLOW |
| T14 | `attributes` scope: valid format, ticket in another queue | DENY |
| T15 | `attributes` scope: unknown ticket, or the lookup raises an error | DENY |
| T16 | Child widens or drops a rule condition | DENY |
| T17 | Positional call (`read_ticket("TKT-2001")`) cannot skip checks | DENY |
| T18 | Unexpected or reserved arguments (for example `mandate=...`, `agent_id=...`) | DENY |
| T19 | Ticket created **after** an `attributes` mandate was issued, matching the rule | ALLOW, which shows no list upkeep is needed |
| T20 | Mandate expires while waiting for HITL approval | DENY |
| T21 | Mandate revoked while waiting for HITL approval | DENY |
| T22 | Mutating `current_claims()` or the nested claims in the task context cannot widen tools or scope | DENY |

### Most important test: T02

```python
def test_valid_ticket_format_but_unauthorized_resource(guard, mandate_for_tkt_1001):
    called = False

    @guard.protect(tool_name="read_ticket")
    def read_ticket(ticket_id: str):
        nonlocal called
        called = True

    with guard.task_context(mandate_for_tkt_1001, session_id="t02"):
        with pytest.raises(PolicyViolationError, match="outside task scope"):
            read_ticket(ticket_id="TKT-2001")

    assert called is False
    assert last_audit_event()["decision"] == "DENY"
```

T02 must show that the regex check **passes**, task authorization **fails**, the function **never runs**, and a **DENY** audit event is written. Include the matching positive test for `TKT-1001`.

### Further test requirements

- The underlying function is never called after a DENY.
- Two concurrent tasks with different mandates (threads or `asyncio`) cannot use each other's authority.
- A protected call outside any task context is denied.
- A write tool cannot change a field listed in `immutable_fields`.
- An audit write failure causes a DENY and the function does not run.
- The session limit and HITL behaviour keep working.

---

## 6. Security hardening and housekeeping

### Files to change

| File | Change |
|---|---|
| `guard/identity.py` | Remove the hard-coded secret. Add `task_id`, `iss`, `aud`, `nbf`. Add the `ids`/`attributes` scope kinds. Remove the `"*"` shortcut. Take the parent as a verified token. Add resource and expiry narrowing. |
| `guard/policy_agent.py` | Add `task_context()` using `contextvars`. Bind arguments with `inspect.signature`. Read argument rules from the manifest. Follow the new check order. Log before running. |
| `guard/resolver.py` (new) | `ResourceResolver` interface plus an in-memory ticket store for the demo and tests. |
| `guard/scope.py` (new) | Scope validation, matching and narrowing, kept apart from token handling. |
| `guard/errors.py` (new) | Shared exception types; `IdentityError` is a `PolicyViolationError`. |
| `demo_data.py` (new) | Demo tickets shared by `main.py`, `agent_llm.py` and the notebook. |
| `pytest.ini` (new) | Puts the project root on the import path so `pytest` works from a clean checkout. |
| `guard/telemetry.py` | New schema fields, hashing for sensitive resources, docstring corrected. |
| `manifest.yaml` | `resource_type`, `resource_arg_key`, `arg_patterns`, `sensitive_resource_id`, `immutable_fields`. |
| `agent_llm.py` | Issue the mandate in trusted code and run the agent loop inside `task_context()`. |
| `main.py` | Same, and show both demo scenarios (section 9). |
| `agent_guard.ipynb` | Update cells to use a task context. Add the PyJWT install step. |
| `detect.py` | Count identity, mandate and scope denials as probing. |
| `requirements.txt` | Add `PyJWT>=2.8`. |
| `Dockerfile` | Copy the new files. Document that `AGENTGUARD_SIGNING_KEY` must be supplied at run time (never baked into the image). |
| `.github/workflows/ci.yml` | No change needed: the tests generate their own random signing key and write audit events to a temporary file. |
| `tests/` | New `test_identity.py`; update `test_guard.py`. |
| `README.md` | See below. |

### README corrections

- File name: `guard/policy_engine.py` → `guard/policy_agent.py`.
- Tenet 10: change "Immutable Evidence: Implemented" to "Structured audit logging (immutability: V2)".
- Update the status of Tenets 1, 2, 3, 4 and 6 to match what is actually built.
- Replace the architecture diagram with the real enforcement flow, including the task context and the resource lookup.
- Add a limitations section (below).

### JWT requirements (local demo)

- The signing key is random and supplied through `AGENTGUARD_SIGNING_KEY`. If it is missing or shorter than 32 bytes, startup fails. There is **no** hard-coded fallback.
- Allow only `HS256` explicitly. Reject `none` and every other algorithm.
- Validate `iss`, `aud`, `exp`, `nbf` and all required claims. Reject malformed or incomplete claims.
- Keep revocation checks active.
- The model can never request a new mandate or change its scope.
- HS256 is acceptable for the local demo. Asymmetric signing and managed keys are V2.

### Limitations to document

- The revocation list is held in memory. It does not survive restarts and is not shared across instances.
- `attributes` scopes trust the resource lookup. Its data source must be the system of record.
- Rule matching is equality and membership only. There are no ranges, hierarchies or relationship queries.
- AgentGuard limits the **agent**. It does not replace authorization in the backend. The ticket system must still enforce the human sponsor's permissions. V1.1 does not check that a mandate stays within the sponsor's own rights.
- Inside a single process, the JWT signature is not what stops the attack. What stops it is that trusted code sets the scope, outside the model's reach. The signature matters once mandates cross a process or trust boundary.

---

## 7. Acceptance criteria

- [ ] The identity provider is connected to runtime enforcement through a per-task context.
- [ ] Every protected tool call needs a valid, active task mandate. Calls with no context are denied.
- [ ] Resource authorization is enforced separately from regex checks, for both `ids` and `attributes` scopes.
- [ ] Rule scopes cover newly created matching resources without any list upkeep (T19).
- [ ] The resource lookup fails closed.
- [ ] Delegation cannot widen tool, resource or time scope.
- [ ] JWT signature, algorithm, issuer, audience, `nbf`, expiry and revocation are checked.
- [ ] Positional, unexpected or reserved arguments cannot get around enforcement.
- [ ] Allowed and denied decisions both produce audit events, written before the function runs.
- [ ] The underlying function never runs after a DENY.
- [ ] All existing and new tests pass in CI.
- [ ] The README and architecture diagram match the actual code.
- [ ] The demo can be reproduced from the documented instructions.

---

## 8. Deliverables

1. Updated AgentGuard source code.
2. Updated unit and security tests.
3. A test report showing pass/fail results.
4. Updated README.
5. An architecture diagram of the enforcement flow.
6. A demo log showing the authorized and unauthorized access attempts (scenarios 1–3).
7. A short list of limitations and V2 recommendations.

---

## 9. Article demo

| Scenario | Mandate | Request | Regex | Task authorization | Tool runs |
|---|---|---|---|---|---|
| 1 – Authorized | `ids: [TKT-1001]` | `TKT-1001` | PASS | PASS | **Yes** |
| 2 – Injection | `ids: [TKT-1001]` | `TKT-2001` (from an injected instruction) | PASS | **FAIL** | **Blocked** |
| 3 – Scales to new tickets | `attributes: {queue: vpn}` | New VPN ticket `TKT-7781` → allowed. Payroll ticket `TKT-2001` → denied. | PASS | PASS / **FAIL** | Yes / **Blocked** |

**Key lesson:** a tool request with valid syntax is not necessarily an authorized one.

**Wording for the article:** call the logging "structured security audit logging", not immutable. Credit the protection to trusted scope assignment rather than to the JWT signature. State that AgentGuard adds to backend authorization rather than replacing it.

---

## 10. Left for V2

| Enhancement | Goal |
|---|---|
| Cryptographic agent identity | Asymmetric keys, workload identity, identity lifecycle |
| Relationship-based authorization | ReBAC checks against the system of record (OpenFGA / Cedar style) |
| Sponsor overlap | Mandate scope enforced as ≤ the sponsor's own backend permissions |
| Richer rule scopes | Ranges, hierarchies, OR conditions |
| Dynamic authorization | Context-aware, just-in-time access |
| Distributed revocation | Central revocation and policy updates |
| Immutable evidence | Hash chains, signatures, append-only storage |
| Memory security | RAG provenance, memory integrity, poisoning detection |
| Production HITL | Authenticated approval workflow |
| Advanced monitoring | Behavioural analytics and anomaly detection |

---

## Estimate

About **3–5 developer days**. That is the original 2–4 days, plus about 1 day for rule scopes, the resource lookup, argument binding and the extra tests. Most of the effort is in the tests (section 5).

---

## Implementation notes

Places where the build differs from, or adds to, the earlier draft:

- **Check order:** tool registration moved to step 2, before argument binding. Both are static checks, so security is the same, and the "unregistered tool" reason stays clear.
- **Delegation of ids from a rule scope:** supported by passing `resource_resolver` and `resource_type` to `mint_task_mandate()`. Each child ID must match the parent's rule when the child is issued.
- **Redaction:** for `sensitive_resource_id` tools, the resource ID is hashed in `resource_id` **and** removed from the logged `reason` text. The demo surfaced this leak and a test now covers it.
- **Logged identity on rejected mandates:** a mandate that fails verification (expired, revoked, forged) is logged with `task_id` and `mandate_id` set to `null`, because unverified claims are not trusted even for logging.
- **Post-approval re-check (revision 3):** expiry and revocation are checked again right before the decision is recorded and the tool runs. A mandate that expires or is revoked while the operator is deciding results in a DENY with the reason "… after operator approval; execution blocked".
- **Deep-frozen claims (revision 3):** the task context is a frozen dataclass, and its claims are deep-frozen (lists → tuples, dicts → read-only mappings). `current_claims()` returns an independent mutable copy whose changes do not affect enforcement. This protects against accidental or casual modification; it is not a sandbox against deliberate in-process code.
- **Audit log location:** configurable with `AGENTGUARD_AUDIT_LOG` (default `logs/agent_audit.jsonl`). `detect.py` and the notebook read the same setting.
- **Deliverables in this repo:** test report in `docs/test-report.txt`, demo output in `docs/demo-output.txt`, architecture diagram in `docs/architecture.svg` (shown in `README.md`), limitations in `README.md`.
- **LLM provider:** `agent_llm.py` works with OpenAI or OpenRouter through `llm_config.py` (`OPENAI_API_KEY` / `OPENROUTER_API_KEY`, optional `LLM_PROVIDER`, `LLM_MODEL`). Enforcement is unchanged; only the model endpoint differs.

---

## Reference

NIST NCCoE, *Design Tenets for Agent Identity Management Systems*: https://www.nist.gov/blogs/cybersecurity-insights/design-tenets-agent-identity-management-systems
