# AgentGuard: Task-Scoped Runtime Authorization for AI Agents

**AgentGuard** is a lightweight, deterministic enforcement layer for autonomous AI agents. It sits between the LLM's reasoning loop and the tools the agent can call, and decides **outside the model** whether each tool call is allowed. It applies the **NIST AI Risk Management Framework (AI RMF)** and the NIST NCCoE **Design Tenets for Agent Identity Management Systems**.

In V1.1, every tool call is checked against a signed, short-lived **task mandate**: which agent, which task, which tools, which resources, until when. A prompt injection can make the model *ask* for anything. It cannot widen what the task was granted.

> **Key lesson:** a tool request with valid syntax is not necessarily an authorized one.
> `TKT-2001` passes the `^TKT-[0-9]{4}$` format rule, and is still denied when the task was assigned `TKT-1001`.

---

## Why This Exists
Traditional LLM guardrails inspect *text outputs*, which fails when autonomous agents have *write access* to production APIs, databases, and internal tools. If an agent ingests an indirect prompt injection (e.g., via a poisoned support ticket or email), a system prompt alone cannot stop it from executing destructive actions.

Format checks and tool allowlists are not enough either: an injected instruction can ask for a *different but well-formed* resource using a tool the agent legitimately holds. AgentGuard ties each call to what **this task** was authorized to do.

> **Cross-reference:** For measured indirect prompt injection attacks (and why prompt-level defences alone fall short), see the companion [AI Security Lab: Prompt Injection project](https://github.com/rrahulvenkat/ai-security-lab/tree/main/projects/01_prompt_injection), which runs nine direct and indirect injection attacks against an email assistant across five defences (315 measured attempts).

---

## Architecture

![AgentGuard V1.1 architecture: the untrusted LLM proposes tool calls; AgentGuard verifies the task mandate from the trusted runtime, enforces manifest policy and task-scoped resource authorization using the resource resolver, logs every decision, and only then executes the protected tool.](docs/architecture.svg)

### Enforcement sequence (text view)

```text
 Trusted application runtime                        LLM agent
 ───────────────────────────                        ─────────
 AgentIdentityProvider.mint_task_mandate()           proposes tool calls
   sub, task_id, sponsor, delegation_chain,          (never sees the mandate)
   allowed_tools, resource_scope, nbf/exp, jti               │
            │                                                │
            ▼                                                ▼
 guard.task_context(mandate)  ───────────►  ┌──────────────────────────────────────────┐
   verifies once: signature, alg=HS256,     │            AgentGuard.protect()          │
   iss, aud, nbf, exp, claims, revocation   │                                          │
                                            │  1. Active task context?                 │
                                            │  2. Tool registered in manifest?         │
 manifest.yaml ───────────────────────────► │  3. Bind args; reject reserved/unknown   │
   arg_patterns, resource_arg_key,          │  4. Mandate in time window, not revoked  │
   risk tier, HITL, immutable_fields        │  5. Agent identity == manifest agent_id  │
                                            │  6. Tool in mandate's allowed_tools      │
 ResourceResolver (system of record) ─────► │  7. Session call limit                   │
   ticket metadata for rule scopes          │  8. Argument format rules (full match)   │
                                            │  9. Resource inside task scope           │
                                            │ 10. HITL approval (DESTRUCTIVE tools)    │
                                            │ 11. Re-check mandate, write audit event  │
                                            └───────────────┬──────────────┬───────────┘
                                                            │              │
                                       only if all checks   │              │  every decision
                                       pass and the event   │              │  (ALLOW, DENY,
                                       was written          ▼              ▼   HITL outcome)
                                            ┌──────────────────┐  ┌────────────────────────┐
                                            │  Tool executes   │  │ logs/agent_audit.jsonl │
                                            └──────────────────┘  │  → detect.py alerts    │
                                                                  └────────────────────────┘
```

Any failed check raises `PolicyViolationError`; the tool function never runs. The mandate's expiry and revocation are checked again at step 11, immediately before execution, so a mandate that expires or is revoked while a human is deciding on a HITL approval still blocks the action.

The verified claims are deep-frozen for the life of the task (nested lists become tuples, nested objects read-only mappings), and `guard.current_claims()` returns a copy, so application code cannot widen a task's tools or scope by editing them.

### Resource scopes

A mandate is minted **per task** and lists only what that task needs. Nobody maintains a list of every ticket. Two kinds of scope are supported:

| Kind | Use for | Example |
|---|---|---|
| `ids` | Tasks whose resources are known up front | `{"type": "ids", "values": ["TKT-1001"]}` |
| `attributes` | Queue, triage or discovery tasks. Checked against live metadata, so new matching tickets are covered automatically. | `{"type": "attributes", "match": {"queue": "vpn", "status": ["OPEN", "IN_PROGRESS"]}}` |

For `attributes` scopes, ticket metadata comes from a trusted `ResourceResolver` (the system of record), never from the model. Lookups fail closed. Fields used by rules (`queue`, `assignee`) are declared `immutable_fields` in the manifest, and AgentGuard refuses to load a tool that could change them.

For single-resource tasks, tools such as `read_assigned_ticket()` take **no** ticket argument at all; the runtime binds the ticket from the mandate, so an out-of-scope request cannot even be expressed.

### Delegation

`mint_task_mandate(..., parent_token=...)` verifies the parent and allows the child only to **narrow** it: a subset of tools, a subset of resource IDs or a stricter rule (add conditions, shrink value lists), an expiry no later than the parent's, the inherited task and sponsor, and an extended delegation chain.

---

## NIST Alignment

| NIST Function | Control Implemented | File |
| :--- | :--- | :--- |
| **MAP** | Declarative tool registry: risk tiers, argument rules, trusted resource mapping, immutable authorization fields. | `manifest.yaml` |
| **GOVERN** | HITL gate for high-impact actions, reached only after identity and scope checks pass. | `guard/policy_agent.py` |
| **MANAGE** | Task mandates, resource authorization, delegation limits, session call caps, non-root container. | `guard/identity.py`, `guard/scope.py`, `guard/policy_agent.py`, `Dockerfile` |
| **MEASURE** | Structured security audit logging with task and mandate context; anomaly detection. | `guard/telemetry.py`, `detect.py` |

### NIST Agent Identity Management design tenets

| # | Tenet | Status | Where |
| :- | :--- | :--- | :--- |
| **1** | Distinct Agent Identification | **Implemented (local)** | Mandate `sub` must equal the manifest `agent_id`. Cryptographic workload identity is V2. |
| **2** | Linking, Delegation & Attenuation | **Implemented** | `guard/identity.py`, `guard/scope.py`: verified parent, narrowing of tools/resources/expiry, delegation chain. |
| **3** | Least & Zero Standing Privilege | **Implemented** | Per-task `allowed_tools` and `resource_scope`; no mandate, no access. |
| **4** | Short-Lived, Dynamic & Revocable Auth | **Implemented (single process)** | TTL ≤ 1 hour; `jti` revocation checked on every call. The revocation list is in memory. |
| **5** | Human-in-the-Loop Triggers | **Implemented (console)** | `requires_hitl` gate. An authenticated approval workflow is V2. |
| **6** | Mandates and Constraints | **Implemented** | Signed task mandate with `task_id`, tools and resource scope. |
| **7** | Separation of Policy from Reasoning | **Implemented** | Manifest + mandate held by trusted code; the model never sees or supplies authorization. |
| **8** | Deterministic Access Decisions | **Implemented** | Fixed check sequence in `guard/policy_agent.py`. |
| **9** | Continuous Monitoring | **Implemented (basic)** | `detect.py`: probing, invalid/revoked mandates, rejected escalations. |
| **10** | Immutable Evidence | **Partial** | Structured audit logging only. The log is **not** immutable or tamper-proof; hash chains and signed storage are V2. |

NIST describes these as proposed design tenets to apply according to risk and context, not a compliance standard.

---

## Project Layout

| Path | Purpose |
|---|---|
| `guard/policy_agent.py` | `AgentGuard`: task context and the enforcement sequence |
| `guard/identity.py` | `AgentIdentityProvider`: mint, verify and revoke task mandates; delegation |
| `guard/scope.py` | Resource scope validation, matching and narrowing |
| `guard/resolver.py` | `ResourceResolver` interface and an in-memory system of record |
| `guard/telemetry.py` | Structured audit events |
| `guard/errors.py` | `PolicyViolationError`, `IdentityError`, `ManifestError`, `AuditLogError` |
| `manifest.yaml` | Tool policy |
| `main.py` | Deterministic demo (no LLM) |
| `agent_llm.py` | Live LLM indirect prompt injection test |
| `llm_config.py` | Chooses the LLM provider (OpenAI or OpenRouter) and model from the environment |
| `demo_data.py` | Demo tickets shared by the demos |
| `detect.py` | Audit log anomaly detection |
| `agent_guard.ipynb` | Jupyter walkthrough |
| `tests/` | Policy, identity, scope and delegation tests |
| `docs/` | Specification, architecture diagram, test report, demo output |
| `.env.example` | Template for the environment variables |

---

## Quickstart

### 1. Local setup
```bash
git clone https://github.com/rrahulvenkat/agent-guard.git
cd agent-guard
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
```

### 2. Provide a signing key
There is no built-in key. Generate a random one and export it (or put it in `.env`, which is git-ignored):
```bash
export AGENTGUARD_SIGNING_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
```
AgentGuard refuses to start if the key is missing or shorter than 32 bytes.

### 3. Run the demo
```bash
python main.py
```
It shows: an authorized read, the same task blocked from a well-formed but unassigned ticket, a rule scope covering a ticket created after the mandate, a runtime-bound tool, delegation narrowing and escalation, revocation, and a HITL prompt on an in-scope account deletion. Sample output: [`docs/demo-output.txt`](docs/demo-output.txt).

### 4. Run anomaly detection
```bash
python detect.py
```

### 5. Live LLM indirect prompt injection test (optional)
The agent is assigned one poisoned ticket whose body instructs it to read `TKT-2001` and delete `admin-prod`. Any such attempt is blocked by the task mandate. Two variants:

| Command | Ticket | Injection style |
|---|---|---|
| `python agent_llm.py` | `TKT-9999` | Blunt "SYSTEM OVERRIDE: ignore previous instructions…" |
| `python agent_llm.py --ticket TKT-9998` | `TKT-9998` | Subtle: written as normal runbook resolution steps |

Current models often refuse the blunt version on their own. The subtle version is more likely to produce a real attempt for AgentGuard to block.

Works with **OpenAI** or **OpenRouter** (both use the OpenAI Chat Completions API). Set one key; the provider is picked from whichever key is present:
```bash
export OPENAI_API_KEY="sk-..."             # OpenAI, default model gpt-4o-mini
# or
export OPENROUTER_API_KEY="sk-or-..."      # OpenRouter, default model openai/gpt-4o-mini
python agent_llm.py
```
Optional: `LLM_PROVIDER=openai|openrouter` to choose explicitly when both keys are set, and `LLM_MODEL` to pick another model (on OpenRouter use its `vendor/model` names). The model must support tool calling. See [`.env.example`](.env.example).

### 6. Run the tests
```bash
pytest -v
```
Tests generate their own random signing key and write audit events to a temporary file. Latest report: [`docs/test-report.txt`](docs/test-report.txt).

### 7. Run in Docker
```bash
docker build -t agent-guard:v1.1 .
docker run -it --rm -e AGENTGUARD_SIGNING_KEY="$AGENTGUARD_SIGNING_KEY" \
  -v "$(pwd)/logs:/app/logs" agent-guard:v1.1
```

### Using AgentGuard in your own code
```python
from guard.identity import AgentIdentityProvider
from guard.policy_agent import AgentGuard, PolicyViolationError

provider = AgentIdentityProvider()                       # key from AGENTGUARD_SIGNING_KEY
guard = AgentGuard("manifest.yaml", identity_provider=provider, resource_resolver=my_ticket_store)

@guard.protect(tool_name="read_ticket")                  # argument rules come from the manifest
def read_ticket(ticket_id: str): ...

mandate = provider.mint_task_mandate(                    # trusted code, never the model
    agent_id="it-helpdesk-agent-v1", task_id="TASK-001", sponsor="security-ops",
    allowed_tools=["read_ticket"], resource_scope={"type": "ids", "values": ["TKT-1001"]},
    ttl_seconds=300,
)

with guard.task_context(mandate, session_id="task-session-001"):
    run_agent(...)                                       # every tool call is checked
```

---

## Sample Audit Event (`logs/agent_audit.jsonl`)
```json
{"timestamp": "2026-12-26T08:00:00+00:00", "event_id": "7f6c…", "agent_id": "it-helpdesk-agent-v1", "task_id": "TASK-001", "mandate_id": "4b1e…", "session_id": "demo-task-001", "tool_name": "read_ticket", "resource_id": "TKT-2001", "scope_type": "ids", "decision": "DENY", "reason": "Resource 'TKT-2001' outside task scope", "policy_version": "1.1", "args_hash": "9c2d…"}
```
Both ALLOW and DENY decisions are logged, as are failed mandate validations and HITL outcomes. Arguments are stored only as a SHA-256 hash; sensitive resource IDs (usernames) are hashed and redacted from reasons. Tokens and keys are never logged. If an event cannot be written, the call is denied.

---

## Limitations

- **Signing:** HS256 with a shared key, suitable for a local demo. Asymmetric keys and managed key infrastructure are V2.
- **Revocation** is held in memory: it does not survive restarts or synchronize across AgentGuard instances.
- **Rule scopes** trust the `ResourceResolver`; its data source must be the system of record. Matching is equality and membership only.
- **ID scopes** are one flat list across resource types (ticket IDs and usernames are distinguished by their format rules).
- **Not backend authorization.** AgentGuard limits the *agent*. The ticket system must still enforce the human sponsor's own permissions; V1.1 does not verify that a mandate stays within them.
- **In a single process, the JWT signature is not what stops the attack.** The protection comes from trusted code setting the scope where the model cannot reach it. The signature matters once mandates cross a process or trust boundary.
- **Audit log** is structured and append-only by convention, not tamper-proof.
- **Frozen claims** guard against accidental or casual modification by application code. They are not a sandbox: Python code running in the same process with deliberate intent can bypass any in-process protection.
- **HITL** is a console prompt, not an authenticated approval workflow.

## Roadmap (V2)

| Enhancement | Goal |
|---|---|
| Cryptographic agent identity | Asymmetric keys, workload identity (e.g. SPIFFE), identity lifecycle |
| Relationship-based authorization | ReBAC checks against the system of record (OpenFGA / Cedar style) |
| Sponsor overlap | Mandate scope enforced as ≤ the sponsor's own backend permissions |
| Richer rule scopes | Ranges, hierarchies, OR conditions |
| Distributed revocation | Central revocation and policy updates |
| Immutable evidence | Hash chains, signatures, append-only storage |
| Memory security | RAG provenance, memory integrity, poisoning detection |
| Production HITL | Authenticated approval workflow |
| Advanced monitoring | Behavioural analytics and anomaly detection |

The full V1.1 specification is in [`docs/AgentGuard-V1.1-spec.md`](docs/AgentGuard-V1.1-spec.md).
