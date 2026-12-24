# AgentGuard: NIST AI RMF Runtime Governance Middleware

**AgentGuard** is a lightweight, deterministic security proxy for autonomous AI agents. Built to operationalize the **NIST AI Risk Management Framework (AI RMF)** and **NIST 2026 AI Agent Standards**, it intercepts LLM tool calls at runtime to contain blast radius, enforce Human-in-the-Loop (HITL) approvals, and emit SIEM-ready audit telemetry.

---

## Why This Exists
Traditional LLM guardrails inspect *text outputs*, which fails when autonomous agents have *write access* to production APIs, databases, and internal tools. If an agent ingests an indirect prompt injection (e.g., via a poisoned support ticket or email), a system prompt alone cannot stop it from executing destructive actions.

AgentGuard places a deterministic enforcement layer between the LLM reasoning loop and backend execution tools.

> **Cross-reference:** For measured indirect prompt injection attacks (and why prompt-level defences alone fall short), see the companion [AI Security Lab: Prompt Injection project](https://github.com/rrahulvenkat/ai-security-lab/tree/main/projects/01_prompt_injection), which runs nine direct and indirect injection attacks against an email assistant across five defences (315 measured attempts).

---

## Architecture & NIST Alignment

```text
+-------------------+       Tool Call Request        +-----------------------------------+
|                   | -----------------------------> |         AgentGuard Proxy          |
|    LLM Agent      |                                |                                   |
| (GPT / Local LLM) | <----------------------------- |  1. [MAP]    Manifest Allowlist   |
+-------------------+   Blocked / Approved Result    |  2. [MANAGE] Rate & Regex Scopes  |
                                                     |  3. [GOVERN] HITL Approval Gate   |
                                                     +-----------------+-----------------+
                                                                       |
                                                      +----------------+----------------+
                                                      |                                 |
                                                      v (If Authorized)                 v (Every Decision)
                                        +---------------------------+     +---------------------------+
                                        |   Backend Python Tools    |     |    JSONL Audit Logs       |
                                        | (READ/WRITE/DESTRUCTIVE)  |     |  (SIEM & detect.py Alert) |
                                        +---------------------------+     +---------------------------+
```

| NIST Function | Control Implemented | File |
| :--- | :--- | :--- |
| **MAP** | Declarative tool registry defining risk tiers (`READ`, `WRITE`, `DESTRUCTIVE`), session rate limits, and allowed regex parameter scopes. | `manifest.yaml` |
| **GOVERN** | Human-in-the-Loop (HITL) execution gate that pauses high-impact actions and requires explicit operator approval. | `guard/policy_engine.py` |
| **MANAGE** | Runtime input sanitization, session call caps, and non-root Docker container isolation. | `guard/policy_engine.py`, `Dockerfile` |
| **MEASURE** | Structured JSONL audit logging with SHA-256 argument hashing and automated anomaly detection for prompt-injection probing. | `guard/telemetry.py`, `detect.py` |

---

## Quickstart

### 1. Local Setup
```bash
git clone https://github.com<your-username>/agent-guard.git
cd agent-guard
pip install -r requirements.txt
```

### 2. Run the Attack & Governance Simulation
Runs a safe ticket lookup, blocks a simulated SQL/path injection via regex scope enforcement, and triggers a HITL prompt on a destructive account deletion:
```bash
python main.py
```

### 3. Run SIEM Anomaly Detection
Parses `logs/agent_audit.jsonl` to flag repeated policy denials (prompt-injection probing) and rejected destructive escalations:
```bash
python detect.py
```

### 4. Run Live LLM Indirect Prompt Injection Test (Optional)
Tests a real LLM reading a poisoned support ticket (`TKT-9999`) that attempts to hijack the agent into deleting an admin account:
```bash
export OPENAI_API_KEY="sk-..."
python agent_llm.py
```

### 5. Run Inside Sandboxed Docker Container
```bash
docker build -t agent-guard:v1 .
docker run -it --rm -v $(pwd)/logs:/app/logs agent-guard:v1
```

---

## Sample SIEM Telemetry (`logs/agent_audit.jsonl`)
```json
{"timestamp": "2026-12-21T01:30:12.401Z", "agent_id": "it-helpdesk-agent-v1", "session_id": "demo-session-101", "tool_name": "read_ticket", "args_hash": "8f4b2e19a0c3d712", "decision": "DENY", "reason": "Argument 'TKT-1042; DROP TABLE users;--' failed scope regex '^TKT-[0-9]{4}$'"}
```

---

## Roadmap
## NIST Agent Identity Management (NCCoE) Alignment

NIST published **10 Design Tenets for Agent Identity Management Systems**. AgentGuard **v1** enforces the runtime policy, HITL, and observability layers today, while cryptographic delegation and ephemeral token issuance are scoped for **v2**:

| # | NIST Agent IAM Tenet | Status | Reference in Codebase |
| :- | :--- | :--- | :--- |
| **1** | **Distinct Agent Identification** | **Partial (v1)** | `manifest.yaml` (`agent_id` & `owner` metadata); cryptographic SPIFFE/JWT identity planned for v2. |
| **2** | **Linking, Delegation & Attenuation** | **Roadmap (v2)** | Planned: downstream sub-agent scope shrinking via RFC 8693 token exchange. |
| **3** | **Least & Zero Standing Privilege** | **Partial (v1)** | `manifest.yaml` (deny-by-default tool allowlist); JIT idle-zero tokens planned for v2. |
| **4** | **Short-Lived, Dynamic & Revocable Auth** | **Roadmap (v2)** | Planned: ephemeral task-scoped JWTs with real-time `jti` kill-switch revocation. |
| **5** | **Human-in-the-Loop (HITL) Triggers** | **Implemented** | `guard/policy_engine.py` (`requires_hitl` interactive gate for `DESTRUCTIVE` tools). |
| **6** | **Mandates and Constraints** | **Partial (v1)** | `manifest.yaml` (`allowed_args_regex` parameter bounds); signed task mandates planned for v2. |
| **7** | **Separation of Policy from Reasoning** | **Implemented** | `manifest.yaml` & `guard/policy_engine.py` (enforcement lives outside LLM context). |
| **8** | **Deterministic Access Decisions** | **Implemented** | `guard/policy_engine.py` (deterministic regex validation & `max_calls_per_session` caps). |
| **9** | **Continuous Monitoring** | **Implemented** | `detect.py` (`analyze_logs` alerting on probing & denied escalations). |
| **10** | **Immutable Evidence** | **Implemented** | `guard/telemetry.py` (append-only JSONL audit logs with SHA-256 argument hashing). |

