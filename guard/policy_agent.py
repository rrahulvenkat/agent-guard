import re
import yaml
from functools import wraps
from guard.telemetry import log_event

class PolicyViolationError(Exception):
    pass

class AgentGuard:
    """
    Deterministic Runtime Enforcement Engine.
    Implements NIST AI RMF [GOVERN / MANAGE] and NIST Agent IAM Tenets 5, 7, & 8:
    - Tenet 5: Human-in-the-Loop (HITL) triggers for high-impact actions.
    - Tenet 7: Separation of policy from LLM reasoning.
    - Tenet 8: Deterministic access decisions (regex scopes & rate limits).
    """
    def __init__(self, manifest_path: str = "manifest.yaml", session_id: str = "sess-001"):
        with open(manifest_path, "r", encoding="utf-8") as f:
            self.manifest = yaml.safe_load(f)
        self.agent_id = self.manifest["agent_identity"]["agent_id"]
        self.max_calls = self.manifest["agent_identity"]["max_calls_per_session"]
        self.session_id = session_id
        self.call_count = 0

    def protect(self, tool_name: str, primary_arg_key: str):
        """Decorator wrapping agent tools with deterministic NIST runtime controls."""
        def decorator(func):
            @wraps(func)
            def wrapper(*args, **kwargs):
                self.call_count += 1
                
                # [Tenet 8 / MANAGE] Deterministic Rate & Loop Guardrail
                if self.call_count > self.max_calls:
                    reason = f"Session call limit ({self.max_calls}) exceeded"
                    log_event(self.agent_id, self.session_id, tool_name, kwargs, "DENY", reason)
                    raise PolicyViolationError(reason)

                # [Tenet 7 / MAP] External Policy Allowlist (Separated from LLM Context)
                tool_policy = self.manifest["tools"].get(tool_name)
                if not tool_policy:
                    reason = f"Unregistered tool '{tool_name}' blocked"
                    log_event(self.agent_id, self.session_id, tool_name, kwargs, "DENY", reason)
                    raise PolicyViolationError(reason)

                # [Tenet 8 / MANAGE] Deterministic Input & Scope Validation
                target_val = str(kwargs.get(primary_arg_key, ""))
                pattern = tool_policy.get("allowed_args_regex")
                if pattern and not re.match(pattern, target_val):
                    reason = f"Argument '{target_val}' failed scope regex '{pattern}'"
                    log_event(self.agent_id, self.session_id, tool_name, kwargs, "DENY", reason)
                    raise PolicyViolationError(reason)

                # [Tenet 5 / GOVERN] Human-in-the-Loop (HITL) Escalation Gate
                if tool_policy.get("requires_hitl"):
                    print(f"\n[GOVERNANCE ALERT] Agent '{self.agent_id}' requested DESTRUCTIVE action:")
                    print(f"  -> Tool: {tool_name} | Args: {kwargs}")
                    approval = input("  -> Approve execution? (yes/no): ").strip().lower()
                    if approval != "yes":
                        reason = "Human operator rejected high-impact action"
                        log_event(self.agent_id, self.session_id, tool_name, kwargs, "HITL_REJECTED", reason)
                        raise PolicyViolationError(reason)
                    log_event(self.agent_id, self.session_id, tool_name, kwargs, "HITL_APPROVED", "Operator approved")
                else:
                    log_event(self.agent_id, self.session_id, tool_name, kwargs, "ALLOW", f"Tier: {tool_policy['risk_tier']}")

                return func(*args, **kwargs)
            return wrapper
        return decorator
