"""
Deterministic runtime enforcement engine.

Every protected tool call is checked, outside the model, against:
  - the policy manifest (registration, argument rules, risk tier, HITL), and
  - the active task mandate (identity, tools, resource scope, time, revocation).

NIST Agent IAM Tenets 3, 5, 6, 7 and 8; NIST AI RMF GOVERN / MANAGE.
"""

import contextvars
import inspect
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import wraps
from types import MappingProxyType

import yaml

from guard import telemetry
from guard.errors import AuditLogError, IdentityError, ManifestError, PolicyViolationError
from guard.identity import AgentIdentityProvider
from guard.resolver import ResourceResolver
from guard.scope import resource_in_scope

__all__ = ["AgentGuard", "PolicyViolationError", "ManifestError"]

# Argument names that could look like authorization context. A tool call that
# supplies any of them is denied, so the model cannot smuggle in authority.
RESERVED_ARG_NAMES = frozenset({"mandate", "mandate_token", "token", "agent_id", "task_id", "session_id"})

_REQUIRED_TOOL_KEYS = ("risk_tier", "requires_hitl", "arg_patterns", "resource_arg_key")


def _deep_freeze(value):
    """Recursively convert dicts to read-only mappings and lists to tuples."""
    if isinstance(value, dict):
        return MappingProxyType({k: _deep_freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(v) for v in value)
    return value


def _thaw(value):
    """Return an independent, plain (mutable) copy of frozen claims."""
    if isinstance(value, MappingProxyType):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw(v) for v in value]
    return value


class _CallCounter:
    def __init__(self):
        self._count = 0
        self._lock = threading.Lock()

    def increment(self) -> int:
        with self._lock:
            self._count += 1
            return self._count


@dataclass(frozen=True)
class _TaskContext:
    """Authorization state for one task. Frozen: claims cannot be replaced, and the
    claims themselves are deep-frozen so nested scopes and tool lists cannot be
    edited to widen permissions."""
    claims: MappingProxyType
    session_id: str
    counter: _CallCounter = field(default_factory=_CallCounter)


class AgentGuard:
    """Wraps agent tools with deterministic policy and mandate enforcement."""

    def __init__(
        self,
        manifest_path: str = "manifest.yaml",
        identity_provider: AgentIdentityProvider | None = None,
        resource_resolver: ResourceResolver | None = None,
    ):
        if identity_provider is None:
            raise ManifestError("AgentGuard requires an identity_provider")
        with open(manifest_path, "r", encoding="utf-8") as f:
            self.manifest = yaml.safe_load(f)
        self._validate_manifest()

        self.identity_provider = identity_provider
        self.resource_resolver = resource_resolver
        self.agent_id = self.manifest["agent_identity"]["agent_id"]
        self.max_calls = self.manifest["agent_identity"]["max_calls_per_session"]
        self.policy_version = str(self.manifest.get("policy_version", telemetry.POLICY_VERSION))
        # Per-guard context variable: each task (thread / asyncio task) sees only its own mandate.
        self._context: contextvars.ContextVar[_TaskContext | None] = contextvars.ContextVar(
            f"agentguard_task_{id(self)}", default=None
        )

    # ------------------------------------------------------------- manifest
    def _validate_manifest(self) -> None:
        m = self.manifest
        if not isinstance(m, dict) or "agent_identity" not in m or "tools" not in m:
            raise ManifestError("Manifest must define 'agent_identity' and 'tools'")
        resource_types = m.get("resource_types") or {}

        for name, policy in (m["tools"] or {}).items():
            missing = [k for k in _REQUIRED_TOOL_KEYS if k not in policy]
            if missing:
                raise ManifestError(f"Tool '{name}' missing keys: {missing}")
            patterns = policy["arg_patterns"]
            if not isinstance(patterns, dict):
                raise ManifestError(f"Tool '{name}': arg_patterns must be a mapping")
            for arg, pattern in patterns.items():
                try:
                    re.compile(pattern)
                except (re.error, TypeError) as exc:
                    raise ManifestError(f"Tool '{name}': invalid pattern for '{arg}': {exc}")
            reserved = RESERVED_ARG_NAMES & set(patterns)
            if reserved:
                raise ManifestError(f"Tool '{name}' uses reserved argument names {sorted(reserved)}")

            resource_arg = policy["resource_arg_key"]
            if resource_arg is None:
                continue
            if resource_arg not in patterns:
                raise ManifestError(f"Tool '{name}': resource_arg_key '{resource_arg}' has no arg pattern")
            rtype = policy.get("resource_type")
            if not rtype:
                raise ManifestError(f"Tool '{name}': resource_type is required with resource_arg_key")

            # Fields used by attribute scopes must not be writable through agent tools.
            immutable = set((resource_types.get(rtype) or {}).get("immutable_fields") or [])
            writable = set(patterns) | set(policy.get("writes_fields") or [])
            clash = immutable & writable
            if clash:
                raise ManifestError(
                    f"Tool '{name}' could change authorization fields {sorted(clash)} of '{rtype}'"
                )

    # --------------------------------------------------------- task context
    @contextmanager
    def task_context(self, mandate_token: str, session_id: str):
        """Run agent work under one verified task mandate.

        Called by trusted runtime code only. The token is fully verified once here;
        protected calls then perform cheap per-call checks.
        """
        try:
            claims = self.identity_provider.verify_token(mandate_token)
        except IdentityError as exc:
            try:
                self._log(None, session_id, None, "DENY", f"Mandate validation failed: {exc}")
            except AuditLogError:
                pass  # the mandate is rejected either way
            raise
        ctx = _TaskContext(claims=_deep_freeze(claims), session_id=session_id)
        token = self._context.set(ctx)
        try:
            yield
        finally:
            self._context.reset(token)

    def current_claims(self) -> dict | None:
        """Defensive copy of the active claims. Changing it has no effect on enforcement."""
        ctx = self._context.get()
        return _thaw(ctx.claims) if ctx else None

    # -------------------------------------------------------------- logging
    def _log(self, ctx, session_id, tool_name, decision, reason, *, args=None,
             resource_id=None, sensitive=False):
        claims = ctx.claims if ctx else {}
        if sensitive and resource_id:
            reason = reason.replace(resource_id, "<redacted>")  # resource_id itself is hashed
        return telemetry.log_event(
            agent_id=claims.get("sub", self.agent_id),
            task_id=claims.get("task_id"),
            mandate_id=claims.get("jti"),
            session_id=session_id,
            tool_name=tool_name,
            resource_id=resource_id,
            scope_type=claims.get("resource_scope", {}).get("type") if claims else None,
            decision=decision,
            reason=reason,
            args=args,
            sensitive_resource=sensitive,
        )

    # ------------------------------------------------------------ decorator
    def protect(self, tool_name: str):
        """Decorator applying the full enforcement sequence to a tool function."""

        def decorator(func):
            sig = inspect.signature(func)
            if any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in sig.parameters.values()):
                raise ManifestError(f"Protected tool '{tool_name}' may not take *args/**kwargs")
            policy = self.manifest["tools"].get(tool_name)
            if policy is not None:
                missing = set(sig.parameters) - set(policy["arg_patterns"])
                if missing:
                    raise ManifestError(f"Tool '{tool_name}': no arg pattern for {sorted(missing)}")

            @wraps(func)
            def wrapper(*args, **kwargs):
                return self._enforce(tool_name, func, sig, args, kwargs)

            return wrapper

        return decorator

    def _enforce(self, tool_name, func, sig, args, kwargs):
        ctx = self._context.get()
        session_id = ctx.session_id if ctx else None
        raw_args = {"args": list(args), "kwargs": kwargs}
        resource_id = None
        sensitive = False

        def deny(reason, decision="DENY"):
            try:
                self._log(ctx, session_id, tool_name, decision, reason, args=raw_args,
                          resource_id=resource_id, sensitive=sensitive)
            except AuditLogError:
                pass  # the call is denied either way
            raise PolicyViolationError(reason)

        # 1. Must run inside a verified task context.
        if ctx is None:
            deny("No active task mandate")
        call_number = ctx.counter.increment()  # every attempt counts toward the session limit
        claims = ctx.claims

        # 2. Tool must be registered in the manifest (deny by default).
        policy = self.manifest["tools"].get(tool_name)
        if policy is None:
            deny(f"Unregistered tool '{tool_name}' blocked")
        sensitive = bool(policy.get("sensitive_resource_id"))
        resource_arg = policy["resource_arg_key"]

        # 3. Bind arguments to the real signature; reject reserved / unexpected ones.
        reserved = RESERVED_ARG_NAMES & set(kwargs)
        if reserved:
            deny(f"Reserved argument(s) {sorted(reserved)} not accepted from tool calls")
        if policy.get("bind_resource_from_task"):
            if resource_arg in kwargs:
                deny(f"Argument '{resource_arg}' is bound by the runtime, not the caller")
            scope = claims["resource_scope"]
            if scope["type"] != "ids" or len(scope["values"]) != 1:
                deny("Runtime-bound tool requires a mandate scoped to exactly one resource")
            kwargs = {**kwargs, resource_arg: scope["values"][0]}
        try:
            bound = sig.bind(*args, **kwargs)
        except TypeError as exc:
            deny(f"Invalid arguments: {exc}")
        bound.apply_defaults()
        if resource_arg is not None:
            resource_id = str(bound.arguments[resource_arg])

        # 4. Mandate still within its time window and not revoked.
        try:
            self.identity_provider.check_active(claims)
        except IdentityError as exc:
            deny(str(exc))

        # 5. Agent identity matches this guard's agent.
        if claims["sub"] != self.agent_id:
            deny(f"Identity mismatch: mandate belongs to '{claims['sub']}', guard serves '{self.agent_id}'")

        # 6. Tool granted by the mandate.
        if tool_name not in claims["allowed_tools"]:
            deny(f"Tool '{tool_name}' not granted in task mandate")

        # 7. Session call limit.
        if call_number > self.max_calls:
            deny(f"Session call limit ({self.max_calls}) exceeded")

        # 8. Argument rules (format validation, full match).
        for name, value in bound.arguments.items():
            pattern = policy["arg_patterns"].get(name)
            if pattern is None:
                deny(f"No argument rule for '{name}'")
            if not re.fullmatch(pattern, str(value)):
                shown = "<redacted>" if (sensitive and name == resource_arg) else value
                deny(f"Argument '{name}'='{shown}' failed scope regex '{pattern}'")

        # 9. Resource authorization against the task scope.
        if resource_arg is not None:
            ok, reason = resource_in_scope(
                claims["resource_scope"], policy["resource_type"], resource_id, self.resource_resolver
            )
            if not ok:
                deny(reason)

        # 10. Human-in-the-loop for high-impact tools.
        if policy.get("requires_hitl"):
            print(f"\n[GOVERNANCE ALERT] Agent '{self.agent_id}' (task {claims['task_id']}) "
                  f"requested {policy['risk_tier']} action:")
            print(f"  -> Tool: {tool_name} | Args: {dict(bound.arguments)}")
            approval = input("  -> Approve execution? (yes/no): ").strip().lower()
            if approval != "yes":
                deny("Human operator rejected high-impact action", decision="HITL_REJECTED")
            decision, reason = "HITL_APPROVED", "Operator approved"
        else:
            decision, reason = "ALLOW", f"Tier: {policy['risk_tier']}"

        # 11. Re-check the mandate right before authorizing: an approval can take
        #     minutes, during which the mandate may expire or be revoked.
        try:
            self.identity_provider.check_active(claims)
        except IdentityError as exc:
            when = " after operator approval" if decision == "HITL_APPROVED" else ""
            deny(f"{exc}{when}; execution blocked")

        # 12. Record the decision before execution; no log entry, no execution.
        try:
            self._log(ctx, session_id, tool_name, decision, reason, args=raw_args,
                      resource_id=resource_id, sensitive=sensitive)
        except AuditLogError as exc:
            raise PolicyViolationError(f"Audit logging failed; execution blocked ({exc})") from exc

        # 13. Execute.
        return func(*bound.args, **bound.kwargs)
