"""
Agent identity and task mandates (NIST Agent IAM Tenets 1, 2, 3, 4 and 6).

A task mandate is a short-lived HS256 JWT minted by trusted application code
(never by the model). It binds one agent to one task, a set of tools and a
resource scope. Delegated (child) mandates can only narrow their parent.

Local-demo limitations: HS256 with a key from AGENTGUARD_SIGNING_KEY, and an
in-memory revocation list that does not survive restarts or span processes.
"""

import os
import threading
import time
import uuid

import jwt  # PyJWT

from guard.errors import IdentityError
from guard.resolver import ResourceResolver
from guard.scope import check_subscope, validate_scope

ALGORITHM = "HS256"
ISSUER = "agent-guard"
AUDIENCE = "agent-guard-runtime"
SIGNING_KEY_ENV = "AGENTGUARD_SIGNING_KEY"
MIN_KEY_BYTES = 32
MAX_TTL_SECONDS = 3600
REQUIRED_CLAIMS = [
    "jti", "sub", "task_id", "sponsor", "delegation_chain",
    "allowed_tools", "resource_scope", "iat", "nbf", "exp", "iss", "aud",
]

__all__ = ["AgentIdentityProvider", "IdentityError"]


def _now() -> int:
    """Current time; a separate function so tests can control the clock."""
    return int(time.time())


def _load_signing_key(signing_key: str | None) -> str:
    key = signing_key if signing_key is not None else os.environ.get(SIGNING_KEY_ENV)
    if not key:
        raise IdentityError(
            f"{SIGNING_KEY_ENV} is not set. Generate one with: "
            "python -c \"import secrets; print(secrets.token_hex(32))\""
        )
    if len(key.encode()) < MIN_KEY_BYTES:
        raise IdentityError(f"{SIGNING_KEY_ENV} must be at least {MIN_KEY_BYTES} bytes")
    return key


def _non_empty_str(value, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IdentityError(f"Malformed mandate: '{name}' must be a non-empty string")
    return value


def _str_list(value, name: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise IdentityError(f"Malformed mandate: '{name}' must be a non-empty list")
    for item in value:
        _non_empty_str(item, name)
        if "*" in item:
            raise IdentityError(f"Malformed mandate: wildcards are not permitted in '{name}'")
    return value


class AgentIdentityProvider:
    """Mints, verifies and revokes task mandates."""

    def __init__(self, signing_key: str | None = None):
        self._key = _load_signing_key(signing_key)
        self._revoked_jtis: set[str] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ minting
    def mint_task_mandate(
        self,
        agent_id: str,
        allowed_tools: list[str],
        resource_scope: dict,
        task_id: str | None = None,
        sponsor: str | None = None,
        ttl_seconds: int = 60,
        parent_token: str | None = None,
        resource_resolver: ResourceResolver | None = None,
        resource_type: str | None = None,
    ) -> str:
        """Mint a short-lived, task-scoped mandate.

        With `parent_token`, the parent is fully verified first and the child must
        be a subset of it in tools, resources and time. `task_id` and `sponsor` are
        then inherited from the parent. `resource_resolver` and `resource_type` are
        only needed to delegate explicit ids from a parent attribute rule.
        """
        _non_empty_str(agent_id, "sub")
        tools = list(dict.fromkeys(_str_list(allowed_tools, "allowed_tools")))
        scope = validate_scope(resource_scope)
        if not isinstance(ttl_seconds, int) or not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise IdentityError(f"ttl_seconds must be between 1 and {MAX_TTL_SECONDS}")

        now = _now()
        exp = now + ttl_seconds

        if parent_token is None:
            task_id = _non_empty_str(task_id, "task_id")
            sponsor = _non_empty_str(sponsor, "sponsor")
            delegation_chain = [sponsor, agent_id]
        else:
            parent = self.verify_token(parent_token)  # fails closed if bad/expired/revoked
            self.check_active(parent)
            for name, value in (("task_id", task_id), ("sponsor", sponsor)):
                if value is not None and value != parent[name]:
                    raise IdentityError(f"Privilege escalation blocked: child cannot override '{name}'")
            task_id, sponsor = parent["task_id"], parent["sponsor"]

            extra_tools = set(tools) - set(parent["allowed_tools"])
            if extra_tools:
                raise IdentityError(
                    f"Privilege escalation blocked: tools {sorted(extra_tools)} not held by parent"
                )
            check_subscope(scope, parent["resource_scope"], resource_resolver, resource_type)
            if exp > parent["exp"]:
                raise IdentityError("Privilege escalation blocked: child expiry exceeds parent expiry")
            delegation_chain = parent["delegation_chain"] + [agent_id]

        payload = {
            "jti": str(uuid.uuid4()),
            "sub": agent_id,                       # [Tenet 1] distinct agent identity
            "task_id": task_id,                    # [Tenet 6] task mandate
            "sponsor": sponsor,
            "delegation_chain": delegation_chain,  # [Tenet 2] lineage
            "allowed_tools": tools,                # [Tenet 3] least privilege
            "resource_scope": scope,               # [Tenet 6] resource constraints
            "iat": now,
            "nbf": now,
            "exp": exp,                            # [Tenet 4] short-lived
            "iss": ISSUER,
            "aud": AUDIENCE,
        }
        return jwt.encode(payload, self._key, algorithm=ALGORITHM)

    # ------------------------------------------------------------- verification
    def verify_token(self, token: str) -> dict:
        """Full verification: signature, algorithm, iss, aud, time claims,
        required claims, claim shapes and revocation. Returns the claims."""
        if not isinstance(token, str) or not token:
            raise IdentityError("Missing task mandate")
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=[ALGORITHM],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": REQUIRED_CLAIMS},
            )
        except jwt.ExpiredSignatureError:
            raise IdentityError("Task mandate expired")
        except jwt.ImmatureSignatureError:
            raise IdentityError("Task mandate not yet valid")
        except jwt.InvalidTokenError as exc:
            raise IdentityError(f"Invalid task mandate: {exc}")

        _non_empty_str(claims["jti"], "jti")
        _non_empty_str(claims["sub"], "sub")
        _non_empty_str(claims["task_id"], "task_id")
        _non_empty_str(claims["sponsor"], "sponsor")
        chain = _str_list(claims["delegation_chain"], "delegation_chain")
        if len(chain) < 2 or chain[0] != claims["sponsor"] or chain[-1] != claims["sub"]:
            raise IdentityError("Malformed mandate: delegation chain does not link sponsor to agent")
        _str_list(claims["allowed_tools"], "allowed_tools")
        claims["resource_scope"] = validate_scope(claims["resource_scope"])
        for name in ("iat", "nbf", "exp"):
            if not isinstance(claims[name], int):
                raise IdentityError(f"Malformed mandate: '{name}' must be an integer timestamp")

        self._check_not_revoked(claims["jti"])
        return claims

    def check_active(self, claims: dict) -> None:
        """Cheap per-call check of already-verified claims: time window and revocation."""
        now = _now()
        if now >= claims["exp"]:
            raise IdentityError("Task mandate expired")
        if now < claims["nbf"]:
            raise IdentityError("Task mandate not yet valid")
        self._check_not_revoked(claims["jti"])

    def verify_mandate(self, token: str, expected_agent_id: str, requested_tool: str) -> dict:
        """Convenience check used outside AgentGuard: token, identity and tool."""
        claims = self.verify_token(token)
        if claims["sub"] != expected_agent_id:
            raise IdentityError(f"Identity mismatch: mandate belongs to '{claims['sub']}'")
        if requested_tool not in claims["allowed_tools"]:
            raise IdentityError(f"Tool '{requested_tool}' not granted in task mandate")
        return claims

    # --------------------------------------------------------------- revocation
    def _check_not_revoked(self, jti: str) -> None:
        with self._lock:
            revoked = jti in self._revoked_jtis
        if revoked:
            raise IdentityError("Task mandate revoked")

    def revoke_token(self, token: str) -> None:
        """Kill switch. The token's signature is verified; expiry is not."""
        try:
            claims = jwt.decode(
                token, self._key, algorithms=[ALGORITHM],
                audience=AUDIENCE, issuer=ISSUER, options={"verify_exp": False},
            )
        except jwt.InvalidTokenError as exc:
            raise IdentityError(f"Cannot revoke invalid token: {exc}")
        self.revoke_jti(claims["jti"])

    def revoke_jti(self, jti: str) -> None:
        with self._lock:
            self._revoked_jtis.add(jti)
