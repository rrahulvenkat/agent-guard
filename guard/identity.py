import time
import uuid
import jwt  # PyJWT

# In production, use asymmetric keys (RS256/ES256) or SPIFFE SVIDs
SIGNING_SECRET = "ephemeral-local-dev-secret-rotate-in-prod"
ALGORITHM = "HS256"

class IdentityError(Exception):
    pass

class AgentIdentityProvider:
    """Implements NIST Agent IAM Tenets 1, 2, 3, 4, and 6."""
    def __init__(self):
        self.revoked_jtis = set()  # Instant kill-switch registry (Tenet 4)

    def mint_task_mandate(
        self,
        agent_id: str,
        human_sponsor: str,
        allowed_tools: list[str],
        resource_scope: str,
        ttl_seconds: int = 60,
        parent_claims: dict | None = None,
    ) -> str:
        """
        Mints a short-lived, task-scoped JWT mandate (Zero Standing Privilege).
        If parent_claims is provided, enforces Tenet 2 (Attenuation): child scopes
        must be a strict subset of the parent token's scopes.
        """
        delegation_chain = [human_sponsor, agent_id]

        # [Tenet 2] Delegation & Attenuation: Permissions can only shrink downstream
        if parent_claims:
            parent_tools = set(parent_claims.get("allowed_tools", []))
            if not set(allowed_tools).issubset(parent_tools):
                raise IdentityError(
                    f"Privilege escalation blocked: requested {allowed_tools} exceeds parent {list(parent_tools)}"
                )
            delegation_chain = parent_claims.get("delegation_chain", []) + [agent_id]

        now = int(time.time())
        payload = {
            "jti": str(uuid.uuid4()),              # Unique token ID for revocation
            "sub": agent_id,                       # [Tenet 1] Distinct Agent Identity
            "delegation_chain": delegation_chain,  # [Tenet 2] Cryptographic lineage
            "allowed_tools": allowed_tools,        # [Tenet 3] Least / JIT privilege
            "resource_scope": resource_scope,      # [Tenet 6] Signed task mandate
            "iat": now,
            "exp": now + ttl_seconds,              # [Tenet 4] Short-lived TTL
        }
        return jwt.encode(payload, SIGNING_SECRET, algorithm=ALGORITHM)

    def verify_mandate(self, token: str, expected_agent_id: str, requested_tool: str, target_resource: str) -> dict:
        """Validates token signature, expiry, revocation status, and task mandate."""
        try:
            claims = jwt.decode(token, SIGNING_SECRET, algorithms=[ALGORITHM])
        except jwt.ExpiredSignatureError:
            raise IdentityError("Task mandate expired (Tenet 4: Short-lived credentials)")
        except jwt.InvalidTokenError as e:
            raise IdentityError(f"Invalid agent identity token: {e}")

        if claims["jti"] in self.revoked_jtis:
            raise IdentityError("Token revoked via kill switch (Tenet 4)")

        if claims["sub"] != expected_agent_id:
            raise IdentityError(f"Identity mismatch: token belongs to {claims['sub']}")

        if requested_tool not in claims["allowed_tools"]:
            raise IdentityError(f"Tool '{requested_tool}' not granted in task mandate (Tenet 3)")

        if claims["resource_scope"] != "*" and claims["resource_scope"] != target_resource:
            raise IdentityError(
                f"Mandate scope violation: token bound to '{claims['resource_scope']}', got '{target_resource}' (Tenet 6)"
            )

        return claims

    def revoke_token(self, token: str):
        """Instant revocation kill switch (Tenet 4)."""
        claims = jwt.decode(token, SIGNING_SECRET, algorithms=[ALGORITHM], options={"verify_exp": False})
        self.revoked_jtis.add(claims["jti"])
