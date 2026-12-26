"""Exception types shared across AgentGuard modules."""


class PolicyViolationError(Exception):
    """Raised whenever AgentGuard denies an action. Every denial is a subclass."""


class IdentityError(PolicyViolationError):
    """Mandate, identity or delegation check failed."""


class ManifestError(Exception):
    """The policy manifest or a protected tool definition is invalid (configuration error)."""


class AuditLogError(Exception):
    """An audit event could not be written."""
