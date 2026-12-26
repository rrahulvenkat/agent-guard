"""
Resource scopes carried in task mandates.

Two kinds are supported:

  {"type": "ids", "values": ["TKT-1001", ...]}
      Exact resource IDs, for tasks whose resources are known when they start.

  {"type": "attributes", "match": {"queue": ["vpn"], "status": ["OPEN", "IN_PROGRESS"]}}
      A rule checked against authoritative resource metadata at call time, for
      tasks that discover resources as they work. All conditions must match (AND);
      each condition lists the allowed values.

Wildcards are not allowed. Anything malformed is rejected (fail closed).
"""

from guard.errors import IdentityError
from guard.resolver import ResourceNotFound, ResourceResolver

WILDCARD = "*"


def _check_str(value, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IdentityError(f"Malformed resource scope: {what} must be a non-empty string")
    if value == WILDCARD or "*" in value:
        raise IdentityError("Malformed resource scope: wildcards are not permitted")
    return value


def validate_scope(scope) -> dict:
    """Validate a resource scope and return it in normalized form."""
    if not isinstance(scope, dict):
        raise IdentityError("Malformed resource scope: must be an object")

    kind = scope.get("type")
    if kind == "ids":
        if set(scope) != {"type", "values"}:
            raise IdentityError("Malformed resource scope: 'ids' scope takes only 'type' and 'values'")
        values = scope["values"]
        if not isinstance(values, list) or not values:
            raise IdentityError("Malformed resource scope: 'values' must be a non-empty list")
        return {"type": "ids", "values": sorted({_check_str(v, "resource id") for v in values})}

    if kind == "attributes":
        if set(scope) != {"type", "match"}:
            raise IdentityError("Malformed resource scope: 'attributes' scope takes only 'type' and 'match'")
        match = scope["match"]
        if not isinstance(match, dict) or not match:
            raise IdentityError("Malformed resource scope: 'match' must be a non-empty object")
        normalized = {}
        for key, allowed in match.items():
            _check_str(key, "attribute name")
            if isinstance(allowed, str):
                allowed = [allowed]
            if not isinstance(allowed, list) or not allowed:
                raise IdentityError(f"Malformed resource scope: values for '{key}' must be a string or non-empty list")
            normalized[key] = sorted({_check_str(v, f"value for '{key}'") for v in allowed})
        return {"type": "attributes", "match": normalized}

    raise IdentityError(f"Malformed resource scope: unknown type {kind!r}")


def _matches_rule(match: dict, attributes: dict) -> tuple[bool, str]:
    for key, allowed in match.items():
        value = attributes.get(key)
        if value is None:
            return False, f"resource has no '{key}' attribute"
        if str(value) not in allowed:
            return False, f"'{key}'='{value}' not in {allowed}"
    return True, "matches scope rule"


def _lookup(resolver: ResourceResolver | None, resource_type: str, resource_id: str) -> dict:
    """Fetch metadata, converting every failure into a denial reason."""
    if resolver is None:
        raise IdentityError("No resource resolver configured for attribute scope")
    try:
        attributes = resolver.get_attributes(resource_type, resource_id)
    except ResourceNotFound:
        raise IdentityError(f"Unknown {resource_type} '{resource_id}'")
    except Exception as exc:  # fail closed on any lookup failure
        raise IdentityError(f"Resource lookup failed for '{resource_id}': {type(exc).__name__}")
    if not isinstance(attributes, dict):
        raise IdentityError(f"Resource lookup returned malformed metadata for '{resource_id}'")
    return attributes


def resource_in_scope(
    scope: dict,
    resource_type: str,
    resource_id: str,
    resolver: ResourceResolver | None,
) -> tuple[bool, str]:
    """Decide whether a resource is inside a (validated) scope. Never raises."""
    if scope["type"] == "ids":
        if resource_id in scope["values"]:
            return True, "resource in task scope"
        return False, f"Resource '{resource_id}' outside task scope"

    try:
        attributes = _lookup(resolver, resource_type, resource_id)
    except IdentityError as exc:
        return False, str(exc)
    ok, detail = _matches_rule(scope["match"], attributes)
    if ok:
        return True, "resource matches task scope rule"
    return False, f"Resource '{resource_id}' outside task scope: {detail}"


def check_subscope(
    child: dict,
    parent: dict,
    resolver: ResourceResolver | None = None,
    resource_type: str | None = None,
) -> None:
    """Raise IdentityError unless `child` is equal to or narrower than `parent`."""
    if parent["type"] == "ids":
        if child["type"] != "ids":
            raise IdentityError("Privilege escalation blocked: cannot turn an 'ids' scope into a rule scope")
        extra = set(child["values"]) - set(parent["values"])
        if extra:
            raise IdentityError(f"Privilege escalation blocked: resources {sorted(extra)} outside parent scope")
        return

    # Parent is an attribute rule.
    if child["type"] == "attributes":
        for key, parent_allowed in parent["match"].items():
            child_allowed = child["match"].get(key)
            if child_allowed is None:
                raise IdentityError(f"Privilege escalation blocked: child drops condition '{key}'")
            widened = set(child_allowed) - set(parent_allowed)
            if widened:
                raise IdentityError(
                    f"Privilege escalation blocked: child widens '{key}' with {sorted(widened)}"
                )
        return

    # Parent rule, child explicit ids: every id must currently satisfy the parent rule.
    if not resource_type:
        raise IdentityError("Delegating ids from a rule scope requires a resource_type")
    for resource_id in child["values"]:
        attributes = _lookup(resolver, resource_type, resource_id)
        ok, detail = _matches_rule(parent["match"], attributes)
        if not ok:
            raise IdentityError(
                f"Privilege escalation blocked: '{resource_id}' outside parent scope ({detail})"
            )
