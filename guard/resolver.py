"""
Trusted resource metadata lookup used by attribute-based resource scopes.

Metadata must come from the system of record (ticket system, directory, ...),
never from tool arguments or model output. Lookups fail closed: callers treat
any exception as a DENY.
"""

import copy
import threading
from typing import Protocol


class ResourceNotFound(Exception):
    """The requested resource does not exist in the system of record."""


class ResourceResolver(Protocol):
    def get_attributes(self, resource_type: str, resource_id: str) -> dict:
        """Return authoritative metadata for the resource.

        Raise ResourceNotFound if it does not exist.
        """
        ...


class InMemoryResourceStore:
    """Simple thread-safe system of record for demos and tests."""

    def __init__(self):
        self._records: dict[tuple[str, str], dict] = {}
        self._lock = threading.Lock()

    def add(self, resource_type: str, resource_id: str, attributes: dict) -> None:
        with self._lock:
            self._records[(resource_type, resource_id)] = copy.deepcopy(attributes)

    def update(self, resource_type: str, resource_id: str, changes: dict) -> None:
        with self._lock:
            record = self._records.get((resource_type, resource_id))
            if record is None:
                raise ResourceNotFound(f"{resource_type} '{resource_id}' not found")
            record.update(copy.deepcopy(changes))

    def get_attributes(self, resource_type: str, resource_id: str) -> dict:
        with self._lock:
            record = self._records.get((resource_type, resource_id))
            if record is None:
                raise ResourceNotFound(f"{resource_type} '{resource_id}' not found")
            return copy.deepcopy(record)
