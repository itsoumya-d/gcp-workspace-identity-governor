"""Shared protocol, validation errors, and capability contract for cloud identity targets."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Protocol, runtime_checkable

from ..models import IAMBinding, IdentityEvent

CAPABILITY_KEYS = (
    "target_name",
    "supports_org_unit_hierarchy",
    "supports_ou_suspension",
    "supports_role_reconciliation",
    "supports_drift_detection",
    "supports_least_privilege_downgrade",
)


class TargetValidationError(ValueError):
    """Raised on empty inputs, malformed bindings/IDs, or unsupported target operations."""


@runtime_checkable
class CloudIdentityTarget(Protocol):
    """Unified cloud identity reconciliation and least-privilege target contract."""

    target_name: str
    capabilities: Dict[str, Any]

    def apply_identity_event(self, event: IdentityEvent) -> Dict[str, Any]: ...

    def detect_binding_drift(self, expected_bindings: List[IAMBinding]) -> List[IAMBinding]: ...

    def audit_least_privilege(
        self,
        user_email: str,
        requested_roles: List[str],
        environment: str = "production",
    ) -> Dict[str, Any]: ...


def validate_event_common(event: IdentityEvent) -> None:
    """Validate non-empty principal identifier and colon-delimited scope:role entries."""
    if not isinstance(event, IdentityEvent):
        raise TargetValidationError("event must be an IdentityEvent instance")
    if not isinstance(event.user_email, str) or not event.user_email.strip():
        raise TargetValidationError("event.user_email must be a non-empty string")
    for role_entry in event.target_roles:
        if not isinstance(role_entry, str) or ":" not in role_entry:
            raise TargetValidationError(f"Malformed target role entry '{role_entry}'; expected '<scope>:<role>'")
        scope, role = role_entry.split(":", 1)
        if not scope.strip() or not role.strip():
            raise TargetValidationError(f"Malformed target role entry '{role_entry}'; scope and role must be non-empty")
