"""GCP & Google Workspace identity target wrapping existing reconcilers."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from ..models import ActionType, IAMBinding, IdentityEvent
from ..platform_security import EnvironmentType, PlatformSecurityReconciler
from ..reconciler import IdentityReconciler
from .base import TargetValidationError, validate_event_common

GCP_CAPABILITIES: Dict[str, Any] = {
    "target_name": "gcp",
    "supports_org_unit_hierarchy": True,
    "supports_ou_suspension": True,
    "supports_role_reconciliation": True,
    "supports_drift_detection": True,
    "supports_least_privilege_downgrade": True,
}


class GcpWorkspaceTarget:
    """Adapter exposing GCP project IAM + Cloud Identity OU governance behind CloudIdentityTarget."""

    target_name = "gcp"
    capabilities = dict(GCP_CAPABILITIES)

    def __init__(
        self,
        reconciler: Optional[IdentityReconciler] = None,
        security: Optional[PlatformSecurityReconciler] = None,
    ) -> None:
        self.reconciler = reconciler or IdentityReconciler()
        self.security = security or PlatformSecurityReconciler()

    def apply_identity_event(self, event: IdentityEvent) -> Dict[str, Any]:
        validate_event_common(event)
        return self.reconciler.process_event(event)

    def detect_binding_drift(self, expected_bindings: List[IAMBinding]) -> List[IAMBinding]:
        return self.reconciler.detect_drift(expected_bindings)

    def suspend_organizational_unit(self, user_email: str) -> Dict[str, Any]:
        if not user_email or not user_email.strip():
            raise TargetValidationError("user_email must be a non-empty string")
        ev = IdentityEvent("suspend", user_email, ActionType.OFFBOARD, "security", "/Suspended", [])
        return self.reconciler.process_event(ev)

    def audit_least_privilege(
        self,
        user_email: str,
        requested_roles: List[str],
        environment: str = "production",
    ) -> Dict[str, Any]:
        if not user_email or not user_email.strip():
            raise TargetValidationError("user_email must be a non-empty string")
        if not requested_roles:
            raise TargetValidationError("requested_roles must not be empty")
        env = EnvironmentType(environment.lower())
        res = self.security.reconcile_developer_access(user_email, env, requested_roles)
        return {
            "user": res.user,
            "decision": res.decision.value,
            "assigned_roles": list(res.assigned_roles),
            "remediated_roles": list(res.remediated_roles),
        }
