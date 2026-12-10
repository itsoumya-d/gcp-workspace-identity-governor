"""AWS Organizations & IAM Identity Center target adapter implementing CloudIdentityTarget."""
from __future__ import annotations
import re
from typing import Any, Dict, List, Set
from ..models import ActionType, IAMBinding, IdentityEvent
from .base import TargetValidationError, validate_event_common

_AWS_ACCOUNT_RE = re.compile(r"^\d{12}$")
_ALLOWED_PROD_SETS: Set[str] = {"ViewOnlyAccess", "ReadOnlyAccess", "BillingReadOnly"}
_PROHIBITED_PROD_SETS: Set[str] = {"AdministratorAccess", "IAMFullAccess", "PowerUserAccess", "*"}

AWS_CAPABILITIES: Dict[str, Any] = {
    "target_name": "aws",
    "supports_org_unit_hierarchy": True,
    "supports_ou_suspension": False,
    "supports_role_reconciliation": True,
    "supports_drift_detection": True,
    "supports_least_privilege_downgrade": True,
}


class AwsIdentityTarget:
    """Multi-account AWS Identity Center target adapter on the shared governor core."""

    target_name = "aws"
    capabilities = dict(AWS_CAPABILITIES)

    def __init__(self) -> None:
        self.user_ous: Dict[str, str] = {}
        self.account_bindings: Dict[str, List[IAMBinding]] = {}
        self.revocation_log: List[Dict[str, str]] = []

    def apply_identity_event(self, event: IdentityEvent) -> Dict[str, Any]:
        validate_event_common(event)
        for entry in event.target_roles:
            acct, perm = entry.split(":", 1)
            if not _AWS_ACCOUNT_RE.match(acct.strip()) or not perm.strip():
                raise TargetValidationError(f"Malformed AWS binding '{entry}'; expected '<12-digit-account>:<PermissionSet>'")
        email, member = event.user_email, f"user:{event.user_email}"
        if event.action == ActionType.ONBOARD:
            self.user_ous[email] = event.target_ou
            for entry in event.target_roles:
                acct, perm = entry.split(":", 1)
                self.account_bindings.setdefault(acct, []).append(IAMBinding(acct, perm, member))
            return {"status": "SUCCESS", "ou": event.target_ou, "action": "ONBOARDED"}
        if event.action == ActionType.OFFBOARD:
            revoked = 0
            for acct, bindings in self.account_bindings.items():
                kept = [b for b in bindings if b.member != member]
                for b in bindings:
                    if b.member == member:
                        self.revocation_log.append({"user": email, "project": acct, "role": b.role, "action": "REVOKED"})
                        revoked += 1
                self.account_bindings[acct] = kept
            self.user_ous.pop(email, None)
            return {"status": "SUCCESS", "revoked_roles": revoked, "action": "OFFBOARDED"}
        if event.action == ActionType.ROLE_CHANGE:
            self.user_ous[email] = event.target_ou
            desired = set(event.target_roles)
            for acct in list(self.account_bindings.keys()):
                kept = []
                for b in self.account_bindings[acct]:
                    pair = f"{acct}:{b.role}"
                    if b.member != member:
                        kept.append(b)
                    elif pair in desired:
                        kept.append(b)
                        desired.remove(pair)
                    else:
                        self.revocation_log.append({"user": email, "project": acct, "role": b.role, "action": "ROLE_PRUNED"})
                self.account_bindings[acct] = kept
            for pair in desired:
                acct, perm = pair.split(":", 1)
                self.account_bindings.setdefault(acct, []).append(IAMBinding(acct, perm, member))
            return {"status": "SUCCESS", "ou": event.target_ou, "action": "RECONCILED"}
        return {"status": "NOOP"}

    def detect_binding_drift(self, expected_bindings: List[IAMBinding]) -> List[IAMBinding]:
        expected_set = {(b.project_id, b.role, b.member) for b in expected_bindings}
        return [b for bindings in self.account_bindings.values() for b in bindings if (b.project_id, b.role, b.member) not in expected_set]

    def suspend_organizational_unit(self, user_email: str) -> Dict[str, Any]:
        raise TargetValidationError("AWS target does not support Cloud Identity OU suspension (supports_ou_suspension=False); use OFFBOARD.")

    def audit_least_privilege(self, user_email: str, requested_roles: List[str], environment: str = "production") -> Dict[str, Any]:
        if not user_email or not user_email.strip() or not requested_roles:
            raise TargetValidationError("user_email and requested_roles must be non-empty")
        if environment.lower() != "production":
            return {"user": user_email, "decision": "APPROVED", "assigned_roles": list(requested_roles), "remediated_roles": []}
        assigned = [r for r in requested_roles if r in _ALLOWED_PROD_SETS and r not in _PROHIBITED_PROD_SETS]
        remediated = [r for r in requested_roles if r not in assigned]
        return {"user": user_email, "decision": "DOWNGRADED" if remediated else "APPROVED", "assigned_roles": assigned or ["ViewOnlyAccess"], "remediated_roles": remediated}
