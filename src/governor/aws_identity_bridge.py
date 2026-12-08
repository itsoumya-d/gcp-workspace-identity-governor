import ipaddress
import json
import pathlib
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List

REQUIRED_SCP_GUARDRAILS = ("deny-root-user", "protect-cloudtrail")
MIN_SESSION_MINUTES = 15
MAX_SESSION_MINUTES = 480
_ACCOUNT_RE = re.compile(r"^\d{12}$")


@dataclass
class PermissionSetSpec:
    """IAM Identity Center permission set definition for federated workloads."""

    name: str
    managed_policies: List[str] = field(default_factory=list)
    session_minutes: int = 120
    allows_wildcard_admin: bool = False


@dataclass
class HybridEndpointSpec:
    """Hybrid VPC endpoint or identity connector ingress rule."""

    name: str
    cidr_blocks: List[str] = field(default_factory=list)
    public_ingress: bool = False


@dataclass
class EnterpriseFederationBridgeSpec:
    """AWS multi-account identity, Control Tower SCP, and hybrid network spec."""

    account_id: str
    identity_provider: str
    permission_sets: List[PermissionSetSpec] = field(default_factory=list)
    static_access_key_count: int = 0
    session_duration_minutes: int = 120
    scim_sync_enabled: bool = True
    suspended_users_still_assigned: List[str] = field(default_factory=list)
    scp_guardrails: List[str] = field(default_factory=list)
    mfa_required_for_federation: bool = True
    hybrid_endpoints: List[HybridEndpointSpec] = field(default_factory=list)


@dataclass
class ControlCheckResult:
    control_id: str
    passed: bool
    clause_source: str
    reason: str
    remediation: str = ""


@dataclass
class FederationBridgeAuditReport:
    account_id: str
    compliant: bool
    controls_total: int
    controls_passed: int
    controls_failed: int
    failed_control_ids: List[str]
    results: List[ControlCheckResult]


def _validate_spec(spec: EnterpriseFederationBridgeSpec) -> None:
    if not isinstance(spec, EnterpriseFederationBridgeSpec):
        raise ValueError("spec must be an EnterpriseFederationBridgeSpec instance.")
    if not isinstance(spec.account_id, str) or not spec.account_id.strip():
        raise ValueError("account_id must be a non-empty 12-digit AWS account ID.")
    if not _ACCOUNT_RE.match(spec.account_id.strip()):
        raise ValueError("account_id must be a 12-digit numeric AWS account identifier.")
    if not isinstance(spec.identity_provider, str) or not spec.identity_provider.strip():
        raise ValueError("identity_provider must be a non-empty string.")
    if not spec.permission_sets:
        raise ValueError("permission_sets must contain at least one PermissionSetSpec.")
    for ep in spec.hybrid_endpoints:
        for cidr in ep.cidr_blocks:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ValueError(f"Malformed CIDR '{cidr}' on endpoint '{ep.name}'.") from exc


def audit_aws_identity_bridge(
    spec: EnterpriseFederationBridgeSpec,
) -> FederationBridgeAuditReport:
    """Evaluates an AWS enterprise federation spec against 6 deterministic controls."""
    _validate_spec(spec)
    wildcard_sets = [
        p.name
        for p in spec.permission_sets
        if p.allows_wildcard_admin
        or any(pol.endswith(":policy/AdministratorAccess") for pol in p.managed_policies)
    ]
    lp_ok = not wildcard_sets and spec.static_access_key_count == 0
    lp_reason = (
        "All federated permission sets are scoped without static IAM keys."
        if lp_ok
        else f"Wildcard admin sets={wildcard_sets}, static_access_key_count={spec.static_access_key_count}."
    )
    sess_ok = MIN_SESSION_MINUTES <= spec.session_duration_minutes <= MAX_SESSION_MINUTES
    scim_ok = spec.scim_sync_enabled and len(spec.suspended_users_still_assigned) == 0
    missing_scps = [g for g in REQUIRED_SCP_GUARDRAILS if g not in spec.scp_guardrails]
    scp_ok = not missing_scps
    mfa_ok = bool(spec.mfa_required_for_federation)
    exposed = [
        ep.name
        for ep in spec.hybrid_endpoints
        if ep.public_ingress or any(c in ("0.0.0.0/0", "::/0") for c in ep.cidr_blocks)
    ]
    net_ok = not exposed

    results = [
        ControlCheckResult(
            "aws_sso_least_privilege_permission_set",
            lp_ok,
            "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
            lp_reason,
            "" if lp_ok else "Remove AdministratorAccess/wildcard sets and delete static IAM access keys.",
        ),
        ControlCheckResult(
            "aws_session_duration_bounds",
            sess_ok,
            "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
            f"Session duration {spec.session_duration_minutes}m within [{MIN_SESSION_MINUTES}, {MAX_SESSION_MINUTES}]m."
            if sess_ok
            else f"Session duration {spec.session_duration_minutes}m outside [{MIN_SESSION_MINUTES}, {MAX_SESSION_MINUTES}]m.",
            "" if sess_ok else "Configure IAM Identity Center session duration between 15 and 480 minutes.",
        ),
        ControlCheckResult(
            "aws_scim_sync_lifecycle_parity",
            scim_ok,
            "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
            "SCIM provisioning enabled with zero stale suspended assignments."
            if scim_ok
            else f"scim_sync_enabled={spec.scim_sync_enabled}, stale_users={spec.suspended_users_still_assigned}.",
            "" if scim_ok else "Enable SCIM sync and revoke suspended IdP principals from AWS account assignments.",
        ),
        ControlCheckResult(
            "aws_control_tower_scp_guardrail",
            scp_ok,
            "https://docs.aws.amazon.com/controltower/latest/userguide/guardrails.html",
            "Mandatory Control Tower SCP guardrails attached."
            if scp_ok
            else f"Missing required SCP guardrails: {missing_scps}.",
            "" if scp_ok else f"Attach SCP guardrails {missing_scps} to target OU.",
        ),
        ControlCheckResult(
            "aws_mfa_federation_enforced",
            mfa_ok,
            "https://csrc.nist.gov/publications/detail/sp/800-207/final",
            "IdP federation enforces MFA before role assumption."
            if mfa_ok
            else "Enterprise IdP federation lacks mandatory MFA claim enforcement.",
            "" if mfa_ok else "Require hardware/TOTP MFA at enterprise IdP SAML/OIDC federation boundary.",
        ),
        ControlCheckResult(
            "aws_hybrid_vpc_egress_segmentation",
            net_ok,
            "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final",
            "Hybrid identity endpoints restricted to private CIDRs."
            if net_ok
            else f"Public or 0.0.0.0/0 ingress detected on hybrid endpoints: {exposed}.",
            "" if net_ok else "Restrict hybrid identity endpoints to private VPC CIDRs and disable public ingress.",
        ),
    ]
    failed = [r.control_id for r in results if not r.passed]
    return FederationBridgeAuditReport(
        account_id=spec.account_id.strip(),
        compliant=len(failed) == 0,
        controls_total=len(results),
        controls_passed=len(results) - len(failed),
        controls_failed=len(failed),
        failed_control_ids=failed,
        results=results,
    )


def _spec_from_dict(raw: Dict[str, Any]) -> EnterpriseFederationBridgeSpec:
    if not isinstance(raw, dict):
        raise ValueError("Case spec must be a JSON object.")
    psets = [PermissionSetSpec(**p) for p in raw.get("permission_sets", [])]
    eps = [HybridEndpointSpec(**e) for e in raw.get("hybrid_endpoints", [])]
    return EnterpriseFederationBridgeSpec(
        account_id=raw.get("account_id", ""),
        identity_provider=raw.get("identity_provider", ""),
        permission_sets=psets,
        static_access_key_count=raw.get("static_access_key_count", 0),
        session_duration_minutes=raw.get("session_duration_minutes", 120),
        scim_sync_enabled=raw.get("scim_sync_enabled", True),
        suspended_users_still_assigned=raw.get("suspended_users_still_assigned", []),
        scp_guardrails=raw.get("scp_guardrails", []),
        mfa_required_for_federation=raw.get("mfa_required_for_federation", True),
        hybrid_endpoints=eps,
    )


def evaluate_bridge_cases_file(cases_path: pathlib.Path) -> Dict[str, Any]:
    """Runs deterministic AWS identity bridge audits across a fixed JSON eval file."""
    path = pathlib.Path(cases_path)
    if not path.is_file():
        raise FileNotFoundError(f"Eval cases file not found: {path}")
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"Eval cases in {path} must be a non-empty JSON list.")

    matched = 0
    for case in cases:
        report = audit_aws_identity_bridge(_spec_from_dict(case.get("spec")))
        if (
            report.compliant == case["expected_compliant"]
            and sorted(report.failed_control_ids) == sorted(case["expected_failed_controls"])
        ):
            matched += 1
    return {"cases_total": len(cases), "cases_matched": matched, "controls_checked": 6}


if __name__ == "__main__":
    target = (
        pathlib.Path(sys.argv[1])
        if len(sys.argv) > 1
        else pathlib.Path(__file__).resolve().parent.parent.parent / "packs" / "global" / "aws_identity_eval_cases.json"
    )
    print(json.dumps(evaluate_bridge_cases_file(target), indent=2))
