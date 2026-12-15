from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class ServiceGovernanceError(Exception):
    """Raised when IT service governance inputs or dependencies fail."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class AssetStatus(str, Enum):
    ACTIVE = "active"
    PROVISIONING = "provisioning"
    DECOMMISSIONED = "decommissioned"
    SUSPENDED = "suspended"


class UserLifecycleState(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    OFFBOARDED = "offboarded"


@dataclass(frozen=True)
class SoftwareSeatAllocation:
    seat_id: str
    user_email: str
    vendor: str
    product: str
    monthly_cost_minor: int
    user_state: UserLifecycleState
    mfa_enabled: bool = True
    currency: str = "NZD"


@dataclass(frozen=True)
class InfrastructureAssetSpec:
    asset_id: str
    kind: str  # workstation | render_node | firewall | storage_filer | vcs_server
    owner_region: str
    status: AssetStatus
    patch_age_days: int
    max_patch_age_days: int
    warranty_days_remaining: int
    backup_verified: bool = True


@dataclass(frozen=True)
class VendorSLARecord:
    vendor_name: str
    service_tier: str
    target_uptime_pct: float
    observed_uptime_pct: float
    max_response_minutes: int
    observed_p95_response_minutes: int
    contract_notice_days_remaining: int
    renewal_notice_window_days: int = 30


@dataclass(frozen=True)
class ServiceAuditSpec:
    audit_id: str
    region: str
    seats: List[SoftwareSeatAllocation]
    assets: List[InfrastructureAssetSpec]
    vendors: List[VendorSLARecord]
    min_warranty_buffer_days: int = 30


@dataclass
class ServiceFinding:
    code: str
    severity: str  # critical | high | medium
    subject: str
    detail: str
    recoverable_monthly_minor: int = 0


@dataclass
class ServiceGovernanceReport:
    audit_id: str
    region: str
    passed: bool
    findings: List[ServiceFinding] = field(default_factory=list)
    recoverable_monthly_minor: int = 0
    checked_at_utc: str = ""
    probe_status: str = "skipped"


def _validate_non_empty(val: Any, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ServiceGovernanceError("EMPTY_INPUT", f"{name} must be a non-empty string")
    return val.strip()


def _validate_non_neg_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ServiceGovernanceError("MALFORMED_INPUT", f"{name} must be a non-negative integer, got {val!r}")
    return val


def _validate_pct(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not (0.0 <= float(val) <= 100.0):
        raise ServiceGovernanceError("MALFORMED_INPUT", f"{name} must be in [0, 100], got {val!r}")
    return float(val)


def validate_service_audit_spec(spec: ServiceAuditSpec) -> None:
    if not isinstance(spec, ServiceAuditSpec):
        raise ServiceGovernanceError("MALFORMED_INPUT", "spec must be a ServiceAuditSpec")
    _validate_non_empty(spec.audit_id, "audit_id")
    _validate_non_empty(spec.region, "region")
    _validate_non_neg_int(spec.min_warranty_buffer_days, "min_warranty_buffer_days")
    if not spec.seats and not spec.assets and not spec.vendors:
        raise ServiceGovernanceError("EMPTY_INPUT", "at least one seat, asset, or vendor record is required")

    for seat in spec.seats:
        _validate_non_empty(seat.seat_id, "seat_id")
        if not isinstance(seat.user_email, str) or "@" not in seat.user_email.strip():
            raise ServiceGovernanceError("MALFORMED_INPUT", f"invalid user_email: {seat.user_email!r}")
        _validate_non_empty(seat.vendor, "seat.vendor")
        _validate_non_empty(seat.product, "seat.product")
        _validate_non_neg_int(seat.monthly_cost_minor, "seat.monthly_cost_minor")

    for asset in spec.assets:
        _validate_non_empty(asset.asset_id, "asset.asset_id")
        _validate_non_empty(asset.kind, "asset.kind")
        _validate_non_empty(asset.owner_region, "asset.owner_region")
        _validate_non_neg_int(asset.patch_age_days, "asset.patch_age_days")
        max_p = _validate_non_neg_int(asset.max_patch_age_days, "asset.max_patch_age_days")
        if max_p == 0:
            raise ServiceGovernanceError("MALFORMED_INPUT", "max_patch_age_days must be > 0")
        if isinstance(asset.warranty_days_remaining, bool) or not isinstance(asset.warranty_days_remaining, int):
            raise ServiceGovernanceError("MALFORMED_INPUT", "warranty_days_remaining must be int")

    for vendor in spec.vendors:
        _validate_non_empty(vendor.vendor_name, "vendor.vendor_name")
        _validate_non_empty(vendor.service_tier, "vendor.service_tier")
        _validate_pct(vendor.target_uptime_pct, "target_uptime_pct")
        _validate_pct(vendor.observed_uptime_pct, "observed_uptime_pct")
        max_r = _validate_non_neg_int(vendor.max_response_minutes, "max_response_minutes")
        if max_r == 0:
            raise ServiceGovernanceError("MALFORMED_INPUT", "max_response_minutes must be > 0")
        _validate_non_neg_int(vendor.observed_p95_response_minutes, "observed_p95_response_minutes")
        _validate_non_neg_int(vendor.renewal_notice_window_days, "renewal_notice_window_days")
        if isinstance(vendor.contract_notice_days_remaining, bool) or not isinstance(vendor.contract_notice_days_remaining, int):
            raise ServiceGovernanceError("MALFORMED_INPUT", "contract_notice_days_remaining must be int")


def audit_it_service_lifecycle(
    spec: ServiceAuditSpec,
    endpoint_probe: Optional[Callable[[], str]] = None,
) -> ServiceGovernanceReport:
    """Audit IT seats, infrastructure patch/backup posture, and vendor SLAs."""
    validate_service_audit_spec(spec)
    probe_status = "skipped"
    if endpoint_probe is not None:
        try:
            probe_status = str(endpoint_probe())
        except TimeoutError as exc:
            raise ServiceGovernanceError("PROBE_TIMEOUT", f"endpoint probe timed out: {exc}") from exc
        except Exception as exc:
            raise ServiceGovernanceError("DEPENDENCY_ERROR", f"endpoint probe failed: {exc}") from exc

    findings: List[ServiceFinding] = []
    recoverable = 0

    for seat in spec.seats:
        if seat.user_state in (UserLifecycleState.OFFBOARDED, UserLifecycleState.SUSPENDED):
            recoverable += seat.monthly_cost_minor
            findings.append(
                ServiceFinding(
                    code="ORPHANED_SEAT_LICENSE",
                    severity="high",
                    subject=f"{seat.vendor}:{seat.product}:{seat.user_email}",
                    detail=f"User state is {seat.user_state.value}; reclaim license seat {seat.seat_id}.",
                    recoverable_monthly_minor=seat.monthly_cost_minor,
                )
            )
        elif not seat.mfa_enabled:
            findings.append(
                ServiceFinding(
                    code="MFA_DISABLED",
                    severity="critical",
                    subject=f"{seat.vendor}:{seat.user_email}",
                    detail=f"Active user {seat.user_email} lacks MFA on {seat.product}.",
                )
            )

    for asset in spec.assets:
        if asset.status == AssetStatus.DECOMMISSIONED:
            continue
        if asset.patch_age_days > asset.max_patch_age_days:
            findings.append(
                ServiceFinding(
                    code="PATCH_SLA_BREACH",
                    severity="critical" if asset.kind in ("firewall", "vcs_server", "storage_filer") else "high",
                    subject=asset.asset_id,
                    detail=f"{asset.kind} patch age {asset.patch_age_days}d exceeds {asset.max_patch_age_days}d SLA.",
                )
            )
        if not asset.backup_verified:
            findings.append(
                ServiceFinding(
                    code="BACKUP_UNVERIFIED",
                    severity="critical",
                    subject=asset.asset_id,
                    detail=f"{asset.kind} in {asset.owner_region} failed backup verification.",
                )
            )
        if asset.warranty_days_remaining < spec.min_warranty_buffer_days:
            findings.append(
                ServiceFinding(
                    code="WARRANTY_EXPIRING",
                    severity="medium",
                    subject=asset.asset_id,
                    detail=f"Warranty {asset.warranty_days_remaining}d below {spec.min_warranty_buffer_days}d buffer.",
                )
            )

    for vendor in spec.vendors:
        if vendor.observed_uptime_pct < vendor.target_uptime_pct:
            findings.append(
                ServiceFinding(
                    code="VENDOR_UPTIME_BREACH",
                    severity="high",
                    subject=vendor.vendor_name,
                    detail=f"Uptime {vendor.observed_uptime_pct:.2f}% below {vendor.target_uptime_pct:.2f}% target.",
                )
            )
        if vendor.observed_p95_response_minutes > vendor.max_response_minutes:
            findings.append(
                ServiceFinding(
                    code="VENDOR_RESPONSE_BREACH",
                    severity="high",
                    subject=vendor.vendor_name,
                    detail=f"p95 response {vendor.observed_p95_response_minutes}m > {vendor.max_response_minutes}m SLA.",
                )
            )
        if vendor.contract_notice_days_remaining <= vendor.renewal_notice_window_days:
            findings.append(
                ServiceFinding(
                    code="RENEWAL_NOTICE_WINDOW",
                    severity="medium",
                    subject=vendor.vendor_name,
                    detail=(
                        f"Contract notice {vendor.contract_notice_days_remaining}d within "
                        f"{vendor.renewal_notice_window_days}d review window."
                    ),
                )
            )

    return ServiceGovernanceReport(
        audit_id=spec.audit_id.strip(),
        region=spec.region.strip(),
        passed=len(findings) == 0,
        findings=findings,
        recoverable_monthly_minor=recoverable,
        checked_at_utc=datetime.now(timezone.utc).isoformat(),
        probe_status=probe_status,
    )


def run_service_lifecycle_benchmark() -> Dict[str, int]:
    """Benchmark baseline unvalidated checks vs full service lifecycle governance."""
    scenarios = [
        ("clean_ops", True, ServiceAuditSpec(
            audit_id="b-1", region="APAC-NZ",
            seats=[SoftwareSeatAllocation("s1", "a@studio.example", "Google", "Workspace", 2400, UserLifecycleState.ACTIVE, True)],
            assets=[InfrastructureAssetSpec("a1", "workstation", "Auckland", AssetStatus.ACTIVE, 7, 14, 180, True)],
            vendors=[VendorSLARecord("Fibre", "enterprise", 99.9, 99.95, 30, 15, 90, 30)],
        )),
        ("offboarded_seat", False, ServiceAuditSpec(
            audit_id="b-2", region="APAC-NZ",
            seats=[SoftwareSeatAllocation("s2", "ex@studio.example", "Adobe", "CC", 8500, UserLifecycleState.OFFBOARDED, True)],
            assets=[], vendors=[],
        )),
        ("suspended_seat", False, ServiceAuditSpec(
            audit_id="b-3", region="APAC-NZ",
            seats=[SoftwareSeatAllocation("s3", "susp@studio.example", "AWS", "Identity", 4000, UserLifecycleState.SUSPENDED, True)],
            assets=[], vendors=[],
        )),
        ("mfa_disabled", False, ServiceAuditSpec(
            audit_id="b-4", region="APAC-NZ",
            seats=[SoftwareSeatAllocation("s4", "u@studio.example", "Workspace", "Admin", 3000, UserLifecycleState.ACTIVE, False)],
            assets=[], vendors=[],
        )),
        ("firewall_unpatched", False, ServiceAuditSpec(
            audit_id="b-5", region="APAC-NZ",
            seats=[],
            assets=[InfrastructureAssetSpec("fw-1", "firewall", "Auckland", AssetStatus.ACTIVE, 21, 7, 200, True)],
            vendors=[],
        )),
        ("render_node_unpatched", False, ServiceAuditSpec(
            audit_id="b-6", region="APAC-NZ",
            seats=[],
            assets=[InfrastructureAssetSpec("rn-9", "render_node", "Auckland", AssetStatus.ACTIVE, 15, 14, 90, True)],
            vendors=[],
        )),
        ("storage_backup_failed", False, ServiceAuditSpec(
            audit_id="b-7", region="APAC-NZ",
            seats=[],
            assets=[InfrastructureAssetSpec("nas-1", "storage_filer", "Auckland", AssetStatus.ACTIVE, 3, 14, 120, False)],
            vendors=[],
        )),
        ("warranty_expiring", False, ServiceAuditSpec(
            audit_id="b-8", region="APAC-NZ",
            seats=[],
            assets=[InfrastructureAssetSpec("ws-4", "workstation", "Auckland", AssetStatus.ACTIVE, 5, 14, 12, True)],
            vendors=[],
        )),
        ("vendor_uptime_breach", False, ServiceAuditSpec(
            audit_id="b-9", region="APAC-NZ",
            seats=[], assets=[],
            vendors=[VendorSLARecord("StorageCloud", "tier1", 99.9, 99.75, 30, 20, 60, 30)],
        )),
        ("vendor_response_breach", False, ServiceAuditSpec(
            audit_id="b-10", region="APAC-NZ",
            seats=[], assets=[],
            vendors=[VendorSLARecord("ISP-NZ", "fiber", 99.9, 99.99, 15, 42, 60, 30)],
        )),
        ("renewal_window_hit", False, ServiceAuditSpec(
            audit_id="b-11", region="APAC-NZ",
            seats=[], assets=[],
            vendors=[VendorSLARecord("VCS-Vendor", "support", 99.9, 99.99, 60, 30, 14, 30)],
        )),
        ("decommissioned_ignored", True, ServiceAuditSpec(
            audit_id="b-12", region="APAC-NZ",
            seats=[],
            assets=[InfrastructureAssetSpec("old-1", "workstation", "Auckland", AssetStatus.DECOMMISSIONED, 99, 14, -10, False)],
            vendors=[],
        )),
    ]

    baseline_correct = 0
    governed_correct = 0
    for _, expected_pass, spec in scenarios:
        # Baseline naive check only checks if assets have patch_age_days <= max_patch_age_days blindly (ignores decommissioned status, seats, backups, warranty, vendor SLAs)
        naive_pass = all(a.patch_age_days <= a.max_patch_age_days for a in spec.assets)
        if naive_pass == expected_pass:
            baseline_correct += 1
        rep = audit_it_service_lifecycle(spec)
        if rep.passed == expected_pass:
            governed_correct += 1
    return {
        "total_scenarios": len(scenarios),
        "baseline_correct": baseline_correct,
        "governed_correct": governed_correct,
    }
