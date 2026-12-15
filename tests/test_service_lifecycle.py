import pytest

from governor.service_lifecycle import (
    AssetStatus,
    InfrastructureAssetSpec,
    ServiceAuditSpec,
    ServiceGovernanceError,
    SoftwareSeatAllocation,
    UserLifecycleState,
    VendorSLARecord,
    audit_it_service_lifecycle,
    run_service_lifecycle_benchmark,
)


def _healthy_spec() -> ServiceAuditSpec:
    return ServiceAuditSpec(
        audit_id="apac-q4-2026",
        region="APAC-Auckland",
        seats=[
            SoftwareSeatAllocation(
                seat_id="seat-1",
                user_email="artist@studio.example",
                vendor="Google",
                product="Workspace Enterprise",
                monthly_cost_minor=2800,
                user_state=UserLifecycleState.ACTIVE,
                mfa_enabled=True,
            )
        ],
        assets=[
            InfrastructureAssetSpec(
                asset_id="ws-akl-01",
                kind="workstation",
                owner_region="Auckland",
                status=AssetStatus.ACTIVE,
                patch_age_days=5,
                max_patch_age_days=14,
                warranty_days_remaining=365,
                backup_verified=True,
            )
        ],
        vendors=[
            VendorSLARecord(
                vendor_name="FiberWAN-NZ",
                service_tier="primary",
                target_uptime_pct=99.9,
                observed_uptime_pct=99.98,
                max_response_minutes=30,
                observed_p95_response_minutes=12,
                contract_notice_days_remaining=120,
                renewal_notice_window_days=30,
            )
        ],
    )


def test_normal_service_lifecycle_audit_passes() -> None:
    report = audit_it_service_lifecycle(_healthy_spec(), endpoint_probe=lambda: "ok")
    assert report.passed is True
    assert report.findings == []
    assert report.recoverable_monthly_minor == 0
    assert report.probe_status == "ok"


def test_empty_input_rejected_with_clear_error() -> None:
    empty_spec = ServiceAuditSpec(audit_id="a1", region="NZ", seats=[], assets=[], vendors=[])
    with pytest.raises(ServiceGovernanceError) as exc:
        audit_it_service_lifecycle(empty_spec)
    assert exc.value.code == "EMPTY_INPUT"


def test_malformed_inputs_rejected() -> None:
    bad_email = ServiceAuditSpec(
        audit_id="a2",
        region="NZ",
        seats=[
            SoftwareSeatAllocation(
                seat_id="s1",
                user_email="not-an-email",
                vendor="Google",
                product="Workspace",
                monthly_cost_minor=100,
                user_state=UserLifecycleState.ACTIVE,
            )
        ],
        assets=[],
        vendors=[],
    )
    with pytest.raises(ServiceGovernanceError) as exc1:
        audit_it_service_lifecycle(bad_email)
    assert exc1.value.code == "MALFORMED_INPUT"

    bad_bool_cost = ServiceAuditSpec(
        audit_id="a3",
        region="NZ",
        seats=[
            SoftwareSeatAllocation(
                seat_id="s1",
                user_email="ok@studio.example",
                vendor="Google",
                product="Workspace",
                monthly_cost_minor=True,  # type: ignore[arg-type]
                user_state=UserLifecycleState.ACTIVE,
            )
        ],
        assets=[],
        vendors=[],
    )
    with pytest.raises(ServiceGovernanceError) as exc2:
        audit_it_service_lifecycle(bad_bool_cost)
    assert exc2.value.code == "MALFORMED_INPUT"


def test_boundary_values_for_sla_patch_and_warranty() -> None:
    at_boundary = ServiceAuditSpec(
        audit_id="b-eq",
        region="NZ",
        seats=[],
        assets=[
            InfrastructureAssetSpec("fw-1", "firewall", "Auckland", AssetStatus.ACTIVE, 14, 14, 30, True),
        ],
        vendors=[
            VendorSLARecord("CSP", "gold", 99.9, 99.9, 30, 30, 31, 30),
        ],
        min_warranty_buffer_days=30,
    )
    assert audit_it_service_lifecycle(at_boundary).passed is True

    just_over = ServiceAuditSpec(
        audit_id="b-over",
        region="NZ",
        seats=[],
        assets=[
            InfrastructureAssetSpec("fw-1", "firewall", "Auckland", AssetStatus.ACTIVE, 15, 14, 29, True),
        ],
        vendors=[
            VendorSLARecord("CSP", "gold", 99.9, 99.89, 30, 31, 30, 30),
        ],
        min_warranty_buffer_days=30,
    )
    report = audit_it_service_lifecycle(just_over)
    assert report.passed is False
    codes = {f.code for f in report.findings}
    assert codes == {
        "PATCH_SLA_BREACH",
        "WARRANTY_EXPIRING",
        "VENDOR_UPTIME_BREACH",
        "VENDOR_RESPONSE_BREACH",
        "RENEWAL_NOTICE_WINDOW",
    }


def test_dependency_timeout_and_failure_raise_structured_error() -> None:
    def _timeout() -> str:
        raise TimeoutError("collector hung")

    with pytest.raises(ServiceGovernanceError) as exc1:
        audit_it_service_lifecycle(_healthy_spec(), endpoint_probe=_timeout)
    assert exc1.value.code == "PROBE_TIMEOUT"

    def _fail() -> str:
        raise RuntimeError("http 503")

    with pytest.raises(ServiceGovernanceError) as exc2:
        audit_it_service_lifecycle(_healthy_spec(), endpoint_probe=_fail)
    assert exc2.value.code == "DEPENDENCY_ERROR"


def test_offboarded_license_reclamation_and_benchmark() -> None:
    spec = ServiceAuditSpec(
        audit_id="reclaim-1",
        region="Auckland",
        seats=[
            SoftwareSeatAllocation("s-1", "gone@studio.example", "Adobe", "CC", 8500, UserLifecycleState.OFFBOARDED, True),
            SoftwareSeatAllocation("s-2", "susp@studio.example", "Perforce", "Helix", 5000, UserLifecycleState.SUSPENDED, True),
            SoftwareSeatAllocation("s-3", "active@studio.example", "Google", "Workspace", 2400, UserLifecycleState.ACTIVE, False),
        ],
        assets=[
            InfrastructureAssetSpec("old", "workstation", "Auckland", AssetStatus.DECOMMISSIONED, 100, 14, -5, False),
        ],
        vendors=[],
    )
    report = audit_it_service_lifecycle(spec)
    assert report.passed is False
    assert report.recoverable_monthly_minor == 13500
    assert [f.code for f in report.findings] == [
        "ORPHANED_SEAT_LICENSE",
        "ORPHANED_SEAT_LICENSE",
        "MFA_DISABLED",
    ]

    bench = run_service_lifecycle_benchmark()
    assert bench["total_scenarios"] == 12
    assert bench["baseline_correct"] < bench["governed_correct"]
    assert bench["governed_correct"] == 12
