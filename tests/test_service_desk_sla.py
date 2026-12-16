import pytest

from governor.service_desk_sla import (
    EndpointComplianceRecord,
    JMLTransitionKind,
    JMLTransitionRecord,
    ServiceDeliveryError,
    ServiceDeskTicket,
    TicketCategory,
    TicketPriority,
    benchmark_naive_vs_governed,
    evaluate_service_delivery,
)


def test_healthy_service_delivery_passes() -> None:
    report = evaluate_service_delivery(
        site_scope="ANZ-Auckland",
        tickets=[
            ServiceDeskTicket(
                ticket_id="INC-1",
                category=TicketCategory.INCIDENT,
                priority=TicketPriority.P1_CRITICAL,
                requester_email="staff@example.com",
                site="Auckland",
                age_minutes=25,
                response_sla_minutes=15,
                resolution_sla_minutes=60,
                acknowledged=True,
                resolved=True,
                has_rca=True,
            )
        ],
        endpoints=[
            EndpointComplianceRecord(
                device_id="lap-01",
                user_email="staff@example.com",
                platform="windows",
                mfa_enforced=True,
                mdm_compliant=True,
                os_patch_age_days=3,
                max_patch_age_days=14,
                privileged_roles=("Intune.Operator",),
            )
        ],
        jml_records=[
            JMLTransitionRecord(
                user_email="leaver@example.com",
                transition_kind=JMLTransitionKind.LEAVER,
                directory_active=False,
                active_privileged_groups=(),
                revoked_within_sla=True,
            )
        ],
    )
    assert report.passed is True
    assert report.sla_compliance_pct == 100.0
    assert report.endpoint_compliance_pct == 100.0
    assert report.jml_hygiene_pct == 100.0
    assert report.findings == []


def test_empty_and_malformed_inputs_raise_explicit_errors() -> None:
    with pytest.raises(ServiceDeliveryError) as exc1:
        evaluate_service_delivery("ANZ", [], [], [])
    assert exc1.value.code == "EMPTY_INPUT"

    with pytest.raises(ServiceDeliveryError) as exc2:
        evaluate_service_delivery(
            "ANZ",
            [
                ServiceDeskTicket(
                    ticket_id="INC-2",
                    category=TicketCategory.INCIDENT,
                    priority=TicketPriority.P2_HIGH,
                    requester_email="bad-email",
                    site="Auckland",
                    age_minutes=10,
                    response_sla_minutes=15,
                    resolution_sla_minutes=60,
                    acknowledged=True,
                    resolved=True,
                )
            ],
            [],
            [],
        )
    assert exc2.value.code == "MALFORMED_INPUT"

    with pytest.raises(ServiceDeliveryError) as exc3:
        evaluate_service_delivery(
            "ANZ",
            [],
            [
                EndpointComplianceRecord(
                    device_id="dev-1",
                    user_email="ok@example.com",
                    platform="windows",
                    mfa_enforced=True,
                    mdm_compliant=True,
                    os_patch_age_days=-1,
                )
            ],
            [],
        )
    assert exc3.value.code == "MALFORMED_INPUT"


def test_catches_sla_rca_change_mdm_mfa_and_leaver_drift() -> None:
    report = evaluate_service_delivery(
        site_scope="ANZ-FieldOps",
        tickets=[
            ServiceDeskTicket(
                ticket_id="INC-90",
                category=TicketCategory.INCIDENT,
                priority=TicketPriority.P1_CRITICAL,
                requester_email="user@example.com",
                site="Christchurch",
                age_minutes=85,
                response_sla_minutes=15,
                resolution_sla_minutes=60,
                acknowledged=False,
                resolved=False,
            ),
            ServiceDeskTicket(
                ticket_id="INC-91",
                category=TicketCategory.INCIDENT,
                priority=TicketPriority.P1_CRITICAL,
                requester_email="user@example.com",
                site="Auckland",
                age_minutes=20,
                response_sla_minutes=15,
                resolution_sla_minutes=60,
                acknowledged=True,
                resolved=True,
                has_rca=False,
            ),
            ServiceDeskTicket(
                ticket_id="CHG-12",
                category=TicketCategory.CHANGE,
                priority=TicketPriority.P2_HIGH,
                requester_email="net@example.com",
                site="Auckland",
                age_minutes=10,
                response_sla_minutes=30,
                resolution_sla_minutes=240,
                acknowledged=True,
                resolved=False,
                change_runbook_verified=False,
            ),
        ],
        endpoints=[
            EndpointComplianceRecord(
                device_id="mob-44",
                user_email="lead@example.com",
                platform="android",
                mfa_enforced=False,
                mdm_compliant=False,
                os_patch_age_days=25,
                max_patch_age_days=14,
                privileged_roles=("Entra.GlobalAdmin",),
            )
        ],
        jml_records=[
            JMLTransitionRecord(
                user_email="ex@example.com",
                transition_kind=JMLTransitionKind.LEAVER,
                directory_active=True,
                active_privileged_groups=("M365.Admin",),
                revoked_within_sla=False,
            )
        ],
    )
    codes = {f.code for f in report.findings}
    assert report.passed is False
    assert {
        "RESPONSE_SLA_BREACH",
        "RESOLUTION_SLA_BREACH",
        "MISSING_POST_INCIDENT_RCA",
        "CHANGE_RUNBOOK_UNVERIFIED",
        "ENDPOINT_MDM_NONCOMPLIANT",
        "PRIVILEGED_MFA_DISABLED",
        "ENDPOINT_PATCH_OVERDUE",
        "LEAVER_RESIDUAL_ACCESS",
        "JML_REVOCATION_SLA_MISSED",
    }.issubset(codes)


def test_benchmark_naive_vs_governed_outperforms_baseline() -> None:
    metrics = benchmark_naive_vs_governed()
    assert metrics["naive_flagged"] == 0
    assert metrics["governed_findings"] == 9
