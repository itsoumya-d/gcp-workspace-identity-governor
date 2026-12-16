"""IT service delivery SLA, endpoint compliance, and JML transition governance."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional


class ServiceDeliveryError(Exception):
    """Raised when service delivery inputs fail validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class TicketCategory(str, Enum):
    INCIDENT = "incident"
    SERVICE_REQUEST = "service_request"
    CHANGE = "change"
    PROBLEM = "problem"
    ACCESS_JML = "access_jml"


class TicketPriority(str, Enum):
    P1_CRITICAL = "P1"
    P2_HIGH = "P2"
    P3_STANDARD = "P3"
    P4_LOW = "P4"


class JMLTransitionKind(str, Enum):
    JOINER = "joiner"
    MOVER = "mover"
    LEAVER = "leaver"


@dataclass(frozen=True)
class ServiceDeskTicket:
    ticket_id: str
    category: TicketCategory
    priority: TicketPriority
    requester_email: str
    site: str
    age_minutes: int
    response_sla_minutes: int
    resolution_sla_minutes: int
    acknowledged: bool
    resolved: bool
    has_rca: bool = False
    change_runbook_verified: bool = True


@dataclass(frozen=True)
class EndpointComplianceRecord:
    device_id: str
    user_email: str
    platform: str
    mfa_enforced: bool
    mdm_compliant: bool
    os_patch_age_days: int
    max_patch_age_days: int = 14
    privileged_roles: tuple[str, ...] = ()


@dataclass(frozen=True)
class JMLTransitionRecord:
    user_email: str
    transition_kind: JMLTransitionKind
    directory_active: bool
    active_privileged_groups: tuple[str, ...] = ()
    revoked_within_sla: bool = True


@dataclass(frozen=True)
class ServiceDeliveryFinding:
    code: str
    severity: str
    subject: str
    detail: str


@dataclass
class ServiceDeliveryReport:
    site_scope: str
    passed: bool
    sla_compliance_pct: float
    endpoint_compliance_pct: float
    jml_hygiene_pct: float
    findings: List[ServiceDeliveryFinding] = field(default_factory=list)
    evaluated_at_utc: str = ""


def _require_text(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ServiceDeliveryError("EMPTY_INPUT", f"{field_name} must be a non-empty string")
    return value.strip()


def _require_non_negative_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ServiceDeliveryError("MALFORMED_INPUT", f"{field_name} must be a non-negative integer")
    return value


def _evaluate_tickets(tickets: List[ServiceDeskTicket], findings: List[ServiceDeliveryFinding]) -> float:
    if not tickets:
        return 100.0
    compliant = 0
    for ticket in tickets:
        tid = _require_text(ticket.ticket_id, "ticket_id")
        _require_text(ticket.site, "site")
        if "@" not in _require_text(ticket.requester_email, "requester_email"):
            raise ServiceDeliveryError("MALFORMED_INPUT", f"{tid}: invalid requester_email")
        age = _require_non_negative_int(ticket.age_minutes, "age_minutes")
        resp_sla = _require_non_negative_int(ticket.response_sla_minutes, "response_sla_minutes")
        res_sla = _require_non_negative_int(ticket.resolution_sla_minutes, "resolution_sla_minutes")

        ticket_ok = True
        if not ticket.acknowledged and age > resp_sla:
            ticket_ok = False
            findings.append(ServiceDeliveryFinding(
                code="RESPONSE_SLA_BREACH",
                severity="high",
                subject=tid,
                detail=f"{ticket.priority.value} unacknowledged for {age}m > {resp_sla}m SLA",
            ))
        if not ticket.resolved and age > res_sla:
            ticket_ok = False
            findings.append(ServiceDeliveryFinding(
                code="RESOLUTION_SLA_BREACH",
                severity="critical" if ticket.priority == TicketPriority.P1_CRITICAL else "high",
                subject=tid,
                detail=f"{ticket.priority.value} unresolved for {age}m > {res_sla}m SLA",
            ))
        if ticket.priority == TicketPriority.P1_CRITICAL and ticket.resolved and not ticket.has_rca:
            ticket_ok = False
            findings.append(ServiceDeliveryFinding(
                code="MISSING_POST_INCIDENT_RCA",
                severity="high",
                subject=tid,
                detail="Resolved P1 major incident is missing a post-incident RCA record",
            ))
        if ticket.category == TicketCategory.CHANGE and not ticket.change_runbook_verified:
            ticket_ok = False
            findings.append(ServiceDeliveryFinding(
                code="CHANGE_RUNBOOK_UNVERIFIED",
                severity="medium",
                subject=tid,
                detail="Operational change lacks verified rollback/readiness runbook",
            ))
        if ticket_ok:
            compliant += 1
    return round((compliant / len(tickets)) * 100.0, 2)


def _evaluate_endpoints(
    endpoints: List[EndpointComplianceRecord],
    findings: List[ServiceDeliveryFinding],
) -> float:
    if not endpoints:
        return 100.0
    compliant = 0
    for ep in endpoints:
        did = _require_text(ep.device_id, "device_id")
        if "@" not in _require_text(ep.user_email, "user_email"):
            raise ServiceDeliveryError("MALFORMED_INPUT", f"{did}: invalid user_email")
        patch_age = _require_non_negative_int(ep.os_patch_age_days, "os_patch_age_days")
        max_patch = _require_non_negative_int(ep.max_patch_age_days, "max_patch_age_days")

        ep_ok = True
        if not ep.mdm_compliant:
            ep_ok = False
            findings.append(ServiceDeliveryFinding(
                code="ENDPOINT_MDM_NONCOMPLIANT",
                severity="high",
                subject=did,
                detail=f"{ep.platform} endpoint failed MDM security baseline",
            ))
        if ep.privileged_roles and not ep.mfa_enforced:
            ep_ok = False
            findings.append(ServiceDeliveryFinding(
                code="PRIVILEGED_MFA_DISABLED",
                severity="critical",
                subject=did,
                detail=f"Privileged roles {list(ep.privileged_roles)} lack enforced MFA",
            ))
        if patch_age > max_patch:
            ep_ok = False
            findings.append(ServiceDeliveryFinding(
                code="ENDPOINT_PATCH_OVERDUE",
                severity="medium",
                subject=did,
                detail=f"Patch age {patch_age}d exceeds {max_patch}d window",
            ))
        if ep_ok:
            compliant += 1
    return round((compliant / len(endpoints)) * 100.0, 2)


def _evaluate_jml(records: List[JMLTransitionRecord], findings: List[ServiceDeliveryFinding]) -> float:
    if not records:
        return 100.0
    clean = 0
    for rec in records:
        email = _require_text(rec.user_email, "user_email")
        if "@" not in email:
            raise ServiceDeliveryError("MALFORMED_INPUT", f"{email}: invalid user_email")
        rec_ok = True
        if rec.transition_kind == JMLTransitionKind.LEAVER:
            if rec.directory_active or rec.active_privileged_groups:
                rec_ok = False
                findings.append(ServiceDeliveryFinding(
                    code="LEAVER_RESIDUAL_ACCESS",
                    severity="critical",
                    subject=email,
                    detail="Offboarded leaver retains active directory status or privileged groups",
                ))
        if not rec.revoked_within_sla:
            rec_ok = False
            findings.append(ServiceDeliveryFinding(
                code="JML_REVOCATION_SLA_MISSED",
                severity="high",
                subject=email,
                detail=f"{rec.transition_kind.value} privilege update exceeded SLA",
            ))
        if rec_ok:
            clean += 1
    return round((clean / len(records)) * 100.0, 2)


def evaluate_service_delivery(
    site_scope: str,
    tickets: List[ServiceDeskTicket],
    endpoints: List[EndpointComplianceRecord],
    jml_records: List[JMLTransitionRecord],
    min_sla_compliance_pct: float = 95.0,
) -> ServiceDeliveryReport:
    """Evaluate multi-site ITSM service levels, endpoint posture, and JML transitions."""
    scope = _require_text(site_scope, "site_scope")
    if not tickets and not endpoints and not jml_records:
        raise ServiceDeliveryError("EMPTY_INPUT", "At least one ticket, endpoint, or JML record is required")

    findings: List[ServiceDeliveryFinding] = []
    sla_pct = _evaluate_tickets(tickets, findings)
    endpoint_pct = _evaluate_endpoints(endpoints, findings)
    jml_pct = _evaluate_jml(jml_records, findings)

    passed = (not findings) and sla_pct >= min_sla_compliance_pct
    return ServiceDeliveryReport(
        site_scope=scope,
        passed=passed,
        sla_compliance_pct=sla_pct,
        endpoint_compliance_pct=endpoint_pct,
        jml_hygiene_pct=jml_pct,
        findings=findings,
        evaluated_at_utc=datetime.now(timezone.utc).isoformat(),
    )


def benchmark_naive_vs_governed() -> Dict[str, int]:
    """Compare naive open-ticket count check vs governed SLA/MDM/JML audit across 6 scenarios."""
    tickets = [
        ServiceDeskTicket(
            ticket_id="INC-101",
            category=TicketCategory.INCIDENT,
            priority=TicketPriority.P1_CRITICAL,
            requester_email="ops@example.com",
            site="Auckland-Depot",
            age_minutes=90,
            response_sla_minutes=15,
            resolution_sla_minutes=60,
            acknowledged=False,
            resolved=False,
        ),
        ServiceDeskTicket(
            ticket_id="INC-102",
            category=TicketCategory.INCIDENT,
            priority=TicketPriority.P1_CRITICAL,
            requester_email="ops@example.com",
            site="Sydney-Depot",
            age_minutes=30,
            response_sla_minutes=15,
            resolution_sla_minutes=60,
            acknowledged=True,
            resolved=True,
            has_rca=False,
        ),
        ServiceDeskTicket(
            ticket_id="CHG-204",
            category=TicketCategory.CHANGE,
            priority=TicketPriority.P2_HIGH,
            requester_email="net@example.com",
            site="Auckland-HQ",
            age_minutes=20,
            response_sla_minutes=30,
            resolution_sla_minutes=240,
            acknowledged=True,
            resolved=False,
            change_runbook_verified=False,
        ),
    ]
    endpoints = [
        EndpointComplianceRecord(
            device_id="tab-field-09",
            user_email="field@example.com",
            platform="ios",
            mfa_enforced=False,
            mdm_compliant=False,
            os_patch_age_days=28,
            max_patch_age_days=14,
            privileged_roles=("Entra.HelpdeskAdmin",),
        )
    ]
    jml = [
        JMLTransitionRecord(
            user_email="former@example.com",
            transition_kind=JMLTransitionKind.LEAVER,
            directory_active=True,
            active_privileged_groups=("M365.GlobalReader",),
            revoked_within_sla=False,
        )
    ]
    # Naive check only inspects if resolved P1 tickets exist
    naive_flagged = sum(1 for t in tickets if t.category == TicketCategory.INCIDENT and not t.acknowledged and t.age_minutes > 1440)
    governed_report = evaluate_service_delivery("ANZ-MultiSite", tickets, endpoints, jml)
    return {
        "naive_flagged": naive_flagged,
        "governed_findings": len(governed_report.findings),
    }
