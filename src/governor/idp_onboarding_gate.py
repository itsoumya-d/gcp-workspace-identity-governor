"""Deny-by-default hybrid IDP onboarding and identity threat-detection readiness gate.

Validates customer IDP deployment checklists (MFA/SSO, stale privileged accounts,
credential-theft and lateral-movement telemetry signals, secret hygiene, and escalation SLA)
before approving production rollout.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

_SUPPORTED_CLOUDS = frozenset({"aws", "gcp", "azure", "hybrid"})
_REQUIRED_SIGNALS = frozenset({"credential_theft", "privilege_escalation", "lateral_movement"})
_RAW_SECRET_RE = re.compile(
    r"(?:\bAKIA[0-9A-Z]{16}\b|AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9_-]{6,}|Bearer\s+[A-Za-z0-9._\-]{12,})",
    re.IGNORECASE,
)


class IdpOnboardingError(ValueError):
    """Raised on empty/malformed onboarding specs, invalid bounds, or failing telemetry loaders."""


@dataclass(frozen=True)
class IdpOnboardingSpec:
    tenant_id: str
    deployment_cloud: str
    sso_enforced: bool
    mfa_coverage_pct: float
    stale_privileged_accounts: int
    telemetry_signals: Tuple[str, ...]
    escalation_sla_minutes: int
    runbook_documented: bool
    api_token_refs: Tuple[str, ...] = ()


@dataclass(frozen=True)
class OnboardingFinding:
    control_id: str
    detail: str
    next_step: str


@dataclass(frozen=True)
class IdpOnboardingDecision:
    tenant_id: str
    decision: str
    exit_code: int
    passed_controls: int
    total_controls: int
    findings: Tuple[OnboardingFinding, ...]


def redact_secrets(text: str) -> str:
    return _RAW_SECRET_RE.sub("[REDACTED]", text)


def _validate_spec(spec: IdpOnboardingSpec) -> None:
    if not isinstance(spec, IdpOnboardingSpec):
        raise IdpOnboardingError("spec must be an IdpOnboardingSpec instance")
    if not isinstance(spec.tenant_id, str) or not spec.tenant_id.strip():
        raise IdpOnboardingError("tenant_id must be a non-empty string")
    if not isinstance(spec.deployment_cloud, str) or spec.deployment_cloud.strip().lower() not in _SUPPORTED_CLOUDS:
        raise IdpOnboardingError(f"Unsupported deployment_cloud '{spec.deployment_cloud}'. Expected one of: {sorted(_SUPPORTED_CLOUDS)}")
    if isinstance(spec.mfa_coverage_pct, bool) or not isinstance(spec.mfa_coverage_pct, (int, float)) or not (0.0 <= spec.mfa_coverage_pct <= 100.0):
        raise IdpOnboardingError("mfa_coverage_pct must be a number in [0.0, 100.0]")
    if isinstance(spec.stale_privileged_accounts, bool) or not isinstance(spec.stale_privileged_accounts, int) or spec.stale_privileged_accounts < 0:
        raise IdpOnboardingError("stale_privileged_accounts must be a non-negative integer")
    if isinstance(spec.escalation_sla_minutes, bool) or not isinstance(spec.escalation_sla_minutes, int) or spec.escalation_sla_minutes <= 0:
        raise IdpOnboardingError("escalation_sla_minutes must be a positive integer")
    if not isinstance(spec.sso_enforced, bool) or not isinstance(spec.runbook_documented, bool):
        raise IdpOnboardingError("sso_enforced and runbook_documented must be booleans")


def evaluate_idp_onboarding(
    spec: IdpOnboardingSpec,
    *,
    max_escalation_sla_minutes: int = 60,
    telemetry_loader: Optional[Callable[[str], Sequence[str]]] = None,
) -> IdpOnboardingDecision:
    """Evaluate a tenant's IDP onboarding readiness (deny-by-default)."""
    _validate_spec(spec)
    if max_escalation_sla_minutes <= 0:
        raise IdpOnboardingError("max_escalation_sla_minutes must be positive")

    signals = set(s.strip().lower() for s in spec.telemetry_signals if isinstance(s, str))
    if telemetry_loader is not None:
        try:
            loaded = telemetry_loader(spec.tenant_id.strip())
        except Exception as exc:
            raise IdpOnboardingError(redact_secrets(f"Telemetry loader failed for {spec.tenant_id}: {exc}")) from exc
        if loaded is None or isinstance(loaded, (str, bytes)):
            raise IdpOnboardingError("Telemetry loader must return a sequence of signal names")
        signals.update(str(s).strip().lower() for s in loaded)

    findings: List[OnboardingFinding] = []
    if not spec.sso_enforced:
        findings.append(OnboardingFinding("IDP-SSO-001", "SSO is not enforced for tenant.", "Enable mandatory SAML/OIDC SSO before cutover."))
    if spec.mfa_coverage_pct < 100.0:
        findings.append(OnboardingFinding("IDP-MFA-002", f"MFA coverage is {spec.mfa_coverage_pct:.1f}% (< 100.0%).", "Enroll remaining identities in MFA."))
    if spec.stale_privileged_accounts > 0:
        findings.append(OnboardingFinding("IDP-PRIV-003", f"{spec.stale_privileged_accounts} stale privileged account(s) active.", "Revoke or rotate stale privileged bindings."))
    missing_signals = sorted(_REQUIRED_SIGNALS - signals)
    if missing_signals:
        findings.append(OnboardingFinding("IDP-ITDR-004", f"Missing ITDR telemetry signals: {', '.join(missing_signals)}.", "Wire missing threat-detection telemetry feeds."))
    if spec.escalation_sla_minutes > max_escalation_sla_minutes:
        findings.append(OnboardingFinding("IDP-SLA-005", f"Escalation SLA {spec.escalation_sla_minutes}m exceeds {max_escalation_sla_minutes}m cap.", "Set escalation SLA <= 60 minutes."))
    if not spec.runbook_documented:
        findings.append(OnboardingFinding("IDP-KB-006", "Troubleshooting runbook is missing.", "Publish incident resolution KB before go-live."))
    leaked = [ref for ref in spec.api_token_refs if _RAW_SECRET_RE.search(str(ref))]
    if leaked:
        findings.append(OnboardingFinding("IDP-SEC-007", f"{len(leaked)} raw credential(s) detected in api_token_refs ({redact_secrets(str(leaked[0]))}).", "Move secrets to a secret manager reference."))

    total_controls = 7
    passed = total_controls - len(findings)
    blocked = bool(findings)
    return IdpOnboardingDecision(
        tenant_id=spec.tenant_id.strip(),
        decision="BLOCK" if blocked else "APPROVE",
        exit_code=1 if blocked else 0,
        passed_controls=passed,
        total_controls=total_controls,
        findings=tuple(findings),
    )


def evaluate_onboarding_file(path: Path) -> IdpOnboardingDecision:
    if not path.is_file():
        raise IdpOnboardingError(f"Onboarding manifest not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise IdpOnboardingError(f"Invalid JSON in onboarding manifest {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise IdpOnboardingError("Onboarding manifest JSON must be an object")
    try:
        spec = IdpOnboardingSpec(
            tenant_id=raw["tenant_id"],
            deployment_cloud=raw["deployment_cloud"],
            sso_enforced=raw["sso_enforced"],
            mfa_coverage_pct=raw["mfa_coverage_pct"],
            stale_privileged_accounts=raw["stale_privileged_accounts"],
            telemetry_signals=tuple(raw["telemetry_signals"]),
            escalation_sla_minutes=raw["escalation_sla_minutes"],
            runbook_documented=raw["runbook_documented"],
            api_token_refs=tuple(raw.get("api_token_refs", ())),
        )
    except (KeyError, TypeError) as exc:
        raise IdpOnboardingError(f"Malformed onboarding manifest fields: {exc}") from exc
    return evaluate_idp_onboarding(spec)


def run_idp_onboarding_benchmark() -> Dict[str, object]:
    """Measure refusals (8 bad onboardings) and grants (2 valid onboardings) vs allow-all baseline."""
    sigs = ("credential_theft", "privilege_escalation", "lateral_movement")
    def mk(tid: str, **kw: object) -> IdpOnboardingSpec:
        base = dict(tenant_id=tid, deployment_cloud="hybrid", sso_enforced=True, mfa_coverage_pct=100.0,
                    stale_privileged_accounts=0, telemetry_signals=sigs, escalation_sla_minutes=30,
                    runbook_documented=True, api_token_refs=("secret://idp/token",))
        base.update(kw)
        return IdpOnboardingSpec(**base)  # type: ignore[arg-type]

    refusal_cases = [
        mk("r01", sso_enforced=False),
        mk("r02", mfa_coverage_pct=99.9),
        mk("r03", stale_privileged_accounts=1),
        mk("r04", telemetry_signals=("credential_theft",)),
        mk("r05", escalation_sla_minutes=61),
        mk("r06", runbook_documented=False),
        mk("r07", api_token_refs=("AKIAIOSFODNN7EXAMPLE",)),
        mk("r08", sso_enforced=False, mfa_coverage_pct=80.0, stale_privileged_accounts=3),
    ]
    grant_cases = [mk("g01", deployment_cloud="aws"), mk("g02", deployment_cloud="gcp")]
    refused = sum(1 for c in refusal_cases if evaluate_idp_onboarding(c).decision == "BLOCK")
    granted = sum(1 for c in grant_cases if evaluate_idp_onboarding(c).decision == "APPROVE")
    return {"baseline_refused": 0, "refusals_total": len(refusal_cases), "refusals_blocked": refused, "grants_total": len(grant_cases), "grants_allowed": granted}


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--eval"]:
        print(json.dumps(run_idp_onboarding_benchmark(), indent=2))
        return 0
    if len(args) != 1:
        print(json.dumps({"error": "Usage: python3 -m governor.idp_onboarding_gate --eval | <manifest.json>"}))
        return 2
    try:
        decision = evaluate_onboarding_file(Path(args[0]))
    except IdpOnboardingError as exc:
        print(json.dumps({"error": redact_secrets(str(exc))}))
        return 2
    print(json.dumps(asdict(decision), indent=2))
    return decision.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
