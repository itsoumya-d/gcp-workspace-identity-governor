from pathlib import Path
import json
import pytest

from src.governor.idp_onboarding_gate import (
    IdpOnboardingError,
    IdpOnboardingSpec,
    evaluate_idp_onboarding,
    evaluate_onboarding_file,
    run_idp_onboarding_benchmark,
)

FULL_SIGNALS = ("credential_theft", "privilege_escalation", "lateral_movement")


def _valid_spec(**overrides) -> IdpOnboardingSpec:
    base = dict(
        tenant_id="tenant-alpha",
        deployment_cloud="hybrid",
        sso_enforced=True,
        mfa_coverage_pct=100.0,
        stale_privileged_accounts=0,
        telemetry_signals=FULL_SIGNALS,
        escalation_sla_minutes=30,
        runbook_documented=True,
        api_token_refs=("secret://vault/idp-api",),
    )
    base.update(overrides)
    return IdpOnboardingSpec(**base)


def test_normal_compliant_onboarding_approved():
    res = evaluate_idp_onboarding(_valid_spec())
    assert res.decision == "APPROVE"
    assert res.exit_code == 0
    assert res.passed_controls == res.total_controls == 7
    assert res.findings == ()


def test_empty_and_blank_inputs_rejected():
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(tenant_id="  "))
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(deployment_cloud=""))
    missing = Path("/tmp/nonexistent-idp-manifest-99999.json")
    with pytest.raises(IdpOnboardingError):
        evaluate_onboarding_file(missing)


def test_malformed_inputs_and_invalid_json_rejected(tmp_path: Path):
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(deployment_cloud="oracle"))
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(mfa_coverage_pct=101.0))
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(stale_privileged_accounts=-1))
    with pytest.raises(IdpOnboardingError):
        evaluate_idp_onboarding(_valid_spec(escalation_sla_minutes=0))

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not-json", encoding="utf-8")
    with pytest.raises(IdpOnboardingError):
        evaluate_onboarding_file(bad_file)


def test_boundary_values_refuse_before_allow():
    assert evaluate_idp_onboarding(_valid_spec(mfa_coverage_pct=99.9)).decision == "BLOCK"
    assert evaluate_idp_onboarding(_valid_spec(mfa_coverage_pct=100.0)).decision == "APPROVE"
    assert evaluate_idp_onboarding(_valid_spec(stale_privileged_accounts=1)).decision == "BLOCK"
    assert evaluate_idp_onboarding(_valid_spec(escalation_sla_minutes=60)).decision == "APPROVE"
    assert evaluate_idp_onboarding(_valid_spec(escalation_sla_minutes=61)).decision == "BLOCK"


def test_dependency_failure_and_secret_redaction():
    def _timeout(_tenant_id: str):
        raise TimeoutError("feed timeout with AKIAIOSFODNN7EXAMPLE and sk-live1234567")

    with pytest.raises(IdpOnboardingError) as exc:
        evaluate_idp_onboarding(_valid_spec(), telemetry_loader=_timeout)
    msg = str(exc.value)
    assert "AKIAIOSFODNN7EXAMPLE" not in msg
    assert "sk-live1234567" not in msg
    assert "[REDACTED]" in msg

    leaked = evaluate_idp_onboarding(_valid_spec(api_token_refs=("Bearer supersecretvalue1234",)))
    assert leaked.decision == "BLOCK"
    assert "supersecretvalue1234" not in json.dumps([f.detail for f in leaked.findings])
    assert "[REDACTED]" in leaked.findings[0].detail


def test_property_deny_by_default_benchmark_and_file_roundtrip(tmp_path: Path):
    bench = run_idp_onboarding_benchmark()
    assert bench["baseline_refused"] == 0
    assert bench["refusals_blocked"] == bench["refusals_total"] == 8
    assert bench["grants_allowed"] == bench["grants_total"] == 2

    blocked_base = _valid_spec(sso_enforced=False)
    assert evaluate_idp_onboarding(blocked_base).decision == "BLOCK"
    assert evaluate_idp_onboarding(_valid_spec(sso_enforced=False, mfa_coverage_pct=50.0)).decision == "BLOCK"

    manifest = tmp_path / "ok.json"
    manifest.write_text(json.dumps({
        "tenant_id": "tenant-file",
        "deployment_cloud": "aws",
        "sso_enforced": True,
        "mfa_coverage_pct": 100.0,
        "stale_privileged_accounts": 0,
        "telemetry_signals": list(FULL_SIGNALS),
        "escalation_sla_minutes": 45,
        "runbook_documented": True,
    }), encoding="utf-8")
    assert evaluate_onboarding_file(manifest).exit_code == 0
