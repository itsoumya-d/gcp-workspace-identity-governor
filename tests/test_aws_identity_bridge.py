import json
import pathlib
import pytest
from src.governor.aws_identity_bridge import (
    EnterpriseFederationBridgeSpec,
    HybridEndpointSpec,
    PermissionSetSpec,
    audit_aws_identity_bridge,
    evaluate_bridge_cases_file,
)


def _valid_spec(**overrides) -> EnterpriseFederationBridgeSpec:
    base = dict(
        account_id="111122223333",
        identity_provider="entra-saml",
        permission_sets=[
            PermissionSetSpec(
                name="PlatformReadOnly",
                managed_policies=["arn:aws:iam::aws:policy/ReadOnlyAccess"],
                session_minutes=120,
                allows_wildcard_admin=False,
            )
        ],
        static_access_key_count=0,
        session_duration_minutes=120,
        scim_sync_enabled=True,
        suspended_users_still_assigned=[],
        scp_guardrails=["deny-root-user", "protect-cloudtrail"],
        mfa_required_for_federation=True,
        hybrid_endpoints=[
            HybridEndpointSpec(name="sts-vpce", cidr_blocks=["10.20.0.0/16"], public_ingress=False)
        ],
    )
    base.update(overrides)
    return EnterpriseFederationBridgeSpec(**base)


def test_normal_aws_enterprise_federation_bridge_passes():
    report = audit_aws_identity_bridge(_valid_spec())
    assert report.compliant is True
    assert report.controls_total == 6
    assert report.controls_passed == 6
    assert report.controls_failed == 0
    assert report.failed_control_ids == []


def test_empty_input_rejected_with_clear_error():
    with pytest.raises(ValueError, match="account_id"):
        audit_aws_identity_bridge(_valid_spec(account_id="   "))
    with pytest.raises(ValueError, match="permission_sets"):
        audit_aws_identity_bridge(_valid_spec(permission_sets=[]))


def test_malformed_input_rejected_with_clear_error():
    with pytest.raises(ValueError, match="12-digit"):
        audit_aws_identity_bridge(_valid_spec(account_id="not-an-account"))
    with pytest.raises(ValueError, match="CIDR"):
        audit_aws_identity_bridge(
            _valid_spec(
                hybrid_endpoints=[HybridEndpointSpec(name="bad", cidr_blocks=["invalid-cidr"], public_ingress=False)]
            )
        )


def test_session_duration_boundary_values():
    assert audit_aws_identity_bridge(_valid_spec(session_duration_minutes=15)).compliant is True
    assert audit_aws_identity_bridge(_valid_spec(session_duration_minutes=480)).compliant is True
    low = audit_aws_identity_bridge(_valid_spec(session_duration_minutes=14))
    assert low.compliant is False
    assert "aws_session_duration_bounds" in low.failed_control_ids
    high = audit_aws_identity_bridge(_valid_spec(session_duration_minutes=481))
    assert "aws_session_duration_bounds" in high.failed_control_ids


def test_missing_or_corrupt_eval_file_fails_with_clear_error(tmp_path: pathlib.Path):
    with pytest.raises(FileNotFoundError, match="not found"):
        evaluate_bridge_cases_file(tmp_path / "missing.json")
    bad_file = tmp_path / "corrupt.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        evaluate_bridge_cases_file(bad_file)


@pytest.mark.parametrize(
    "overrides",
    [
        {},
        {"static_access_key_count": 1},
        {"scim_sync_enabled": False, "suspended_users_still_assigned": ["a@corp.internal"]},
        {"scp_guardrails": [], "mfa_required_for_federation": False},
        {"hybrid_endpoints": [HybridEndpointSpec(name="gw", cidr_blocks=["0.0.0.0/0"], public_ingress=True)]},
    ],
)
def test_property_control_counts_and_evidence_invariants_hold(overrides):
    report = audit_aws_identity_bridge(_valid_spec(**overrides))
    assert report.controls_total == 6
    assert report.controls_passed + report.controls_failed == report.controls_total
    for ctrl in report.results:
        assert ctrl.clause_source.startswith("https://")
        if not ctrl.passed:
            assert ctrl.reason and ctrl.remediation


def test_fixed_aws_identity_eval_suite_passes_all_cases():
    cases_path = pathlib.Path(__file__).resolve().parent.parent / "packs" / "global" / "aws_identity_eval_cases.json"
    summary = evaluate_bridge_cases_file(cases_path)
    assert summary["cases_total"] == 10
    assert summary["cases_matched"] == 10
    assert summary["controls_checked"] == 6
