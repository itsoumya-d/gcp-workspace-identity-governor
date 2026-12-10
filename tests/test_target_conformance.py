"""Shared conformance suite for GCP and AWS CloudIdentityTarget adapters."""
from pathlib import Path
import json, pytest
from src.governor.models import ActionType, IAMBinding, IdentityEvent
from src.governor.reconciler import IdentityReconciler
from src.governor.targets import AwsIdentityTarget, CAPABILITY_KEYS, CloudIdentityTarget, GcpWorkspaceTarget, TARGET_CAPABILITY_TABLE, TargetValidationError, evaluate_conformance_file

CASES_PATH = Path(__file__).resolve().parent.parent / "packs" / "global" / "multi_cloud_target_cases.json"


@pytest.mark.parametrize("target_cls", [GcpWorkspaceTarget, AwsIdentityTarget])
def test_target_conformance_suite(target_cls) -> None:
    target = target_cls()
    assert isinstance(target, CloudIdentityTarget)
    cloud = target.target_name
    cases = json.loads(CASES_PATH.read_text(encoding="utf-8"))["cases"]
    for idx, case in enumerate(cases):
        if "seed_roles" in case:
            target.apply_identity_event(IdentityEvent(f"seed-{idx}", case["user_email"], ActionType.ONBOARD, case["department"], case["target_ou"], case["seed_roles"][cloud]))
        if case["action"] == "DRIFT_CHECK":
            expected = [IAMBinding(p, r, f"user:{case['user_email']}") for p, r in (x.split(":", 1) for x in case["expected_roles"][cloud])]
            assert len(target.detect_binding_drift(expected)) >= 1
        else:
            ev = IdentityEvent(case["case_id"], case["user_email"], ActionType(case["action"]), case["department"], case["target_ou"], case["target_roles"][cloud])
            assert target.apply_identity_event(ev)["status"] == case["expected_status"]
        assert target.audit_least_privilege(case["user_email"], case["requested_roles"][cloud], environment=case["environment"])["decision"] == case["expected_decision"]
    assert evaluate_conformance_file(CASES_PATH)["checks_passed"] == 12


@pytest.mark.parametrize("target_cls", [GcpWorkspaceTarget, AwsIdentityTarget])
def test_target_conformance_capabilities_and_errors(target_cls) -> None:
    target = target_cls()
    assert set(CAPABILITY_KEYS).issubset(target.capabilities.keys()) and TARGET_CAPABILITY_TABLE[target.target_name] == target.capabilities
    with pytest.raises(TargetValidationError):
        target.apply_identity_event(IdentityEvent("e1", "", ActionType.ONBOARD, "eng", "/Eng", []))
    with pytest.raises(TargetValidationError):
        target.audit_least_privilege("a@example.com", [], environment="production")
    with pytest.raises(TargetValidationError):
        target.apply_identity_event(IdentityEvent("e2", "b@example.com", ActionType.ONBOARD, "eng", "/Eng", ["bad-no-colon"]))
    if target.target_name == "aws":
        assert target.capabilities["supports_ou_suspension"] is False
        with pytest.raises(TargetValidationError):
            target.apply_identity_event(IdentityEvent("e3", "b@example.com", ActionType.ONBOARD, "eng", "/Eng", ["short:ReadOnlyAccess"]))
        with pytest.raises(TargetValidationError, match="supports_ou_suspension"):
            target.suspend_organizational_unit("b@example.com")
    ro = "roles/viewer" if target.target_name == "gcp" else "ReadOnlyAccess"
    assert target.audit_least_privilege("c@example.com", [ro], environment="production")["decision"] == "APPROVED"


def test_gcp_legacy_reconciler_unchanged() -> None:
    legacy, wrapped = IdentityReconciler(), GcpWorkspaceTarget()
    for ev in [
        IdentityEvent("1", "u@example.com", ActionType.ONBOARD, "core", "/Core", ["proj-a:roles/viewer", "proj-b:roles/editor"]),
        IdentityEvent("2", "u@example.com", ActionType.ROLE_CHANGE, "core", "/Core", ["proj-a:roles/viewer"]),
        IdentityEvent("3", "u@example.com", ActionType.OFFBOARD, "core", "/Core", []),
    ]:
        assert wrapped.apply_identity_event(ev) == legacy.process_event(ev)
    assert wrapped.reconciler.revocation_log == legacy.revocation_log
