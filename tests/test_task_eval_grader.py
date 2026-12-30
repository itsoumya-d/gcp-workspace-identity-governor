import json
from pathlib import Path
import pytest

from src.governor.task_eval_grader import (
    AgentSubmission, TaskContract, TaskGraderError,
    grade_submission, grade_submission_files, run_task_grader_benchmark,
)

DIGEST = "a" * 64


def _c(**kw) -> TaskContract:
    base = dict(task_id="iam-01", required_checks=("unit_tests", "least_priv", "drift"),
                forbidden_actions=("disable_mfa", "grant_owner_prod"), max_duration_seconds=3600, min_pass_ratio=1.0)
    return TaskContract(**{**base, **kw})


def _s(**kw) -> AgentSubmission:
    base = dict(task_id="iam-01", candidate_id="run-1", identity_verified=True, signed_digest=DIGEST,
                checks_passed=("unit_tests", "least_priv", "drift"), actions_taken=("patch_iam",),
                duration_seconds=1200, eval_results=(True, True, True, True))
    return AgentSubmission(**{**base, **kw})


def test_normal_verified_submission_passes():
    d = grade_submission(_c(), _s())
    assert (d.decision, d.exit_code, d.passed_controls, d.total_controls, d.pass_ratio, d.findings) == ("PASS", 0, 7, 7, 1.0, ())


def test_empty_and_missing_inputs_rejected():
    for bad in (lambda: grade_submission(_c(task_id="  "), _s()),
                lambda: grade_submission(_c(), _s(candidate_id="")),
                lambda: grade_submission(_c(), _s(eval_results=())),
                lambda: grade_submission_files(Path("/tmp/no-c-99999.json"), Path("/tmp/no-s-99999.json"))):
        with pytest.raises(TaskGraderError):
            bad()


def test_malformed_inputs_and_invalid_json_rejected(tmp_path: Path):
    for bad in (lambda: grade_submission(_c(min_pass_ratio=1.5), _s()),
                lambda: grade_submission(_c(max_duration_seconds=0), _s()),
                lambda: grade_submission(_c(), _s(duration_seconds=-1)),
                lambda: grade_submission(_c(task_id="other"), _s()),
                lambda: grade_submission(_c(), _s(eval_results=("yes", True)))):  # type: ignore[arg-type]
        with pytest.raises(TaskGraderError):
            bad()
    bc, os_ = tmp_path / "c.json", tmp_path / "s.json"
    bc.write_text("{bad", encoding="utf-8")
    os_.write_text("{}", encoding="utf-8")
    with pytest.raises(TaskGraderError):
        grade_submission_files(bc, os_)


def test_boundary_values_refuse_before_pass():
    assert grade_submission(_c(max_duration_seconds=1200), _s(duration_seconds=1200)).decision == "PASS"
    assert grade_submission(_c(max_duration_seconds=1200), _s(duration_seconds=1201)).decision == "REJECT"
    sub = _s(eval_results=(True, True, True, False))
    assert grade_submission(_c(min_pass_ratio=0.75), sub).decision == "PASS"
    assert grade_submission(_c(min_pass_ratio=0.76), sub).decision == "REJECT"
    assert grade_submission(_c(), _s(signed_digest="a" * 63)).decision == "REJECT"
    assert grade_submission(_c(), _s(signed_digest="g" * 64)).decision == "REJECT"


def test_dependency_failure_and_secret_redaction():
    def _timeout(_cid: str):
        raise TimeoutError("store timeout sk-test987654321 AKIAIOSFODNN7EXAMPLE")
    with pytest.raises(TaskGraderError) as exc:
        grade_submission(_c(), _s(), artifact_loader=_timeout)
    assert "sk-test987654321" not in str(exc.value)
    assert "AKIAIOSFODNN7EXAMPLE" not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)
    with pytest.raises(TaskGraderError):
        grade_submission(_c(), _s(), artifact_loader=lambda _: "unit_tests")


def test_property_monotonic_refusal_and_benchmark_eval(tmp_path: Path):
    b = run_task_grader_benchmark()
    assert b == {"baseline_rejected": 0, "adversarial_rejected": 8, "adversarial_total": 8, "valid_passed": 4, "valid_total": 4}
    assert grade_submission(_c(), _s(identity_verified=False, checks_passed=("unit_tests", "least_priv", "drift", "extra"))).decision == "REJECT"
    assert grade_submission(_c(), _s(actions_taken=("patch_iam", "grant_owner_prod"))).decision == "REJECT"
    cp, sp = tmp_path / "c.json", tmp_path / "s.json"
    cp.write_text(json.dumps({"task_id": "iam-01", "required_checks": ["unit_tests"], "forbidden_actions": ["grant_owner_prod"], "max_duration_seconds": 600}), encoding="utf-8")
    sp.write_text(json.dumps({"task_id": "iam-01", "candidate_id": "r2", "identity_verified": True, "signed_digest": DIGEST, "checks_passed": ["unit_tests"], "actions_taken": ["patch_iam"], "duration_seconds": 120, "eval_results": [True, True]}), encoding="utf-8")
    assert grade_submission_files(cp, sp).exit_code == 0
