"""Tests for ML training and deployment CI/CD pipeline gate."""
from pathlib import Path
import json
import pytest

from src.governor.ml_cicd_gate import (
    MlCicdError,
    MlPipelinePolicy,
    MlPipelineSpec,
    audit_ml_pipeline,
    evaluate_pipeline_manifest,
    main,
    run_ml_cicd_benchmark,
)

PINNED_DIGEST = "sha256:" + "a" * 64


def _clean_spec(**overrides) -> MlPipelineSpec:
    base = dict(
        pipeline_id="ml-pipe-001",
        cloud="gcp",
        image_ref=f"gcr.io/org/trainer@{PINNED_DIGEST}",
        dataset_sha256="b" * 64,
        iac_managed=True,
        iam_roles=("roles/viewer", "roles/artifactregistry.reader"),
        tests_passed=True,
        eval_score=0.91,
        max_gpu_hours=4.0,
        estimated_gpu_hours=2.5,
        canary_percent=10,
        has_rollback_target=True,
        secret_refs=("projects/p/secrets/model-key/versions/1",),
    )
    base.update(overrides)
    return MlPipelineSpec(**base)


def test_normal_clean_pipeline_approves():
    res = audit_ml_pipeline(_clean_spec())
    assert res.decision == "APPROVE"
    assert res.exit_code == 0
    assert res.passed_controls == res.total_controls == 7
    assert res.findings == ()


def test_empty_pipeline_id_and_roles_rejected():
    with pytest.raises(MlCicdError, match="pipeline_id"):
        audit_ml_pipeline(_clean_spec(pipeline_id="  "))
    with pytest.raises(MlCicdError, match="dataset_sha256"):
        audit_ml_pipeline(_clean_spec(dataset_sha256=""))


def test_malformed_cloud_bounds_and_eval_score_rejected():
    with pytest.raises(MlCicdError, match="cloud"):
        audit_ml_pipeline(_clean_spec(cloud="oracle"))
    with pytest.raises(MlCicdError, match="eval_score"):
        audit_ml_pipeline(_clean_spec(eval_score=1.5))
    with pytest.raises(MlCicdError, match="estimated_gpu_hours"):
        audit_ml_pipeline(_clean_spec(estimated_gpu_hours=-1.0))
    with pytest.raises(MlCicdError, match="canary_percent"):
        audit_ml_pipeline(_clean_spec(canary_percent=120))


def test_boundary_exact_eval_gpu_and_canary_limits():
    pol = MlPipelinePolicy(min_eval_score=0.85, max_canary_percent=20)
    at_bound = _clean_spec(eval_score=0.85, estimated_gpu_hours=4.0, max_gpu_hours=4.0, canary_percent=20)
    assert audit_ml_pipeline(at_bound, policy=pol).decision == "APPROVE"

    just_below = _clean_spec(eval_score=0.8499)
    res_eval = audit_ml_pipeline(just_below, policy=pol)
    assert res_eval.decision == "BLOCK"
    assert res_eval.exit_code == 1
    assert any("eval_score" in f.detail and f.next_step for f in res_eval.findings)

    over_canary = _clean_spec(canary_percent=21)
    assert audit_ml_pipeline(over_canary, policy=pol).decision == "BLOCK"


def test_dependency_failure_missing_or_corrupt_manifest(tmp_path: Path):
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(MlCicdError, match="not found"):
        evaluate_pipeline_manifest(missing)

    corrupt = tmp_path / "bad.json"
    corrupt.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(MlCicdError, match="Invalid JSON"):
        evaluate_pipeline_manifest(corrupt)

    def broken_loader(_spec: MlPipelineSpec) -> float:
        raise TimeoutError("eval store timed out")

    with pytest.raises(MlCicdError, match="Eval loader failed.*timed out"):
        audit_ml_pipeline(_clean_spec(), eval_loader=broken_loader)


def test_security_reproducibility_and_iac_blockers():
    unpinned = _clean_spec(image_ref="gcr.io/org/trainer:latest")
    assert audit_ml_pipeline(unpinned).decision == "BLOCK"

    overpriv = _clean_spec(iam_roles=("roles/owner",))
    assert audit_ml_pipeline(overpriv).decision == "BLOCK"

    aws_wild = _clean_spec(cloud="aws", iam_roles=("AdministratorAccess",))
    assert audit_ml_pipeline(aws_wild).decision == "BLOCK"

    raw_secret = _clean_spec(secret_refs=("AKIA1234567890ABCDEF",))
    assert audit_ml_pipeline(raw_secret).decision == "BLOCK"

    no_iac = _clean_spec(iac_managed=False, has_rollback_target=False)
    res = audit_ml_pipeline(no_iac)
    assert res.decision == "BLOCK"
    assert len(res.findings) == 2


def test_property_exit_code_and_benchmark_beats_naive(tmp_path: Path, capsys):
    bench = run_ml_cicd_benchmark()
    assert bench["total_bad_pipelines"] == 8
    assert bench["naive_blocked"] == 0
    assert bench["gated_blocked"] == 8
    assert main(["--eval"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["gated_blocked"] == 8

    # Valid manifest file -> CLI exits 0; bad manifest -> CLI exits 1
    good_file = tmp_path / "good.json"
    good_file.write_text(json.dumps(_clean_spec().__dict__), encoding="utf-8")
    assert main([str(good_file)]) == 0
    bad_file = tmp_path / "bad_pipe.json"
    bad_data = _clean_spec(image_ref="repo/img:latest").__dict__
    bad_file.write_text(json.dumps(bad_data), encoding="utf-8")
    assert main([str(bad_file)]) == 1
