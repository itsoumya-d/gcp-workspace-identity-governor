"""CI/CD release gate for ML training and deployment pipelines (GCP & AWS).

Validates reproducibility (pinned @sha256 image + dataset SHA-256), IaC ownership,
least-privilege IAM, secret references, test/eval gates, GPU budgets, and canary rollback.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

_SUPPORTED_CLOUDS = frozenset({"gcp", "aws"})
_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_ROLES = frozenset({"roles/owner", "roles/editor", "roles/iam.securityadmin", "administratoraccess", "iamfullaccess", "*"})
_RAW_SECRET_RE = re.compile(r"(?:\bAKIA[0-9A-Z]{16}\b|-----BEGIN [A-Z ]*PRIVATE KEY-----|AIza[0-9A-Za-z\-_]{35}|Bearer\s+[A-Za-z0-9._\-]{20,})")


class MlCicdError(ValueError):
    """Raised on malformed pipeline manifests, invalid bounds, or failing loaders."""


@dataclass(frozen=True)
class MlPipelineSpec:
    pipeline_id: str
    cloud: str
    image_ref: str
    dataset_sha256: str
    iac_managed: bool
    iam_roles: Tuple[str, ...]
    tests_passed: bool
    eval_score: float
    max_gpu_hours: float
    estimated_gpu_hours: float
    canary_percent: int
    has_rollback_target: bool
    secret_refs: Tuple[str, ...] = ()


@dataclass(frozen=True)
class MlPipelinePolicy:
    min_eval_score: float = 0.85
    max_canary_percent: int = 25
    require_iac: bool = True
    require_rollback: bool = True


@dataclass(frozen=True)
class MlGateFinding:
    control_id: str
    detail: str
    next_step: str


@dataclass(frozen=True)
class MlPipelineDecision:
    pipeline_id: str
    cloud: str
    decision: str
    exit_code: int
    passed_controls: int
    total_controls: int
    findings: Tuple[MlGateFinding, ...]


def _validate(s: MlPipelineSpec, p: MlPipelinePolicy) -> None:
    if not isinstance(s, MlPipelineSpec) or not isinstance(p, MlPipelinePolicy):
        raise MlCicdError("Expected MlPipelineSpec and MlPipelinePolicy instances.")
    if not (s.pipeline_id or "").strip() or not (s.dataset_sha256 or "").strip():
        raise MlCicdError("pipeline_id and dataset_sha256 must be non-empty.")
    if (s.cloud or "").strip().lower() not in _SUPPORTED_CLOUDS:
        raise MlCicdError(f"Unsupported cloud '{s.cloud}'; expected one of {sorted(_SUPPORTED_CLOUDS)}.")
    if not (0.0 <= s.eval_score <= 1.0) or s.max_gpu_hours <= 0 or s.estimated_gpu_hours < 0 or not (1 <= s.canary_percent <= 100):
        raise MlCicdError(f"Invalid bounds: eval_score={s.eval_score}, estimated_gpu_hours={s.estimated_gpu_hours}/{s.max_gpu_hours}, canary_percent={s.canary_percent}.")
    if not (0.0 <= p.min_eval_score <= 1.0) or not (1 <= p.max_canary_percent <= 100):
        raise MlCicdError("Policy bounds invalid: min_eval_score in [0, 1], max_canary_percent in [1, 100].")


def audit_ml_pipeline(
    spec: MlPipelineSpec,
    policy: MlPipelinePolicy = MlPipelinePolicy(),
    eval_loader: Optional[Callable[[MlPipelineSpec], float]] = None,
) -> MlPipelineDecision:
    """Audit one ML CI/CD pipeline across 7 reproducibility, security, and rollout controls."""
    _validate(spec, policy)
    score = spec.eval_score
    if eval_loader is not None:
        try:
            score = float(eval_loader(spec))
        except Exception as exc:
            raise MlCicdError(f"Eval loader failed for '{spec.pipeline_id}': {exc}") from exc
        if not (0.0 <= score <= 1.0):
            raise MlCicdError(f"Eval loader returned out-of-range eval_score={score}.")

    findings: List[MlGateFinding] = []
    if not _DIGEST_RE.search(spec.image_ref or "") or not _SHA256_RE.match((spec.dataset_sha256 or "").lower()):
        findings.append(MlGateFinding("reproducibility_pinning", f"Unpinned image_ref '{spec.image_ref}' or invalid dataset_sha256.",
                                      "Pin trainer image by @sha256:<64 hex> and supply a 64-hex dataset SHA-256 digest."))
    if policy.require_iac and not spec.iac_managed:
        findings.append(MlGateFinding("iac_managed_infra", "Pipeline infrastructure is not marked iac_managed=True.",
                                      "Provision compute, IAM, and serving resources via Terraform/Pulumi/CDK before rollout."))
    bad_roles = sorted({r for r in spec.iam_roles if (r or "").strip().lower() in _FORBIDDEN_ROLES or "*" in (r or "")})
    if not spec.iam_roles or bad_roles:
        findings.append(MlGateFinding("least_privilege_iam", f"Missing or overprivileged IAM roles: {bad_roles or ['<empty>']}.",
                                      "Replace wildcard/admin/owner/editor bindings with scoped read or workload roles."))
    raw_secrets = [x for x in spec.secret_refs if _RAW_SECRET_RE.search(x or "")]
    if raw_secrets:
        findings.append(MlGateFinding("secret_ref_hygiene", f"Detected {len(raw_secrets)} inline secret value(s) instead of manager references.",
                                      "Store secrets in Secret Manager/Secrets Manager and pass versioned resource paths."))
    if not spec.tests_passed or score < policy.min_eval_score:
        findings.append(MlGateFinding("test_and_eval_gate", f"tests_passed={spec.tests_passed}, eval_score={score} (min={policy.min_eval_score}).",
                                      "Fix failing automated tests and raise model eval_score to meet min_eval_score."))
    if spec.estimated_gpu_hours > spec.max_gpu_hours:
        findings.append(MlGateFinding("gpu_budget_bound", f"estimated_gpu_hours={spec.estimated_gpu_hours} exceeds max_gpu_hours={spec.max_gpu_hours}.",
                                      "Reduce batch/epoch budget or obtain an approved max_gpu_hours increase."))
    if spec.canary_percent > policy.max_canary_percent or (policy.require_rollback and not spec.has_rollback_target):
        findings.append(MlGateFinding("safe_canary_rollback", f"canary_percent={spec.canary_percent}/{policy.max_canary_percent}, has_rollback_target={spec.has_rollback_target}.",
                                      "Lower initial canary traffic and configure a verified rollback model revision."))

    passed = 7 - len(findings)
    return MlPipelineDecision(spec.pipeline_id, spec.cloud.strip().lower(), "APPROVE" if not findings else "BLOCK", 0 if not findings else 1, passed, 7, tuple(findings))


def evaluate_pipeline_manifest(path: Path, policy: MlPipelinePolicy = MlPipelinePolicy()) -> MlPipelineDecision:
    """Load a JSON manifest from disk and run audit_ml_pipeline."""
    if not path.exists():
        raise MlCicdError(f"Manifest file not found: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise MlCicdError(f"Invalid JSON in manifest {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise MlCicdError("Manifest JSON must be an object.")
    try:
        spec = MlPipelineSpec(
            str(raw["pipeline_id"]), str(raw["cloud"]), str(raw["image_ref"]), str(raw["dataset_sha256"]),
            bool(raw["iac_managed"]), tuple(str(x) for x in raw["iam_roles"]), bool(raw["tests_passed"]),
            float(raw["eval_score"]), float(raw["max_gpu_hours"]), float(raw["estimated_gpu_hours"]),
            int(raw["canary_percent"]), bool(raw["has_rollback_target"]), tuple(str(x) for x in raw.get("secret_refs", ())),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise MlCicdError(f"Malformed manifest fields: {exc}") from exc
    return audit_ml_pipeline(spec, policy=policy)


def run_ml_cicd_benchmark() -> Dict[str, object]:
    """Compare a naive always-deploy baseline against the 7-control ML CI/CD gate."""
    ok_img, ok_data = "gcr.io/org/trainer@sha256:" + "a" * 64, "b" * 64
    def mk(pid: str, **kw: object) -> MlPipelineSpec:
        base = dict(pipeline_id=pid, cloud="gcp", image_ref=ok_img, dataset_sha256=ok_data, iac_managed=True,
                    iam_roles=("roles/viewer",), tests_passed=True, eval_score=0.9, max_gpu_hours=4.0,
                    estimated_gpu_hours=2.0, canary_percent=10, has_rollback_target=True, secret_refs=())
        base.update(kw)
        return MlPipelineSpec(**base)  # type: ignore[arg-type]

    bad_cases = [
        mk("b01", image_ref="gcr.io/org/trainer:latest"), mk("b02", dataset_sha256="short"),
        mk("b03", iac_managed=False), mk("b04", iam_roles=("roles/owner",)),
        mk("b05", secret_refs=("AKIA1234567890ABCDEF",)), mk("b06", eval_score=0.62),
        mk("b07", estimated_gpu_hours=9.5), mk("b08", canary_percent=60, has_rollback_target=False),
    ]
    blocked = [{"pipeline_id": c.pipeline_id, "controls": [f.control_id for f in d.findings]} for c in bad_cases if (d := audit_ml_pipeline(c)).decision == "BLOCK"]
    return {"total_bad_pipelines": len(bad_cases), "naive_blocked": 0, "gated_blocked": len(blocked), "blocked": blocked}


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--eval"]:
        print(json.dumps(run_ml_cicd_benchmark(), indent=2))
        return 0
    if len(args) != 1:
        print(json.dumps({"error": "Usage: python3 -m governor.ml_cicd_gate --eval | <manifest.json>"}))
        return 2
    decision = evaluate_pipeline_manifest(Path(args[0]))
    print(json.dumps(asdict(decision), indent=2))
    return decision.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
