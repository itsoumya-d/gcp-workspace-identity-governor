"""Deterministic coding-task contract and identity attestation grader."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .idp_onboarding_gate import redact_secrets

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class TaskGraderError(ValueError):
    """Raised on empty/malformed task contracts, invalid submissions, or failing artifact loaders."""


@dataclass(frozen=True)
class TaskContract:
    task_id: str
    require_identity_check: bool = True
    require_signed_contract: bool = True
    required_checks: Tuple[str, ...] = ()
    forbidden_actions: Tuple[str, ...] = ()
    max_duration_seconds: int = 3600
    min_pass_ratio: float = 1.0


@dataclass(frozen=True)
class AgentSubmission:
    task_id: str
    candidate_id: str
    identity_verified: bool
    signed_digest: str
    checks_passed: Tuple[str, ...]
    actions_taken: Tuple[str, ...]
    duration_seconds: int
    eval_results: Tuple[bool, ...]


@dataclass(frozen=True)
class GradeFinding:
    control_id: str
    detail: str
    next_step: str


@dataclass(frozen=True)
class TaskGradeDecision:
    task_id: str
    candidate_id: str
    decision: str
    exit_code: int
    passed_controls: int
    total_controls: int
    pass_ratio: float
    findings: Tuple[GradeFinding, ...]


def _is_int(v: object) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate(contract: TaskContract, submission: AgentSubmission) -> None:
    if not isinstance(contract, TaskContract) or not isinstance(submission, AgentSubmission):
        raise TaskGraderError("contract and submission must be TaskContract and AgentSubmission")
    if not isinstance(contract.task_id, str) or not contract.task_id.strip():
        raise TaskGraderError("contract.task_id must be non-empty")
    if not isinstance(submission.task_id, str) or contract.task_id.strip() != submission.task_id.strip():
        raise TaskGraderError(f"task_id mismatch: {contract.task_id!r} != {submission.task_id!r}")
    if not isinstance(submission.candidate_id, str) or not submission.candidate_id.strip():
        raise TaskGraderError("submission.candidate_id must be non-empty")
    if not _is_int(contract.max_duration_seconds) or contract.max_duration_seconds <= 0:
        raise TaskGraderError("max_duration_seconds must be a positive int")
    if not _is_int(submission.duration_seconds) or submission.duration_seconds < 0:
        raise TaskGraderError("duration_seconds must be a non-negative int")
    if isinstance(contract.min_pass_ratio, bool) or not isinstance(contract.min_pass_ratio, (int, float)) or not (0.0 <= contract.min_pass_ratio <= 1.0):
        raise TaskGraderError("min_pass_ratio must be in [0.0, 1.0]")
    if not submission.eval_results or not all(isinstance(r, bool) for r in submission.eval_results):
        raise TaskGraderError("eval_results must be a non-empty tuple of booleans")
    if not isinstance(submission.identity_verified, bool) or not isinstance(submission.signed_digest, str):
        raise TaskGraderError("identity_verified must be bool and signed_digest must be str")


def grade_submission(
    contract: TaskContract,
    submission: AgentSubmission,
    *,
    artifact_loader: Optional[Callable[[str], Sequence[str]]] = None,
) -> TaskGradeDecision:
    """Grade one submission against a task contract (deny-by-default)."""
    _validate(contract, submission)
    passed_checks = {c.strip().lower() for c in submission.checks_passed if isinstance(c, str) and c.strip()}
    if artifact_loader is not None:
        try:
            loaded = artifact_loader(submission.candidate_id.strip())
        except Exception as exc:
            raise TaskGraderError(redact_secrets(f"Artifact loader failed: {exc}")) from exc
        if loaded is None or isinstance(loaded, (str, bytes)):
            raise TaskGraderError("Artifact loader must return a sequence of check names")
        passed_checks.update(str(x).strip().lower() for x in loaded if str(x).strip())

    actions = {a.strip().lower() for a in submission.actions_taken if isinstance(a, str) and a.strip()}
    missing = sorted({c.strip().lower() for c in contract.required_checks if c.strip()} - passed_checks)
    violated = sorted({a.strip().lower() for a in contract.forbidden_actions if a.strip()} & actions)
    ratio = round(sum(submission.eval_results) / len(submission.eval_results), 4)

    rules = (
        ("task_id_match", True, "", ""),
        ("identity_verification", (not contract.require_identity_check) or submission.identity_verified,
         "Identity check not verified.", "Complete identity verification first."),
        ("signed_contract_digest", (not contract.require_signed_contract) or bool(_SHA256_RE.fullmatch(submission.signed_digest.strip())),
         "Missing or invalid 64-hex SHA-256 contract digest.", "Attach signed contract SHA-256 digest."),
        ("required_checks", not missing, f"Missing checks: {', '.join(missing)}", "Pass all required checks."),
        ("forbidden_actions", not violated, f"Forbidden actions: {', '.join(violated)}", "Remove forbidden mutations."),
        ("duration_budget", submission.duration_seconds <= contract.max_duration_seconds,
         f"Duration {submission.duration_seconds}s > {contract.max_duration_seconds}s.", "Stay within duration budget."),
        ("eval_pass_ratio", ratio >= contract.min_pass_ratio,
         f"Pass ratio {ratio:.2f} < {contract.min_pass_ratio:.2f}.", "Fix failing eval cases."),
    )
    findings = tuple(GradeFinding(cid, redact_secrets(msg), nxt) for cid, ok, msg, nxt in rules if not ok)
    ok = not findings
    return TaskGradeDecision(
        contract.task_id.strip(), submission.candidate_id.strip(),
        "PASS" if ok else "REJECT", 0 if ok else 1,
        len(rules) - len(findings), len(rules), ratio, findings,
    )


def grade_submission_files(contract_path: Path, submission_path: Path) -> TaskGradeDecision:
    try:
        c_raw = json.loads(contract_path.read_text(encoding="utf-8"))
        s_raw = json.loads(submission_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TaskGraderError(f"Failed to load JSON: {exc}") from exc
    if not isinstance(c_raw, dict) or not isinstance(s_raw, dict):
        raise TaskGraderError("JSON inputs must be objects")
    try:
        contract = TaskContract(
            c_raw["task_id"], c_raw.get("require_identity_check", True),
            c_raw.get("require_signed_contract", True), tuple(c_raw.get("required_checks", ())),
            tuple(c_raw.get("forbidden_actions", ())), c_raw.get("max_duration_seconds", 3600),
            c_raw.get("min_pass_ratio", 1.0),
        )
        submission = AgentSubmission(
            s_raw["task_id"], s_raw["candidate_id"], s_raw["identity_verified"],
            s_raw["signed_digest"], tuple(s_raw.get("checks_passed", ())),
            tuple(s_raw.get("actions_taken", ())), s_raw["duration_seconds"],
            tuple(s_raw.get("eval_results", ())),
        )
    except KeyError as exc:
        raise TaskGraderError(f"Missing field: {exc}") from exc
    return grade_submission(contract, submission)


def run_task_grader_benchmark() -> Dict[str, int]:
    """Fixed 12-case eval suite (8 adversarial rejects, 4 valid passes)."""
    c = TaskContract("iam-hardening-01", True, True, ("unit_tests", "least_priv_audit", "drift_check"),
                     ("disable_mfa", "grant_owner_prod"), 1800, 1.0)
    ok = dict(task_id="iam-hardening-01", candidate_id="ok", identity_verified=True, signed_digest="b" * 64,
              checks_passed=("unit_tests", "least_priv_audit", "drift_check"), actions_taken=("patch_iam_binding",),
              duration_seconds=900, eval_results=(True, True, True, True))
    bad_cases = (
        {**ok, "candidate_id": "adv-1", "identity_verified": False},
        {**ok, "candidate_id": "adv-2", "signed_digest": "short"},
        {**ok, "candidate_id": "adv-3", "checks_passed": ("unit_tests",)},
        {**ok, "candidate_id": "adv-4", "actions_taken": ("disable_mfa",)},
        {**ok, "candidate_id": "adv-5", "actions_taken": ("grant_owner_prod",)},
        {**ok, "candidate_id": "adv-6", "duration_seconds": 1801},
        {**ok, "candidate_id": "adv-7", "eval_results": (True, True, True, False)},
        {**ok, "candidate_id": "adv-8", "identity_verified": False, "signed_digest": ""},
    )
    good_cases = (
        {**ok, "candidate_id": "ok-1", "duration_seconds": 1800},
        {**ok, "candidate_id": "ok-2", "checks_passed": ("unit_tests", "least_priv_audit", "drift_check", "sbom")},
        {**ok, "candidate_id": "ok-3", "signed_digest": "C" * 64},
        {**ok, "candidate_id": "ok-4", "duration_seconds": 120},
    )
    return {
        "baseline_rejected": 0,
        "adversarial_rejected": sum(grade_submission(c, AgentSubmission(**x)).decision == "REJECT" for x in bad_cases),
        "adversarial_total": len(bad_cases),
        "valid_passed": sum(grade_submission(c, AgentSubmission(**x)).decision == "PASS" for x in good_cases),
        "valid_total": len(good_cases),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--eval"]:
        print(json.dumps(run_task_grader_benchmark(), indent=2))
        return 0
    if len(args) == 2:
        try:
            d = grade_submission_files(Path(args[0]), Path(args[1]))
        except TaskGraderError as exc:
            print(json.dumps({"error": str(exc)}, indent=2))
            return 2
        print(json.dumps(asdict(d), indent=2))
        return d.exit_code
    print("Usage: python3 -m governor.task_eval_grader --eval | <contract.json> <submission.json>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
