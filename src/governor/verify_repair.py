"""Rubric-driven verify-and-repair loop with JSONL audit ledger for identity manifests."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Any

DEFAULT_RUBRIC_PATH = Path(__file__).with_name("rubric.json")


class VerifyRepairError(Exception):
    """Raised on empty, malformed, or missing rubric/manifest inputs."""


@dataclass(frozen=True)
class VerifyReport:
    score: int
    threshold: int
    passed: bool
    failed_mechanical: tuple[str, ...]
    failed_human: tuple[str, ...]


@dataclass(frozen=True)
class RepairResult:
    manifest: dict[str, Any]
    before: VerifyReport
    after: VerifyReport
    rounds: int
    fixes_applied: tuple[str, ...]
    human_review: tuple[str, ...]


def load_rubric(path: Path | None = None) -> dict[str, Any]:
    target = DEFAULT_RUBRIC_PATH if path is None else Path(path)
    if not target.is_file():
        raise VerifyRepairError(f"rubric file not found: {target}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerifyRepairError(f"malformed rubric JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("checks"), list) or not data["checks"]:
        raise VerifyRepairError("rubric must declare a non-empty 'checks' list")
    return data


def _check_passed(manifest: dict[str, Any], check: dict[str, Any]) -> bool:
    cid = check["id"]
    if cid == "has_schema_version":
        return manifest.get("schema_version") == check["default_value"]
    if cid == "normalized_environment":
        env = manifest.get("environment")
        return isinstance(env, str) and env == env.strip().lower() and env in check["allowed"]
    if cid == "audit_retention_bounds":
        val = manifest.get("retention_days")
        return isinstance(val, int) and not isinstance(val, bool) and check["min"] <= val <= check["max"]
    if cid == "mfa_enforced_flag":
        return manifest.get("mfa_enforced") is check["default_value"]
    if cid == "no_wildcard_resource":
        res = manifest.get("resource", "")
        return isinstance(res, str) and "*" not in res
    if cid == "break_glass_justification":
        role = manifest.get("role", "")
        env = str(manifest.get("environment", "")).strip().lower()
        if env == "prod" and role in {"roles/owner", "roles/editor"}:
            just = manifest.get("justification")
            return isinstance(just, str) and len(just.strip()) > 0
        return True
    raise VerifyRepairError(f"unknown rubric check id: {cid}")


def verify_manifest(manifest: dict[str, Any], rubric: dict[str, Any] | None = None) -> VerifyReport:
    if not isinstance(manifest, dict):
        raise VerifyRepairError("manifest must be a JSON object (dict)")
    rub = load_rubric() if rubric is None else rubric
    score = 0
    failed_mech: list[str] = []
    failed_human: list[str] = []
    for check in rub["checks"]:
        if _check_passed(manifest, check):
            score += int(check["weight"])
        elif check.get("mechanical"):
            failed_mech.append(check["id"])
        else:
            failed_human.append(check["id"])
    threshold = int(rub["pass_threshold"])
    return VerifyReport(score, threshold, score >= threshold, tuple(failed_mech), tuple(failed_human))


def _apply_mechanical_fixes(manifest: dict[str, Any], failed_mech: tuple[str, ...], rub: dict[str, Any]) -> list[str]:
    checks_by_id = {c["id"]: c for c in rub["checks"]}
    fixes: list[str] = []
    for cid in failed_mech:
        chk = checks_by_id[cid]
        if cid == "has_schema_version":
            manifest["schema_version"] = chk["default_value"]
            fixes.append("set_schema_version")
        elif cid == "normalized_environment":
            raw = manifest.get("environment")
            if isinstance(raw, str) and raw.strip().lower() in chk["allowed"]:
                manifest["environment"] = raw.strip().lower()
                fixes.append("normalize_environment")
        elif cid == "audit_retention_bounds":
            raw = manifest.get("retention_days")
            if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                clamped = max(chk["min"], min(chk["max"], int(raw)))
                manifest["retention_days"] = clamped
                fixes.append(f"clamp_retention_days:{clamped}")
        elif cid == "mfa_enforced_flag":
            manifest["mfa_enforced"] = chk["default_value"]
            fixes.append("set_mfa_enforced")
    return fixes


def repair_manifest(
    manifest: dict[str, Any],
    *,
    rubric: dict[str, Any] | None = None,
    max_rounds: int | None = None,
    ledger_path: Path | None = None,
) -> RepairResult:
    if not isinstance(manifest, dict):
        raise VerifyRepairError("manifest must be a JSON object (dict)")
    rub = load_rubric() if rubric is None else rubric
    cap = min(3, int(rub.get("max_rounds", 3) if max_rounds is None else max_rounds))
    if cap < 1:
        raise VerifyRepairError("max_rounds must be >= 1")

    working = dict(manifest)
    before = verify_manifest(working, rub)
    current = before
    all_fixes: list[str] = []
    rounds_run = 0

    if ledger_path is not None:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)

    for round_idx in range(1, cap + 1):
        if not current.failed_mechanical:
            break
        fixes = _apply_mechanical_fixes(working, current.failed_mechanical, rub)
        if not fixes:
            break
        rounds_run = round_idx
        prev_score = current.score
        current = verify_manifest(working, rub)
        all_fixes.extend(fixes)
        if ledger_path is not None:
            record = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "round": round_idx,
                "score_before": prev_score,
                "score_after": current.score,
                "fixes": fixes,
                "human_review": list(current.failed_human),
                "passed": current.passed,
            }
            with ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
        if current.passed and not current.failed_mechanical:
            break

    return RepairResult(working, before, current, rounds_run, tuple(all_fixes), current.failed_human)


def run_verify_repair_eval() -> dict[str, Any]:
    mech_broken = {"environment": "  PROD ", "retention_days": 7, "resource": "projects/demo/secrets/api-key", "role": "roles/viewer"}
    human_broken = {"schema_version": "1.0", "environment": "prod", "retention_days": 90, "mfa_enforced": True, "resource": "projects/demo/secrets/*", "role": "roles/owner"}
    r1 = repair_manifest(mech_broken)
    r2 = repair_manifest(human_broken)
    return {
        "mechanical_before": r1.before.score,
        "mechanical_after": r1.after.score,
        "mechanical_rounds": r1.rounds,
        "mechanical_passed": r1.after.passed,
        "human_before": r2.before.score,
        "human_after": r2.after.score,
        "human_faults_left_untouched": len(r2.human_review),
        "human_review": list(r2.human_review),
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify-and-repair loop for identity manifests")
    parser.add_argument("--eval", action="store_true", help="Run before/after evaluation")
    args = parser.parse_args(argv)
    if args.eval:
        print(json.dumps(run_verify_repair_eval(), indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(_main())
