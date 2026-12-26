"""Tests for rubric-driven verify-and-repair loop with JSONL ledger."""
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from governor.verify_repair import (  # noqa: E402
    VerifyRepairError,
    load_rubric,
    repair_manifest,
    run_verify_repair_eval,
    verify_manifest,
)


def test_mechanical_broken_fixture_repairs_to_pass_with_ledger(tmp_path: Path) -> None:
    ledger = tmp_path / "rounds.jsonl"
    broken = {
        "environment": "  PROD ",
        "retention_days": 7,
        "resource": "projects/demo/secrets/api-key",
        "role": "roles/viewer",
    }
    before = verify_manifest(broken)
    assert before.score == 30
    assert before.passed is False

    result = repair_manifest(broken, ledger_path=ledger)
    assert result.after.score == 100
    assert result.after.passed is True
    assert result.human_review == ()
    assert result.manifest["schema_version"] == "1.0"
    assert result.manifest["environment"] == "prod"
    assert result.manifest["retention_days"] == 30
    assert result.manifest["mfa_enforced"] is True

    lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == result.rounds
    assert 1 <= result.rounds <= 3
    assert lines[0]["score_before"] == 30
    assert lines[-1]["score_after"] == 100


def test_non_mechanical_faults_reported_and_never_guessed(tmp_path: Path) -> None:
    ledger = tmp_path / "human.jsonl"
    risky = {
        "schema_version": "1.0",
        "environment": "prod",
        "retention_days": 90,
        "mfa_enforced": True,
        "resource": "projects/demo/secrets/*",
        "role": "roles/owner",
    }
    result = repair_manifest(risky, ledger_path=ledger)
    assert result.after.score == 70
    assert result.after.passed is False
    assert set(result.human_review) == {"no_wildcard_resource", "break_glass_justification"}
    # Original risky fields MUST remain untouched — never guessed or silently rewritten.
    assert result.manifest["resource"] == "projects/demo/secrets/*"
    assert result.manifest["role"] == "roles/owner"
    assert "justification" not in result.manifest


def test_empty_and_malformed_inputs_raise_clear_errors(tmp_path: Path) -> None:
    with pytest.raises(VerifyRepairError):
        verify_manifest(None)  # type: ignore[arg-type]
    with pytest.raises(VerifyRepairError):
        load_rubric(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(VerifyRepairError):
        load_rubric(bad)


def test_max_three_rounds_cap_and_no_mutation_of_caller_input() -> None:
    original = {"environment": "Staging", "retention_days": 9999, "resource": "projects/x/secrets/s", "role": "roles/viewer"}
    snapshot = dict(original)
    result = repair_manifest(original, max_rounds=3)
    assert original == snapshot
    assert result.rounds <= 3
    assert result.manifest["retention_days"] == 3650
    assert result.after.passed is True


def test_rubric_weights_sum_to_100() -> None:
    rubric = load_rubric()
    assert sum(c["weight"] for c in rubric["checks"]) == 100
    assert rubric["pass_threshold"] == 85


def test_eval_cli_reports_measured_improvement() -> None:
    summary = run_verify_repair_eval()
    assert summary["mechanical_before"] == 30
    assert summary["mechanical_after"] == 100
    assert summary["human_faults_left_untouched"] == 2
