import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
WATCH_SCRIPT = ROOT / "scripts" / "watch.py"


def _run_watch(lock_path: Path, watch_dir: Path, date: str, fixtures_map: Path | None = None) -> tuple[int, dict]:
    cmd = [sys.executable, str(WATCH_SCRIPT), "--lock", str(lock_path), "--watch-dir", str(watch_dir), "--date", date, "--timeout", "2"]
    if fixtures_map is not None:
        cmd += ["--fixtures-map", str(fixtures_map)]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return res.returncode, json.loads(res.stdout)


def test_unchanged_fixture_writes_no_dated_file(tmp_path: Path) -> None:
    html_file = tmp_path / "source.html"
    html_file.write_text("<html><body><p>Retain logs for 180 days</p></body></html>", encoding="utf-8")
    url = "https://example.invalid/certin"
    lock_file = tmp_path / "sources.lock.json"
    lock_file.write_text(json.dumps({url: {"jurisdiction": "in", "checked_on": "2026-11-30", "rule_ids": ["IN-CERTIN-2022-LOGS"]}}), encoding="utf-8")
    fmap = tmp_path / "fixtures.json"
    fmap.write_text(json.dumps({url: str(html_file)}), encoding="utf-8")
    watch_dir = tmp_path / "watch"

    code1, _ = _run_watch(lock_file, watch_dir, "2026-12-18", fmap)
    code2, summary2 = _run_watch(lock_file, watch_dir, "2026-12-19", fmap)

    assert code1 == 0 and code2 == 0
    assert summary2["changed"] == []
    assert not (watch_dir / "in").exists()


def test_one_line_change_writes_exactly_one_dated_file(tmp_path: Path) -> None:
    html_file = tmp_path / "source.html"
    html_file.write_text("<html><body><p>Retain logs for 180 days</p></body></html>", encoding="utf-8")
    url = "https://example.invalid/certin"
    lock_file = tmp_path / "sources.lock.json"
    lock_file.write_text(json.dumps({url: {"jurisdiction": "in", "checked_on": "2026-11-30", "rule_ids": ["IN-CERTIN-2022-LOGS"]}}), encoding="utf-8")
    fmap = tmp_path / "fixtures.json"
    fmap.write_text(json.dumps({url: str(html_file)}), encoding="utf-8")
    watch_dir = tmp_path / "watch"

    assert _run_watch(lock_file, watch_dir, "2026-12-18", fmap)[0] == 0
    html_file.write_text("<html><body><p>Retain logs for 365 days</p></body></html>", encoding="utf-8")
    code, summary = _run_watch(lock_file, watch_dir, "2026-12-19", fmap)

    assert code == 0
    assert len(summary["changed"]) == 1
    files = list((watch_dir / "in").glob("*.json"))
    assert len(files) == 1 and files[0].name == "2026-12-19.json"
    event = json.loads(files[0].read_text(encoding="utf-8"))[0]
    assert event["old_hash"] != event["new_hash"]
    assert any("365" in line for line in event["changed_lines"])


def test_unreachable_source_exits_zero_and_records_error(tmp_path: Path) -> None:
    lock_file = tmp_path / "sources.lock.json"
    lock_file.write_text(json.dumps({"file:///nonexistent/source.html": {"jurisdiction": "nz", "rule_ids": ["NZ-1"]}}), encoding="utf-8")
    code, summary = _run_watch(lock_file, tmp_path / "watch", "2026-12-19")
    assert code == 0
    assert len(summary["errors"]) == 1


def test_malformed_lock_file_exits_zero_with_error(tmp_path: Path) -> None:
    lock_file = tmp_path / "sources.lock.json"
    lock_file.write_text("{not-json", encoding="utf-8")
    code, summary = _run_watch(lock_file, tmp_path / "watch", "2026-12-19")
    assert code == 0
    assert len(summary["errors"]) == 1


def test_runtime_warns_when_rules_older_than_source_change(tmp_path: Path) -> None:
    from governor.source_watch import WatchSettings, check_source_freshness

    latest = tmp_path / "latest.json"
    latest.write_text(json.dumps({"countries": {"nz": {"last_changed": "2099-01-01", "rule_ids": ["NZ-PRIVACY-2020-IPP5-SECURITY"]}}}), encoding="utf-8")
    warn = check_source_freshness(WatchSettings(country="nz", timezone=None), base_dir=ROOT, watch_latest_path=latest)
    assert warn is not None
    assert "older than source change" in warn.message


def test_runtime_returns_none_when_rules_are_current(tmp_path: Path) -> None:
    from governor.source_watch import WatchSettings, check_source_freshness

    latest = tmp_path / "latest.json"
    latest.write_text(json.dumps({"countries": {"nz": {"last_changed": "2020-01-01"}}}), encoding="utf-8")
    assert check_source_freshness(WatchSettings(country="nz", timezone="UTC"), base_dir=ROOT, watch_latest_path=latest) is None
