#!/usr/bin/env python3
"""Daily official-source watcher for sources.lock.json.

Fetches each locked official URL, strips HTML markup, hashes normalized text
with SHA-256, and writes dated diff snapshots only when content changes.
Always exits 0 so transient upstream outages never turn the workflow red.
"""
from __future__ import annotations

import argparse
import datetime as dt
import difflib
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip = False
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "noscript"}:
            self._skip = True

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript"}:
            self._skip = False

    def handle_data(self, data: str) -> None:
        if not self._skip:
            text = " ".join(data.split())
            if text:
                self._chunks.append(text)


def strip_markup_to_text(raw_html: str) -> str:
    parser = _TextExtractor()
    parser.feed(raw_html)
    return "\n".join(parser._chunks)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fetch_url(url: str, timeout: int, fixtures: dict[str, str]) -> str:
    if url in fixtures:
        return Path(fixtures[url]).read_text(encoding="utf-8")
    if url.startswith("file://"):
        return Path(url[7:]).read_text(encoding="utf-8")
    req = urllib.request.Request(url, headers={"User-Agent": "identity-governor-watch/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def run_watch(
    lock_path: Path,
    watch_dir: Path,
    run_date: str | None = None,
    timeout: int = 15,
    fixtures: dict[str, str] | None = None,
) -> dict:
    today = run_date or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
    fixtures = fixtures or {}
    latest_path = watch_dir / "latest.json"
    latest: dict = (
        json.loads(latest_path.read_text(encoding="utf-8"))
        if latest_path.exists()
        else {"sources": {}, "countries": {}}
    )
    prev_sources: dict = latest.setdefault("sources", {})
    countries: dict = latest.setdefault("countries", {})

    if not lock_path.exists():
        return {"date": today, "checked": 0, "changed": [], "errors": [{"url": str(lock_path), "error": "sources.lock.json missing"}]}

    try:
        lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
        if not isinstance(lock_data, dict):
            raise ValueError("sources.lock.json must be a JSON object mapping URL -> metadata")
    except (OSError, ValueError) as exc:
        return {"date": today, "checked": 0, "changed": [], "errors": [{"url": str(lock_path), "error": str(exc)}]}

    changed_events: list[dict] = []
    errors: list[dict] = []
    checked = 0

    for url, meta in sorted(lock_data.items()):
        if not isinstance(meta, dict):
            errors.append({"url": url, "error": "metadata must be an object"})
            continue
        country = str(meta.get("jurisdiction") or meta.get("country") or "global").strip().lower()
        rule_ids = meta.get("rule_ids") if isinstance(meta.get("rule_ids"), list) else []
        checked += 1
        try:
            raw = _fetch_url(url, timeout=timeout, fixtures=fixtures)
        except (OSError, urllib.error.URLError, TimeoutError, ValueError) as exc:
            errors.append({"country": country, "rule_ids": rule_ids, "url": url, "error": str(exc)})
            continue

        normalized = strip_markup_to_text(raw)
        new_hash = sha256_text(normalized)
        prev = prev_sources.get(url)

        if prev is None:
            prev_sources[url] = {
                "country": country,
                "rule_ids": rule_ids,
                "hash": new_hash,
                "text": normalized,
                "last_checked": today,
                "last_changed": today,
            }
            continue

        old_hash = str(prev.get("hash", ""))
        prev["last_checked"] = today
        if old_hash == new_hash:
            continue

        changed_lines = [
            line
            for line in difflib.unified_diff(str(prev.get("text", "")).splitlines(), normalized.splitlines(), lineterm="")
            if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))
        ][:50]

        country_dir = watch_dir / country
        country_dir.mkdir(parents=True, exist_ok=True)
        event_file = country_dir / f"{today}.json"
        event = {
            "date": today,
            "country": country,
            "rule_ids": rule_ids,
            "url": url,
            "old_hash": old_hash,
            "new_hash": new_hash,
            "changed_lines": changed_lines,
        }
        existing: list[dict] = []
        if event_file.exists():
            loaded = json.loads(event_file.read_text(encoding="utf-8"))
            existing = loaded if isinstance(loaded, list) else [loaded]
        existing.append(event)
        event_file.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")

        prev["hash"] = new_hash
        prev["text"] = normalized
        prev["last_changed"] = today
        countries[country] = {"last_changed": today, "changed_url": url, "rule_ids": rule_ids}
        changed_events.append({"country": country, "rule_ids": rule_ids, "url": url, "file": str(event_file)})

    if changed_events or (prev_sources and not latest_path.exists()):
        watch_dir.mkdir(parents=True, exist_ok=True)
        latest_path.write_text(json.dumps(latest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return {"date": today, "checked": checked, "changed": changed_events, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description="Watch official source URLs listed in sources.lock.json.")
    parser.add_argument("--lock", default="sources.lock.json")
    parser.add_argument("--watch-dir", default="watch")
    parser.add_argument("--date", default=None)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--fixtures-map", default=None)
    args = parser.parse_args()
    fixtures = json.loads(Path(args.fixtures_map).read_text(encoding="utf-8")) if args.fixtures_map else {}
    summary = run_watch(Path(args.lock), Path(args.watch_dir), run_date=args.date, timeout=args.timeout, fixtures=fixtures)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
