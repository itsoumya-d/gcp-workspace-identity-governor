"""Runtime source-freshness warning loader for country policy packs."""
from __future__ import annotations

from dataclasses import dataclass
import datetime as dt
import json
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from governor.country_pack import load_country_pack


@dataclass(frozen=True)
class WatchSettings:
    country: str = "global"
    timezone: str | None = None


@dataclass(frozen=True)
class FreshnessWarning:
    country: str
    rules_checked_on: str
    source_last_changed: str
    timezone: str
    message: str


def resolve_timezone_name(configured_tz: str | None) -> str:
    if configured_tz and configured_tz.strip():
        candidate = configured_tz.strip()
        try:
            return ZoneInfo(candidate).key
        except ZoneInfoNotFoundError:
            pass
    local_tz = dt.datetime.now().astimezone().tzinfo
    return str(local_tz) if local_tz is not None else "UTC"


def check_source_freshness(
    settings: WatchSettings | None = None,
    *,
    base_dir: Path | None = None,
    watch_latest_path: Path | None = None,
) -> FreshnessWarning | None:
    cfg = settings or WatchSettings()
    country = cfg.country.strip().lower() if cfg.country and cfg.country.strip() else "global"
    tz_name = resolve_timezone_name(cfg.timezone)

    root = base_dir or Path(__file__).resolve().parent.parent.parent
    latest_path = watch_latest_path or (root / "watch" / "latest.json")
    if not latest_path.is_file():
        return None

    data = json.loads(latest_path.read_text(encoding="utf-8"))
    entry = (data.get("countries") or {}).get(country)
    if not isinstance(entry, dict) or not entry.get("last_changed"):
        return None

    changed_date = dt.date.fromisoformat(str(entry["last_changed"]))
    pack = load_country_pack(country, base_dir=root)
    rule_dates = [dt.date.fromisoformat(r.checked_on) for r in pack.rules if r.checked_on]
    oldest_checked = min(rule_dates) if rule_dates else dt.date.min
    if oldest_checked >= changed_date:
        return None

    msg = (
        f"Rules for '{country}' (checked {oldest_checked.isoformat()}) are older than "
        f"source change on {changed_date.isoformat()} (tz: {tz_name}). "
        f"Review watch/{country}/{changed_date.isoformat()}.json before updating."
    )
    return FreshnessWarning(
        country=country,
        rules_checked_on=oldest_checked.isoformat(),
        source_last_changed=changed_date.isoformat(),
        timezone=tz_name,
        message=msg,
    )
