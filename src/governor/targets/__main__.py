"""CLI entry point for running shared conformance scenarios across GCP and AWS targets."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import evaluate_conformance_file


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    cases_path = Path(args[0]) if args else Path("packs/global/multi_cloud_target_cases.json")
    summary = evaluate_conformance_file(cases_path)
    print(json.dumps(summary, indent=2))
    return 0 if summary["checks_passed"] == summary["checks_total"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
