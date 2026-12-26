"""Runs the original `verify_service_token` of this repo and writes fixtures/verifyservicetoken.json.

The Go core in go/verifyservicetoken must give the same answer for every case.
"""

import dataclasses
import enum
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from governor.service_auth_api import sign_service_token, verify_service_token  # noqa: E402

_SECRET = "fixture-signing-secret"
_NOW = 1_700_000_000

# Each case: ("short_name", [first argument, second argument, ...]).
CASES = [
    # 6 normal cases
    (
        "valid_read_scope",
        [
            sign_service_token({"sub": "svc-reader", "scopes": ["docs:read"], "exp": _NOW + 300}, _SECRET),
            _SECRET,
            _NOW,
            "docs:read",
        ],
    ),
    (
        "valid_no_required_scope",
        [
            sign_service_token({"sub": "svc-open", "scopes": [], "exp": _NOW + 60}, _SECRET),
            _SECRET,
            _NOW,
            None,
        ],
    ),
    (
        "missing_required_scope",
        [
            sign_service_token({"sub": "svc-reader", "scopes": ["docs:read"], "exp": _NOW + 300}, _SECRET),
            _SECRET,
            _NOW,
            "docs:write",
        ],
    ),
    (
        "expired_token",
        [
            sign_service_token({"sub": "svc-old", "scopes": ["docs:read"], "exp": _NOW - 10}, _SECRET),
            _SECRET,
            _NOW,
            "docs:read",
        ],
    ),
    (
        "invalid_signature",
        [
            sign_service_token({"sub": "svc-evil", "scopes": ["docs:write"], "exp": _NOW + 300}, "other-secret"),
            _SECRET,
            _NOW,
            "docs:write",
        ],
    ),
    ("malformed_token_no_dot", ["not-a-token", _SECRET, _NOW, "docs:read"]),
    # 6 hard cases
    ("empty_token", ["   ", _SECRET, _NOW, "docs:read"]),
    (
        "zero_boundary_exp_equals_now",
        [
            sign_service_token({"sub": "svc-edge", "scopes": ["docs:read"], "exp": _NOW}, _SECRET),
            _SECRET,
            _NOW,
            "docs:read",
        ],
    ),
    (
        "limit_exp_one_second_ahead",
        [
            sign_service_token({"sub": "svc-plus-one", "scopes": ["docs:read"], "exp": _NOW + 1}, _SECRET),
            _SECRET,
            _NOW,
            "docs:read",
        ],
    ),
    (
        "negative_invalid_exp_bool",
        [
            sign_service_token({"sub": "svc-bool-exp", "scopes": ["docs:read"], "exp": True}, _SECRET),
            _SECRET,
            _NOW,
            "docs:read",
        ],
    ),
    (
        "unicode_subject_and_scope",
        [
            sign_service_token({"sub": "svc-café-東京", "scopes": ["读:文档"], "exp": _NOW + 120}, _SECRET),
            _SECRET,
            _NOW,
            "读:文档",
        ],
    ),
    ("invalid_empty_secret", ["a.b", "   ", _NOW, "docs:read"]),
]


def call(args):
    """Calls the original function with the arguments of one case."""
    return verify_service_token(*args)


def plain(value):
    """Turns a result into plain JSON data."""
    if dataclasses.is_dataclass(value):
        return plain(dataclasses.asdict(value))
    if isinstance(value, enum.Enum):
        return plain(value.value)
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted(plain(v) for v in value)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def main():
    cases = []
    for name, args in CASES:
        case = {"name": name, "args": plain(args)}
        try:
            case["expected"] = plain(call(args))
        except Exception as error:
            case["error"] = type(error).__name__
        cases.append(case)
    data = {"unit": "verifyservicetoken", "source": "src/governor/service_auth_api.py:verify_service_token", "cases": cases}
    out = ROOT / "fixtures" / "verifyservicetoken.json"
    out.parent.mkdir(exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False)
    out.write_text(text + "\n", encoding="utf-8")
    print(f"{len(cases)} cases written to fixtures/verifyservicetoken.json")


if __name__ == "__main__":
    main()
