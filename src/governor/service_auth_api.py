"""Deny-by-default HMAC-SHA256 bearer auth and secret-redacting audit gate."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Sequence

_SECRET_RE = re.compile(
    r"(Bearer\s+[A-Za-z0-9._\-=]+|sk-[A-Za-z0-9_\-]{6,}|(?:api_key|token|secret)=[^\s&;,]+)",
    re.IGNORECASE,
)


class ServiceAuthError(ValueError):
    """Raised on invalid signing config, request envelopes, or policy loader errors."""


@dataclass(frozen=True)
class AuthDecision:
    request_id: str
    allowed: bool
    reasons: List[str]
    subject: Optional[str]
    audit_log: str


def redact_secrets(text: str) -> str:
    """Replace bearer tokens, API keys, and query secrets with [REDACTED]."""
    return _SECRET_RE.sub("[REDACTED]", text or "")


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def sign_service_token(payload: Dict[str, Any], secret: str) -> str:
    """Create a deterministic HMAC-SHA256 signed token (payload_b64.sig_b64)."""
    if not isinstance(secret, str) or not secret.strip():
        raise ServiceAuthError("signing secret must be non-empty")
    if not isinstance(payload, dict) or not payload.get("sub"):
        raise ServiceAuthError("token payload must be a dict with non-empty 'sub'")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body = _b64encode(raw)
    sig = hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    return f"{body}.{_b64encode(sig)}"


def verify_service_token(
    token: str,
    secret: str,
    now_ts: int,
    required_scope: Optional[str] = None,
) -> tuple[bool, Optional[str], List[str]]:
    """Verify signature, expiration, and required scope; deny by default."""
    if not isinstance(secret, str) or not secret.strip():
        raise ServiceAuthError("signing secret must be non-empty")
    if isinstance(now_ts, bool) or not isinstance(now_ts, int):
        raise ServiceAuthError("now_ts must be an integer unix timestamp")
    if not isinstance(token, str) or not token.strip():
        return False, None, ["MISSING_TOKEN"]

    parts = token.strip().split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False, None, ["MALFORMED_TOKEN"]
    body, sig_b64 = parts
    expected_sig = _b64encode(
        hmac.new(secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig_b64, expected_sig):
        return False, None, ["INVALID_SIGNATURE"]

    try:
        payload = json.loads(_b64decode(body).decode("utf-8"))
    except Exception:
        return False, None, ["MALFORMED_PAYLOAD"]
    if not isinstance(payload, dict):
        return False, None, ["MALFORMED_PAYLOAD"]

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        return False, None, ["MISSING_SUBJECT"]
    exp = payload.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int):
        return False, sub, ["INVALID_EXP"]
    if exp <= now_ts:
        return False, sub, ["TOKEN_EXPIRED"]

    scopes = payload.get("scopes", [])
    if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
        return False, sub, ["INVALID_SCOPES"]
    if required_scope and required_scope not in scopes:
        return False, sub, [f"MISSING_SCOPE:{required_scope}"]
    return True, sub, []


def authorize_request(
    req: Dict[str, Any],
    secret: str,
    now_ts: int,
    policy_loader: Optional[Callable[[str], Optional[str]]] = None,
) -> AuthDecision:
    """Authorize one API request and emit a secret-redacted audit entry."""
    if not isinstance(req, dict):
        raise ServiceAuthError("request must be a dict")
    rid = str(req.get("id", "")).strip()
    route = str(req.get("route", "")).strip()
    if not rid or not route:
        raise ServiceAuthError("request requires non-empty 'id' and 'route'")

    required_scope = req.get("required_scope")
    if policy_loader is not None:
        try:
            loaded = policy_loader(route)
            if loaded is not None:
                required_scope = loaded
        except Exception as exc:
            raise ServiceAuthError(redact_secrets(f"policy loader failed for {route}: {exc}")) from exc

    auth_header = str(req.get("authorization", "")).strip()
    token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    if auth_header and not token:
        allowed, subject, reasons = False, None, ["INVALID_AUTH_SCHEME"]
    else:
        allowed, subject, reasons = verify_service_token(token, secret, now_ts, required_scope)

    note = str(req.get("note", ""))
    status = "ALLOW" if allowed else "DENY"
    audit_log = redact_secrets(
        f"id={rid} status={status} sub={subject or 'anon'} route={route} reasons={','.join(reasons) or 'ok'} note={note}"
    )
    return AuthDecision(request_id=rid, allowed=allowed, reasons=reasons, subject=subject, audit_log=audit_log)


def default_eval_requests(secret: str, now_ts: int = 1_700_000_000) -> List[Dict[str, Any]]:
    valid_read = sign_service_token({"sub": "svc-reader", "scopes": ["docs:read"], "exp": now_ts + 300}, secret)
    valid_admin = sign_service_token({"sub": "svc-admin", "scopes": ["docs:read", "docs:write"], "exp": now_ts + 600}, secret)
    expired = sign_service_token({"sub": "svc-old", "scopes": ["docs:read"], "exp": now_ts - 10}, secret)
    boundary = sign_service_token({"sub": "svc-edge", "scopes": ["docs:read"], "exp": now_ts}, secret)
    wrong_sig = sign_service_token({"sub": "svc-evil", "scopes": ["docs:write"], "exp": now_ts + 300}, "other-secret")
    return [
        {"id": "d-01", "route": "/api/docs", "required_scope": "docs:read", "authorization": "", "expected": False},
        {"id": "d-02", "route": "/api/docs", "required_scope": "docs:read", "authorization": "Basic abc", "expected": False},
        {"id": "d-03", "route": "/api/docs", "required_scope": "docs:read", "authorization": "Bearer not-a-token", "expected": False},
        {"id": "d-04", "route": "/api/docs", "required_scope": "docs:read", "authorization": f"Bearer {wrong_sig}", "expected": False},
        {"id": "d-05", "route": "/api/docs", "required_scope": "docs:read", "authorization": f"Bearer {expired}", "expected": False},
        {"id": "d-06", "route": "/api/docs", "required_scope": "docs:read", "authorization": f"Bearer {boundary}", "expected": False},
        {"id": "d-07", "route": "/api/admin", "required_scope": "docs:write", "authorization": f"Bearer {valid_read}", "expected": False},
        {"id": "g-01", "route": "/api/docs", "required_scope": "docs:read", "authorization": f"Bearer {valid_read}", "expected": True},
        {"id": "g-02", "route": "/api/docs", "required_scope": "docs:read", "authorization": f"Bearer {valid_admin}", "expected": True},
        {"id": "g-03", "route": "/api/admin", "required_scope": "docs:write", "authorization": f"Bearer {valid_admin}", "expected": True},
        {"id": "g-04", "route": "/api/health", "required_scope": None, "authorization": f"Bearer {valid_read}", "expected": True},
        {"id": "g-05", "route": "/api/docs?api_key=leak123", "required_scope": "docs:read", "authorization": f"Bearer {valid_read}", "note": "sk-testsecret999", "expected": True},
    ]


def evaluate_auth_suite(requests: Sequence[Dict[str, Any]], secret: str, now_ts: int = 1_700_000_000) -> Dict[str, Any]:
    if not requests:
        raise ServiceAuthError("requests must be non-empty")
    baseline = 0
    matched = 0
    refusals_ok = 0
    refusals_total = 0
    grants_ok = 0
    grants_total = 0
    decisions: List[AuthDecision] = []
    for req in requests:
        expected = bool(req.get("expected"))
        naive_allow = bool(str(req.get("authorization", "")).strip())
        if naive_allow == expected:
            baseline += 1
        d = authorize_request(req, secret=secret, now_ts=now_ts)
        decisions.append(d)
        if d.allowed == expected:
            matched += 1
        if expected:
            grants_total += 1
            if d.allowed:
                grants_ok += 1
        else:
            refusals_total += 1
            if not d.allowed:
                refusals_ok += 1
    return {
        "total": len(requests),
        "baseline_matched": baseline,
        "matched": matched,
        "refusals": f"{refusals_ok}/{refusals_total}",
        "grants": f"{grants_ok}/{grants_total}",
        "decisions": decisions,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run deny-by-default service auth evaluation.")
    parser.add_argument("--eval", action="store_true", help="Evaluate the 12-case auth fixture.")
    args = parser.parse_args()
    secret = "eval-signing-key-placeholder"
    summary = evaluate_auth_suite(default_eval_requests(secret), secret=secret)
    print(
        f"service_auth_eval before={summary['baseline_matched']}/{summary['total']} "
        f"after={summary['matched']}/{summary['total']} "
        f"refusals={summary['refusals']} grants={summary['grants']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
