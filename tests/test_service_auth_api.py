"""Unit tests for deny-by-default service auth gate and secret redaction."""

from __future__ import annotations

import pytest

from governor.service_auth_api import (
    ServiceAuthError,
    authorize_request,
    default_eval_requests,
    evaluate_auth_suite,
    redact_secrets,
    sign_service_token,
    verify_service_token,
)

SECRET = "unit-test-hmac-key"
NOW = 1_700_000_000


def test_denies_missing_malformed_forged_expired_and_wrong_scope():
    expired = sign_service_token({"sub": "u1", "scopes": ["docs:read"], "exp": NOW - 1}, SECRET)
    boundary = sign_service_token({"sub": "u2", "scopes": ["docs:read"], "exp": NOW}, SECRET)
    forged = sign_service_token({"sub": "u3", "scopes": ["docs:write"], "exp": NOW + 60}, "wrong-key")
    valid_read = sign_service_token({"sub": "u4", "scopes": ["docs:read"], "exp": NOW + 60}, SECRET)

    assert verify_service_token("", SECRET, NOW)[2] == ["MISSING_TOKEN"]
    assert verify_service_token("abc", SECRET, NOW)[2] == ["MALFORMED_TOKEN"]
    assert verify_service_token(forged, SECRET, NOW)[2] == ["INVALID_SIGNATURE"]
    assert verify_service_token(expired, SECRET, NOW)[2] == ["TOKEN_EXPIRED"]
    assert verify_service_token(boundary, SECRET, NOW)[2] == ["TOKEN_EXPIRED"]
    assert verify_service_token(valid_read, SECRET, NOW, "docs:write")[2] == ["MISSING_SCOPE:docs:write"]


def test_grants_valid_token_and_redacts_secrets_in_audit_log():
    tok = sign_service_token({"sub": "svc-a", "scopes": ["docs:read"], "exp": NOW + 120}, SECRET)
    decision = authorize_request(
        {
            "id": "r-1",
            "route": "/api/docs?api_key=supersecret",
            "required_scope": "docs:read",
            "authorization": f"Bearer {tok}",
            "note": "caller leaked sk-live999999 and token=abc123",
        },
        secret=SECRET,
        now_ts=NOW,
    )
    assert decision.allowed is True
    assert decision.subject == "svc-a"
    assert decision.reasons == []
    assert "supersecret" not in decision.audit_log
    assert "sk-live999999" not in decision.audit_log
    assert "abc123" not in decision.audit_log
    assert "[REDACTED]" in decision.audit_log


def test_eval_suite_improves_refusals_and_overall_accuracy():
    summary = evaluate_auth_suite(default_eval_requests(SECRET, NOW), secret=SECRET, now_ts=NOW)
    assert summary["total"] == 12
    assert summary["baseline_matched"] == 6
    assert summary["matched"] == 12
    assert summary["refusals"] == "7/7"
    assert summary["grants"] == "5/5"


def test_rejects_empty_and_malformed_inputs_explicitly():
    with pytest.raises(ServiceAuthError, match="non-empty"):
        sign_service_token({"sub": "u1"}, "")
    with pytest.raises(ServiceAuthError, match="sub"):
        sign_service_token({}, SECRET)
    with pytest.raises(ServiceAuthError, match="non-empty"):
        evaluate_auth_suite([], SECRET, NOW)
    with pytest.raises(ServiceAuthError, match="now_ts"):
        verify_service_token("a.b", SECRET, True)  # type: ignore[arg-type]
    with pytest.raises(ServiceAuthError, match="id"):
        authorize_request({"route": "/api"}, SECRET, NOW)


def test_wraps_policy_loader_failure_without_leaking_secrets():
    def broken(_route: str):
        raise RuntimeError("vault timeout with api_key=hiddenvalue")

    with pytest.raises(ServiceAuthError) as exc:
        authorize_request(
            {"id": "r-err", "route": "/api/docs", "authorization": ""},
            secret=SECRET,
            now_ts=NOW,
            policy_loader=broken,
        )
    assert "hiddenvalue" not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)


def test_property_denied_decisions_explain_reason_and_never_log_raw_bearer():
    summary = evaluate_auth_suite(default_eval_requests(SECRET, NOW), secret=SECRET, now_ts=NOW)
    for req, decision in zip(default_eval_requests(SECRET, NOW), summary["decisions"]):
        if not decision.allowed:
            assert len(decision.reasons) >= 1
        auth = req["authorization"]
        if auth.lower().startswith("bearer "):
            raw_tok = auth[7:].strip()
            assert raw_tok not in decision.audit_log
    assert "[REDACTED]" in redact_secrets("Bearer xyz.123")
