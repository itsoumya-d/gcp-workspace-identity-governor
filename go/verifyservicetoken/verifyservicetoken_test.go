package verifyservicetoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func signForTest(t *testing.T, payload map[string]any, secret string) string {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	body := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestValidTokenWithRequiredScopeAllows(t *testing.T) {
	tok := signForTest(t, map[string]any{"sub": "svc-a", "scopes": []string{"docs:read"}, "exp": 200}, "sec")
	res, err := VerifyServiceToken(tok, "sec", 100, "docs:read")
	if err != nil || !res.Allowed || res.Subject == nil || *res.Subject != "svc-a" || len(res.Reasons) != 0 {
		t.Fatalf("unexpected verdict: %+v err=%v", res, err)
	}
}

func TestEmptyTokenDenied(t *testing.T) {
	res, err := VerifyServiceToken("   ", "sec", 100, "docs:read")
	if err != nil || res.Allowed || len(res.Reasons) != 1 || res.Reasons[0] != "MISSING_TOKEN" {
		t.Fatalf("expected MISSING_TOKEN, got %+v err=%v", res, err)
	}
}

func TestInvalidEmptySecretReturnsError(t *testing.T) {
	_, err := VerifyServiceToken("a.b", "  ", 100, "")
	if !errors.Is(err, ErrEmptySecret) {
		t.Fatalf("expected ErrEmptySecret, got %v", err)
	}
}

func TestLimitExpiryBoundaryRejectsEqualAndAllowsAhead(t *testing.T) {
	tok := signForTest(t, map[string]any{"sub": "svc-edge", "exp": 100}, "sec")
	eq, err := VerifyServiceToken(tok, "sec", 100, "")
	if err != nil || eq.Allowed || len(eq.Reasons) != 1 || eq.Reasons[0] != "TOKEN_EXPIRED" {
		t.Fatalf("expected TOKEN_EXPIRED at boundary, got %+v err=%v", eq, err)
	}
	ok, err := VerifyServiceToken(tok, "sec", 99, "")
	if err != nil || !ok.Allowed {
		t.Fatalf("expected allowed one second before expiry, got %+v err=%v", ok, err)
	}
}

func TestInvalidNonIntegerExpiryAndScopesRejected(t *testing.T) {
	boolTok := signForTest(t, map[string]any{"sub": "svc-b", "exp": true}, "sec")
	res1, err := VerifyServiceToken(boolTok, "sec", 100, "")
	if err != nil || res1.Allowed || res1.Reasons[0] != "INVALID_EXP" {
		t.Fatalf("expected INVALID_EXP, got %+v err=%v", res1, err)
	}
	badScope := signForTest(t, map[string]any{"sub": "svc-b", "exp": 200, "scopes": []any{"ok", 7}}, "sec")
	res2, err := VerifyServiceToken(badScope, "sec", 100, "ok")
	if err != nil || res2.Allowed || res2.Reasons[0] != "INVALID_SCOPES" {
		t.Fatalf("expected INVALID_SCOPES, got %+v err=%v", res2, err)
	}
}

func TestUnicodeSubjectAndScopeAccepted(t *testing.T) {
	tok := signForTest(t, map[string]any{"sub": "svc-café-東京", "scopes": []string{"读:文档"}, "exp": 200}, "sec")
	res, err := VerifyServiceToken(tok, "sec", 100, "读:文档")
	if err != nil || !res.Allowed || res.Subject == nil || *res.Subject != "svc-café-東京" {
		t.Fatalf("expected unicode token allowed, got %+v err=%v", res, err)
	}
}

func TestMissingScopeAndBadSignatureDenied(t *testing.T) {
	tok := signForTest(t, map[string]any{"sub": "svc-r", "scopes": []string{"docs:read"}, "exp": 200}, "sec")
	miss, err := VerifyServiceToken(tok, "sec", 100, "docs:write")
	if err != nil || miss.Allowed || miss.Reasons[0] != "MISSING_SCOPE:docs:write" {
		t.Fatalf("expected MISSING_SCOPE, got %+v err=%v", miss, err)
	}
	bad, err := VerifyServiceToken(tok, "wrong", 100, "docs:read")
	if err != nil || bad.Allowed || bad.Reasons[0] != "INVALID_SIGNATURE" {
		t.Fatalf("expected INVALID_SIGNATURE, got %+v err=%v", bad, err)
	}
}
