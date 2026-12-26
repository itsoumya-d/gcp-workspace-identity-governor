// Package verifyservicetoken verifies HMAC-SHA256 bearer tokens, expiry, and scopes. The Go version of `verify_service_token` in `src/governor/service_auth_api.py`.
package verifyservicetoken

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// ErrEmptySecret reports a missing or whitespace-only signing secret.
var ErrEmptySecret = errors.New("signing secret must be non-empty")

// VerifyResult holds the deny-by-default authorization verdict for one token.
type VerifyResult struct {
	Allowed bool
	Subject *string
	Reasons []string
}

// VerifyServiceToken checks token structure, HMAC-SHA256 signature, expiration, and required scope.
func VerifyServiceToken(token, secret string, nowTS int64, requiredScope string) (VerifyResult, error) {
	if strings.TrimSpace(secret) == "" {
		return VerifyResult{}, ErrEmptySecret
	}
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"MISSING_TOKEN"}}, nil
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"MALFORMED_TOKEN"}}, nil
	}
	body, sigB64 := parts[0], parts[1]

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sigB64), []byte(expectedSig)) {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"INVALID_SIGNATURE"}}, nil
	}

	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(body, "="))
	if err != nil {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"MALFORMED_PAYLOAD"}}, nil
	}

	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil || payload == nil {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"MALFORMED_PAYLOAD"}}, nil
	}

	rawSub, ok := payload["sub"].(string)
	if !ok || strings.TrimSpace(rawSub) == "" {
		return VerifyResult{Allowed: false, Subject: nil, Reasons: []string{"MISSING_SUBJECT"}}, nil
	}
	sub := rawSub

	expNum, ok := payload["exp"].(json.Number)
	if !ok || strings.ContainsAny(expNum.String(), ".eE") {
		return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"INVALID_EXP"}}, nil
	}
	exp, err := expNum.Int64()
	if err != nil {
		return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"INVALID_EXP"}}, nil
	}
	if exp <= nowTS {
		return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"TOKEN_EXPIRED"}}, nil
	}

	var scopes []string
	if rawScopes, present := payload["scopes"]; present {
		items, ok := rawScopes.([]any)
		if !ok {
			return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"INVALID_SCOPES"}}, nil
		}
		scopes = make([]string, 0, len(items))
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"INVALID_SCOPES"}}, nil
			}
			scopes = append(scopes, s)
		}
	}

	if requiredScope != "" {
		found := false
		for _, s := range scopes {
			if s == requiredScope {
				found = true
				break
			}
		}
		if !found {
			return VerifyResult{Allowed: false, Subject: &sub, Reasons: []string{"MISSING_SCOPE:" + requiredScope}}, nil
		}
	}

	return VerifyResult{Allowed: true, Subject: &sub, Reasons: []string{}}, nil
}
