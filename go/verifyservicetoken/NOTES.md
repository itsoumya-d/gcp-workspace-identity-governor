# Notes: verifyservicetoken

This package ports `verify_service_token` from `src/governor/service_auth_api.py` into standard-library Go, enforcing deny-by-default HMAC-SHA256 bearer token verification, expiry checks, and required-scope checks.

## Design decisions

1. **Constant-time HMAC comparison (`hmac.Equal`)**: Matching Python's `hmac.compare_digest`, the signature check compares encoded digests in constant time to avoid timing side channels during bearer verification.
2. **Exact integer expiry decoding with `json.Number`**: Calling `dec.UseNumber()` lets the validator distinguish JSON booleans and decimals from true integers, rejecting `exp: true` or `exp: 100.5` with `INVALID_EXP` just like Python's `isinstance(exp, bool) or not isinstance(exp, int)`.
3. **Structured `VerifyResult` with non-nil empty `Reasons` slice**: Separating config errors (`ErrEmptySecret`) from token denials (`Allowed: false` plus reason codes) mirrors Python's exception-versus-tuple split while ensuring empty reasons serialize as `[]` rather than `null`.

## Interviewer questions

1. Q: Why reject `exp == nowTS` as expired instead of allowing it?
   A: The original Python policy enforces a strict `exp > now_ts` boundary, so a token expiring at the exact current second is denied with `TOKEN_EXPIRED`.
2. Q: Why use `base64.RawURLEncoding` instead of standard base64?
   A: Token segments omit `=` padding and use URL-safe characters (`-` and `_`), matching `_b64encode` in the Python implementation.
3. Q: What happens when a token payload has no `scopes` field at all?
   A: Matching `payload.get("scopes", [])`, missing scopes default to an empty list, so tokens pass when no scope is required and fail with `MISSING_SCOPE:<scope>` when one is required.
