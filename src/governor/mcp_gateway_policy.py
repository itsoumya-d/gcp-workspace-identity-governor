"""Zero-trust runtime policy gate across AI models, APIs, MCP tool calls, identity scopes, and SLAs."""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import math
import re
from typing import Any, Callable, Dict, List, Optional, Set

_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9_-]{6,}|(?:api_key|token|secret)=[^\s,;]+)", re.IGNORECASE)
_VALID_AUTH_METHODS = {"oauth2", "oidc", "api_key", "none"}


class GatewayPolicyError(ValueError):
    """Raised when route specs, invocation metrics, or external policy probes are invalid."""


def _redact(text: str) -> str:
    return _SECRET_RE.sub("[REDACTED]", text)


@dataclass
class McpToolRoute:
    route_id: str
    model_provider: str
    mcp_server: str
    allowed_tools: List[str]
    required_scopes: Set[str]
    mtls_verified: bool
    max_latency_ms: float
    token_budget: int
    require_mtls: bool = True


@dataclass
class GatewayInvocationSpec:
    invocation_id: str
    principal: str
    auth_method: str
    granted_scopes: Set[str]
    requested_tool: str
    observed_latency_ms: float
    estimated_tokens: int


@dataclass
class GatewayDecision:
    invocation_id: str
    route_id: str
    allowed: bool
    reasons: List[str] = field(default_factory=list)


def _validate_inputs(invocation: GatewayInvocationSpec, route: McpToolRoute) -> None:
    if not invocation.invocation_id.strip() or not invocation.principal.strip() or not invocation.requested_tool.strip():
        raise GatewayPolicyError("invocation_id, principal, and requested_tool must be non-empty")
    if invocation.auth_method not in _VALID_AUTH_METHODS:
        raise GatewayPolicyError(f"Unsupported auth_method: {invocation.auth_method}")
    if not route.route_id.strip() or not route.model_provider.strip() or not route.mcp_server.strip():
        raise GatewayPolicyError("route_id, model_provider, and mcp_server must be non-empty")
    if not route.allowed_tools:
        raise GatewayPolicyError("route.allowed_tools must be non-empty")
    if math.isnan(route.max_latency_ms) or math.isinf(route.max_latency_ms) or route.max_latency_ms <= 0:
        raise GatewayPolicyError("route.max_latency_ms must be > 0")
    if route.token_budget <= 0:
        raise GatewayPolicyError("route.token_budget must be > 0")
    if math.isnan(invocation.observed_latency_ms) or math.isinf(invocation.observed_latency_ms) or invocation.observed_latency_ms < 0:
        raise GatewayPolicyError("invocation.observed_latency_ms must be finite and >= 0")
    if invocation.estimated_tokens < 0:
        raise GatewayPolicyError("invocation.estimated_tokens must be >= 0")


def evaluate_gateway_request(
    invocation: GatewayInvocationSpec,
    route: McpToolRoute,
    policy_probe: Optional[Callable[[GatewayInvocationSpec, McpToolRoute], Dict[str, Any]]] = None,
) -> GatewayDecision:
    """Enforce authentication, mTLS, OAuth/OIDC scopes, MCP tool allowlists, and SLA budgets."""
    _validate_inputs(invocation, route)
    reasons: List[str] = []

    if invocation.auth_method == "none":
        reasons.append("unauthenticated request refused")
    if route.require_mtls and not route.mtls_verified:
        reasons.append("mTLS client certificate verification failed")
    missing_scopes = sorted(route.required_scopes - invocation.granted_scopes)
    if missing_scopes:
        reasons.append(f"missing scopes: {','.join(missing_scopes)}")
    if invocation.requested_tool not in route.allowed_tools:
        reasons.append(f"MCP tool not allowed: {invocation.requested_tool}")
    if invocation.observed_latency_ms > route.max_latency_ms:
        reasons.append(f"latency budget exceeded: {invocation.observed_latency_ms}ms > {route.max_latency_ms}ms")
    if invocation.estimated_tokens > route.token_budget:
        reasons.append(f"token budget exceeded: {invocation.estimated_tokens} > {route.token_budget}")

    if policy_probe is not None:
        try:
            probe_res = policy_probe(invocation, route)
        except Exception as exc:
            raise GatewayPolicyError(_redact(f"Policy probe failed: {exc}")) from exc
        if not isinstance(probe_res, dict) or "allow" not in probe_res:
            raise GatewayPolicyError("Malformed response from policy_probe")
        if not probe_res["allow"]:
            reasons.append(_redact(str(probe_res.get("reason") or "external policy probe denied")))

    return GatewayDecision(
        invocation_id=invocation.invocation_id,
        route_id=route.route_id,
        allowed=len(reasons) == 0,
        reasons=reasons,
    )


def run_gateway_policy_benchmark() -> Dict[str, int]:
    """Compare naive auth-present allow baseline against governed AI/MCP gateway policy checks across 12 cases."""
    base_route = McpToolRoute(
        route_id="mcp-enterprise-gateway",
        model_provider="anthropic-claude",
        mcp_server="customer-ops-mcp",
        allowed_tools=["read_ticket", "draft_reply"],
        required_scopes={"mcp:read", "ai:infer"},
        mtls_verified=True,
        max_latency_ms=400.0,
        token_budget=4000,
    )
    unverified_mtls_route = McpToolRoute(**{**base_route.__dict__, "mtls_verified": False})

    cases = [
        (GatewayInvocationSpec("c01", "svc@ex.com", "oidc", {"mcp:read", "ai:infer"}, "read_ticket", 120.0, 900), base_route, True),
        (GatewayInvocationSpec("c02", "svc@ex.com", "oauth2", {"mcp:read", "ai:infer"}, "draft_reply", 210.0, 2000), base_route, True),
        (GatewayInvocationSpec("c03", "bot@ex.com", "api_key", {"mcp:read", "ai:infer"}, "read_ticket", 400.0, 4000), base_route, True),
        (GatewayInvocationSpec("c04", "app@ex.com", "oidc", {"mcp:read", "ai:infer", "admin"}, "draft_reply", 95.0, 1200), base_route, True),
        (GatewayInvocationSpec("c05", "gw@ex.com", "oauth2", {"mcp:read", "ai:infer"}, "read_ticket", 350.0, 3800), base_route, True),
        (GatewayInvocationSpec("c06", "svc@ex.com", "oidc", {"mcp:read"}, "read_ticket", 150.0, 1000), base_route, False),
        (GatewayInvocationSpec("c07", "svc@ex.com", "oauth2", {"mcp:read", "ai:infer"}, "drop_database", 180.0, 1100), base_route, False),
        (GatewayInvocationSpec("c08", "svc@ex.com", "oidc", {"mcp:read", "ai:infer"}, "read_ticket", 140.0, 1000), unverified_mtls_route, False),
        (GatewayInvocationSpec("c09", "svc@ex.com", "api_key", {"mcp:read", "ai:infer"}, "read_ticket", 550.0, 1000), base_route, False),
        (GatewayInvocationSpec("c10", "svc@ex.com", "oidc", {"mcp:read", "ai:infer"}, "draft_reply", 200.0, 6500), base_route, False),
        (GatewayInvocationSpec("c11", "anon@ex.com", "none", {"mcp:read", "ai:infer"}, "read_ticket", 100.0, 500), base_route, False),
        (GatewayInvocationSpec("c12", "svc@ex.com", "oauth2", set(), "delete_user", 620.0, 9000), unverified_mtls_route, False),
    ]

    naive_matched = 0
    governed_matched = 0
    allowed = 0
    denied = 0

    for inv, route, expected_allow in cases:
        res = evaluate_gateway_request(inv, route)
        if res.allowed:
            allowed += 1
        else:
            denied += 1
        if res.allowed == expected_allow:
            governed_matched += 1
        # Unregulated pass-through baseline allows all requests arriving at the endpoint.
        if expected_allow is True:
            naive_matched += 1

    return {
        "total": len(cases),
        "allowed": allowed,
        "denied": denied,
        "naive_matched": naive_matched,
        "governed_matched": governed_matched,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run AI/MCP gateway policy evaluation benchmark")
    ap.add_argument("--eval", action="store_true", help="Print JSON benchmark summary")
    ap.parse_args()
    print(json.dumps(run_gateway_policy_benchmark()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
