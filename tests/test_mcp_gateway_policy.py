import math
from pathlib import Path
import sys
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from governor.mcp_gateway_policy import (
    GatewayDecision,
    GatewayInvocationSpec,
    GatewayPolicyError,
    McpToolRoute,
    evaluate_gateway_request,
    run_gateway_policy_benchmark,
)


def _sample_route() -> McpToolRoute:
    return McpToolRoute(
        route_id="mcp-customer-ops",
        model_provider="anthropic-claude",
        mcp_server="ticket-mcp",
        allowed_tools=["read_ticket", "draft_reply"],
        required_scopes={"mcp:read", "ai:infer"},
        mtls_verified=True,
        max_latency_ms=400.0,
        token_budget=4000,
    )


def _sample_invocation(**overrides) -> GatewayInvocationSpec:
    base = dict(
        invocation_id="inv-1",
        principal="svc-assistant@example.com",
        auth_method="oidc",
        granted_scopes={"mcp:read", "ai:infer"},
        requested_tool="read_ticket",
        observed_latency_ms=220.0,
        estimated_tokens=1500,
    )
    base.update(overrides)
    return GatewayInvocationSpec(**base)


def test_normal_gateway_allow_and_scope_deny():
    route = _sample_route()
    allowed = evaluate_gateway_request(_sample_invocation(), route)
    assert isinstance(allowed, GatewayDecision)
    assert allowed.allowed is True
    assert allowed.reasons == []

    denied = evaluate_gateway_request(
        _sample_invocation(invocation_id="inv-2", granted_scopes={"mcp:read"}),
        route,
    )
    assert denied.allowed is False
    assert any("missing scopes" in r for r in denied.reasons)


def test_empty_principal_and_route_rejected():
    route = _sample_route()
    with pytest.raises(GatewayPolicyError):
        evaluate_gateway_request(_sample_invocation(principal="  "), route)
    with pytest.raises(GatewayPolicyError):
        evaluate_gateway_request(
            _sample_invocation(),
            McpToolRoute(
                route_id="r2",
                model_provider="openai",
                mcp_server="srv",
                allowed_tools=[],
                required_scopes=set(),
                mtls_verified=True,
                max_latency_ms=300.0,
                token_budget=1000,
            ),
        )


def test_malformed_bounds_and_metrics_rejected():
    route = _sample_route()
    with pytest.raises(GatewayPolicyError):
        evaluate_gateway_request(_sample_invocation(observed_latency_ms=float("nan")), route)
    with pytest.raises(GatewayPolicyError):
        evaluate_gateway_request(_sample_invocation(estimated_tokens=-5), route)
    with pytest.raises(GatewayPolicyError):
        evaluate_gateway_request(
            _sample_invocation(),
            McpToolRoute(
                route_id="bad",
                model_provider="openai",
                mcp_server="srv",
                allowed_tools=["read_ticket"],
                required_scopes=set(),
                mtls_verified=True,
                max_latency_ms=0.0,
                token_budget=1000,
            ),
        )


def test_boundary_exact_latency_and_token_budget():
    route = _sample_route()
    at_edge = evaluate_gateway_request(
        _sample_invocation(observed_latency_ms=400.0, estimated_tokens=4000),
        route,
    )
    assert at_edge.allowed is True

    over_lat = evaluate_gateway_request(
        _sample_invocation(observed_latency_ms=400.1, estimated_tokens=4000),
        route,
    )
    assert over_lat.allowed is False
    assert any("latency budget exceeded" in r for r in over_lat.reasons)


def test_dependency_probe_failure_and_secret_redaction():
    route = _sample_route()

    def broken_probe(_inv, _route):
        raise RuntimeError("vault timeout with api_key=sk-secret123456")

    with pytest.raises(GatewayPolicyError) as exc:
        evaluate_gateway_request(_sample_invocation(), route, policy_probe=broken_probe)
    assert "sk-secret123456" not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)


def test_twelve_case_gateway_benchmark_invariant():
    summary = run_gateway_policy_benchmark()
    assert summary["total"] == 12
    assert summary["allowed"] + summary["denied"] == 12
    assert summary["naive_matched"] == 5
    assert summary["governed_matched"] == 12
