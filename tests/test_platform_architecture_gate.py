import sys
from pathlib import Path
import time
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from governor import (
    CloudPlatformSpec,
    IdempotentReconciliationLedger,
    LedgerPosting,
    PlatformGateError,
    audit_platform_architecture,
    run_architecture_and_ledger_benchmark,
)


def test_normal_case_architecture_gate_and_benchmark():
    spec = CloudPlatformSpec(
        service_id="core-reconciler",
        provider="aws",
        iac_tool="terraform",
        ha_replicas=3,
        p99_latency_budget_ms=50,
        dr_rto_minutes=10,
    )
    res = audit_platform_architecture([spec], probe_fn=lambda sid: {"service": sid, "healthy": True})
    assert len(res) == 1 and res[0].passed is True and res[0].probe_status == "healthy"
    bench = run_architecture_and_ledger_benchmark()
    assert bench["before_passed_checks"] == 0
    assert bench["after_passed_checks"] == 10
    assert bench["ledger_net_sum"] == 0
    assert bench["applied_count"] == 100 and bench["replayed_count"] == 100


def test_empty_input_rejected():
    ledger = IdempotentReconciliationLedger()
    with pytest.raises(PlatformGateError) as exc:
        audit_platform_architecture([])
    assert exc.value.code == "EMPTY_INPUT"
    with pytest.raises(PlatformGateError) as exc2:
        ledger.post(LedgerPosting(idempotency_key="", debit_account="a", credit_account="b", amount_minor=100))
    assert exc2.value.code == "EMPTY_INPUT"


def test_malformed_input_rejects_floats_conflicts_and_bad_provider():
    ledger = IdempotentReconciliationLedger()
    assert ledger.post(LedgerPosting("k1", "treasury", "escrow", 500)) is True
    with pytest.raises(PlatformGateError) as exc:
        ledger.post(LedgerPosting("k1", "treasury", "escrow", 900))
    assert exc.value.code == "MALFORMED_INPUT"
    with pytest.raises(PlatformGateError):
        ledger.post(LedgerPosting("k2", "treasury", "escrow", 12.34))  # type: ignore[arg-type]
    with pytest.raises(PlatformGateError):
        audit_platform_architecture([CloudPlatformSpec("svc", "invalid-cloud", "terraform", 2, 50, 5)])


def test_boundary_values_exact_slo_pass_and_one_unit_over_fails():
    exact_ok = CloudPlatformSpec("k8s-edge", "kubernetes", "argocd", ha_replicas=2, p99_latency_budget_ms=100, dr_rto_minutes=15)
    assert audit_platform_architecture([exact_ok])[0].passed is True

    one_over = CloudPlatformSpec("k8s-edge", "kubernetes", "argocd", ha_replicas=1, p99_latency_budget_ms=101, dr_rto_minutes=16)
    failed = audit_platform_architecture([one_over])[0]
    assert failed.passed is False and len(failed.findings) == 3


def test_dependency_failure_and_timeout_raise_clear_errors():
    spec = CloudPlatformSpec("azure-sync", "azure", "terraform", ha_replicas=2, p99_latency_budget_ms=40, dr_rto_minutes=10)
    def failing_probe(_sid: str):
        raise RuntimeError("cloud control-plane 503")
    with pytest.raises(PlatformGateError) as exc:
        audit_platform_architecture([spec], probe_fn=failing_probe)
    assert exc.value.code == "PROVIDER_UNREACHABLE"

    def slow_probe(_sid: str):
        time.sleep(0.08)
        return {"healthy": True}
    with pytest.raises(PlatformGateError) as exc_t:
        audit_platform_architecture([spec], probe_fn=slow_probe, timeout_s=0.01)
    assert exc_t.value.code == "TIMEOUT"


def test_property_ledger_debits_equal_credits_after_random_and_replay_ops():
    import random
    rng = random.Random(7)
    ledger = IdempotentReconciliationLedger()
    accts = ["a", "b", "c", "d", "e"]
    for i in range(150):
        d, c = rng.sample(accts, 2)
        entry = LedgerPosting(f"tx-{i}", d, c, rng.randint(1, 99_999))
        assert ledger.post(entry) is True
        assert ledger.post(entry) is False
        assert ledger.net_sum() == 0
    assert ledger.applied_count == 150 and ledger.replayed_count == 150
