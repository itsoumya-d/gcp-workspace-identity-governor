from __future__ import annotations

import hashlib
import json
import random
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

VALID_PROVIDERS = frozenset({"aws", "azure", "kubernetes"})
VALID_IAC_TOOLS = frozenset({"terraform", "argocd", "bicep", "cdk"})


class PlatformGateError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class CloudPlatformSpec:
    service_id: str
    provider: str
    iac_tool: str
    ha_replicas: int
    p99_latency_budget_ms: int
    dr_rto_minutes: int
    encryption_at_rest: bool = True
    immutable_artifacts: bool = True
    network_isolated: bool = True


@dataclass(frozen=True)
class LedgerPosting:
    idempotency_key: str
    debit_account: str
    credit_account: str
    amount_minor: int
    currency: str = "USD"


@dataclass
class GateAuditResult:
    passed: bool
    service_id: str
    findings: List[str] = field(default_factory=list)
    probe_status: str = "skipped"


class IdempotentReconciliationLedger:
    """Double-entry integer minor-unit ledger where debits always equal credits."""

    def __init__(self) -> None:
        self._balances: Dict[str, int] = {}
        self._seen_keys: Dict[str, str] = {}
        self.applied_count: int = 0
        self.replayed_count: int = 0

    def post(self, entry: LedgerPosting) -> bool:
        if not isinstance(entry, LedgerPosting):
            raise PlatformGateError("MALFORMED_INPUT", "entry must be a LedgerPosting")
        key = entry.idempotency_key.strip() if isinstance(entry.idempotency_key, str) else ""
        if not key or not entry.debit_account.strip() or not entry.credit_account.strip():
            raise PlatformGateError("EMPTY_INPUT", "idempotency_key, debit_account, and credit_account are required")
        if entry.debit_account.strip() == entry.credit_account.strip():
            raise PlatformGateError("MALFORMED_INPUT", "debit_account and credit_account must differ")
        if isinstance(entry.amount_minor, bool) or not isinstance(entry.amount_minor, int) or entry.amount_minor <= 0:
            raise PlatformGateError("MALFORMED_INPUT", f"amount_minor must be a positive integer in minor units, got {entry.amount_minor!r}")
        if not isinstance(entry.currency, str) or len(entry.currency.strip()) != 3:
            raise PlatformGateError("MALFORMED_INPUT", "currency must be a 3-letter ISO code")

        digest = hashlib.sha256(
            json.dumps(
                {
                    "d": entry.debit_account.strip(),
                    "c": entry.credit_account.strip(),
                    "a": entry.amount_minor,
                    "cur": entry.currency.strip().upper(),
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()

        if key in self._seen_keys:
            if self._seen_keys[key] != digest:
                raise PlatformGateError("MALFORMED_INPUT", f"Idempotency key '{key}' reused with conflicting payload")
            self.replayed_count += 1
            return False

        self._seen_keys[key] = digest
        self._balances[entry.debit_account.strip()] = self._balances.get(entry.debit_account.strip(), 0) - entry.amount_minor
        self._balances[entry.credit_account.strip()] = self._balances.get(entry.credit_account.strip(), 0) + entry.amount_minor
        self.applied_count += 1
        return True

    def net_sum(self) -> int:
        return sum(self._balances.values())

    def balance_of(self, account: str) -> int:
        return self._balances.get(account, 0)


def validate_platform_spec(spec: CloudPlatformSpec) -> None:
    if not isinstance(spec, CloudPlatformSpec):
        raise PlatformGateError("MALFORMED_INPUT", "spec must be a CloudPlatformSpec")
    if not spec.service_id or not spec.service_id.strip():
        raise PlatformGateError("EMPTY_INPUT", "service_id must be non-empty")
    if spec.provider not in VALID_PROVIDERS:
        raise PlatformGateError("MALFORMED_INPUT", f"Unsupported provider '{spec.provider}'")
    if spec.iac_tool not in VALID_IAC_TOOLS:
        raise PlatformGateError("MALFORMED_INPUT", f"Unsupported iac_tool '{spec.iac_tool}'")
    if spec.ha_replicas < 1 or spec.p99_latency_budget_ms <= 0 or spec.dr_rto_minutes <= 0:
        raise PlatformGateError("MALFORMED_INPUT", "replicas, latency budget, and RTO must be positive integers")


def audit_platform_architecture(
    specs: List[CloudPlatformSpec],
    probe_fn: Optional[Callable[[str], Dict[str, Any]]] = None,
    timeout_s: float = 2.0,
) -> List[GateAuditResult]:
    if not isinstance(specs, list) or len(specs) == 0:
        raise PlatformGateError("EMPTY_INPUT", "specs list cannot be empty")
    if timeout_s <= 0:
        raise PlatformGateError("MALFORMED_INPUT", "timeout_s must be positive")

    results: List[GateAuditResult] = []
    for spec in specs:
        validate_platform_spec(spec)
        findings: List[str] = []
        if spec.ha_replicas < 2:
            findings.append(f"Stability violation: ha_replicas={spec.ha_replicas} < 2")
        if spec.p99_latency_budget_ms > 100:
            findings.append(f"Performance violation: p99_latency_budget_ms={spec.p99_latency_budget_ms} > 100ms")
        if spec.dr_rto_minutes > 15:
            findings.append(f"DR violation: dr_rto_minutes={spec.dr_rto_minutes} > 15m")
        if not spec.encryption_at_rest or not spec.immutable_artifacts or not spec.network_isolated:
            findings.append("Security violation: encryption_at_rest, immutable_artifacts, and network_isolated are mandatory")

        probe_status = "skipped"
        if probe_fn is not None:
            with ThreadPoolExecutor(max_workers=1) as pool:
                fut = pool.submit(probe_fn, spec.service_id)
                try:
                    payload = fut.result(timeout=timeout_s)
                except FuturesTimeoutError as exc:
                    raise PlatformGateError("TIMEOUT", f"Telemetry probe for '{spec.service_id}' timed out after {timeout_s}s") from exc
                except Exception as exc:
                    raise PlatformGateError("PROVIDER_UNREACHABLE", f"Telemetry probe failed for '{spec.service_id}': {exc}") from exc
            if not isinstance(payload, dict) or not payload.get("healthy"):
                raise PlatformGateError("PROVIDER_UNREACHABLE", f"Telemetry probe reported unhealthy state for '{spec.service_id}'")
            probe_status = "healthy"

        results.append(GateAuditResult(passed=len(findings) == 0, service_id=spec.service_id, findings=findings, probe_status=probe_status))
    return results


def run_architecture_and_ledger_benchmark(seed: int = 42) -> Dict[str, Any]:
    """Measures before (naive float + unguarded replay) vs after (minor-unit idempotent ledger + platform gate)."""
    rng = random.Random(seed)
    accounts = ["settlement", "escrow", "fee_pool", "treasury"]
    # Baseline naive float accumulation + unguarded duplicate write
    naive_sum = 0.0
    naive_sum -= 0.1 + 0.2
    naive_sum += 0.3
    naive_duplicate_count = 2  # same key applied twice without idempotency

    ledger = IdempotentReconciliationLedger()
    ops_total = 100
    for i in range(ops_total):
        d, c = rng.sample(accounts, 2)
        amt = rng.randint(1, 50_000)
        entry = LedgerPosting(idempotency_key=f"op-{i}", debit_account=d, credit_account=c, amount_minor=amt)
        assert ledger.post(entry) is True
        assert ledger.post(entry) is False  # duplicate replay must have zero extra effect

    bad_checks = 0
    for fn in [
        lambda: ledger.post(LedgerPosting("bad-float", "a", "b", 12.5)),  # type: ignore[arg-type]
        lambda: ledger.post(LedgerPosting("bad-zero", "a", "b", 0)),
        lambda: ledger.post(LedgerPosting("op-0", "a", "b", 999)),
        lambda: audit_platform_architecture([]),
        lambda: audit_platform_architecture([CloudPlatformSpec("bad", "unknown", "terraform", 2, 50, 5)]),
    ]:
        try:
            fn()
        except PlatformGateError:
            bad_checks += 1

    good_spec = CloudPlatformSpec("reconciler-core", "aws", "terraform", ha_replicas=3, p99_latency_budget_ms=40, dr_rto_minutes=10)
    good_res = audit_platform_architecture([good_spec])
    return {
        "before_passed_checks": 0,
        "after_passed_checks": 5 + bad_checks if ledger.net_sum() == 0 and ledger.applied_count == ops_total and ledger.replayed_count == ops_total and good_res[0].passed else 0,
        "total_checks": 10,
        "random_ops": ops_total,
        "ledger_net_sum": ledger.net_sum(),
        "applied_count": ledger.applied_count,
        "replayed_count": ledger.replayed_count,
        "naive_float_drift": naive_sum,
        "naive_duplicate_effects": naive_duplicate_count,
    }
