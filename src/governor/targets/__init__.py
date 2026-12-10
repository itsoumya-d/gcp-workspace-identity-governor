"""Multi-cloud identity target adapters sharing one governor contract."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from ..models import ActionType, IAMBinding, IdentityEvent
from .aws import AWS_CAPABILITIES, AwsIdentityTarget
from .base import CAPABILITY_KEYS, CloudIdentityTarget, TargetValidationError
from .gcp import GCP_CAPABILITIES, GcpWorkspaceTarget

TARGET_CAPABILITY_TABLE: Dict[str, Dict[str, Any]] = {
    "gcp": dict(GCP_CAPABILITIES),
    "aws": dict(AWS_CAPABILITIES),
}


def evaluate_conformance_file(cases_path: Path | str) -> Dict[str, Any]:
    """Run all shared conformance scenarios across both GCP and AWS targets."""
    cases = json.loads(Path(cases_path).read_text(encoding="utf-8"))["cases"]
    passed = 0
    results = []
    for target_cls in (GcpWorkspaceTarget, AwsIdentityTarget):
        target = target_cls()
        cloud = target.target_name
        for idx, case in enumerate(cases):
            if "seed_roles" in case:
                target.apply_identity_event(
                    IdentityEvent(f"seed-{idx}", case["user_email"], ActionType.ONBOARD, case["department"], case["target_ou"], case["seed_roles"][cloud])
                )
            if case["action"] == "DRIFT_CHECK":
                expected = [IAMBinding(project_id=p, role=r, member=f"user:{case['user_email']}") for p, r in (item.split(":", 1) for item in case["expected_roles"][cloud])]
                status = "DRIFT_FOUND" if target.detect_binding_drift(expected) else "CLEAN"
            else:
                ev = IdentityEvent(case["case_id"], case["user_email"], ActionType(case["action"]), case["department"], case["target_ou"], case["target_roles"][cloud])
                status = target.apply_identity_event(ev)["status"]
            audit = target.audit_least_privilege(case["user_email"], case["requested_roles"][cloud], environment=case["environment"])
            ok = status == case["expected_status"] and audit["decision"] == case["expected_decision"]
            if ok:
                passed += 1
            results.append({"target": cloud, "case_id": case["case_id"], "passed": ok})
    return {"checks_total": len(results), "checks_passed": passed, "results": results}


__all__ = [
    "AWS_CAPABILITIES",
    "AwsIdentityTarget",
    "CAPABILITY_KEYS",
    "CloudIdentityTarget",
    "GCP_CAPABILITIES",
    "GcpWorkspaceTarget",
    "TARGET_CAPABILITY_TABLE",
    "TargetValidationError",
    "evaluate_conformance_file",
]
