# GCP & Workspace Identity Governor

[![CI](https://github.com/itsoumya-d/gcp-workspace-identity-governor/actions/workflows/ci.yml/badge.svg)](https://github.com/itsoumya-d/gcp-workspace-identity-governor/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
![Go](https://img.shields.io/badge/go-1.22.3-00ADD8)
![License](https://img.shields.io/badge/license-MIT-green)

**What it does:** Automated identity lifecycle, least-privilege GCP IAM reconciliation, Kubernetes Workload Identity RBAC validation, country compliance packs (`global`, `in`, `nz`, `sg`, `nl`, `gb`), and a Go native token verifier (`go/verifyservicetoken`).

**Numbers it moves (verified locally & CI run [`52650046966`](https://github.com/itsoumya-d/gcp-workspace-identity-governor/actions/runs/52650046966)):**
- **Test suites:** **`124 passed`** in `1.47s` (`python3 -m pytest -q`) + **`8 passed`** in Go with `-race` (`go/verifyservicetoken`, parity included)
- **NL & GB compliance packs:** **`0/5` -> `5/5`** targeted tests and **`12/12`** eval cases (`6` refusals, `6` grants) each
- **IdP onboarding gate:** allow-all baseline **`0/8` -> `8/8`** refusals and **`2/2`** approvals (`10`-case suite)
- **Coding-task attestation grader:** always-pass baseline **`0/8` -> `8/8`** rejections and **`4/4`** passes (`12`-case suite)

**How to run it:**

```bash
pip install pytest
python3 -m pytest -v
(cd go && go test -race ./...)
```

---

## Core Capabilities

- **Automated Identity Lifecycle**: User onboarding/offboarding workflows between HRIS webhooks and Cloud Identity with immediate token revocation.
- **Production Developer Least-Privilege**: Enforces read-only by default (`roles/viewer`) for developer access in production environments, automatically downgrading or flagging overprivileged roles (`roles/editor`, `roles/owner`) unless break-glass is verified.
- **Scoped Secrets Access Auditing**: Audits application service accounts to ensure microservices only receive scoped `roles/secretmanager.secretAccessor` on exact resource paths, preventing wildcard administrative exposure.
- **Kubernetes Workload Identity RBAC Validation**: Validates KSA-to-GSA workload identity mappings and remediates wildcard or `cluster-admin` bindings into namespace-scoped least-privilege RoleBindings.
- **Gemini Enterprise Licensing & Integration Governance**: Administers Google Cloud and Workspace Gemini Enterprise license quotas, least-privilege role mappings, CMEK encryption enforcement, and third-party data integration compliance (Drive, Slack, Jira, Salesforce, SharePoint).
- **Deterministic Drift Detection**: Continuous policy reconciliation and compliance audit manifests.
- **Country Compliance Packs**: Jurisdiction-specific regulatory compliance rule packs (e.g., India CERT-In, DPDP Act 2023, RBI Master Direction).

## Country Compliance Packs

Jurisdiction-aware identity and access security rule packs enforcing local statutory mandates over cloud environments.

### Supported Jurisdictions (rules as of 2026-12-13)

| Jurisdiction | Pack Code | Core Authorities & Standards | Canonical Official Source |
|---|---|---|---|
| Global (Default) | `global` | NIST SP 800-207 Zero Trust, NIST SP 800-53, Kubernetes RBAC | [NIST SP 800-207](https://csrc.nist.gov/publications/detail/sp/800-207/final) |
| India | `in` | CERT-In Directions 2022, DPDP Act 2023, RBI IT Governance Directions | [CERT-In](https://www.cert-in.org.in/Directions2022.jsp) · [MeitY](https://www.meity.gov.in/content/digital-personal-data-protection-act-2023) · [RBI](https://m.rbi.org.in/Scripts/BS_ViewMasCirculardetails.aspx?id=12111) |
| New Zealand | `nz` | Privacy Act 2020 (OPC IPP 5, IPP 12, 72h Breach Notification), NCSC Principle of Least Privilege | [OPC Breach 72h](https://www.privacy.org.nz/resources-and-learning/knowledge-base/view/536/) · [OPC IPP 5](https://www.privacy.org.nz/privacy-principles/5/) · [OPC IPP 12](https://www.privacy.org.nz/privacy-principles/12/) · [NCSC NZ](https://www.ncsc.govt.nz/protect-your-organisation/principle-of-least-privilege/) |
| Singapore | `sg` | PDPA (PDPC 3-Day Breach Notification, Protection Obligation, Transfer Limitation Obligation) | [PDPC Breach Reporting](https://www.pdpc.gov.sg/organisations/e-services/report-your-organisations-data-breach) · [PDPC Obligations](https://www.pdpc.gov.sg/data-protection-obligations) · [PDPC Cross-Border](https://www.pdpc.gov.sg/organisations/resources/guidance-by-topic/guide-to-cross-border-data-transfers) |
| Netherlands | `nl` | AVG/GDPR (AP 72h Data Breach Notification, Article 32 Security Measures, EEA Data Transfers) | [AP Breach 72h](https://www.autoriteitpersoonsgegevens.nl/en/themes/security/data-breaches/this-is-how-you-report-a-data-breach) · [AP Security Measures](https://www.autoriteitpersoonsgegevens.nl/en/themes/security/security-of-personal-data/security-measures) · [AP EEA Transfers](https://www.autoriteitpersoonsgegevens.nl/en/themes/international/transfer-within-and-outside-the-eea) |
| United Kingdom | `gb` | UK GDPR / DPA 2018 (ICO 72h Breach Notification, Security Principle, Restricted Transfers) | [ICO Breach 72h](https://ico.org.uk/for-organisations/report-a-breach/personal-data-breach/personal-data-breaches-a-guide/) · [ICO Data Security](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/security/a-guide-to-data-security/) · [ICO Transfers](https://ico.org.uk/for-organisations/uk-gdpr-guidance-and-resources/international-transfers/a-brief-guide-to-international-transfers/) |

> Not legal or tax advice - check the official source.

### Usage Example

```python
from governor import JurisdictionGovernor, load_country_pack

# Load statutory compliance pack for India
governor = JurisdictionGovernor(country="in")

# Audit system log retention against CERT-In 180-day mandate
audit_res = governor.audit_logging_policy(retention_days=180)
print(f"Compliant: {audit_res['compliant']}, Action: {audit_res['action']}")
# Output: Compliant: True, Action: APPROVED

# Load Singapore compliance pack (PDPA Data Breach 3-day window & Transfer Limitation)
sg_governor = JurisdictionGovernor(country="sg")
sg_breach = sg_governor.audit_logging_policy(retention_days=90, reporting_hours=72)
print(f"SG PDPA Breach Compliant: {sg_breach['compliant']}, Action: {sg_breach['action']}")

# Load Netherlands compliance pack (AVG/GDPR AP 72h breach window, Art. 32 safeguards & EEA transfers)
nl_governor = JurisdictionGovernor(country="nl")
nl_breach = nl_governor.audit_logging_policy(retention_days=90, reporting_hours=72)
print(f"NL AP Breach Compliant: {nl_breach['compliant']}, Action: {nl_breach['action']}")

# Load United Kingdom compliance pack (UK GDPR / ICO 72h breach window, security & transfers)
gb_governor = JurisdictionGovernor(country="gb")
gb_breach = gb_governor.audit_logging_policy(retention_days=90, reporting_hours=72)
print(f"GB ICO Breach Compliant: {gb_breach['compliant']}, Action: {gb_breach['action']}")
```

### Measured Controls Automated (`nl` and `gb` Packs)

- NL country pack automated 3 Dutch Autoriteit Persoonsgegevens (AVG/GDPR) controls: **5/5** targeted NL tests (`0/5` before implementation -> `5/5` after) and **12/12** fixed eval cases (`6/6` refusals + `6/6` grants) in `packs/nl/eval_cases.json`.
- GB country pack automated 3 UK Information Commissioner's Office (UK GDPR / DPA 2018) controls: **5/5** targeted GB tests (`0/5` before implementation -> `5/5` after) and **12/12** fixed eval cases (`6/6` refusals + `6/6` grants) in `packs/gb/eval_cases.json`.

### Not Covered Yet

- Sector-specific SEBI cybersecurity guidelines for registered stock market intermediaries (audit framework and quarterly reporting).
- Insurance Regulatory and Development Authority of India (IRDAI) information security guidelines.
- New Zealand sector-specific statutory record retention durations (e.g. IRD tax archives or Public Records Act retention schedules) and NZISM Top Secret classification-specific log lifecycle mandates.
- Fixed numeric privileged-access review intervals for New Zealand (NCSC Critical Controls require regular periodic reviews without prescribing a single statutory day count on its guidance page).
- Singapore CSA Cyber Essentials / Cyber Trust detailed technical control checklists, MAS Technology Risk Management (TRM) privileged-access review intervals, and sector-specific PDPA retention schedules.
- United Kingdom NCSC Cyber Assessment Framework (CAF) operator-of-essential-services controls, fixed ICO privileged-access review day intervals (not prescribed numerically in general ICO guidance), and sector-specific FCA operational resilience thresholds.
- Netherlands NCSC-NL / NIS2 (Cyberbeveiligingswet) incident-response escalation tiers, DNB / AFM financial-sector outsourcing controls, and Belastingdienst 7-year fiscal record retention schedules.

## Gemini Enterprise Licensing & Integration Governance

### Overview

`GeminiEnterpriseGovernor` provides centralized governance over Google Cloud projects and Google Workspace environments deploying Gemini Enterprise:

1. **Licensing Allocation & Quota Enforcement**: Allocates and reconciles user licenses (`GEMINI_ENTERPRISE`, `GEMINI_BUSINESS`) based on organizational units (OU), automatically rejecting suspended accounts and enforcing quota boundaries.
2. **Least-Privilege Connector Access Control**: Audits enterprise data connectors (Google Drive, Slack, Jira, Salesforce, SharePoint) to verify that service accounts only hold scoped data viewing roles rather than wildcard or administrative permissions (`roles/owner`, `roles/editor`).
3. **CMEK & Data Sensitivity Boundaries**: Enforces Customer-Managed Encryption Key (CMEK) requirements on confidential data sources and blocks model ingestion of restricted enterprise data unless accompanied by verified compliance sign-offs.

### Runnable Example

```python
from src.governor import (
    GeminiEnterpriseGovernor,
    LicenseTier,
    IntegrationConnectorType,
    DataSensitivityClass,
    EnterpriseIntegrationConfig,
)

# 1. Initialize governor with quota and data protection policies
governor = GeminiEnterpriseGovernor(
    max_enterprise_licenses=50,
    require_cmek_for_confidential=True,
    disallow_restricted_indexing=True,
)

# 2. Allocate enterprise license to an engineering team member
alloc_res = governor.allocate_license(
    user_email="engineer@corp.internal",
    tier=LicenseTier.GEMINI_ENTERPRISE,
    ou_path="/Engineering",
)
print(f"Allocation status: {alloc_res.status}, Action: {alloc_res.action_taken}")

# 3. Audit enterprise data integration connector for least-privilege compliance
connector_cfg = EnterpriseIntegrationConfig(
    connector_id="drive-knowledge-sync",
    connector_type=IntegrationConnectorType.GOOGLE_DRIVE,
    service_account_email="gemini-drive-sync@project.iam.gserviceaccount.com",
    target_data_source="drive://shared-drives/product-specs",
    sensitivity=DataSensitivityClass.INTERNAL,
    allowed_read_scopes=["roles/cloudaicompanion.dataViewer"],
)

audit_res = governor.audit_integration_connector(connector_cfg)
print(f"Connector compliant: {audit_res.is_compliant}, Action: {audit_res.action}")

# 4. Export consolidated governance audit manifest
manifest = governor.export_audit_manifest()
print(f"Active Enterprise Licenses: {manifest['active_enterprise_licenses']}/{manifest['enterprise_quota_limit']}")
```

### Operational Limits

- License allocation evaluates deterministic capacity in memory; persistent state synchronization requires hooking into directory sync webhooks or Cloud Identity Directory API callbacks.
- CMEK validation checks resource path format conformance (`projects/*/locations/*/keyRings/*/cryptoKeys/*`); live Cloud KMS cryptographic status validation requires configured Google Cloud ADC credentials.

## Event-Driven Streaming Security Audit & Ingestion Engine

High-throughput, real-time security telemetry ingestion engine designed to process continuous audit streams from GCP Cloud Logging, Cloud Pub/Sub, and distributed audit pipelines. Features sliding-window velocity anomaly detection, cryptographic batch digest sealing (SHA-256), and automated policy threshold alerting for rapid incident triage.

### Usage Example

```python
from datetime import datetime, timezone
from governor import (
    StreamingAuditIngestionEngine,
    StreamingSecurityEvent,
    AuditEventType,
    SecurityEventSeverity,
)

# 1. Initialize ingestion engine with sliding window and velocity threshold
engine = StreamingAuditIngestionEngine(
    window_seconds=60.0,
    velocity_anomaly_threshold=3,
)

# 2. Ingest streaming identity and privilege events
events = [
    StreamingSecurityEvent(
        event_id="evt-001",
        event_type=AuditEventType.PRIVILEGE_ELEVATION,
        severity=SecurityEventSeverity.HIGH,
        principal_email="eng-lead@corp.internal",
        source_ip="198.51.100.12",
        action="iam.roles.setIamPolicy",
        target_resource="projects/prod-data-lake",
        timestamp=datetime.now(timezone.utc),
    ),
    StreamingSecurityEvent(
        event_id="evt-002",
        event_type=AuditEventType.SERVICE_ACCOUNT_KEY_CREATED,
        severity=SecurityEventSeverity.CRITICAL,
        principal_email="eng-lead@corp.internal",
        source_ip="198.51.100.12",
        action="iam.serviceAccountKeys.create",
        target_resource="projects/prod-data-lake/serviceAccounts/data-exporter@prod-data-lake.iam.gserviceaccount.com",
        timestamp=datetime.now(timezone.utc),
    ),
]

report = engine.ingest_batch(events)
print(f"Ingested: {report.events_processed}, Critical: {report.critical_count}, Digest: {report.batch_digest[:16]}...")
if report.anomalies_detected:
    for anomaly in report.anomalies_detected:
        print(f"Anomaly detected: {anomaly['principal']} ({anomaly['event_count']} events in window)")
```

### Operational Limits

- Event buffer sliding window operates in memory with deterministic timestamp sorting; distributed multi-broker deployment requires stream partitioning by `principal_email` or session key.
- Batch digest computation utilizes deterministic SHA-256 serialization over sorted event keys; payload metadata values must be JSON-serializable primitives.

## AWS Enterprise Identity & Governance Integration Audit

Deterministic policy auditor (`src/governor/aws_identity_bridge.py`) verifying integrations between AWS multi-account platforms (IAM Identity Center, Control Tower SCPs, hybrid VPC/DNS endpoints) and enterprise identity providers across 6 controls: least-privilege permission sets & static key prohibition, session duration bounds (15-480m), SCIM lifecycle offboarding parity, mandatory Control Tower SCP guardrails, MFA federation enforcement, and private hybrid endpoint CIDR segmentation.

Measured controls checked automatically on `packs/global/aws_identity_eval_cases.json`: **0/6** before -> **6/6** controls checked (**10/10** eval cases matched) after.

```bash
PYTHONPATH=src python3 -m governor.aws_identity_bridge packs/global/aws_identity_eval_cases.json
```

### Limits

- Evaluates declarative JSON/dataclass infrastructure specifications offline without live AWS STS, Organizations, or IdP SCIM network calls.

## Platform Architecture & Reconciliation Gate

After this, platform engineers can validate multi-cloud architecture baselines (AWS, Azure, Kubernetes, Terraform/ArgoCD) and verify zero-sum integer minor-unit reconciliation ledgers with idempotent request keys using `audit_platform_architecture(...)` and `IdempotentReconciliationLedger`.

Measured with `PYTHONPATH=src python3 -c "from governor import run_architecture_and_ledger_benchmark; print(run_architecture_and_ledger_benchmark())"`:
- **Architecture & ledger invariants passed (`run_architecture_and_ledger_benchmark()`):** `0/10` before (float drift `5.55e-17` and unguarded replay duplication) -> **`10/10` after** (`100` random ops + `100` duplicate replays sum strictly to `0`).

```python
from governor import CloudPlatformSpec, IdempotentReconciliationLedger, LedgerPosting, audit_platform_architecture

spec = CloudPlatformSpec("core-reconciler", "aws", "terraform", ha_replicas=3, p99_latency_budget_ms=50, dr_rto_minutes=10)
print(audit_platform_architecture([spec])[0].passed)

ledger = IdempotentReconciliationLedger()
ledger.post(LedgerPosting("req-1", "treasury", "settlement", 25_000))
ledger.post(LedgerPosting("req-1", "treasury", "settlement", 25_000))  # idempotent no-op
assert ledger.net_sum() == 0
```

### Limits (Architecture & Reconciliation Gate)

- Evaluates declarative platform specs and in-memory double-entry ledger postings; distributed consensus storage and live cloud control-plane mutations belong to downstream execution services.

## Multi-Cloud Targets (`CloudIdentityTarget`)

After this, platform and security engineers can run the same identity lifecycle, drift, and least-privilege checks across both GCP and AWS targets via one `CloudIdentityTarget` interface (`src/governor/targets/`) with `PYTHONPATH=src python3 -m governor.targets packs/global/multi_cloud_target_cases.json`.

### Target Capability Matrix

| Target | Class | Org Unit Hierarchy | OU Suspension (`/Suspended`) | Role Reconciliation | Drift Detection | Least-Privilege Downgrade |
|---|---|---|---|---|---|---|
| `gcp` | `GcpWorkspaceTarget` | Supported | Supported | Supported | Supported | Supported (`roles/viewer` fallback) |
| `aws` | `AwsIdentityTarget` | Supported | **Not supported** (`TargetValidationError`; use `OFFBOARD`) | Supported (`<account_id>:<PermissionSet>`) | Supported | Supported (`ViewOnlyAccess` fallback) |

### Runnable Example (`aws` Target & Shared Conformance Suite)

```python
from src.governor.models import ActionType, IdentityEvent
from src.governor.targets import AwsIdentityTarget

aws = AwsIdentityTarget()
print(aws.apply_identity_event(IdentityEvent("ev-1", "alice@example.com", ActionType.ONBOARD, "platform", "/Engineering", ["123456789012:ViewOnlyAccess"])))
print(aws.audit_least_privilege("alice@example.com", ["AdministratorAccess"], environment="production"))
```

```bash
PYTHONPATH=src python3 -m governor.targets packs/global/multi_cloud_target_cases.json
```

Measured conformance checks on `packs/global/multi_cloud_target_cases.json`: `0 / 12` before -> **`12 / 12`** after (`6` scenarios x `2` targets, `72 / 72` pytest tests passing in `0.18s`).

### Limits (`CloudIdentityTarget` Adapters)

- AWS OU suspension (`suspend_organizational_unit`) is explicitly unsupported because AWS IAM Identity Center uses SCIM deprovisioning rather than Workspace `/Suspended` OU moves.
- Evaluates declarative events and role specs offline without live AWS Identity Center or Google Cloud API calls.

## IT Service Lifecycle, License Reclamation & Vendor SLA Governance

`src/governor/service_lifecycle.py` extends identity lifecycle governance to studio/regional IT enterprise operations:

- **Orphaned Seat & MFA Audit**: Detects software/SaaS allocations (`Google Workspace`, `AWS`, `Perforce`, creative/cloud suites) tied to `offboarded` or `suspended` users, quantifies recoverable monthly spend, and flags active seats missing MFA.
- **Infrastructure Patch, Backup & Warranty SLA Enforcement**: Audits workstations, render nodes, firewalls, shared storage filers, and VCS servers against patch age SLAs, verified backups, and warranty buffer windows while ignoring decommissioned hardware.
- **Vendor SLA & Renewal Governance**: Flags observed uptime below contractual SLA targets, p95 response latency breaches, and upcoming contract notice windows.

### Quickstart & Benchmark

```python
from governor import run_service_lifecycle_benchmark

print(run_service_lifecycle_benchmark())
```

## AI Gateway, MCP Tool Access & Identity Policy Gate

`evaluate_gateway_request` (`src/governor/mcp_gateway_policy.py`) validates AI model/MCP gateway calls across authentication (`oidc`/`oauth2`/`api_key`), `mTLS` verification, required OAuth scopes, MCP tool allowlists, latency SLAs, and token budgets with secret redaction in error telemetry.

```bash
PYTHONPATH=src python3 -m governor.mcp_gateway_policy --eval
PYTHONPATH=src python3 -m pytest -v tests/test_mcp_gateway_policy.py
```

Measured with `PYTHONPATH=src python3 -m governor.mcp_gateway_policy --eval`: permissive pass-through baseline **`5 / 12` policy decisions correct** -> **`12 / 12` policy decisions correct** (`allowed=5, denied=7`).

### Limits
- Evaluates structured gateway invocation and route policy specs deterministically in process (or via injected `policy_probe` callbacks) rather than running live Envoy/HTTP proxies.

## Test Suite

```bash
python -m pytest -v
```

## How it stays current

`scripts/watch.py` checks every official source URL in `sources.lock.json` daily via `.github/workflows/watch.yml` (`0 6 * * *` UTC and `workflow_dispatch`), strips HTML markup, hashes normalized text with SHA-256, and writes `watch/<country>/<YYYY-MM-DD>.json` plus `watch/latest.json` only when a source hash changes.

- **Run locally:** `python3 scripts/watch.py` (always exits `0`; unreachable or slow pages are listed in the JSON run summary and retried tomorrow).
- **Runtime warning:** `governor.source_watch.check_source_freshness` reads `WatchSettings(country, timezone)` (defaulting to the system time zone) and warns when a pack's `checked_on` date is older than the newest source change recorded in `watch/latest.json`.
- **Human approval:** The workflow never edits `packs/*/rules.json` automatically; it commits the dated snapshot and opens a GitHub issue (`Source changed: <country>`) for a human reviewer to approve every rule change.

## Service Auth API Gate (`governor.service_auth_api`)

`sign_service_token`, `verify_service_token`, and `authorize_request` enforce deny-by-default HMAC-SHA256 bearer verification (constant-time signature check, strict `exp > now_ts` boundary, scope checks) while redacting bearer tokens, API keys, and query secrets from every audit log line.

```bash
PYTHONPATH=src python3 -m governor.service_auth_api --eval
PYTHONPATH=src python3 -m pytest -v tests/test_service_auth_api.py
```

Measured on the 12-case fixture (`7` refusals, `5` grants, `6/6` tests passing): header-presence baseline **`6 / 12`** -> `authorize_request` **`12 / 12` (`refusals=7/7, grants=5/5`)**. Limits: validates HMAC-SHA256 tokens and injected `policy_loader` callbacks in process without connecting to live OIDC/JWKS servers.

## Integration with `govpass`

[`govpass`](https://github.com/itsoumya-d/govpass) consumes this repository's public `python3 -m governor.targets <cases.json>` JSON output (`checks_total`, `checks_passed`, `results[]`) to gate multi-cloud agent/UI rollouts on conformance pass, target coverage, drift status, and least-privilege production roles (`6/12` baseline -> `12/12` gated).
Run end to end from `govpass`: `node integrations/gcp-workspace-identity-governor/example.mjs --governor-dir ../gcp-workspace-identity-governor`

## ML Training & Deployment CI/CD Gate (`governor.ml_cicd_gate`)

After this, platform engineers can validate ML training and deployment pipelines across reproducibility (`@sha256` image digest + 64-hex dataset SHA-256), IaC ownership, least-privilege IAM (GCP/AWS), secret-manager references, test/eval gates, GPU-hour budgets, and canary rollback readiness with one command:

```bash
PYTHONPATH=src python3 -m governor.ml_cicd_gate --eval
PYTHONPATH=src python3 -m pytest -v tests/test_ml_cicd_gate.py
```

Measured on the 8-case bad-pipeline suite (`run_ml_cicd_benchmark`): naive always-deploy baseline blocks **`0 / 8`** -> `audit_ml_pipeline` blocks **`8 / 8`** with actionable `next_step` errors and CI-safe exit codes (`0` approve, `1` block, `2` usage; `7 / 7` pytest tests passing).

### Limits
- Validates declarative JSON pipeline manifests and optional injected `eval_loader` callbacks locally without dialing live GCP/AWS IAM, GPU schedulers, or container registries.



## Integration with `surface-karya`

The public `JurisdictionGovernor(country=...).audit_logging_policy(...)` API integrates with [`surface-karya`](https://github.com/itsoumya-d/surface-karya) via `integrations/gcp-workspace-identity-governor/adapter.py`, gating agent-generated UI envelopes on both UI rubric verification and jurisdictional logging/breach-reporting compliance (`2 / 4 -> 4 / 4` decisions matched).
Run end to end from `surface-karya`: `python3 integrations/gcp-workspace-identity-governor/run_example.py --governor-dir ../gcp-workspace-identity-governor`

## Verify-and-Repair Loop (`governor.verify_repair`)

Scores identity governance manifests (`0..100`) against `src/governor/rubric.json` (`pass_threshold: 85`, `max_rounds: 3`), mechanically repairs safe defects with one JSONL ledger entry per round, and escalates non-mechanical IAM faults for human review without guessing.

| Check | Weight | Kind | Rule |
|---|---:|---|---|
| `has_schema_version` | 15 | Mechanical | Declares `schema_version: "1.0"` |
| `normalized_environment` | 15 | Mechanical | Trimmed lowercase in `dev`/`staging`/`prod` |
| `audit_retention_bounds` | 20 | Mechanical | Integer `retention_days` within `[30, 3650]` |
| `mfa_enforced_flag` | 20 | Mechanical | Explicit boolean `mfa_enforced: true` |
| `no_wildcard_resource` | 15 | Human | Wildcard `*` resource path escalated, never guessed |
| `break_glass_justification` | 15 | Human | `roles/owner` or `roles/editor` in `prod` requires justification |

```bash
PYTHONPATH=src python3 -m governor.verify_repair --eval && python3 -m pytest -v tests/test_verify_repair.py
```

Measured before/after: broken mechanical fixture **`30` (FAIL) -> `100` (PASS)** in `1` round; risky human-only fixture stays at **`70` (FAIL)** with `["no_wildcard_resource", "break_glass_justification"]` untouched for human review (`6/6` pytest tests passing). Limits: scores manifest dictionaries locally rather than applying live GCP IAM policy changes.

## Native core (Go)

`go/verifyservicetoken` is the Go version of `verify_service_token` in `src/governor/service_auth_api.py`. It verifies HMAC-SHA256 bearer token signatures, expiration boundaries, and required scopes using a deny-by-default model.

Why native: It runs without a Python runtime using only Go's standard library, uses constant-time signature checks, and rejects invalid secret configs explicitly.

Run its tests: `cd go && go test -race ./...`

Parity: the Go code and the original give the same answer on all 12 cases of `fixtures/verifyservicetoken.json`, which `scripts/native_fixtures.py` writes by running the original.

## Hybrid IDP Onboarding & Threat-Detection Readiness Gate (`governor.idp_onboarding_gate`)

After this, security implementation engineers can validate hybrid IDP customer onboarding readiness (SSO/MFA enforcement, stale privileged accounts, `credential_theft` / `privilege_escalation` / `lateral_movement` telemetry coverage, escalation SLA, runbook docs, and secret hygiene with automatic redaction) with one command:

```bash
PYTHONPATH=src python3 -m governor.idp_onboarding_gate --eval
PYTHONPATH=src python3 -m pytest -v tests/test_idp_onboarding_gate.py
```

Measured on the fixed 10-case suite (`8` refusals, `2` grants): allow-all baseline refuses **`0 / 8`** -> `evaluate_idp_onboarding` refuses **`8 / 8`** and approves **`2 / 2`** (`6 / 6` pytest tests passing; exit `0` approve, `1` block, `2` invalid/error).

### Limits
- Validates tenant onboarding JSON manifests and injected `telemetry_loader` callbacks locally without connecting to live Active Directory, Entra ID, or SaaS IDP APIs.

## Coding-Task Contract & Identity Attestation Grader (`governor.task_eval_grader`)

After this, benchmark authors can grade candidate agent submissions against a fixed task contract (identity verification, SHA-256 signed contract digest, required checks, forbidden actions, duration budget, and eval pass-ratio threshold) with one command:

```bash
PYTHONPATH=src python3 -m governor.task_eval_grader --eval
python3 -m pytest -v tests/test_task_eval_grader.py
```

Measured on the fixed 12-case suite (`8` adversarial rejections, `4` valid passes): always-pass baseline rejects **`0 / 8`** -> `grade_submission` rejects **`8 / 8`** and passes **`4 / 4`** (`6 / 6` pytest tests passing; exit `0` pass, `1` reject, `2` invalid/error).

### Limits
- Evaluates declarative JSON contracts, submission payloads, and optional injected `artifact_loader` callbacks locally without executing untrusted candidate code in containers or dialing external identity/signing services.

