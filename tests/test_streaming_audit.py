import time
import pytest
from src.governor import (
    AuditEventType,
    SecurityEventSeverity,
    StreamingAuditIngestionEngine,
    StreamingSecurityEvent,
)


def test_streaming_audit_normal_case():
    """1. Normal case: Ingests valid security event batch, computes threat velocity and SHA-256 digest."""
    engine = StreamingAuditIngestionEngine(velocity_threshold_per_window=10, window_duration_seconds=60.0)
    now = time.time()

    events = [
        StreamingSecurityEvent(
            event_id="ev-101",
            event_type=AuditEventType.PRIVILEGE_ESCALATION,
            actor="engineer@corp.internal",
            target_resource="projects/prod-corp/roles/customAdmin",
            severity=SecurityEventSeverity.HIGH,
            timestamp_epoch_sec=now - 5,
        ),
        StreamingSecurityEvent(
            event_id="ev-102",
            event_type=AuditEventType.TOKEN_ANOMALY,
            actor="sa-deployer@prod-corp.iam.gserviceaccount.com",
            target_resource="projects/prod-corp/serviceAccounts/sa-deployer",
            severity=SecurityEventSeverity.MEDIUM,
            timestamp_epoch_sec=now - 2,
        ),
    ]

    report = engine.ingest_batch(events)
    assert report.total_events == 2
    assert report.accepted_events == 2
    assert report.deduplicated_events == 0
    assert report.highest_severity == SecurityEventSeverity.HIGH
    assert report.threat_velocity_score == 0.2  # 2 / 10
    assert report.anomaly_flagged is False
    assert len(report.batch_digest) == 64
    assert len(report.errors) == 0


def test_streaming_audit_empty_input():
    """2. Empty input: Gracefully handles empty event list without errors."""
    engine = StreamingAuditIngestionEngine()
    report = engine.ingest_batch([])

    assert report.total_events == 0
    assert report.accepted_events == 0
    assert report.deduplicated_events == 0
    assert report.threat_velocity_score == 0.0
    assert report.highest_severity == SecurityEventSeverity.LOW
    assert report.anomaly_flagged is False
    assert len(report.batch_digest) == 64
    assert len(report.errors) == 0


def test_streaming_audit_malformed_input():
    """3. Malformed input: Flags corrupted payloads (empty IDs, blank actors, negative timestamps)."""
    engine = StreamingAuditIngestionEngine()

    corrupted_events = [
        StreamingSecurityEvent(
            event_id="",  # empty id
            event_type=AuditEventType.KEY_CREATION,
            actor="user@corp.internal",
            target_resource="res-1",
            severity=SecurityEventSeverity.LOW,
            timestamp_epoch_sec=time.time(),
        ),
        StreamingSecurityEvent(
            event_id="ev-bad-actor",
            event_type=AuditEventType.BREAK_GLASS_SESSION,
            actor="   ",  # blank actor
            target_resource="res-2",
            severity=SecurityEventSeverity.CRITICAL,
            timestamp_epoch_sec=time.time(),
        ),
        StreamingSecurityEvent(
            event_id="ev-neg-time",
            event_type=AuditEventType.PRIVILEGE_ESCALATION,
            actor="user@corp.internal",
            target_resource="res-3",
            severity=SecurityEventSeverity.HIGH,
            timestamp_epoch_sec=-100.0,  # negative timestamp
        ),
    ]

    report = engine.ingest_batch(corrupted_events)
    assert report.total_events == 3
    assert report.accepted_events == 0
    assert len(report.errors) == 3
    assert any("missing or empty event_id" in err for err in report.errors)
    assert any("missing or empty actor" in err for err in report.errors)
    assert any("negative timestamp" in err for err in report.errors)


def test_streaming_audit_boundary_values():
    """4. Boundary values: Exact velocity threshold boundary and constructor limits."""
    # Invalid constructor limits
    with pytest.raises(ValueError, match="velocity_threshold_per_window must be positive"):
        StreamingAuditIngestionEngine(velocity_threshold_per_window=0)

    with pytest.raises(ValueError, match="window_duration_seconds must be positive"):
        StreamingAuditIngestionEngine(window_duration_seconds=-10.0)

    with pytest.raises(ValueError, match="max_batch_size must be positive"):
        StreamingAuditIngestionEngine(max_batch_size=0)

    # Exact threshold boundary (threshold=5, ingest exactly 5 events -> score=1.0, anomaly=True)
    engine = StreamingAuditIngestionEngine(velocity_threshold_per_window=5, window_duration_seconds=300.0)
    now = time.time()
    events = [
        StreamingSecurityEvent(
            event_id=f"ev-bound-{i}",
            event_type=AuditEventType.TOKEN_ANOMALY,
            actor=f"user-{i}@corp.internal",
            target_resource=f"resource-{i}",
            severity=SecurityEventSeverity.LOW,
            timestamp_epoch_sec=now,
        )
        for i in range(5)
    ]
    report = engine.ingest_batch(events)
    assert report.accepted_events == 5
    assert report.threat_velocity_score == 1.0
    assert report.anomaly_flagged is True


def test_streaming_audit_dependency_failure_handling():
    """5. Failure handling: Enforces batch limits and invalid input types with clear errors."""
    engine = StreamingAuditIngestionEngine(max_batch_size=10)

    # Exceeding batch size
    large_batch = [
        StreamingSecurityEvent(
            event_id=f"ev-large-{i}",
            event_type=AuditEventType.TOKEN_ANOMALY,
            actor=f"user-{i}@corp.internal",
            target_resource="res",
            severity=SecurityEventSeverity.LOW,
            timestamp_epoch_sec=time.time(),
        )
        for i in range(15)
    ]

    with pytest.raises(ValueError, match="exceeds maximum allowed"):
        engine.ingest_batch(large_batch)

    # Non-list input
    with pytest.raises(TypeError, match="events must be a list"):
        engine.ingest_batch("not-a-list")  # type: ignore


def test_streaming_audit_invariance_and_deduplication():
    """6. Invariance:
    - Ingesting identical events deduplicates them deterministically.
    - Threat velocity score is strictly bounded in [0.0, 1.0].
    - Batch digest is a deterministic 64-char hex string.
    """
    engine = StreamingAuditIngestionEngine(velocity_threshold_per_window=10)
    now = time.time()

    event = StreamingSecurityEvent(
        event_id="ev-repeat-1",
        event_type=AuditEventType.CROSS_PROJECT_IMPERSONATION,
        actor="sa-cross@project-a.iam.gserviceaccount.com",
        target_resource="projects/project-b",
        severity=SecurityEventSeverity.HIGH,
        timestamp_epoch_sec=now,
    )

    # First ingestion
    report1 = engine.ingest_batch([event])
    assert report1.accepted_events == 1
    assert report1.deduplicated_events == 0

    # Second ingestion of identical event
    report2 = engine.ingest_batch([event])
    assert report2.accepted_events == 0
    assert report2.deduplicated_events == 1

    # Invariance properties
    assert 0.0 <= report1.threat_velocity_score <= 1.0
    assert 0.0 <= report2.threat_velocity_score <= 1.0
    assert len(report1.batch_digest) == 64
    assert len(report2.batch_digest) == 64
