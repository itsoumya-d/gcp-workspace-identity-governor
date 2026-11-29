"""Event-driven streaming security audit and telemetry ingestion engine.

Processes streaming identity events, anomalous privilege escalation spikes,
and service account access patterns with sliding-window velocity scoring,
deterministic event deduplication, and cryptographic audit hashing.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Set, Tuple


class SecurityEventSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AuditEventType(str, Enum):
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    CROSS_PROJECT_IMPERSONATION = "CROSS_PROJECT_IMPERSONATION"
    BREAK_GLASS_SESSION = "BREAK_GLASS_SESSION"
    TOKEN_ANOMALY = "TOKEN_ANOMALY"
    KEY_CREATION = "KEY_CREATION"


@dataclass
class StreamingSecurityEvent:
    event_id: str
    event_type: AuditEventType
    actor: str
    target_resource: str
    severity: SecurityEventSeverity
    timestamp_epoch_sec: float
    metadata: Dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Content-addressable SHA-256 fingerprint for deduplication."""
        raw = f"{self.event_type.value}:{self.actor}:{self.target_resource}:{self.severity.value}:{self.timestamp_epoch_sec}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class IngestionBatchReport:
    total_events: int
    accepted_events: int
    deduplicated_events: int
    threat_velocity_score: float  # 0.0 to 1.0
    highest_severity: SecurityEventSeverity
    anomaly_flagged: bool
    batch_digest: str
    errors: List[str] = field(default_factory=list)


class StreamingAuditIngestionEngine:
    """Ingests streaming security and identity events with sliding window threat velocity scoring."""

    def __init__(
        self,
        velocity_threshold_per_window: int = 10,
        window_duration_seconds: float = 60.0,
        max_batch_size: int = 500,
    ) -> None:
        if velocity_threshold_per_window <= 0:
            raise ValueError(f"velocity_threshold_per_window must be positive, got {velocity_threshold_per_window}")
        if window_duration_seconds <= 0:
            raise ValueError(f"window_duration_seconds must be positive, got {window_duration_seconds}")
        if max_batch_size <= 0:
            raise ValueError(f"max_batch_size must be positive, got {max_batch_size}")

        self.velocity_threshold = velocity_threshold_per_window
        self.window_duration = window_duration_seconds
        self.max_batch_size = max_batch_size
        self._seen_fingerprints: Set[str] = set()
        self._sliding_window_events: List[Tuple[float, SecurityEventSeverity]] = []

    def ingest_batch(self, events: List[StreamingSecurityEvent]) -> IngestionBatchReport:
        """Process an incoming batch of security events with deduplication and threat scoring."""
        if not isinstance(events, list):
            raise TypeError(f"events must be a list, got {type(events).__name__}")
        if len(events) > self.max_batch_size:
            raise ValueError(f"Batch size {len(events)} exceeds maximum allowed {self.max_batch_size}")

        if not events:
            return IngestionBatchReport(
                total_events=0,
                accepted_events=0,
                deduplicated_events=0,
                threat_velocity_score=0.0,
                highest_severity=SecurityEventSeverity.LOW,
                anomaly_flagged=False,
                batch_digest=hashlib.sha256(b"empty_batch").hexdigest(),
                errors=[],
            )

        now = time.time()
        accepted = 0
        deduped = 0
        errors: List[str] = []
        severities: List[SecurityEventSeverity] = []

        for idx, ev in enumerate(events):
            if not isinstance(ev, StreamingSecurityEvent):
                errors.append(f"Item at index {idx} is not a StreamingSecurityEvent")
                continue
            if not ev.event_id or not ev.event_id.strip():
                errors.append(f"Event at index {idx} has missing or empty event_id")
                continue
            if not ev.actor or not ev.actor.strip():
                errors.append(f"Event at index {idx} has missing or empty actor")
                continue
            if ev.timestamp_epoch_sec < 0:
                errors.append(f"Event {ev.event_id} has negative timestamp")
                continue

            fp = ev.fingerprint()
            if fp in self._seen_fingerprints:
                deduped += 1
                continue

            self._seen_fingerprints.add(fp)
            accepted += 1
            severities.append(ev.severity)
            self._sliding_window_events.append((ev.timestamp_epoch_sec, ev.severity))

        # Evict events outside current sliding window
        window_start = now - self.window_duration
        self._sliding_window_events = [
            (ts, sev) for ts, sev in self._sliding_window_events if ts >= window_start
        ]

        # Calculate threat velocity score
        window_count = len(self._sliding_window_events)
        raw_velocity = window_count / self.velocity_threshold
        threat_score = min(1.0, round(raw_velocity, 3))

        # Determine highest severity
        severity_ranks = {
            SecurityEventSeverity.LOW: 1,
            SecurityEventSeverity.MEDIUM: 2,
            SecurityEventSeverity.HIGH: 3,
            SecurityEventSeverity.CRITICAL: 4,
        }
        highest = SecurityEventSeverity.LOW
        if severities:
            highest = max(severities, key=lambda s: severity_ranks[s])

        # Anomaly is flagged if threat_score >= 1.0 or any CRITICAL event accepted
        anomaly = threat_score >= 1.0 or highest == SecurityEventSeverity.CRITICAL

        # Deterministic batch digest
        digest_payload = {
            "total": len(events),
            "accepted": accepted,
            "deduped": deduped,
            "highest": highest.value,
            "threat_score": threat_score,
            "event_ids": [ev.event_id for ev in events if isinstance(ev, StreamingSecurityEvent)],
        }
        digest = hashlib.sha256(json.dumps(digest_payload, sort_keys=True).encode("utf-8")).hexdigest()

        return IngestionBatchReport(
            total_events=len(events),
            accepted_events=accepted,
            deduplicated_events=deduped,
            threat_velocity_score=threat_score,
            highest_severity=highest,
            anomaly_flagged=anomaly,
            batch_digest=digest,
            errors=errors,
        )
