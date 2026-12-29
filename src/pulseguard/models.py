"""Core data models for PulseGuard RBA & MITRE ATT&CK correlation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Normalized severity levels mapped to base risk scores."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def base_score(self) -> float:
        return {
            Severity.INFORMATIONAL: 5.0,
            Severity.LOW: 15.0,
            Severity.MEDIUM: 30.0,
            Severity.HIGH: 55.0,
            Severity.CRITICAL: 80.0,
        }[self]


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO-8601 timestamps into timezone-aware UTC datetimes."""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class NormalizedEvent:
    """Vendor-agnostic security telemetry event."""

    event_id: str
    timestamp: datetime
    source: str
    category: str
    action: str
    host: str = "unknown"
    user: str = "unknown"
    src_ip: str = ""
    dst_ip: str = ""
    process: str = ""
    command_line: str = ""
    domain: str = ""
    status: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source": self.source,
            "category": self.category,
            "action": self.action,
            "host": self.host,
            "user": self.user,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "process": self.process,
            "command_line": self.command_line,
            "domain": self.domain,
            "status": self.status,
            **{k: v for k, v in self.raw.items() if k not in {
                "event_id", "timestamp", "source", "category", "action",
                "host", "user", "src_ip", "dst_ip", "process", "command_line",
                "domain", "status",
            }},
        }


@dataclass(frozen=True)
class DetectionRule:
    """Sigma-inspired Detection-as-Code rule."""

    rule_id: str
    title: str
    description: str
    level: Severity
    logsource: dict[str, str]
    detection: dict[str, Any]
    tactics: tuple[str, ...] = ()
    techniques: tuple[str, ...] = ()
    risk_score: float | None = None
    false_positives: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    status: str = "experimental"

    @property
    def effective_risk_score(self) -> float:
        return self.risk_score if self.risk_score is not None else self.level.base_score


@dataclass(frozen=True)
class DetectionHit:
    """A single rule match against a normalized telemetry event."""

    hit_id: str
    rule: DetectionRule
    event: NormalizedEvent
    risk_score: float
    matched_fields: dict[str, Any] = field(default_factory=dict)
    suppressed: bool = False
    suppression_reason: str = ""

    @property
    def entity_key(self) -> str:
        """Primary risk object key (prefers host, falls back to user or src_ip)."""
        if self.event.host and self.event.host != "unknown":
            return f"host:{self.event.host.lower()}"
        if self.event.user and self.event.user != "unknown":
            return f"user:{self.event.user.lower()}"
        if self.event.src_ip:
            return f"ip:{self.event.src_ip}"
        return "entity:unknown"


@dataclass
class RiskObject:
    """Aggregated risk profile for a single host, user, or IP."""

    entity_key: str
    total_score: float = 0.0
    decayed_score: float = 0.0
    criticality_multiplier: float = 1.0
    hits: list[DetectionHit] = field(default_factory=list)
    tactics: set[str] = field(default_factory=set)
    techniques: set[str] = field(default_factory=set)
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass
class SecurityIncident:
    """Correlated multi-stage incident promoted from one or more RiskObjects."""

    incident_id: str
    entity_key: str
    title: str
    severity: Severity
    risk_score: float
    tactics_ordered: list[str]
    techniques: list[str]
    hit_count: int
    unique_rule_count: int
    first_seen: datetime
    last_seen: datetime
    hits: list[DetectionHit] = field(default_factory=list)
    summary: str = ""
    false_positive_hints: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable record in the SHA-256 hash-chained decision ledger."""

    seq: int
    timestamp: str
    decision_type: str
    entity_key: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str
