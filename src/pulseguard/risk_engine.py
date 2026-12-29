"""Risk-Based Alerting (RBA) scoring, deduplication, and suppression engine.

Key capabilities:
- Repeated-alert deduplication within a configurable sliding window
- Allowlist suppression with explicit human-readable reasons
- Exponential half-life time-decay so stale signals fade naturally
- Asset / user criticality multipliers (e.g. domain controllers, prod bastions)
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Iterable

from .models import DetectionHit, RiskObject


@dataclass
class RiskConfig:
    """Configuration knobs for the RBA scoring engine."""

    half_life_minutes: float = 180.0
    dedup_window_minutes: float = 15.0
    default_criticality: float = 1.0
    entity_criticality: dict[str, float] = field(default_factory=dict)
    allowlist_users: set[str] = field(default_factory=set)
    allowlist_hosts: set[str] = field(default_factory=set)
    allowlist_ips: set[str] = field(default_factory=set)
    allowlist_domains: set[str] = field(default_factory=set)

    def criticality_for(self, entity_key: str) -> float:
        key_low = entity_key.lower()
        if key_low in {k.lower() for k in self.entity_criticality}:
            for k, v in self.entity_criticality.items():
                if k.lower() == key_low:
                    return max(0.1, float(v))
        raw_name = key_low.split(":", 1)[-1]
        for k, v in self.entity_criticality.items():
            if k.lower() == raw_name:
                return max(0.1, float(v))
        return self.default_criticality


def compute_time_decay(
    event_time: datetime,
    reference_time: datetime,
    half_life_minutes: float,
) -> float:
    """Return exponential decay factor in (0, 1] using the given half-life."""
    if half_life_minutes <= 0:
        return 1.0
    age_minutes = max(0.0, (reference_time - event_time).total_seconds() / 60.0)
    return 0.5 ** (age_minutes / half_life_minutes)


def _check_allowlist(hit: DetectionHit, config: RiskConfig) -> str:
    ev = hit.event
    user_low = ev.user.lower()
    host_low = ev.host.lower()
    domain_low = ev.domain.lower()

    if user_low in {u.lower() for u in config.allowlist_users}:
        return f"allowlisted_user:{ev.user}"
    if host_low in {h.lower() for h in config.allowlist_hosts}:
        return f"allowlisted_host:{ev.host}"
    if ev.src_ip and ev.src_ip in config.allowlist_ips:
        return f"allowlisted_ip:{ev.src_ip}"
    if domain_low and any(
        domain_low == d.lower() or domain_low.endswith("." + d.lower())
        for d in config.allowlist_domains
    ):
        return f"allowlisted_domain:{ev.domain}"
    return ""


def apply_suppression_and_dedup(
    hits: Iterable[DetectionHit],
    config: RiskConfig | None = None,
) -> list[DetectionHit]:
    """Return hits annotated with allowlist suppression and dedup flags."""
    cfg = config or RiskConfig()
    ordered = sorted(hits, key=lambda h: (h.event.timestamp, h.hit_id))
    dedup_window = timedelta(minutes=cfg.dedup_window_minutes)
    last_seen_by_key: dict[tuple[str, str], datetime] = {}

    processed: list[DetectionHit] = []
    for hit in ordered:
        allow_reason = _check_allowlist(hit, cfg)
        if allow_reason:
            processed.append(
                replace(hit, suppressed=True, suppression_reason=allow_reason)
            )
            continue

        dedup_key = (hit.entity_key, hit.rule.rule_id)
        prev_time = last_seen_by_key.get(dedup_key)
        if (
            prev_time is not None
            and cfg.dedup_window_minutes > 0
            and (hit.event.timestamp - prev_time) <= dedup_window
        ):
            processed.append(
                replace(
                    hit,
                    suppressed=True,
                    suppression_reason=(
                        f"duplicate_within_{int(cfg.dedup_window_minutes)}m"
                    ),
                )
            )
            continue

        last_seen_by_key[dedup_key] = hit.event.timestamp
        processed.append(hit)

    return processed


def score_risk_objects(
    hits: Iterable[DetectionHit],
    config: RiskConfig | None = None,
    reference_time: datetime | None = None,
) -> list[RiskObject]:
    """Aggregate, suppress, deduplicate, and decay-score hits into RiskObjects."""
    cfg = config or RiskConfig()
    annotated = apply_suppression_and_dedup(hits, cfg)
    if not annotated:
        return []

    ref_time = reference_time or max(h.event.timestamp for h in annotated)
    if ref_time.tzinfo is None:
        ref_time = ref_time.replace(tzinfo=timezone.utc)

    by_entity: dict[str, RiskObject] = {}
    for hit in annotated:
        key = hit.entity_key
        if key not in by_entity:
            by_entity[key] = RiskObject(
                entity_key=key,
                criticality_multiplier=cfg.criticality_for(key),
            )
        obj = by_entity[key]
        obj.hits.append(hit)

        ts = hit.event.timestamp
        if obj.first_seen is None or ts < obj.first_seen:
            obj.first_seen = ts
        if obj.last_seen is None or ts > obj.last_seen:
            obj.last_seen = ts

        if hit.suppressed:
            continue

        decay = compute_time_decay(ts, ref_time, cfg.half_life_minutes)
        weighted = hit.risk_score * obj.criticality_multiplier
        obj.total_score = round(obj.total_score + weighted, 2)
        obj.decayed_score = round(obj.decayed_score + (weighted * decay), 2)
        obj.tactics.update(hit.rule.tactics)
        obj.techniques.update(hit.rule.techniques)

    result = [obj for obj in by_entity.values() if obj.decayed_score > 0 or any(not h.suppressed for h in obj.hits)]
    result.sort(key=lambda o: (o.decayed_score, o.total_score, o.entity_key), reverse=True)
    return result


def collect_false_positive_hints(risk_obj: RiskObject) -> list[str]:
    """Collect deduplicated false-positive triage hints from active hits."""
    hints: list[str] = []
    seen: set[str] = set()
    for hit in risk_obj.hits:
        if hit.suppressed:
            continue
        for fp in hit.rule.false_positives:
            if fp not in seen:
                seen.add(fp)
                hints.append(f"[{hit.rule.rule_id}] {fp}")
    return hints
