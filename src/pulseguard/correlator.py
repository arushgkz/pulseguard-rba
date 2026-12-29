"""MITRE ATT&CK kill-chain correlation engine.

Promotes high-risk entities and multi-stage tactic progressions into cohesive
SecurityIncident objects so analysts investigate one attack story instead of
dozens of disconnected alerts.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable

from .models import DetectionHit, RiskObject, SecurityIncident, Severity
from .risk_engine import collect_false_positive_hints

MITRE_TACTIC_ORDER: list[str] = [
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
]

_TACTIC_RANK = {tactic: idx for idx, tactic in enumerate(MITRE_TACTIC_ORDER)}

_TACTIC_ACTIONS: dict[str, str] = {
    "initial_access": "Review entry point telemetry, phishing logs, and source IP reputation.",
    "execution": "Capture process tree, script block logs, and parent-child command lines.",
    "persistence": "Inspect newly created scheduled tasks, services, IAM keys, and startup entries.",
    "privilege_escalation": "Audit recent privilege grants, sudoers changes, and token impersonation.",
    "defense_evasion": "Verify EDR/AV health and check for tampered logging or obfuscated commands.",
    "credential_access": "Reset exposed credentials, revoke active sessions/tokens, and enforce MFA.",
    "discovery": "Check for internal scanning, BloodHound/AD enumeration, or unusual directory queries.",
    "lateral_movement": "Isolate pivoting hosts and review RDP/WinRM/SSH authentication paths.",
    "collection": "Identify staged archives or sensitive file access on endpoints and shares.",
    "command_and_control": "Block suspect domains/IPs at DNS/proxy and inspect outbound beacon intervals.",
    "exfiltration": "Check egress bytes, cloud storage uploads, and DLP alerts for data loss.",
    "impact": "Engage incident response containment and verify immutable backups.",
}


@dataclass
class CorrelationConfig:
    """Thresholds controlling when risk objects become analyst incidents."""

    risk_threshold: float = 90.0
    min_tactics: int = 2
    window_minutes: float = 120.0
    tactic_diversity_bonus: float = 15.0


def _order_tactics(tactics: Iterable[str]) -> list[str]:
    unique = {t.lower().strip() for t in tactics if t}
    return sorted(unique, key=lambda t: (_TACTIC_RANK.get(t, 999), t))


def _severity_from_score(score: float, tactic_count: int) -> Severity:
    if score >= 180 or (tactic_count >= 4 and score >= 120):
        return Severity.CRITICAL
    if score >= 120 or tactic_count >= 3:
        return Severity.HIGH
    if score >= 75 or tactic_count >= 2:
        return Severity.MEDIUM
    return Severity.LOW


def _recommended_actions(tactics: list[str], severity: Severity) -> list[str]:
    actions: list[str] = []
    if severity in {Severity.CRITICAL, Severity.HIGH}:
        actions.append("Consider immediate host/account containment pending triage confirmation.")
    for tactic in tactics:
        hint = _TACTIC_ACTIONS.get(tactic)
        if hint and hint not in actions:
            actions.append(hint)
    if not actions:
        actions.append("Review matched events and validate against expected administrative activity.")
    return actions


def _filter_window_hits(hits: list[DetectionHit], window_minutes: float) -> list[DetectionHit]:
    active = [h for h in hits if not h.suppressed]
    if not active or window_minutes <= 0:
        return active
    latest = max(h.event.timestamp for h in active)
    cutoff = latest - timedelta(minutes=window_minutes)
    return [h for h in active if h.event.timestamp >= cutoff]


def correlate_incidents(
    risk_objects: Iterable[RiskObject],
    config: CorrelationConfig | None = None,
) -> list[SecurityIncident]:
    """Correlate scored RiskObjects into prioritized SecurityIncidents."""
    cfg = config or CorrelationConfig()
    incidents: list[SecurityIncident] = []

    for obj in risk_objects:
        window_hits = _filter_window_hits(obj.hits, cfg.window_minutes)
        if not window_hits:
            continue

        tactics_ordered = _order_tactics(
            tactic for hit in window_hits for tactic in hit.rule.tactics
        )
        techniques = sorted(
            {tech for hit in window_hits for tech in hit.rule.techniques}
        )
        unique_rules = {hit.rule.rule_id for hit in window_hits}

        bonus = max(0, len(tactics_ordered) - 1) * cfg.tactic_diversity_bonus
        effective_score = round(obj.decayed_score + bonus, 2)

        should_promote = (
            effective_score >= cfg.risk_threshold
            or len(tactics_ordered) >= cfg.min_tactics
        )
        if not should_promote:
            continue

        first_seen = min(h.event.timestamp for h in window_hits)
        last_seen = max(h.event.timestamp for h in window_hits)
        severity = _severity_from_score(effective_score, len(tactics_ordered))

        chain_label = " -> ".join(t.replace("_", " ").title() for t in tactics_ordered) or "Unmapped"
        title = (
            f"Multi-stage attack chain on {obj.entity_key} ({chain_label})"
            if len(tactics_ordered) >= 2
            else f"Elevated risk activity on {obj.entity_key} ({chain_label})"
        )

        inc_digest = hashlib.sha256(
            f"{obj.entity_key}:{first_seen.isoformat()}:{len(window_hits)}".encode("utf-8")
        ).hexdigest()[:10]

        summary = (
            f"{len(window_hits)} active detection(s) across {len(unique_rules)} rule(s) "
            f"and {len(tactics_ordered)} MITRE tactic(s) ({chain_label}). "
            f"Base decayed risk: {obj.decayed_score:.1f}, tactic diversity bonus: +{bonus:.1f}, "
            f"criticality multiplier: {obj.criticality_multiplier:.2f}x."
        )

        incidents.append(
            SecurityIncident(
                incident_id=f"INC-{inc_digest.upper()}",
                entity_key=obj.entity_key,
                title=title,
                severity=severity,
                risk_score=effective_score,
                tactics_ordered=tactics_ordered,
                techniques=techniques,
                hit_count=len(window_hits),
                unique_rule_count=len(unique_rules),
                first_seen=first_seen,
                last_seen=last_seen,
                hits=window_hits,
                summary=summary,
                false_positive_hints=collect_false_positive_hints(obj),
                recommended_actions=_recommended_actions(tactics_ordered, severity),
            )
        )

    incidents.sort(key=lambda inc: (inc.risk_score, inc.hit_count, inc.incident_id), reverse=True)
    return incidents
