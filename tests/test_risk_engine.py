"""Unit tests for the Risk-Based Alerting (RBA) scoring engine."""

import unittest
from datetime import datetime, timedelta, timezone

from pulseguard.models import DetectionHit, DetectionRule, NormalizedEvent, Severity
from pulseguard.risk_engine import (
    RiskConfig,
    apply_suppression_and_dedup,
    collect_false_positive_hints,
    compute_time_decay,
    score_risk_objects,
)


def _make_hit(
    rule_id: str,
    ts: datetime,
    host: str = "wkstn-01",
    user: str = "alice",
    risk_score: float = 40.0,
    tactics: tuple[str, ...] = ("execution",),
    techniques: tuple[str, ...] = ("T1059.001",),
    fp: tuple[str, ...] = ("Admin script",),
) -> DetectionHit:
    rule = DetectionRule(
        rule_id=rule_id,
        title=f"Rule {rule_id}",
        description="",
        level=Severity.MEDIUM,
        logsource={"source": "sysmon"},
        detection={"condition": "selection"},
        tactics=tactics,
        techniques=techniques,
        risk_score=risk_score,
        false_positives=fp,
    )
    event = NormalizedEvent(
        event_id=f"evt-{rule_id}-{int(ts.timestamp())}",
        timestamp=ts,
        source="sysmon",
        category="process",
        action="process_create",
        host=host,
        user=user,
    )
    return DetectionHit(
        hit_id=f"hit-{rule_id}-{int(ts.timestamp())}",
        rule=rule,
        event=event,
        risk_score=risk_score,
    )


class TestRiskEngine(unittest.TestCase):
    def test_time_decay_half_life(self):
        ref = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        self.assertAlmostEqual(compute_time_decay(ref, ref, 60.0), 1.0, places=5)
        self.assertAlmostEqual(
            compute_time_decay(ref - timedelta(minutes=60), ref, 60.0), 0.5, places=5
        )
        self.assertAlmostEqual(
            compute_time_decay(ref - timedelta(minutes=120), ref, 60.0), 0.25, places=5
        )

    def test_dedup_suppresses_burst_alerts(self):
        base = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
        hits = [
            _make_hit("r1", base),
            _make_hit("r1", base + timedelta(minutes=5)),
            _make_hit("r1", base + timedelta(minutes=25)),
        ]
        annotated = apply_suppression_and_dedup(hits, RiskConfig(dedup_window_minutes=15.0))
        self.assertFalse(annotated[0].suppressed)
        self.assertTrue(annotated[1].suppressed)
        self.assertIn("duplicate_within_15m", annotated[1].suppression_reason)
        self.assertFalse(annotated[2].suppressed)

    def test_allowlist_and_criticality_multiplier(self):
        base = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
        hits = [
            _make_hit("r1", base, host="dc-01", user="evil", risk_score=50.0),
            _make_hit("r1", base, host="wkstn-02", user="vuln-scanner", risk_score=50.0),
        ]
        cfg = RiskConfig(
            entity_criticality={"host:dc-01": 1.8},
            allowlist_users={"vuln-scanner"},
        )
        objects = score_risk_objects(hits, cfg, reference_time=base)
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0].entity_key, "host:dc-01")
        self.assertAlmostEqual(objects[0].decayed_score, 90.0, places=2)
        hints = collect_false_positive_hints(objects[0])
        self.assertEqual(hints, ["[r1] Admin script"])


if __name__ == "__main__":
    unittest.main()
