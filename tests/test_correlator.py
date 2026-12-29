"""Unit tests for the MITRE ATT&CK kill-chain correlator."""

import unittest
from datetime import datetime, timedelta, timezone

from pulseguard.correlator import CorrelationConfig, correlate_incidents
from pulseguard.models import DetectionHit, DetectionRule, NormalizedEvent, Severity
from pulseguard.risk_engine import RiskConfig, score_risk_objects


def _hit(rule_id: str, ts: datetime, host: str, score: float, tactics: tuple[str, ...], techniques: tuple[str, ...]):
    rule = DetectionRule(
        rule_id=rule_id,
        title=rule_id,
        description="",
        level=Severity.MEDIUM,
        logsource={"source": "sysmon"},
        detection={"condition": "selection"},
        tactics=tactics,
        techniques=techniques,
        risk_score=score,
    )
    event = NormalizedEvent(
        event_id=f"e-{rule_id}-{int(ts.timestamp())}",
        timestamp=ts,
        source="sysmon",
        category="process",
        action="process_create",
        host=host,
    )
    return DetectionHit(hit_id=f"h-{rule_id}", rule=rule, event=event, risk_score=score)


class TestCorrelator(unittest.TestCase):
    def test_multi_stage_kill_chain_promoted_and_ordered(self):
        base = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
        hits = [
            _hit("r-c2", base + timedelta(minutes=20), "wkstn-9", 35.0, ("command_and_control",), ("T1071.004",)),
            _hit("r-exec", base, "wkstn-9", 55.0, ("execution",), ("T1059.001",)),
            _hit("r-cred", base + timedelta(minutes=10), "wkstn-9", 80.0, ("credential_access",), ("T1003.001",)),
        ]
        risk_objs = score_risk_objects(hits, RiskConfig(), reference_time=base + timedelta(minutes=25))
        incidents = correlate_incidents(risk_objs, CorrelationConfig(risk_threshold=90.0, min_tactics=2))
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc.tactics_ordered, ["execution", "credential_access", "command_and_control"])
        self.assertIn(inc.severity, {Severity.HIGH, Severity.CRITICAL})
        self.assertGreater(inc.risk_score, risk_objs[0].decayed_score)
        self.assertTrue(len(inc.recommended_actions) >= 3)

    def test_low_risk_single_tactic_not_promoted(self):
        base = datetime(2026, 12, 28, 10, 0, tzinfo=timezone.utc)
        hits = [_hit("r-low", base, "wkstn-1", 20.0, ("execution",), ("T1059.001",))]
        risk_objs = score_risk_objects(hits, RiskConfig(), reference_time=base)
        incidents = correlate_incidents(risk_objs, CorrelationConfig(risk_threshold=90.0, min_tactics=2))
        self.assertEqual(incidents, [])


if __name__ == "__main__":
    unittest.main()
