"""Unit tests for Markdown/HTML report generation and sample attack chain."""

import tempfile
import unittest
from pathlib import Path

from pulseguard.correlator import correlate_incidents
from pulseguard.normalizer import load_events
from pulseguard.reporter import render_html_report, render_markdown_report, write_report
from pulseguard.risk_engine import score_risk_objects
from pulseguard.rule_engine import evaluate_rules, load_rules

ROOT = Path(__file__).resolve().parent.parent


class TestReporterAndSample(unittest.TestCase):
    def test_sample_attack_chain_end_to_end(self):
        events = load_events(ROOT / "examples" / "sample_attack_chain.jsonl")
        rules = load_rules(ROOT / "rules")
        raw_hits = evaluate_rules(events, rules)
        risk_objs = score_risk_objects(raw_hits)
        suppressed = sum(1 for o in risk_objs for h in o.hits if h.suppressed)
        incidents = correlate_incidents(risk_objs)

        self.assertGreaterEqual(len(incidents), 1)
        wkstn = [i for i in incidents if i.entity_key == "host:wkstn-fin-04"]
        self.assertEqual(len(wkstn), 1)
        self.assertEqual(
            wkstn[0].tactics_ordered,
            ["execution", "credential_access", "collection", "command_and_control"],
        )

        md = render_markdown_report(
            incidents,
            total_events=len(events),
            raw_hits=len(raw_hits),
            suppressed_hits=suppressed,
            ledger_head="abcdef1234567890",
        )
        self.assertIn("INC-", md)
        self.assertIn("Noise reduction", md.replace("noise reduction", "Noise reduction"))

        doc = render_html_report(
            incidents,
            total_events=len(events),
            raw_hits=len(raw_hits),
            suppressed_hits=suppressed,
            ledger_head="abcdef1234567890",
        )
        self.assertIn("<!doctype html>", doc)
        self.assertIn("WKSTN-FIN-04", doc.upper())

        with tempfile.TemporaryDirectory() as tmp:
            out = write_report(md, Path(tmp) / "report.md")
            self.assertTrue(out.exists())


if __name__ == "__main__":
    unittest.main()
