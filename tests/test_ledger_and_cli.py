"""Unit tests for the SHA-256 hash-chained audit ledger and CLI."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from pulseguard.cli import main as cli_main
from pulseguard.ledger import AuditLedger

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


class TestLedgerAndCLI(unittest.TestCase):
    def test_ledger_roundtrip_and_tamper_detection(self):
        ledger = AuditLedger()
        ledger.append("hit_scored", "host:wkstn-1", {"rule_id": "pg-win-001", "score": 55})
        ledger.append("incident_promoted", "host:wkstn-1", {"incident_id": "INC-1", "score": 140})
        ok, _ = ledger.verify()
        self.assertTrue(ok)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "audit.ledger.jsonl"
            ledger.save(p)
            loaded = AuditLedger.load(p)
            self.assertTrue(loaded.verify()[0])

            # Tamper with first entry payload
            lines = p.read_text(encoding="utf-8").splitlines()
            first = json.loads(lines[0])
            first["payload"]["score"] = 999
            lines[0] = json.dumps(first)
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")

            tampered = AuditLedger.load(p)
            ok, msg = tampered.verify()
            self.assertFalse(ok)
            self.assertIn("Tampered", msg)

    def test_cli_analyze_and_verify_ledger(self):
        events = [
            {
                "EventID": 1,
                "UtcTime": "2026-12-28T10:00:00Z",
                "Computer": "WKSTN-FIN-04",
                "User": "CORP\\alice",
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgA",
            },
            {
                "timestamp": "2026-12-28T10:05:00Z",
                "host": "WKSTN-FIN-04",
                "query_name": "c2-beacon.example.invalid",
                "client_ip": "10.0.1.25",
            },
            {
                "EventID": 1,
                "UtcTime": "2026-12-28T10:08:00Z",
                "Computer": "WKSTN-FIN-04",
                "User": "CORP\\alice",
                "Image": "C:\\Tools\\procdump.exe",
                "CommandLine": "procdump.exe -ma lsass.exe dump.dmp",
            },
        ]
        with tempfile.TemporaryDirectory() as tmp:
            ev_path = Path(tmp) / "events.jsonl"
            ledger_path = Path(tmp) / "out.ledger.jsonl"
            ev_path.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main([
                    "analyze",
                    "--events", str(ev_path),
                    "--rules", str(RULES_DIR),
                    "--ledger", str(ledger_path),
                    "--json",
                ])
            self.assertEqual(rc, 0)
            result = json.loads(buf.getvalue())
            self.assertEqual(result["stats"]["incidents"], 1)
            self.assertTrue(ledger_path.exists())

            vbuf = io.StringIO()
            with contextlib.redirect_stdout(vbuf):
                vrc = cli_main(["verify-ledger", "--ledger", str(ledger_path)])
            self.assertEqual(vrc, 0)
            self.assertIn("Ledger verified", vbuf.getvalue())


if __name__ == "__main__":
    unittest.main()
