"""Unit tests for telemetry normalization."""

import json
import tempfile
import unittest
from pathlib import Path

from pulseguard.normalizer import load_events, normalize_event, normalize_events


class TestNormalizer(unittest.TestCase):
    def test_sysmon_process_create(self):
        raw = {
            "EventID": 1,
            "UtcTime": "2026-12-28T10:00:00Z",
            "Computer": "WKSTN-FIN-04",
            "User": "CORP\\alice",
            "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "CommandLine": "powershell.exe -enc SQBFAFgA",
        }
        evt = normalize_event(raw)
        self.assertEqual(evt.source, "sysmon")
        self.assertEqual(evt.category, "process")
        self.assertEqual(evt.action, "process_create")
        self.assertEqual(evt.host, "WKSTN-FIN-04")
        self.assertEqual(evt.user, "CORP\\alice")
        self.assertIn("-enc", evt.command_line)

    def test_cloudtrail_failure(self):
        raw = {
            "eventTime": "2026-12-28T10:05:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "198.51.100.42",
            "userIdentity": {"userName": "deploy-bot"},
            "errorCode": "AccessDenied",
        }
        evt = normalize_event(raw)
        self.assertEqual(evt.source, "cloudtrail")
        self.assertEqual(evt.status, "failure")
        self.assertEqual(evt.user, "deploy-bot")
        self.assertEqual(evt.src_ip, "198.51.100.42")

    def test_dns_query(self):
        raw = {
            "timestamp": "2026-12-28T10:02:00Z",
            "host": "WKSTN-FIN-04",
            "query_name": "c2-beacon.example-bad.invalid",
            "client_ip": "10.0.1.25",
            "rcode": "NOERROR",
        }
        evt = normalize_event(raw)
        self.assertEqual(evt.source, "dns")
        self.assertEqual(evt.domain, "c2-beacon.example-bad.invalid")
        self.assertEqual(evt.src_ip, "10.0.1.25")

    def test_linux_auth(self):
        raw = {
            "timestamp": "2026-12-28T09:59:00Z",
            "program": "sshd",
            "hostname": "prod-bastion-01",
            "user": "root",
            "rhost": "203.0.113.9",
            "event": "failed_login",
            "status": "failure",
        }
        evt = normalize_event(raw)
        self.assertEqual(evt.source, "linux_auth")
        self.assertEqual(evt.host, "prod-bastion-01")
        self.assertEqual(evt.action, "failed_login")

    def test_chronological_sort_and_jsonl_load(self):
        events = [
            {"timestamp": "2026-12-28T12:00:00Z", "host": "h1", "action": "b"},
            {"timestamp": "2026-12-28T11:00:00Z", "host": "h1", "action": "a"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "events.jsonl"
            p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
            loaded = load_events(p)
        self.assertEqual([e.action for e in loaded], ["a", "b"])
        self.assertEqual(len(normalize_events(events)), 2)


if __name__ == "__main__":
    unittest.main()
