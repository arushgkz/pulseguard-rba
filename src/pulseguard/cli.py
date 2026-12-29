"""Command-line interface for PulseGuard RBA."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .correlator import CorrelationConfig, correlate_incidents
from .ledger import AuditLedger
from .normalizer import load_events
from .reporter import render_html_report, render_markdown_report, write_report
from .risk_engine import RiskConfig, score_risk_objects
from .rule_engine import evaluate_rules, load_rules


def _parse_criticality(items: list[str] | None) -> dict[str, float]:
    mapping: dict[str, float] = {}
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"Invalid --criticality format '{item}', expected entity=multiplier")
        key, val = item.rsplit("=", 1)
        mapping[key.strip()] = float(val.strip())
    return mapping


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pulseguard",
        description="PulseGuard RBA: Risk-Based Alerting & MITRE ATT&CK Correlation Engine",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyze telemetry events and correlate incidents")
    p_analyze.add_argument("--events", required=True, help="Path to JSON or JSONL telemetry file")
    p_analyze.add_argument("--rules", default="rules", help="Path to rule file or directory")
    p_analyze.add_argument("--ledger", help="Optional path to write SHA-256 audit ledger JSONL")
    p_analyze.add_argument("--report-md", help="Optional path to write Markdown triage report")
    p_analyze.add_argument("--report-html", help="Optional path to write standalone HTML triage report")
    p_analyze.add_argument("--risk-threshold", type=float, default=90.0)
    p_analyze.add_argument("--min-tactics", type=int, default=2)
    p_analyze.add_argument("--window-minutes", type=float, default=120.0)
    p_analyze.add_argument("--half-life-minutes", type=float, default=180.0)
    p_analyze.add_argument("--dedup-window-minutes", type=float, default=15.0)
    p_analyze.add_argument("--criticality", action="append", help="Entity criticality, e.g. host:dc-01=1.8")
    p_analyze.add_argument("--allowlist-user", action="append", default=[])
    p_analyze.add_argument("--allowlist-host", action="append", default=[])
    p_analyze.add_argument("--allowlist-ip", action="append", default=[])
    p_analyze.add_argument("--json", action="store_true", help="Emit JSON output")

    p_verify = sub.add_parser("verify-ledger", help="Verify integrity of a decision audit ledger")
    p_verify.add_argument("--ledger", required=True, help="Path to ledger JSONL file")

    p_rules = sub.add_parser("rules", help="List loaded detection rules and MITRE mappings")
    p_rules.add_argument("--rules", default="rules", help="Path to rule file or directory")

    return parser


def _run_analyze(args: argparse.Namespace) -> int:
    events = load_events(args.events)
    rules = load_rules(args.rules)
    raw_hits = evaluate_rules(events, rules)

    risk_cfg = RiskConfig(
        half_life_minutes=args.half_life_minutes,
        dedup_window_minutes=args.dedup_window_minutes,
        entity_criticality=_parse_criticality(args.criticality),
        allowlist_users=set(args.allowlist_user),
        allowlist_hosts=set(args.allowlist_host),
        allowlist_ips=set(args.allowlist_ip),
    )
    risk_objects = score_risk_objects(raw_hits, risk_cfg)
    corr_cfg = CorrelationConfig(
        risk_threshold=args.risk_threshold,
        min_tactics=args.min_tactics,
        window_minutes=args.window_minutes,
    )
    incidents = correlate_incidents(risk_objects, corr_cfg)

    ledger = AuditLedger()
    suppressed_count = 0
    for obj in risk_objects:
        for hit in obj.hits:
            if hit.suppressed:
                suppressed_count += 1
                ledger.append(
                    "hit_suppressed",
                    hit.entity_key,
                    {
                        "hit_id": hit.hit_id,
                        "rule_id": hit.rule.rule_id,
                        "reason": hit.suppression_reason,
                    },
                    timestamp=hit.event.timestamp,
                )
            else:
                ledger.append(
                    "hit_scored",
                    hit.entity_key,
                    {
                        "hit_id": hit.hit_id,
                        "rule_id": hit.rule.rule_id,
                        "base_score": hit.risk_score,
                        "tactics": list(hit.rule.tactics),
                    },
                    timestamp=hit.event.timestamp,
                )

    for inc in incidents:
        ledger.append(
            "incident_promoted",
            inc.entity_key,
            {
                "incident_id": inc.incident_id,
                "severity": inc.severity.value,
                "risk_score": inc.risk_score,
                "tactics": inc.tactics_ordered,
                "techniques": inc.techniques,
            },
            timestamp=inc.last_seen,
        )

    ledger_path = None
    if args.ledger:
        ledger_path = str(ledger.save(args.ledger))

    active_hits = len(raw_hits) - suppressed_count
    if args.report_md:
        md = render_markdown_report(
            incidents,
            total_events=len(events),
            raw_hits=len(raw_hits),
            suppressed_hits=suppressed_count,
            ledger_head=ledger.head_hash,
        )
        write_report(md, args.report_md)
    if args.report_html:
        doc = render_html_report(
            incidents,
            total_events=len(events),
            raw_hits=len(raw_hits),
            suppressed_hits=suppressed_count,
            ledger_head=ledger.head_hash,
        )
        write_report(doc, args.report_html)

    reduction_pct = (
        round((1.0 - (len(incidents) / len(raw_hits))) * 100.0, 1)
        if raw_hits
        else 0.0
    )

    if args.json:
        payload = {
            "stats": {
                "events": len(events),
                "rules": len(rules),
                "raw_hits": len(raw_hits),
                "active_hits": active_hits,
                "suppressed_hits": suppressed_count,
                "incidents": len(incidents),
                "alert_reduction_pct": reduction_pct,
                "ledger_head": ledger.head_hash,
                "ledger_path": ledger_path,
            },
            "incidents": [
                {
                    "incident_id": i.incident_id,
                    "entity_key": i.entity_key,
                    "title": i.title,
                    "severity": i.severity.value,
                    "risk_score": i.risk_score,
                    "tactics": i.tactics_ordered,
                    "techniques": i.techniques,
                    "hit_count": i.hit_count,
                    "summary": i.summary,
                    "false_positive_hints": i.false_positive_hints,
                    "recommended_actions": i.recommended_actions,
                }
                for i in incidents
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(
        f"PulseGuard RBA Summary: {len(events)} events -> {len(raw_hits)} raw hits "
        f"({suppressed_count} suppressed/deduped) -> {len(incidents)} incident(s) "
        f"[{reduction_pct}% noise reduction]"
    )
    if not incidents:
        print("No incidents crossed promotion thresholds.")
    for inc in incidents:
        print(f"\n[{inc.severity.value.upper()}] {inc.incident_id} | {inc.title}")
        print(f"  Score: {inc.risk_score:.1f} | Techniques: {', '.join(inc.techniques) or 'N/A'}")
        print(f"  {inc.summary}")
        if inc.recommended_actions:
            print(f"  Next step: {inc.recommended_actions[0]}")
    if ledger_path:
        print(f"\nAudit ledger saved to {ledger_path} ({len(ledger)} entries)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return _run_analyze(args)

    if args.command == "verify-ledger":
        ledger = AuditLedger.load(Path(args.ledger))
        ok, msg = ledger.verify()
        print(msg)
        return 0 if ok else 2

    if args.command == "rules":
        rules = load_rules(args.rules)
        for rule in rules:
            techs = ", ".join(rule.techniques) or "-"
            print(f"{rule.rule_id:12s} | {rule.level.value:10s} | {rule.title} [{techs}]")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
