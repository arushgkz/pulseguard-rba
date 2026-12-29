"""Incident report generators for Markdown and standalone HTML output."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Iterable

from .models import SecurityIncident


def render_markdown_report(
    incidents: Iterable[SecurityIncident],
    *,
    total_events: int,
    raw_hits: int,
    suppressed_hits: int,
    ledger_head: str = "",
) -> str:
    """Render correlated SOC incidents as a Markdown triage report."""
    inc_list = list(incidents)
    reduction_pct = (
        round((1.0 - (len(inc_list) / raw_hits)) * 100.0, 1) if raw_hits else 0.0
    )

    lines: list[str] = [
        "# PulseGuard RBA — Incident Triage Report",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Telemetry events analyzed | {total_events} |",
        f"| Raw rule hits | {raw_hits} |",
        f"| Suppressed / deduplicated hits | {suppressed_hits} |",
        f"| Correlated incidents promoted | {len(inc_list)} |",
        f"| Alert noise reduction | **{reduction_pct}%** |",
    ]
    if ledger_head:
        lines.append(f"| Audit ledger head SHA-256 | `{ledger_head[:16]}...` |")
    lines.append("")

    if not inc_list:
        lines.append("_No incidents crossed the configured correlation thresholds._")
        return "\n".join(lines) + "\n"

    for inc in inc_list:
        chain = " → ".join(t.replace("_", " ").title() for t in inc.tactics_ordered) or "Unmapped"
        lines.extend(
            [
                f"## [{inc.severity.value.upper()}] {inc.incident_id}: {inc.title}",
                "",
                f"- **Entity:** `{inc.entity_key}`",
                f"- **Risk Score:** `{inc.risk_score:.1f}`",
                f"- **Kill Chain:** {chain}",
                f"- **Techniques:** {', '.join(f'`{t}`' for t in inc.techniques) or 'N/A'}",
                f"- **Time Window:** `{inc.first_seen.isoformat()}` → `{inc.last_seen.isoformat()}`",
                "",
                f"> {inc.summary}",
                "",
            ]
        )
        if inc.false_positive_hints:
            lines.append("### False-Positive Checks")
            for hint in inc.false_positive_hints:
                lines.append(f"- {hint}")
            lines.append("")
        if inc.recommended_actions:
            lines.append("### Recommended Analyst Actions")
            for action in inc.recommended_actions:
                lines.append(f"- {action}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_html_report(
    incidents: Iterable[SecurityIncident],
    *,
    total_events: int,
    raw_hits: int,
    suppressed_hits: int,
    ledger_head: str = "",
) -> str:
    """Render a clean, self-contained HTML triage dashboard (no external assets)."""
    inc_list = list(incidents)
    reduction_pct = (
        round((1.0 - (len(inc_list) / raw_hits)) * 100.0, 1) if raw_hits else 0.0
    )

    cards_html: list[str] = []
    for inc in inc_list:
        sev = inc.severity.value.lower()
        tactics_pills = "".join(
            f'<span class="pill">{html.escape(t.replace("_", " ").title())}</span>'
            for t in inc.tactics_ordered
        )
        tech_pills = "".join(
            f'<span class="tech">{html.escape(t)}</span>' for t in inc.techniques
        )
        fp_items = "".join(f"<li>{html.escape(h)}</li>" for h in inc.false_positive_hints)
        act_items = "".join(f"<li>{html.escape(a)}</li>" for a in inc.recommended_actions)
        cards_html.append(
            f"""
            <article class="card sev-{html.escape(sev)}">
              <div class="card-head">
                <span class="badge badge-{html.escape(sev)}">{html.escape(sev.upper())}</span>
                <strong>{html.escape(inc.incident_id)}</strong>
                <span class="score">Risk {inc.risk_score:.1f}</span>
              </div>
              <h3>{html.escape(inc.title)}</h3>
              <p class="summary">{html.escape(inc.summary)}</p>
              <div class="row">{tactics_pills} {tech_pills}</div>
              <div class="grid">
                <div><h4>Recommended Actions</h4><ul>{act_items or '<li>Review matched telemetry.</li>'}</ul></div>
                <div><h4>False-Positive Checks</h4><ul>{fp_items or '<li>None listed.</li>'}</ul></div>
              </div>
            </article>
            """
        )

    ledger_html = (
        f'<div class="meta">Audit ledger SHA-256 head: <code>{html.escape(ledger_head[:24])}…</code></div>'
        if ledger_head
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>PulseGuard RBA Triage Report</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }}
    .wrap {{ max-width: 980px; margin: 0 auto; }}
    h1 {{ margin: 0 0 .25rem; font-size: 1.75rem; }}
    .meta {{ color: #94a3b8; font-size: .9rem; margin-bottom: 1.25rem; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: .75rem; margin: 1.25rem 0 1.75rem; }}
    .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: .6rem; padding: .9rem; }}
    .kpi .label {{ color: #94a3b8; font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; }}
    .kpi .val {{ font-size: 1.5rem; font-weight: 700; margin-top: .25rem; color: #f8fafc; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-left: 5px solid #64748b; border-radius: .6rem; padding: 1.1rem 1.25rem; margin-bottom: 1rem; }}
    .card.sev-critical {{ border-left-color: #ef4444; }}
    .card.sev-high {{ border-left-color: #f97316; }}
    .card.sev-medium {{ border-left-color: #eab308; }}
    .card-head {{ display: flex; gap: .6rem; align-items: center; margin-bottom: .4rem; }}
    .score {{ margin-left: auto; font-weight: 600; color: #cbd5e1; }}
    .badge {{ font-size: .7rem; font-weight: 700; padding: .15rem .45rem; border-radius: .3rem; }}
    .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
    .badge-high {{ background: #7c2d12; color: #fed7aa; }}
    .badge-medium {{ background: #713f12; color: #fef08a; }}
    .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
    .summary {{ color: #cbd5e1; font-size: .92rem; margin: .4rem 0 .8rem; }}
    .row {{ display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: .8rem; }}
    .pill {{ background: #334155; color: #f1f5f9; font-size: .75rem; padding: .2rem .55rem; border-radius: 999px; }}
    .tech {{ background: #0c4a6e; color: #bae6fd; font-size: .75rem; padding: .2rem .5rem; border-radius: .3rem; font-family: monospace; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 1rem; }}
    h4 {{ margin: .25rem 0 .4rem; font-size: .85rem; color: #94a3b8; text-transform: uppercase; }}
    ul {{ margin: 0; padding-left: 1.15rem; font-size: .9rem; color: #e2e8f0; }}
    code {{ background: #0f172a; padding: .1rem .3rem; border-radius: .25rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>PulseGuard RBA — Incident Triage Report</h1>
    {ledger_html}
    <section class="kpis">
      <div class="kpi"><div class="label">Events</div><div class="val">{total_events}</div></div>
      <div class="kpi"><div class="label">Raw Hits</div><div class="val">{raw_hits}</div></div>
      <div class="kpi"><div class="label">Suppressed / Dedup</div><div class="val">{suppressed_hits}</div></div>
      <div class="kpi"><div class="label">Incidents</div><div class="val">{len(inc_list)}</div></div>
      <div class="kpi"><div class="label">Noise Reduction</div><div class="val">{reduction_pct}%</div></div>
    </section>
    {''.join(cards_html) or '<p>No incidents crossed promotion thresholds.</p>'}
  </div>
</body>
</html>
"""


def write_report(content: str, path: str | Path) -> Path:
    """Write a rendered report to disk."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target
