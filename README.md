# PulseGuard RBA

> A zero-dependency Python **Risk-Based Alerting (RBA)**, **Sigma-compatible Detection-as-Code**, and **MITRE ATT&CK kill-chain correlation engine** with a **SHA-256 tamper-evident audit ledger**.

[![CI](https://github.com/arushgkz/pulseguard-rba/actions/workflows/ci.yml/badge.svg)](https://github.com/arushgkz/pulseguard-rba/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Why I Built This

Modern Security Operations Centers (SOCs) are moving away from noisy, one-event-one-alert rules toward **Risk-Based Alerting (RBA)** and **MITRE ATT&CK kill-chain correlation**. Platforms like Splunk Enterprise Security, Microsoft Sentinel, CrowdStrike Next-Gen SIEM, and Cortex XSIAM all rely on these concepts—but they are expensive, opaque, and hard to study deeply from the outside.

I built **PulseGuard RBA** from scratch using only Python's standard library so I could deeply understand the core engineering behind a modern SOC detection and triage pipeline—and share a clean, runnable, air-gapped tool that anyone can inspect, experiment with, and extend.

---

## The Problem I Solved

1. **Alert Fatigue & Burnout:** Firing a high-priority ticket for every single suspicious event floods analysts with duplicates and low-context alerts (industry studies consistently report 70%+ SOC analyst burnout).
2. **Disconnected Signals:** A single encoded PowerShell command, a suspicious DNS lookup, and a `procdump` against `lsass.exe` look like three separate medium/high alerts in isolation—when together they are clearly a **critical multi-stage intrusion**.
3. **Black-Box Triage Decisions:** When an automated tool suppresses, deduplicates, or escalates an alert, analysts and auditors need to know *why*—and be confident the decision record wasn't silently altered.
4. **Heavy Dependencies:** Many lab tools require Docker stacks, cloud API keys, or external LLMs just to run locally. PulseGuard runs completely offline with zero external packages.

---

## What I Learned

Building this project component by component taught me:
- **Telemetry Normalization:** How heterogeneous logs (Windows Sysmon, Linux SSH/auditd, AWS CloudTrail, DNS) can be mapped into a single vendor-agnostic schema without losing raw fields for rule matching.
- **Detection-as-Code Parsing:** How Sigma rule modifiers (`contains`, `startswith`, `endswith`, `re`, `cidr`, `all`) and boolean expressions (`and`, `or`, `not`, parentheses, `1 of prefix*`) work under the hood—including catching subtle regex word-boundary bugs around wildcards (`sel_*`).
- **Risk Scoring Math:** How sliding-window deduplication, asset/user criticality multipliers, and **exponential half-life time-decay** ($w = 0.5^{\Delta t / T_{1/2}}$) keep risk scores meaningful over time instead of letting stale noise accumulate forever.
- **Kill-Chain Correlation:** Why awarding a **tactic-diversity bonus** across distinct MITRE ATT&CK stages elevates real multi-step attacks above repetitive single-tactic false positives.
- **Cryptographic Auditability:** How SHA-256 hash chaining (`prev_hash -> entry_hash`) creates a lightweight, tamper-evident decision ledger that can detect even a single modified byte during verification.

---

## How It Helps Me & Others

- **For Me:** Strengthens my hands-on understanding of detection engineering, SIEM/RBA internals, MITRE ATT&CK mapping, clean modular Python architecture, automated testing, and CI/CD.
- **For SOC Analysts & Students:** Provides a transparent, offline sandbox to feed real or simulated JSON/JSONL logs, tweak detection rules, tune risk thresholds/half-lives, and immediately see how raw alerts collapse into cohesive attack stories.
- **For Small Security Teams & Labs:** Offers a lightweight, zero-cost, air-gapped building block that can be embedded into home labs, incident-response notebooks, purple-team exercises, or CI pipelines for regression-testing detection rules.

---

## Architecture

```mermaid
flowchart LR
    A["Raw Logs (JSON/JSONL)<br/>Sysmon • Linux SSH • CloudTrail • DNS"] --> B["Telemetry Normalizer<br/>(normalizer.py)"]
    B --> C["Sigma-Compatible Rule Engine<br/>(rule_engine.py + rules/)"]
    C --> D["RBA Scoring Engine<br/>Dedup • Allowlist • Decay • Criticality<br/>(risk_engine.py)"]
    D --> E["MITRE ATT&CK Correlator<br/>Sliding Window • Kill-Chain Order<br/>(correlator.py)"]
    E --> F["Reports & CLI<br/>JSON • Markdown • HTML<br/>(cli.py / reporter.py)"]
    D --> G["SHA-256 Audit Ledger<br/>Tamper-Evident JSONL<br/>(ledger.py)"]
    E --> G
```

---

## Quickstart

Requires **Python 3.10+**. No `pip install` needed.

```bash
git clone https://github.com/arushgkz/pulseguard-rba.git
cd pulseguard-rba

# Run the unit test suite (18 tests)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# List bundled MITRE ATT&CK detection rules
PYTHONPATH=src python3 -m pulseguard rules --rules rules

# Analyze the bundled simulated attack chain and generate reports + audit ledger
PYTHONPATH=src python3 -m pulseguard analyze \
  --events examples/sample_attack_chain.jsonl \
  --rules rules \
  --ledger /tmp/pulseguard.ledger.jsonl \
  --report-md /tmp/pulseguard-report.md \
  --report-html /tmp/pulseguard-report.html

# Cryptographically verify the decision audit ledger
PYTHONPATH=src python3 -m pulseguard verify-ledger --ledger /tmp/pulseguard.ledger.jsonl
```

### Real Output (Bundled Sample Dataset)

```text
PulseGuard RBA Summary: 12 events -> 9 raw hits (3 suppressed/deduped) -> 1 incident(s) [88.9% noise reduction]

[CRITICAL] INC-FB43D11A70 | Multi-stage attack chain on host:wkstn-fin-04 (Execution -> Credential Access -> Collection -> Command And Control)
  Score: 244.6 | Techniques: T1003.001, T1059.001, T1071.004, T1560.001
  4 active detection(s) across 4 rule(s) and 4 MITRE tactic(s) (Execution -> Credential Access -> Collection -> Command And Control). Base decayed risk: 199.6, tactic diversity bonus: +45.0, criticality multiplier: 1.00x.
  Next step: Consider immediate host/account containment pending triage confirmation.

Audit ledger saved to /tmp/pulseguard.ledger.jsonl (10 entries)
Ledger verified (10 entries, head=3cd352b2a904...)
```

---

## CLI Options

| Flag | Default | Purpose |
| --- | --- | --- |
| `--events` | *(required)* | Input JSON array or JSONL telemetry file |
| `--rules` | `rules` | Rule file or directory (`.json`, `.yml`, `.yaml`) |
| `--ledger` | — | Write SHA-256 hash-chained decision ledger (`.jsonl`) |
| `--report-md` | — | Write Markdown triage report |
| `--report-html` | — | Write standalone dark-mode HTML triage dashboard |
| `--risk-threshold` | `90.0` | Minimum effective risk score to promote an incident |
| `--min-tactics` | `2` | Minimum distinct MITRE tactics to promote a multi-stage chain |
| `--window-minutes` | `120.0` | Sliding correlation window in minutes |
| `--half-life-minutes` | `180.0` | Exponential time-decay half-life in minutes |
| `--dedup-window-minutes` | `15.0` | Suppress repeated `(entity, rule)` hits inside this window |
| `--criticality` | — | Asset/user multiplier (repeatable, e.g. `host:dc-01=1.8`) |
| `--allowlist-user/host/ip` | — | Suppress known benign actors with explicit ledger reasons |
| `--json` | `false` | Emit structured JSON output |

---

## Repository Structure

```text
pulseguard-rba/
├── .github/workflows/ci.yml        # GitHub Actions CI (Python 3.10–3.12 + CLI smoke test)
├── examples/
│   └── sample_attack_chain.jsonl   # Multi-source simulated attack-chain dataset
├── rules/                          # Starter Sigma-compatible MITRE ATT&CK rules
│   ├── cloudtrail_iam_backdoor.json
│   ├── dns_suspicious_c2_tld.json
│   ├── linux_ssh_brute_or_root.json
│   ├── sysmon_archive_exfil_prep.json
│   ├── sysmon_encoded_powershell.json
│   └── sysmon_lsass_access.json
├── src/pulseguard/
│   ├── models.py                   # Core data models & Severity enum
│   ├── normalizer.py               # Multi-source telemetry normalizer
│   ├── rule_engine.py              # Sigma-compatible rule loader & evaluator
│   ├── risk_engine.py              # RBA scoring, dedup, allowlist & time-decay
│   ├── correlator.py               # MITRE ATT&CK kill-chain correlator
│   ├── ledger.py                   # SHA-256 hash-chained decision ledger
│   ├── reporter.py                 # Markdown & standalone HTML report generators
│   ├── cli.py                      # argparse CLI interface
│   └── __main__.py                 # `python -m pulseguard` entry point
└── tests/                          # Zero-dependency unittest suite (18 tests)
```

---

## Milestones Completed
- [x] Core data models & multi-source telemetry normalizer (Sysmon, CloudTrail, Linux SSH/auditd, DNS)
- [x] Sigma-compatible Detection-as-Code rule engine & starter MITRE ATT&CK rules
- [x] Risk-Based Alerting (RBA) scoring engine with time-decay & asset criticality
- [x] MITRE ATT&CK kill-chain correlation engine
- [x] SHA-256 hash-chained decision audit ledger & CLI
- [x] Reports (Markdown/JSON/HTML), simulated attack-chain dataset, CI & full README

---

## Future Roadmap
- Cross-entity graph correlation (linking compromised user → source IP → pivoted host)
- Live syslog / stdin streaming mode for real-time lab ingestion
- Exportable MITRE ATT&CK Navigator JSON layer showing rule coverage

## License
[MIT](LICENSE)
