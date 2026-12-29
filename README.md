# PulseGuard RBA

> Lightweight Risk-Based Alerting (RBA), Sigma-compatible detection engine, and MITRE ATT&CK kill-chain correlator with tamper-evident audit logging.

*🚧 Actively building in public milestone commits (10-minute cadence). Full documentation, architecture diagram, and reflections will be published with the final milestone.*

## Milestones
- [x] Core data models & multi-source telemetry normalizer (Sysmon, CloudTrail, Linux SSH/auditd, DNS)
- [x] Sigma-compatible Detection-as-Code rule engine & starter MITRE ATT&CK rules
- [x] Risk-Based Alerting (RBA) scoring engine with time-decay & asset criticality
- [x] MITRE ATT&CK kill-chain correlation engine
- [ ] SHA-256 hash-chained decision audit ledger & CLI
- [ ] Reports (Markdown/JSON/HTML), simulated attack-chain dataset, CI & full README
