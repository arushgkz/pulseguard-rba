"""PulseGuard: Lightweight Risk-Based Alerting (RBA) & MITRE ATT&CK Correlation Engine."""

__version__ = "0.1.0"

from .models import (
    DetectionHit,
    DetectionRule,
    LedgerEntry,
    NormalizedEvent,
    RiskObject,
    SecurityIncident,
    Severity,
)
from .correlator import CorrelationConfig, correlate_incidents
from .ledger import AuditLedger
from .normalizer import load_events, normalize_event
from .reporter import render_html_report, render_markdown_report
from .risk_engine import RiskConfig, score_risk_objects
from .rule_engine import evaluate_event, evaluate_rules, load_rules

__all__ = [
    "__version__",
    "AuditLedger",
    "CorrelationConfig",
    "DetectionHit",
    "DetectionRule",
    "LedgerEntry",
    "NormalizedEvent",
    "RiskConfig",
    "RiskObject",
    "SecurityIncident",
    "Severity",
    "correlate_incidents",
    "evaluate_event",
    "evaluate_rules",
    "load_events",
    "load_rules",
    "normalize_event",
    "render_html_report",
    "render_markdown_report",
    "score_risk_objects",
]
