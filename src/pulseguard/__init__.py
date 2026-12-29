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
from .normalizer import load_events, normalize_event
from .risk_engine import RiskConfig, score_risk_objects
from .rule_engine import evaluate_event, evaluate_rules, load_rules

__all__ = [
    "__version__",
    "DetectionHit",
    "DetectionRule",
    "LedgerEntry",
    "NormalizedEvent",
    "RiskConfig",
    "RiskObject",
    "SecurityIncident",
    "Severity",
    "evaluate_event",
    "evaluate_rules",
    "load_events",
    "load_rules",
    "normalize_event",
    "score_risk_objects",
]
