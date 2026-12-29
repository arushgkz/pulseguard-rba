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

__all__ = [
    "__version__",
    "DetectionHit",
    "DetectionRule",
    "LedgerEntry",
    "NormalizedEvent",
    "RiskObject",
    "SecurityIncident",
    "Severity",
    "load_events",
    "normalize_event",
]
