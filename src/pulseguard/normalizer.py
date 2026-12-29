"""Telemetry normalization pipeline for heterogeneous SOC log sources.

Supports:
- Windows Sysmon / Security Event logs (JSON)
- Linux auth / SSH / auditd logs (JSON)
- AWS CloudTrail / IAM logs (JSON)
- DNS / HTTP Proxy logs (JSON)
- Generic normalized JSON events
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from .models import NormalizedEvent, parse_timestamp


def _stable_event_id(source: str, raw: dict[str, Any], index: int) -> str:
    explicit = raw.get("event_id") or raw.get("eventID") or raw.get("RecordID") or raw.get("id")
    if explicit:
        return str(explicit)
    canonical = json.dumps(raw, sort_keys=True, default=str)
    digest = hashlib.sha256(f"{source}:{index}:{canonical}".encode("utf-8")).hexdigest()[:12]
    return f"evt-{digest}"


def _detect_source(raw: dict[str, Any]) -> str:
    if raw.get("source"):
        return str(raw["source"]).lower()
    if "EventID" in raw or "Image" in raw or "CommandLine" in raw or "winlog" in raw:
        return "sysmon"
    if "eventSource" in raw and "amazonaws.com" in str(raw.get("eventSource", "")):
        return "cloudtrail"
    if "userIdentity" in raw and "eventName" in raw:
        return "cloudtrail"
    if "query_name" in raw or "rrname" in raw or "dns" in str(raw.get("category", "")).lower():
        return "dns"
    if "auditd" in str(raw.get("log_type", "")).lower() or "syscall" in raw:
        return "auditd"
    if "sshd" in str(raw.get("program", "")).lower() or "auth" in str(raw.get("log_type", "")).lower():
        return "linux_auth"
    return "generic"


def _normalize_sysmon(raw: dict[str, Any], index: int) -> NormalizedEvent:
    ts = raw.get("timestamp") or raw.get("UtcTime") or raw.get("@timestamp")
    event_id_num = str(raw.get("EventID", ""))
    action_map = {
        "1": "process_create",
        "3": "network_connect",
        "7": "image_load",
        "10": "process_access",
        "11": "file_create",
        "12": "registry_event",
        "13": "registry_value_set",
        "22": "dns_query",
    }
    action = str(raw.get("action") or action_map.get(event_id_num, f"event_{event_id_num or 'unknown'}"))
    category = str(raw.get("category") or (
        "network" if event_id_num in {"3", "22"} else "process"
    ))
    return NormalizedEvent(
        event_id=_stable_event_id("sysmon", raw, index),
        timestamp=parse_timestamp(ts),
        source="sysmon",
        category=category,
        action=action,
        host=str(raw.get("host") or raw.get("Computer") or raw.get("ComputerName") or "unknown"),
        user=str(raw.get("user") or raw.get("User") or "unknown"),
        src_ip=str(raw.get("src_ip") or raw.get("SourceIp") or ""),
        dst_ip=str(raw.get("dst_ip") or raw.get("DestinationIp") or ""),
        process=str(raw.get("process") or raw.get("Image") or ""),
        command_line=str(raw.get("command_line") or raw.get("CommandLine") or ""),
        domain=str(raw.get("domain") or raw.get("QueryName") or ""),
        status=str(raw.get("status") or ""),
        raw=raw,
    )


def _normalize_cloudtrail(raw: dict[str, Any], index: int) -> NormalizedEvent:
    user_identity = raw.get("userIdentity") if isinstance(raw.get("userIdentity"), dict) else {}
    user = (
        raw.get("user")
        or user_identity.get("userName")
        or user_identity.get("arn")
        or "unknown"
    )
    error_code = raw.get("errorCode", "")
    status = str(raw.get("status") or ("failure" if error_code else "success"))
    return NormalizedEvent(
        event_id=_stable_event_id("cloudtrail", raw, index),
        timestamp=parse_timestamp(raw.get("timestamp") or raw.get("eventTime")),
        source="cloudtrail",
        category=str(raw.get("category") or "cloud_iam"),
        action=str(raw.get("action") or raw.get("eventName") or "unknown"),
        host=str(raw.get("host") or raw.get("awsRegion") or "aws-global"),
        user=str(user),
        src_ip=str(raw.get("src_ip") or raw.get("sourceIPAddress") or ""),
        dst_ip=str(raw.get("dst_ip") or ""),
        process=str(raw.get("eventSource") or ""),
        command_line=str(raw.get("command_line") or ""),
        domain=str(raw.get("domain") or ""),
        status=status,
        raw=raw,
    )


def _normalize_linux(raw: dict[str, Any], source: str, index: int) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=_stable_event_id(source, raw, index),
        timestamp=parse_timestamp(raw.get("timestamp") or raw.get("@timestamp")),
        source=source,
        category=str(raw.get("category") or ("process" if source == "auditd" else "authentication")),
        action=str(raw.get("action") or raw.get("syscall") or raw.get("event") or "unknown"),
        host=str(raw.get("host") or raw.get("hostname") or "unknown"),
        user=str(raw.get("user") or raw.get("acct") or raw.get("uid") or "unknown"),
        src_ip=str(raw.get("src_ip") or raw.get("addr") or raw.get("rhost") or ""),
        dst_ip=str(raw.get("dst_ip") or ""),
        process=str(raw.get("process") or raw.get("exe") or raw.get("comm") or raw.get("program") or ""),
        command_line=str(raw.get("command_line") or raw.get("proctitle") or raw.get("cmdline") or ""),
        domain=str(raw.get("domain") or ""),
        status=str(raw.get("status") or raw.get("res") or ""),
        raw=raw,
    )


def _normalize_dns(raw: dict[str, Any], index: int) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=_stable_event_id("dns", raw, index),
        timestamp=parse_timestamp(raw.get("timestamp") or raw.get("@timestamp")),
        source="dns",
        category="network",
        action=str(raw.get("action") or "dns_query"),
        host=str(raw.get("host") or raw.get("client_host") or "unknown"),
        user=str(raw.get("user") or "unknown"),
        src_ip=str(raw.get("src_ip") or raw.get("client_ip") or ""),
        dst_ip=str(raw.get("dst_ip") or raw.get("answer_ip") or ""),
        process=str(raw.get("process") or ""),
        command_line="",
        domain=str(raw.get("domain") or raw.get("query_name") or raw.get("rrname") or ""),
        status=str(raw.get("status") or raw.get("rcode") or ""),
        raw=raw,
    )


def normalize_event(raw: dict[str, Any], index: int = 0) -> NormalizedEvent:
    """Normalize a single raw dictionary event into a NormalizedEvent."""
    if not isinstance(raw, dict):
        raise ValueError(f"Expected dict event at index {index}, got {type(raw).__name__}")
    source = _detect_source(raw)
    if source == "sysmon":
        return _normalize_sysmon(raw, index)
    if source == "cloudtrail":
        return _normalize_cloudtrail(raw, index)
    if source in {"auditd", "linux_auth"}:
        return _normalize_linux(raw, source, index)
    if source == "dns":
        return _normalize_dns(raw, index)
    return NormalizedEvent(
        event_id=_stable_event_id(source, raw, index),
        timestamp=parse_timestamp(raw.get("timestamp") or raw.get("@timestamp")),
        source=source,
        category=str(raw.get("category") or "generic"),
        action=str(raw.get("action") or "event"),
        host=str(raw.get("host") or "unknown"),
        user=str(raw.get("user") or "unknown"),
        src_ip=str(raw.get("src_ip") or ""),
        dst_ip=str(raw.get("dst_ip") or ""),
        process=str(raw.get("process") or ""),
        command_line=str(raw.get("command_line") or ""),
        domain=str(raw.get("domain") or ""),
        status=str(raw.get("status") or ""),
        raw=raw,
    )


def normalize_events(raw_events: Iterable[dict[str, Any]]) -> list[NormalizedEvent]:
    """Normalize an iterable of raw events and sort chronologically."""
    normalized = [normalize_event(raw, idx) for idx, raw in enumerate(raw_events)]
    normalized.sort(key=lambda e: (e.timestamp, e.event_id))
    return normalized


def load_events(path: str | Path) -> list[NormalizedEvent]:
    """Load and normalize events from a JSON array or JSONL file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError(f"Expected JSON array in {file_path}")
        return normalize_events(data)
    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at {file_path}:{line_no}: {exc}") from exc
        if isinstance(obj, dict):
            events.append(obj)
    return normalize_events(events)
