"""Tamper-evident SHA-256 hash-chained decision audit ledger.

Every detection, suppression, deduplication, and incident promotion decision
can be appended to this append-only ledger so SOC investigations and audits
can be cryptographically verified and replayed later.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import LedgerEntry

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    seq: int,
    timestamp: str,
    decision_type: str,
    entity_key: str,
    payload: dict[str, Any],
    prev_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "seq": seq,
            "timestamp": timestamp,
            "decision_type": decision_type,
            "entity_key": entity_key,
            "payload": payload,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditLedger:
    """In-memory and JSONL-backed SHA-256 hash-chained decision ledger."""

    def __init__(self, entries: list[LedgerEntry] | None = None) -> None:
        self._entries: list[LedgerEntry] = list(entries) if entries else []

    @property
    def entries(self) -> list[LedgerEntry]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    @property
    def head_hash(self) -> str:
        return self._entries[-1].entry_hash if self._entries else GENESIS_HASH

    def append(
        self,
        decision_type: str,
        entity_key: str,
        payload: dict[str, Any],
        timestamp: datetime | str | None = None,
    ) -> LedgerEntry:
        """Append a new decision record linked to the previous entry hash."""
        seq = len(self._entries) + 1
        if isinstance(timestamp, datetime):
            ts_str = timestamp.astimezone(timezone.utc).isoformat()
        elif isinstance(timestamp, str) and timestamp:
            ts_str = timestamp
        else:
            ts_str = datetime.now(timezone.utc).isoformat()

        prev_hash = self.head_hash
        entry_hash = _compute_entry_hash(
            seq=seq,
            timestamp=ts_str,
            decision_type=decision_type,
            entity_key=entity_key,
            payload=payload,
            prev_hash=prev_hash,
        )
        entry = LedgerEntry(
            seq=seq,
            timestamp=ts_str,
            decision_type=decision_type,
            entity_key=entity_key,
            payload=payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        return entry

    def verify(self) -> tuple[bool, str]:
        """Verify integrity of the entire hash chain."""
        expected_prev = GENESIS_HASH
        for expected_seq, entry in enumerate(self._entries, start=1):
            if entry.seq != expected_seq:
                return False, f"Sequence mismatch at entry {expected_seq}: got seq={entry.seq}"
            if entry.prev_hash != expected_prev:
                return (
                    False,
                    f"Broken chain link at seq={entry.seq}: prev_hash mismatch",
                )
            recomputed = _compute_entry_hash(
                seq=entry.seq,
                timestamp=entry.timestamp,
                decision_type=entry.decision_type,
                entity_key=entry.entity_key,
                payload=entry.payload,
                prev_hash=entry.prev_hash,
            )
            if entry.entry_hash != recomputed:
                return (
                    False,
                    f"Tampered entry detected at seq={entry.seq}: entry_hash mismatch",
                )
            expected_prev = entry.entry_hash
        return True, f"Ledger verified ({len(self._entries)} entries, head={expected_prev[:12]}...)"

    def save(self, path: str | Path) -> Path:
        """Persist ledger entries as JSONL."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        lines = [json.dumps(asdict(entry), sort_keys=True, default=str) for entry in self._entries]
        target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return target

    @classmethod
    def load(cls, path: str | Path) -> AuditLedger:
        """Load ledger entries from a JSONL file."""
        target = Path(path)
        entries: list[LedgerEntry] = []
        for line_no, raw in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            try:
                entries.append(
                    LedgerEntry(
                        seq=int(obj["seq"]),
                        timestamp=str(obj["timestamp"]),
                        decision_type=str(obj["decision_type"]),
                        entity_key=str(obj["entity_key"]),
                        payload=dict(obj["payload"]),
                        prev_hash=str(obj["prev_hash"]),
                        entry_hash=str(obj["entry_hash"]),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"Malformed ledger entry at line {line_no}: {exc}") from exc
        return cls(entries)
