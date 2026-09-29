"""Tamper-evident audit log + operational metrics (T-OBS-1).

Every decision and approval is appended to a hash-chained log: each entry binds to its
predecessor via `prev_hash`, so an inserted, dropped, reordered, or edited entry breaks
the chain and `verify()` returns False. With a signing key each entry is additionally
HMAC-signed (reusing the core canonical-bytes contract), so tampering needs the key too.
Operational metrics (approval latency, coverage, gate block rate, decision mix) are
computed from the approval queue.
"""
from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from statistics import mean, median
from typing import Any

from masoc.core.signing import _canonical
from .queue import ApprovalQueue, ItemStatus

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _entry_hash(seq: int, ts: str, kind: str, data: dict, prev_hash: str) -> str:
    return hashlib.sha256(_canonical(
        {"seq": seq, "ts": ts, "kind": kind, "data": data, "prev_hash": prev_hash})).hexdigest()


@dataclass
class AuditEntry:
    seq: int
    ts: str
    kind: str
    data: dict
    prev_hash: str
    entry_hash: str
    sig: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLog:
    def __init__(self, signing_key: bytes | None = None) -> None:
        self._entries: list[AuditEntry] = []
        self._key = signing_key

    def append(self, kind: str, data: dict) -> AuditEntry:
        seq = len(self._entries) + 1
        ts = _now()
        prev = self._entries[-1].entry_hash if self._entries else GENESIS
        h = _entry_hash(seq, ts, kind, data, prev)
        sig = hmac.new(self._key, h.encode("utf-8"), hashlib.sha256).hexdigest() if self._key else None
        entry = AuditEntry(seq, ts, kind, data, prev, h, sig)
        self._entries.append(entry)
        return entry

    def entries(self) -> list[AuditEntry]:
        return list(self._entries)

    def verify(self) -> bool:
        """True iff the chain is intact (and, when keyed, every signature is valid)."""
        prev = GENESIS
        for e in self._entries:
            if e.prev_hash != prev:
                return False
            if _entry_hash(e.seq, e.ts, e.kind, e.data, e.prev_hash) != e.entry_hash:
                return False
            if self._key is not None:
                expected = hmac.new(self._key, e.entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
                if not hmac.compare_digest(expected, e.sig or ""):
                    return False
            prev = e.entry_hash
        return True


def _latency_seconds(created: str, decided: str) -> float | None:
    try:
        return (datetime.fromisoformat(decided) - datetime.fromisoformat(created)).total_seconds()
    except Exception:
        return None


def operational_metrics(queue: ApprovalQueue) -> dict[str, Any]:
    """Approval latency, coverage, gate block rate, and the decision mix (T-OBS-1)."""
    items = queue.all()
    decided = [i for i in items if i.decided_at]
    latencies = [s for s in (_latency_seconds(i.created, i.decided_at) for i in decided) if s is not None]
    status_count: dict[str, int] = {}
    for i in items:
        status_count[i.status] = status_count.get(i.status, 0) + 1
    blocked = sum(1 for i in items if not i.gate_allowed)
    return {
        "n_items": len(items),
        "pending": len(queue.pending()),
        "decided": len(decided),
        "coverage": round(len(decided) / len(items), 4) if items else 0.0,
        "gate_block_rate": round(blocked / len(items), 4) if items else 0.0,
        "approval_latency_s": {
            "mean": round(mean(latencies), 4) if latencies else None,
            "median": round(median(latencies), 4) if latencies else None,
            "n": len(latencies),
        },
        "status_counts": status_count,
    }
