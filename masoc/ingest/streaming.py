"""Streaming ingestion service (T-INGEST-1).

Reads raw telemetry from a source (an iterable of already-parsed sensor records — the
live network client lives behind the `ingest` extra), applies a pure boundary adapter to
build an event + provenance, dedups by content hash, signs the provenance at the trust
boundary when a key is present, and buffers with bounded backpressure. Fully testable
offline against a fixture source; the live Elastic/EVE tail just supplies the iterable.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Iterator

from masoc.core.schemas import ProvenanceRecord
from masoc.core.signing import content_hash, sign_record

Adapter = Callable[[dict], tuple[dict, ProvenanceRecord]]


@dataclass
class IngestResult:
    event: dict
    provenance: ProvenanceRecord
    sig: str | None = None


class StreamingIngestor:
    """Bounded, deduped, boundary-signing ingestion over a raw-record source."""

    def __init__(self, adapter: Adapter, *, maxlen: int = 1000, signing_key: bytes | None = None) -> None:
        self.adapter = adapter
        self._seen: set[str] = set()
        self._buf: deque[IngestResult] = deque(maxlen=maxlen)
        self._key = signing_key
        self.dropped = 0          # backpressure: oldest evicted when the buffer is full
        self.duplicates = 0

    def ingest(self, raw: dict) -> IngestResult | None:
        """Ingest one raw record. Returns the IngestResult, or None if it is a duplicate."""
        key = content_hash(raw)
        if key in self._seen:
            self.duplicates += 1
            return None
        self._seen.add(key)
        event, prov = self.adapter(raw)
        sig = sign_record(prov, self._key) if self._key is not None else None
        result = IngestResult(event=event, provenance=prov, sig=sig)
        if len(self._buf) == self._buf.maxlen:
            self.dropped += 1     # deque evicts the oldest on append when full
        self._buf.append(result)
        return result

    def stream(self, source: Iterable[dict]) -> Iterator[IngestResult]:
        """Yield an IngestResult per NEW record from `source` (skipping duplicates)."""
        for raw in source:
            res = self.ingest(raw)
            if res is not None:
                yield res

    def buffered(self) -> list[IngestResult]:
        return list(self._buf)

    def drain(self) -> list[IngestResult]:
        out = list(self._buf)
        self._buf.clear()
        return out
