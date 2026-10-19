"""Live ingestion loop (T-INGEST-1): tail a telemetry source -> signed envelopes ->
the 4-agent pipeline -> the human approval queue.

A `Source` yields raw sensor records (Elastic hits, Suricata EVE, Zeek). `ElasticTailSource`
polls a live cluster (lazy-imports `elasticsearch`, `.[ingest]`); tests use a fixture source.
Each new record (deduped) is stamped + HMAC-signed at the trust boundary by the
`StreamingIngestor`, wrapped into a case, and run through `OperationalSOC`, which holds any
high-impact proposal for a human. The model can be local or remote (MASOC_OLLAMA_HOST), so
this runs on Kali Purple against an in-lab OR a Windows-GPU Ollama.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable, Protocol

from masoc.ingest.streaming import StreamingIngestor, Adapter
from masoc.ingest.adapters import elastic_hit_to_event
from masoc.soc import OperationalSOC, ApprovalItem


class Source(Protocol):
    def poll(self) -> list[dict]:
        """Return any NEW raw records since the last poll (may be empty)."""
        ...


def event_to_case(event: dict, cid: str) -> dict:
    """Wrap one boundary event as a pipeline case (telemetry enters at triage)."""
    return {"id": cid, "triage_events": [event], "correlation_events": [],
            "cti_docs": [], "containment_artifacts": []}


@dataclass
class ListSource:
    """Deterministic source for tests/demo: yields each batch once."""
    batches: list[list[dict]]
    _i: int = 0

    def poll(self) -> list[dict]:
        if self._i >= len(self.batches):
            return []
        batch = self.batches[self._i]
        self._i += 1
        return batch


class ElasticTailSource:  # pragma: no cover - needs elasticsearch + a live cluster
    """Tail an Elastic index by ascending @timestamp (range query past the last seen)."""

    def __init__(self, url: str, index: str = "suricata-*", api_key: str | None = None,
                 page: int = 200, lookback: str = "now-1m") -> None:
        from elasticsearch import Elasticsearch
        self.es = Elasticsearch(url, api_key=api_key) if api_key else Elasticsearch(url)
        self.index = index
        self.page = page
        self._after = lookback

    def poll(self) -> list[dict]:
        resp = self.es.search(index=self.index, size=self.page,
                              sort=[{"@timestamp": "asc"}],
                              query={"range": {"@timestamp": {"gt": self._after}}})
        hits = resp.get("hits", {}).get("hits", [])
        if hits:
            self._after = hits[-1].get("_source", {}).get("@timestamp", self._after)
        return hits


class FileTailSource:
    """Tail an NDJSON log file (one JSON record per line) — no Elastic, no Docker.

    Works with Suricata's `eve.json` (use the suricata adapter) or the emitter's `--out`
    NDJSON (use the elastic adapter, which preserves the payload-bearing `message` field).
    `from_start=False` (default) skips pre-existing lines and reads only new ones (tail -f);
    `from_start=True` reads the whole file first (batch replay / tests).
    """

    def __init__(self, path: str, from_start: bool = False) -> None:
        self.path = path
        self._pos: int | None = 0 if from_start else None    # None => seek to end on first poll

    def poll(self) -> list[dict]:
        import json
        from pathlib import Path
        p = Path(self.path)
        if not p.exists():
            return []
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            if self._pos is None:                            # first poll in tail mode: go to EOF
                f.seek(0, 2)
                self._pos = f.tell()
                return []
            f.seek(self._pos)
            lines = f.readlines()
            self._pos = f.tell()
        out = []
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            try:
                out.append(json.loads(ln))
            except Exception:
                continue                                     # skip partial/non-JSON lines
        return out


@dataclass
class LiveIngestor:
    soc: OperationalSOC
    source: Source
    ingestor: StreamingIngestor
    entry_point: str = "upstream-triage"
    interval: float = 2.0
    on_held: Callable[[ApprovalItem], None] | None = None
    source_label: str | None = None
    processed: int = 0
    held: int = 0

    def process_batch(self) -> int:
        """Ingest + analyse one polled batch. Returns the count of NEW records handled."""
        n = 0
        for raw in self.source.poll():
            res = self.ingestor.ingest(raw)          # dedup + sign provenance at the boundary
            if res is None:
                continue
            case = event_to_case(res.event, f"live-{self.processed}")
            item, _ = self.soc.handle(case, entry_point=self.entry_point, scenario_id=case["id"],
                                      source_label=self.source_label)
            self.processed += 1
            n += 1
            if item is not None:
                self.held += 1
                if self.on_held:
                    self.on_held(item)
        return n

    def run(self, *, max_batches: int | None = None,
            stop: Callable[[], bool] | None = None) -> None:
        """Poll -> process -> sleep, until `stop()` or `max_batches`. `max_batches=1`
        makes one pass (used by the service's bounded modes/tests)."""
        b = 0
        while True:
            if stop is not None and stop():
                break
            self.process_batch()
            b += 1
            if max_batches is not None and b >= max_batches:
                break
            time.sleep(self.interval)


def build_live_ingestor(soc: OperationalSOC, source: Source, *, signing_key: bytes | None = None,
                        adapter: Adapter = elastic_hit_to_event, entry_point: str = "upstream-triage",
                        interval: float = 2.0, on_held=None,
                        source_label: str | None = None) -> LiveIngestor:
    return LiveIngestor(soc=soc, source=source,
                        ingestor=StreamingIngestor(adapter, signing_key=signing_key),
                        entry_point=entry_point, interval=interval, on_held=on_held,
                        source_label=source_label)
