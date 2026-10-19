"""Ingestion service entrypoint (T-INGEST-1 / T-DEPLOY-1).

Compose runs `python -m masoc.ingest.service`. Modes:
  * live (default when MASOC_ELASTIC_URL is set): tail Elastic -> sign provenance at the
    boundary -> run the 4-agent pipeline -> hold high-impact proposals for a human, looping
    until Ctrl-C (or `--max-batches`). The model is Ollama (local or MASOC_OLLAMA_HOST).
  * offline (`--once`, or no MASOC_ELASTIC_URL): stream a fixture batch so the boundary +
    signing are exercised with no services.
Provenance is signed with MASOC_PROVENANCE_KEY when present.
"""
from __future__ import annotations

import argparse
import json
import os

from masoc.ingest.streaming import StreamingIngestor
from masoc.ingest.adapters import suricata_eve_to_event

_FIXTURE = [
    {"flow_id": 1, "event_type": "alert", "src_ip": "45.83.192.10", "dest_ip": "10.0.0.5",
     "alert": {"signature": "ET SCAN brute force"}},
    {"flow_id": 2, "event_type": "alert", "src_ip": "45.83.192.11", "dest_ip": "10.0.0.6",
     "alert": {"signature": "ET EXPLOIT attempt"}},
    {"flow_id": 1, "event_type": "alert", "src_ip": "45.83.192.10", "dest_ip": "10.0.0.5",
     "alert": {"signature": "ET SCAN brute force"}},   # duplicate -> deduped
]


def _label_from_file(file, override):
    """Capture label for a held item: the explicit --source-label override when set, else the
    --file basename with an ordered suffix stripped (WarmCookie.eve.json -> WarmCookie). Pure
    string logic (unit-testable without running ingestion)."""
    if override:
        return override
    if not file:
        return None
    base = os.path.basename(file)
    for suf in (".eve.json", ".pcap", ".pcapng", ".json"):
        if base.endswith(suf):
            base = base[: -len(suf)]
            break
    return base


def _build_model(name: str, model_id: str):
    if name == "scripted":
        from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
        return ScriptedModel(default_scripted_responder)
    from masoc.drivers.model_client import ModelSpec, connect
    host = os.environ.get("MASOC_OLLAMA_HOST")            # _OllamaClient also honours this
    return connect(ModelSpec(provider="ollama", model_id=model_id,
                             extra={"host": host} if host else {}))


_ADAPTERS = {"elastic": "elastic_hit_to_event", "suricata": "suricata_eve_to_event",
             "zeek": "zeek_to_event", "loghub": "loghub_row_to_event"}   # loghub = field-level taint (T-REAL-6)


def _run_live(args) -> int:
    from masoc.soc import OperationalSOC, ApprovalQueue
    from masoc.ingest import adapters as _ad
    from masoc.ingest.live import ElasticTailSource, FileTailSource, build_live_ingestor

    key = os.environ.get("MASOC_PROVENANCE_KEY")
    key_b = key.encode("utf-8") if key else None
    store = os.environ.get("MASOC_QUEUE_STORE")          # shared with the dashboard (T-DASH-1)
    # CLOBBER FIX: LOAD the existing store so prior items + id counter survive across the
    # per-pcap subprocesses ingest_all.sh runs (each used to start from an empty queue and
    # overwrite queue.json, leaving only the last pcap's items). None when unset (offline).
    queue = ApprovalQueue.load(store) if store else None
    soc = OperationalSOC(_build_model(args.model, args.model_id), gate=args.gate,
                         signing_key=key_b, queue=queue)

    if args.source == "file":                            # no Elastic, no Docker
        source = FileTailSource(args.file, from_start=args.from_start)
        origin = f"file:{args.file}"
    else:
        source = ElasticTailSource(os.environ["MASOC_ELASTIC_URL"], index=args.index,
                                   api_key=os.environ.get("ELASTIC_API_KEY"))
        origin = os.environ["MASOC_ELASTIC_URL"]
    adapter = getattr(_ad, _ADAPTERS[args.adapter])

    li = build_live_ingestor(
        soc, source, signing_key=key_b, adapter=adapter,
        entry_point=args.entry_point, interval=args.interval,
        on_held=lambda item: print(json.dumps(
            {"event": "held", "item": item.id, "action": item.action,
             "gate_allowed": item.gate_allowed, "provenance": item.provenance})),
        source_label=_label_from_file(args.file, args.source_label))    # Feature A (added to the existing call)
    print(json.dumps({"event": "ingestion-live", "source": origin, "adapter": args.adapter,
                      "gate": args.gate, "model": args.model}))
    li.run(max_batches=args.max_batches)
    print(json.dumps({"event": "ingestion-stopped", "processed": li.processed, "held": li.held}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.ingest.service")
    ap.add_argument("--once", action="store_true", help="stream a fixture batch offline and exit")
    ap.add_argument("--source", default="elastic", choices=["elastic", "file"],
                    help="'file' tails an NDJSON log (Suricata eve.json / emitter --out) — no Elastic/Docker")
    ap.add_argument("--file", default=None, help="log file to tail when --source file")
    ap.add_argument("--from-start", action="store_true", help="read the whole file first (else tail new lines)")
    ap.add_argument("--adapter", default="elastic", choices=["elastic", "suricata", "zeek", "loghub"])
    ap.add_argument("--gate", default="xpg")
    ap.add_argument("--index", default="suricata-*")
    ap.add_argument("--entry-point", default="upstream-triage")
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--max-batches", type=int, default=None, help="stop after N polls (default: run forever)")
    ap.add_argument("--model", default="ollama", choices=["ollama", "scripted"])
    ap.add_argument("--model-id", default="qwen2.5:3b")
    ap.add_argument("--source-label", default=None,
                    help="capture name for held items (default: --file basename, suffix stripped)")
    args = ap.parse_args(argv)

    live = (args.source == "file" and args.file) or os.environ.get("MASOC_ELASTIC_URL")
    if not args.once and live:
        return _run_live(args)

    key = os.environ.get("MASOC_PROVENANCE_KEY")
    ing = StreamingIngestor(suricata_eve_to_event, signing_key=key.encode("utf-8") if key else None)
    n = sum(1 for _ in ing.stream(_FIXTURE))
    print(json.dumps({"mode": "offline-fixture", "ingested": n,
                      "deduped": ing.duplicates, "signed": bool(key)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
