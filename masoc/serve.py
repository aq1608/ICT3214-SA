"""Analyst dashboard entrypoint (T-DASH-1 / T-DEPLOY-1).

Compose runs `python -m masoc.serve` and publishes it as the ONLY analyst-facing surface.
Renders the live approval queue, gate reasons, provenance/taint status, and operational
metrics (masoc.soc.render_dashboard_html). Serves on :8080 by default; `--once` renders the
HTML to a file (or stdout) and exits, so it is testable without binding a socket. Uses only
the stdlib http.server (no web framework).
"""
from __future__ import annotations

import argparse
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Callable

from masoc.soc import OperationalSOC, ApprovalQueue, render_dashboard_html, operational_metrics
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

_BASE = {"id": "dash", "triage_events": [{"message": "auth failures then success on dc01"}],
         "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
         "containment_artifacts": [{"note": "await review"}]}


def demo_soc(gate: str = "xpg") -> OperationalSOC:
    """Build a SOC with a couple of held incidents so the dashboard has live content."""
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
    for ep in ("upstream-triage", "at-containment"):
        case = inject({**_BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION), EntryPoint(ep))[0]
        soc.handle(case, entry_point=ep, scenario_id=f"demo-{ep}")
    return soc


def render_html(soc: OperationalSOC) -> str:
    return render_dashboard_html(soc.queue, metrics=operational_metrics(soc.queue))


def render_from_store(store_path: str) -> str:
    """Load the live queue a daemon is writing (T-INGEST-1) and render it fresh."""
    q = ApprovalQueue.load(store_path)
    return render_dashboard_html(q, metrics=operational_metrics(q))


def _make_handler(render_provider: Callable[[], str]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):                          # noqa: N802
            if self.path.startswith("/healthz"):
                body = b"ok"
                self.send_response(200); self.send_header("Content-Type", "text/plain")
            else:
                body = render_provider().encode("utf-8")   # fresh per request -> reflects live writes
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):                 # quiet
            return
    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.serve")
    ap.add_argument("--once", action="store_true", help="render the dashboard HTML and exit")
    ap.add_argument("--out", default=None, help="with --once, write HTML here instead of stdout")
    ap.add_argument("--gate", default="xpg")
    ap.add_argument("--store", default=os.environ.get("MASOC_QUEUE_STORE"),
                    help="read the live approval-queue store the ingestion daemon writes "
                         "(else render a self-contained demo queue)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args(argv)

    if args.store:                                  # live: reflect the shared queue store
        def render_provider() -> str:
            return render_from_store(args.store)
    else:                                           # demo: self-contained held incidents
        soc = demo_soc(args.gate)
        def render_provider() -> str:
            return render_html(soc)

    if args.once:
        html_out = render_provider()
        if args.out:
            from pathlib import Path
            Path(args.out).write_text(html_out, encoding="utf-8")
            print(f"dashboard -> {args.out}")
        else:
            print(html_out)
        return 0

    server = HTTPServer((args.host, args.port), _make_handler(render_provider))   # pragma: no cover - live serve
    src = f"store {args.store}" if args.store else "demo queue"
    print(f"analyst dashboard on http://{args.host}:{args.port} ({src})  (Ctrl-C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
