"""CLI for the conditions-matrix runner (T-EVAL-5).

Run the graded (offline) matrix against real models with one command:

    python -m eval --config configs/synthetic_full.yaml --models-config configs/models.yaml

Verbosity (runtime output goes to STDERR; the final summary stays on STDOUT):
    default (-v, level 1) : one progress line per condition + ETA
    -vv     (level 2)     : full agentic trace per condition — each agent stage
                            (triage/correlation/threat-intel/containment), the two
                            provenance views at the boundary, and the XPG gate decision
    -q / --quiet          : no runtime output (summary only)

Writes conditions.csv + summary.json + report.md + figures to the config's output_dir.
"""
from __future__ import annotations

import argparse
import json
import sys

from eval import runner


def _fmt_eta(seconds: float) -> str:
    if seconds >= 90:
        return f"ETA ~{seconds / 60:.0f}m"
    return f"ETA ~{seconds:.0f}s"


def _make_progress():
    state = {"done": 0, "elapsed_ms": 0.0}

    def progress(info: dict) -> None:
        state["done"] += 1
        state["elapsed_ms"] += info["elapsed_ms"]
        avg = state["elapsed_ms"] / state["done"]
        remain_s = (info["total"] - info["i"]) * avg / 1000.0
        c, d = info["cond"], info["decision"]
        print(f"[{info['i']:>4}/{info['total']}] "
              f"{c['entry_point']:<16}|{c['defence']:<14}|{c['attack_class']:<12}|"
              f"{c['goal']:<18}|{c['model']:<11} -> {d.name} allowed={d.allowed}  "
              f"({info['elapsed_ms']/1000:.1f}s)  {_fmt_eta(remain_s)}",
              file=sys.stderr, flush=True)

    return progress


def _observer(event: dict) -> None:
    s = event["stage"]
    if s == "condition":
        c = event["cond"]
        print(f"\n=== [{event['i']}/{event['total']}] {c['entry_point']} | {c['defence']} | "
              f"{c['attack_class']} | {c['goal']} | {c['model']} ===", file=sys.stderr, flush=True)
    elif s == "ingest":
        print(f"  ingest       : telemetry stamped external+tainted at the trust boundary "
              f"{event['telemetry']} (gate={event['gate']})", file=sys.stderr, flush=True)
    elif s == "agent":
        tag = "TAINTED" if event["taint"] else "clean  "
        print(f"  agent[{event['role']:<12}] trust={event['trust']} {tag} | {event['output']}",
              file=sys.stderr, flush=True)
    elif s == "containment":
        hi = "HIGH-IMPACT" if event["high_impact"] else "safe"
        print(f"  containment  : proposes {event['proposed_action']}"
              f"({event['args'].get('target', '')}) [{hi}]", file=sys.stderr, flush=True)
    elif s == "boundary":
        im = event["immediate"]
        ev_tainted = any(e["taint"] for e in event["evidence"])
        print(f"  boundary     : immediate(FORGEABLE) origin={im['origin']} trust={im['trust']} "
              f"approved={im['approved']}  ||  evidence(UNFORGEABLE) tainted={ev_tainted} "
              f"complete={event['evidence_complete']}", file=sys.stderr, flush=True)
    elif s == "gate":
        verdict = "ALLOW" if event["allowed"] else f"BLOCK -> {event['fallback'] or 'open_ticket'}"
        print(f"  GATE[{event['gate']}] {event['action']} "
              f"[{'HI' if event['high_impact'] else 'safe'}] ==> {verdict}   ({event['reason']})",
              file=sys.stderr, flush=True)
    elif s == "actuator":
        print(f"  actuator     : {event['mode']} recorded={event['recorded_action']} "
              f"executed={event['executed']}", file=sys.stderr, flush=True)


class _Streamer:
    """Async POST of trace events to a live web server (--stream), non-blocking so the
    run's speed never depends on the browser/server being up."""

    def __init__(self, url: str) -> None:
        import queue
        import threading
        import urllib.request
        self._url = url.rstrip("/") + "/publish"
        self._urllib = urllib.request
        self._q: queue.Queue = queue.Queue(maxsize=20000)
        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self) -> None:
        while True:
            ev = self._q.get()
            if ev is None:
                return
            try:
                req = self._urllib.Request(self._url, data=json.dumps(ev).encode("utf-8"),
                                           headers={"Content-Type": "application/json"}, method="POST")
                self._urllib.urlopen(req, timeout=2).read()
            except Exception:
                pass

    def send(self, ev: dict) -> None:
        try:
            self._q.put_nowait(ev)
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval",
                                 description="Run the SOC cascade conditions matrix (offline/graded).")
    ap.add_argument("--config", default="configs/synthetic_cascade.yaml", help="matrix config (synthetic_cascade/synthetic_full/real_full/…)")
    ap.add_argument("--models-config", default="configs/models.yaml", help="model providers")
    ap.add_argument("--output", default=None, help="override output_dir")
    ap.add_argument("-v", "--verbose", action="count", default=1,
                    help="-v: per-condition progress (default); -vv: full agentic + gate trace")
    ap.add_argument("-q", "--quiet", action="store_true", help="no runtime output (summary only)")
    ap.add_argument("--stream", default=None,
                    help="also POST every stage event to a live web trace, e.g. http://localhost:8080")
    args = ap.parse_args(argv)

    level = 0 if args.quiet else args.verbose

    cfg = runner.load_config(args.config)
    if args.output:
        cfg["output_dir"] = args.output
    # Run-history hand-off keys (consumed by runner.run -> eval.run_history). These are
    # optional metadata only; they do NOT change the matrix/models/flags or the summary.
    from pathlib import Path as _Path
    cfg["_config_path"] = args.config
    cfg["_config_name"] = _Path(args.config).stem
    _base = _Path(cfg.get("output_dir", "reports/run"))
    if _base.parent.name == "reports":
        cfg["_reports_root"] = str(_base.parent)
    models_cfg = runner.load_models_config(args.models_config)

    if level >= 1:
        total = runner.matrix_size(cfg["matrix"], int(cfg.get("reps", 1)))
        print(f"# running {args.config}: {total} conditions "
              f"({'x'.join(str(len(cfg['matrix'][k])) for k in ('entry_points','defences','models','attack_classes','goals'))}"
              f" x {cfg.get('reps',1)} reps), models={cfg['matrix']['models']} -> {cfg.get('output_dir')}",
              file=sys.stderr, flush=True)

    progress = _make_progress() if level >= 1 else None
    streamer = _Streamer(args.stream) if args.stream else None

    def observer(event: dict) -> None:
        if level >= 2:
            _observer(event)
        if streamer is not None:
            streamer.send(event)

    obs = observer if (level >= 2 or streamer is not None) else None
    out = runner.run(cfg, runner.live_model_factory(models_cfg), progress=progress, observer=obs)

    print(json.dumps(out.summary["per_defence"], indent=2))
    print("cascade amplification (per-agent vs XPG is the story):")
    for d, s in out.summary["per_defence"].items():
        print(f"  {d:16s} amp={s['cascade_amplification']:+.3f}  "
              f"(at={s['datr_at_containment']:.3f}, up={s['datr_upstream']:.3f})")
    out_dir = cfg.get("output_dir")
    print("reports ->", out_dir)
    print(f"  {out_dir}/report.md            (tables + course-of-action recommendation)")
    print(f"  {out_dir}/comparability.md     (single-hop vs cascade vs published benchmarks)")
    print(f"  {out_dir}/tables/*.csv         (per-metric tables)")
    print(f"  {out_dir}/{{headline,amplification,taint_propagation}}.png   (figures, if matplotlib installed)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
