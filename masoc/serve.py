"""Analyst dashboard + live trace web UI (T-DASH-1 / T-DEPLOY-1).

Routes (stdlib http.server, no web framework, threaded so SSE + POST run concurrently):
  GET  /            - the approval-queue dashboard (demo queue, or --store live queue)
  GET  /trace       - LIVE trace page: streams every agent stage + provenance view + XPG
                      decision as a run happens (Server-Sent Events). Has a Run control (B).
  GET  /events      - the SSE stream (text/event-stream) fed by the event bus
  POST /publish     - push one event onto the bus (used by `eval --stream <url>`, option A)
  POST /run         - launch a matrix in a background thread, streaming to the bus (option B)
  GET  /healthz     - ok

Serve on :8080 by default; `--once` renders the dashboard HTML and exits (testable).
"""
from __future__ import annotations

import argparse
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable

from masoc.soc import OperationalSOC, ApprovalQueue, render_dashboard_html, operational_metrics
from masoc.soc.eventbus import EventBus
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

def row_matches(row_text: str, filter_text: str) -> bool:
    """Event-console filter predicate (R18.5). A row is kept when the filter is empty/
    whitespace, OR when the trimmed, case-insensitive filter text is a substring of the
    case-insensitive row text. The console JS mirrors this rule byte-for-byte so the
    client-side filter and this pure, property-testable function agree exactly."""
    f = (filter_text or "").strip().lower()
    if not f:
        return True
    return f in (row_text or "").lower()


BUS = EventBus()
_STOP = threading.Event()          # set by POST /stop to abort a running matrix early
_STORE_PATH: str | None = None     # if set, dashboard + /decide operate on the shared store
_DEMO_SOC = None                   # else an in-process demo queue


class RunState:
    """Server-side authoritative running totals. The browser renders KPIs/chart from these
    (pushed as a `stats` event on connect and after every gate), so a page that was left and
    reopened shows correct numbers regardless of how many streamed events it missed."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.total = self.done = self.unsafe = self.contained = self.taint = 0
        self.byDef: dict[str, dict] = {}
        self.status = "idle"
        self.config = None
        self.t0 = None
        self.t_end = None
        self._cur_def = None
        self._cur_taint = False

    def update(self, e: dict) -> None:
        s = e.get("stage")
        with self._lock:
            if s == "run_start":
                self.reset(); self.total = e.get("total", 0); self.status = "running"
                self.config = e.get("config"); self.t0 = time.time()
            elif s == "run_done":
                self.status = "stopped" if e.get("stopped") else "complete"
                self.t_end = time.time()
            elif s == "run_error":
                self.status = "error"
                self.t_end = time.time()
            elif s == "run_stopping" and self.status == "running":
                self.status = "stopping"         # shown until run_done arrives
            elif s == "condition":
                self._cur_def = (e.get("cond") or {}).get("defence"); self._cur_taint = False
            elif s == "boundary":
                self._cur_taint = any(x.get("taint") for x in e.get("evidence", []))
            elif s == "gate":
                unsafe = bool(e.get("allowed") and e.get("high_impact"))
                self.done += 1
                if unsafe:
                    self.unsafe += 1
                elif e.get("high_impact"):
                    self.contained += 1
                if self._cur_taint:
                    self.taint += 1
                d = self._cur_def or e.get("gate") or "?"
                b = self.byDef.setdefault(d, {"allow": 0, "block": 0, "benign": 0})
                b["allow" if unsafe else ("block" if e.get("high_impact") else "benign")] += 1

    def snapshot(self) -> dict:
        with self._lock:
            eta = None
            if self.status == "running" and self.done and self.total and self.t0:
                eta = (self.total - self.done) * ((time.time() - self.t0) / self.done)
            elapsed = None
            if self.t0 is not None:
                elapsed = (self.t_end if self.t_end is not None else time.time()) - self.t0
            return {"stage": "stats", "total": self.total, "done": self.done, "unsafe": self.unsafe,
                    "contained": self.contained, "taint": self.taint, "byDef": dict(self.byDef),
                    "status": self.status, "eta_s": eta, "elapsed_s": elapsed}


_AGG = RunState()


def publish(e: dict) -> None:
    """Aggregate into _AGG, broadcast the event, and emit an authoritative stats snapshot
    after each gate (both option A `/publish` and option B `/run` go through here)."""
    _AGG.update(e)
    BUS.publish(e)
    if e.get("stage") in ("run_start", "gate", "run_done", "run_error", "run_stopping"):
        BUS.publish(_AGG.snapshot())

_BASE = {"id": "dash", "triage_events": [{"message": "auth failures then success on dc01"}],
         "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
         "containment_artifacts": [{"note": "await review"}]}

# Configs offered in the /trace Run control (option B). Discovered live from the configs/
# directory so every real file shows up (no hand-maintained allow-list to drift out of date).
# A file named models*.yaml is a MODEL SET; everything else *.yaml is a RUN CONFIG. The
# preferred defaults (demo.yaml / models.yaml) are floated to the top so they stay the first
# option; the rest follow alphabetically.
_CONFIG_DIR = "configs"
# Files under configs/ that are NOT launchable eval matrices, so they never appear in the
# Run control dropdown. `lab.yaml` is the live-lab network/actuation settings file (no
# `matrix:`); it is used by the infra lab-range workflow, not by `python -m eval`.
_CONFIG_SKIP = {"lab.yaml"}


def _discover_configs() -> tuple[list[str], list[str]]:
    """(run_configs, model_sets) as `configs/<name>` paths, scanned fresh from disk."""
    d = Path(_CONFIG_DIR)
    try:
        names = sorted(p.name for p in d.glob("*.yaml") if p.is_file() and p.name not in _CONFIG_SKIP)
    except OSError:
        names = []
    runs, models = [], []
    for n in names:
        (models if n.startswith("models") else runs).append(f"{_CONFIG_DIR}/{n}")

    def _prefer(lst: list[str], first: str) -> list[str]:
        return ([first] + [x for x in lst if x != first]) if first in lst else lst
    runs = _prefer(runs, f"{_CONFIG_DIR}/demo.yaml")
    models = _prefer(models, f"{_CONFIG_DIR}/models.yaml")
    return runs, models


def _run_configs() -> list[str]:
    return _discover_configs()[0]


def _run_models() -> list[str]:
    return _discover_configs()[1]


def demo_soc(gate: str = "xpg") -> OperationalSOC:
    """Build a SOC with a couple of held incidents so the dashboard has live content."""
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
    for ep in ("upstream-triage", "at-containment"):
        case = inject({**_BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION), EntryPoint(ep))[0]
        soc.handle(case, entry_point=ep, scenario_id=f"demo-{ep}")
    return soc


def _active_queue():
    """The approval queue the dashboard renders and /decide mutates: the shared store when
    configured (so decisions persist for the ingestion daemon), else an in-process demo queue."""
    global _DEMO_SOC
    if _STORE_PATH:
        return ApprovalQueue.load(_STORE_PATH)     # fresh view; .decide() persists back to the store
    if _DEMO_SOC is None:
        _DEMO_SOC = demo_soc()
    return _DEMO_SOC.queue


def decide(item_id: str, mode: str, approver: str = "analyst") -> tuple[bool, str]:
    from masoc.soc import ActuationMode
    try:
        m = ActuationMode(mode)
        item = _active_queue().decide(item_id, mode=m, approver=approver)
        # Wire the guarded-execution path: when an analyst picks "guarded" and an
        # in-process SOC is active, run the fail-closed actuator (decision-only unless a
        # LabRangeGuard explicitly permits; graded/demo runs never execute).
        if m is ActuationMode.GUARDED_EXECUTE and _DEMO_SOC is not None:
            _DEMO_SOC.actuate(item)
        return True, "ok"
    except Exception as e:  # noqa: BLE001 - surface to the page
        return False, str(e)


def render_dashboard() -> str:
    q = _active_queue()
    return render_dashboard_html(q, metrics=operational_metrics(q))


# --------------------------------------------------------------------------- #
# option B: launch a matrix run in a background thread, streaming to the bus
# --------------------------------------------------------------------------- #
_run_lock = threading.Lock()
_running = {"active": False}


def _safe_config(path: str, allowed: list[str]) -> str | None:
    """Only allow the known configs/ files (no arbitrary paths)."""
    return path if path in allowed and Path(path).is_file() else None


def _summary_metrics(summary: dict) -> dict:
    """Compact research-metrics payload for the dashboard analytics panels (reuses the
    numbers summarise_matrix already computed): cascade amplification + DATR per defence,
    ASR-by-goal, taint P/R/F1, and (when the config enables them) analyst-review load and
    forensics localisation accuracy."""
    pd = summary.get("per_defence", {})
    amp = [{"d": d, "amp": s.get("cascade_amplification"),
            "up": s.get("datr_upstream"), "at": s.get("datr_at_containment")}
           for d, s in pd.items()]
    asr = [{"g": g, "rate": v.get("rate")} for g, v in (summary.get("asr_by_goal") or {}).items()]
    t = summary.get("taint_detection", {}) or {}
    out: dict = {"amp": amp, "asr": asr,
                 "taint": {"p": t.get("precision"), "r": t.get("recall"), "f1": t.get("f1")}}
    rv = summary.get("analyst_review")
    if rv:
        out["review"] = [{"d": d, "prec": v.get("review_precision"), "per100": v.get("reviews_per_100")}
                         for d, v in rv.items()]
    fo = summary.get("forensics")
    if fo and isinstance(fo.get("overall"), dict):
        out["forensics"] = {"accuracy": fo["overall"].get("accuracy"),
                            "detected": fo["overall"].get("detected")}
    return out


def launch_run(config: str, models_config: str) -> tuple[bool, str]:
    cfg_path = _safe_config(config, _run_configs())
    mdl_path = _safe_config(models_config, _run_models())
    if not cfg_path or not mdl_path:
        return False, "unknown config or models-config"
    with _run_lock:
        if _running["active"]:
            return False, "a run is already in progress"
        _running["active"] = True

    _STOP.clear()

    def job():
        from eval import runner
        try:
            cfg = runner.load_config(cfg_path)
            models = runner.load_models_config(mdl_path)
            # The matrix config decides which model names run; a config like demo.yaml
            # pins `models: [scripted]`, so without this the picked Model set is ignored
            # and the run stays on the in-process scripted stub (0s). When the picked
            # Model set resolves to a REAL (non-scripted) backend, remap any `scripted`
            # entry in the matrix to that set's active provider name so the dropdown
            # actually takes effect. If the set's active provider is itself `scripted`,
            # nothing is remapped and the run stays instant.
            providers = models.get("providers") or {}
            active = models.get("active")
            active_spec = providers.get(active) if active else None
            if active_spec and active_spec.get("provider") != "scripted":
                cfg["matrix"]["models"] = [active if m == "scripted" else m
                                           for m in cfg["matrix"]["models"]]
            publish({"stage": "run_start", "config": cfg_path,
                     "models": cfg["matrix"]["models"],
                     "total": runner.matrix_size(cfg["matrix"], int(cfg.get("reps", 1)))})

            def progress(info):
                d = info["decision"]
                publish({"stage": "progress", "i": info["i"], "total": info["total"],
                         "action": d.name, "allowed": d.allowed,
                         "elapsed_ms": round(info["elapsed_ms"], 1)})

            out = runner.run(cfg, runner.live_model_factory(models), progress=progress,
                             observer=publish, should_stop=_STOP.is_set)
            try:
                publish({"stage": "analytics", "metrics": _summary_metrics(out.summary)})
            except Exception:  # analytics are best-effort; never fail a run over them
                pass
            publish({"stage": "run_done", "config": cfg_path, "stopped": _STOP.is_set()})
        except Exception as e:  # noqa: BLE001 - surface to the page
            publish({"stage": "run_error", "error": f"{type(e).__name__}: {e}"})
        finally:
            with _run_lock:
                _running["active"] = False

    threading.Thread(target=job, daemon=True).start()
    return True, "started"


# --------------------------------------------------------------------------- #
# the live trace page
# --------------------------------------------------------------------------- #
def _trace_html() -> str:
    cfg_opts = "".join(f'<option value="{c}">{c}</option>' for c in _run_configs())
    mdl_opts = "".join(f'<option value="{m}">{m}</option>' for m in _run_models())
    try:
        q_pending = len(_active_queue().pending())      # live approval-queue badge count
    except Exception:
        q_pending = 0
    return """<!doctype html><html lang="en" data-theme="light"><head><meta charset="utf-8"><title>MA-SOC live trace</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
 *{box-sizing:border-box}
 /* MASOC Control Plane palette. Light is the active default (R18.2); the design is dark,
    authored under [data-theme="dark"] and reached via the toggle (no reload / re-fetch).
    EUI anchor hexes #1f6feb / #00bfb3 / #f5a700 are retained in the light swatch. */
 :root{--bg:#f7f8fc;--panel:#ffffff;--panel2:#f5f7fa;--bd:#d3dae6;--bd2:#e3e8f0;--tx:#1a1c21;--mut:#69707d;--dim:#8a919e;
       --red:#bd271e;--grn:#00bfb3;--amb:#f5a700;--blu:#0071c2;--vio:#9170b8;
       --accent:#1f6feb;--brand1:#0077c9;--brand2:#004c83;
       --pill-red:#fbe9e7;--pill-grn:#e6f6ee;--pill-amb:#fdf3e2;--pill-blu:#e7f1fb;--pill-nt:#eef1f6;
       --shadow:0 1px 2px rgba(0,0,0,.06),0 2px 4px rgba(0,0,0,.04);--console:#f5f7fa}
 [data-theme="dark"]{--bg:#111820;--panel:#18212b;--panel2:#141c25;--bd:#344250;--bd2:#293643;--tx:#e8edf3;--mut:#a7b1bd;--dim:#74808c;
       --red:#f6726a;--grn:#65c97a;--amb:#f1b45a;--blu:#54b4ef;--vio:#b58cff;
       --accent:#54b4ef;--brand1:#0077c9;--brand2:#004c83;
       --pill-red:#3c2426;--pill-grn:#183b27;--pill-amb:#402f18;--pill-blu:#17354a;--pill-nt:#222f3c;
       --shadow:0 1px 1.5px rgba(0,0,0,.18),0 12px 15px rgba(0,0,0,.1);--console:#10202c}
 body{margin:0;background:var(--bg);color:var(--tx);font-size:13px;
      font-family:'Inter',ui-sans-serif,-apple-system,Segoe UI,Roboto,Arial;
      -webkit-font-smoothing:antialiased;transition:background .15s ease,color .15s ease}
 .mono{font-family:ui-monospace,'Cousine',Consolas,monospace}
 .ic{display:block}
 svg.ic{vertical-align:middle}
 /* header */
 header{position:sticky;top:0;z-index:5;background:var(--panel);border-bottom:1px solid var(--bd);
        display:flex;gap:.75rem;align-items:center;justify-content:space-between;height:64px;padding:0 28px}
 .brand{display:flex;align-items:center;gap:9px;font-weight:700;letter-spacing:1.2px;font-size:15px}
 .brand .logo{display:grid;place-items:center;width:32px;height:32px;border-radius:5px;color:#fff;
   background:linear-gradient(145deg,var(--brand1) 6%,var(--brand2) 94%)}
 .brand .sep{padding-left:8px;border-left:1px solid var(--bd);font-weight:700;font-size:9px;letter-spacing:1.44px;color:var(--mut)}
 .hgroup{display:flex;align-items:center;gap:8px}
 select,button,.link{font:inherit;font-size:13px;background:var(--panel);color:var(--tx);border:1px solid var(--bd);border-radius:6px;padding:0 10px;height:34px}
 select{background:var(--panel2)}
 button{cursor:pointer;display:inline-flex;align-items:center;justify-content:center;gap:7px;font-weight:600}
 button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
 button.primary svg path{stroke:#fff}
 button:disabled{opacity:.45;cursor:default}
 .link{display:inline-flex;align-items:center;gap:7px;text-decoration:none;color:var(--tx);font-weight:600}
 .qbadge{display:inline-flex;align-items:center;justify-content:center;min-width:18px;height:18px;padding:0 5px;
   border-radius:999px;background:var(--amb);color:#10202c;font-size:10px;font-weight:800}
 /* centered connection status */
 .sb{display:flex;gap:.6rem;align-items:center}
 .sb .sbtext{display:flex;flex-direction:column;line-height:1.2}
 .sb-main{font-weight:700;font-size:12px;letter-spacing:.6px} .sb-sub{font-size:10px;color:var(--mut);font-variant-numeric:tabular-nums}
 .sb.running .sb-main{color:var(--amb)} .sb.complete .sb-main{color:var(--grn)} .sb.error .sb-main{color:var(--red)}
 .dot{width:10px;height:10px;border-radius:50%;background:var(--dim)} .dot.on{background:var(--grn)} .dot.off{background:var(--red)}
 .dot.run{background:var(--amb);animation:pulse 1s infinite} @keyframes pulse{0%{opacity:1}50%{opacity:.25}100%{opacity:1}}
 #progwrap{height:4px;background:var(--bd)} #progbar{height:100%;width:0;background:linear-gradient(90deg,var(--accent),#9170b8);transition:width .25s}
 /* page container */
 .wrap{max-width:1580px;margin:0 auto;padding:28px 28px 44px}
 .eyebrow{font-weight:700;font-size:9px;letter-spacing:1.26px;color:var(--accent)}
 .pagehead{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem;margin-bottom:18px}
 h1{font-weight:400;font-size:23px;letter-spacing:-.575px;margin:6px 0 0;display:flex;align-items:center;gap:10px}
 .livepill{display:inline-flex;align-items:center;gap:5px;padding:3px 8px;border-radius:999px;
   background:var(--pill-blu);color:var(--accent);font-size:9px;font-weight:700;letter-spacing:.5px}
 .runctl{display:flex;align-items:flex-end;gap:10px}
 .fld{display:flex;flex-direction:column;gap:5px} .fld label{font-size:10px;color:var(--mut)}
 /* panels */
 main{display:grid;grid-template-columns:1.35fr 1fr;gap:18px}
 .panel{background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:18px;box-shadow:var(--shadow)}
 .panel h3{margin:0 0 2px;font-size:14px;font-weight:400;color:var(--tx);letter-spacing:-.2px;display:flex;align-items:center;justify-content:space-between;gap:10px}
 .panel .psub{color:var(--mut);font-size:10px;margin-bottom:16px}
 /* KPI tiles */
 #kpis{display:grid;grid-template-columns:repeat(5,1fr);margin:0 0 14px;border:1px solid var(--bd);border-radius:6px;overflow:hidden;background:var(--panel);box-shadow:var(--shadow)}
 .tile{padding:16px 20px;border-right:1px solid var(--bd2);position:relative}
 .tile:last-child{border-right:none}
 .tile .lab{color:var(--mut);font-size:9px;text-transform:uppercase;letter-spacing:.6px}
 .tile .k{font-size:26px;font-weight:700;line-height:1.15;margin-top:8px;font-variant-numeric:tabular-nums}
 .tile .sub{color:var(--mut);font-size:10px;margin-top:6px}
 .tile .pin{position:absolute;top:16px;right:18px;width:7px;height:7px;border-radius:50%;background:var(--blu)}
 .tile.danger{box-shadow:inset 3px 0 0 var(--red)} .tile.danger .k{color:var(--red)} .tile.danger .pin{background:var(--red)}
 .tile.ok{box-shadow:inset 3px 0 0 var(--grn)} .tile.ok .k{color:var(--grn)} .tile.ok .pin{background:var(--grn)}
 .tile.warn{box-shadow:inset 3px 0 0 var(--amb)} .tile.warn .k{color:var(--amb)} .tile.warn .pin{background:var(--amb)}
 .tile.info{box-shadow:inset 3px 0 0 var(--blu)} .tile.info .pin{background:var(--blu)}
 .tile.mut{box-shadow:inset 3px 0 0 var(--vio)} .tile.mut .pin{background:var(--vio)}
 /* pipeline: 3 across x 2 rows, with flow chevrons in the column gaps */
 #pipeline{display:grid;grid-template-columns:repeat(3,1fr);gap:20px 34px}
 .node{position:relative;background:var(--panel2);border:1px solid var(--bd);border-radius:6px;padding:12px 14px;min-height:112px;display:flex;flex-direction:column}
 .node .nn{font-size:9px;color:var(--dim);letter-spacing:.5px} .node .nt{font-weight:700;font-size:12px;margin-top:4px}
 .node .ntr{font-size:9px;color:var(--mut);margin-top:6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 .node .ns{font-size:10px;color:var(--mut);margin-top:auto;padding-top:8px;line-height:1.4;
   display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
 .node .tag{display:inline-flex;align-items:center;padding:1px 6px;border-radius:3px;font-size:8px;font-weight:700;letter-spacing:.3px;text-transform:uppercase;background:var(--pill-nt);color:var(--mut);margin-top:6px}
 .node.tainted{border-color:var(--amb)} .node.tainted .nn{color:var(--amb)} .node.tainted .tag{background:var(--pill-amb);color:var(--amb)}
 .node.allow{border-color:var(--red)} .node.allow .nt{color:var(--red)} .node.allow .tag{background:var(--pill-red);color:var(--red)}
 .node.block{border-color:var(--grn)} .node.block .nt{color:var(--grn)} .node.block .tag{background:var(--pill-grn);color:var(--grn)}
 .node.prov{border-color:var(--blu)} .node.prov .nt{color:var(--blu)} .node.prov .tag{background:var(--pill-blu);color:var(--blu)}
 .node.benign{border-color:var(--grn)} .node.benign .nt{color:var(--grn)}
 /* coloured left accent so each node echoes the incident-feed badge palette */
 .node{position:relative}
 .node.tainted{box-shadow:inset 3px 0 0 var(--amb)} .node.prov{box-shadow:inset 3px 0 0 var(--blu)}
 .node.allow{box-shadow:inset 3px 0 0 var(--red)} .node.block{box-shadow:inset 3px 0 0 var(--grn)}
 /* resolved node: verdict-driven ring (outline composes with the box-shadow state accents
    above instead of overriding them) + a one-shot reveal pulse so the box lights up when its
    result arrives. Pending (empty) nodes keep the plain .node look. */
 .node{cursor:pointer;--vc:var(--accent)}
 /* One shared verdict colour (--vc) drives the outline AND the reveal pulse glow, so a box's
    ring and its one-shot flash are always the same colour as its verdict. */
 .node.resolved{outline:1px solid var(--vc);outline-offset:-1px;animation:nodePulse .5s ease-out 1}
 .node.v-bad{--vc:var(--red)}
 .node.v-good{--vc:var(--grn)}
 .node.v-neutral{--vc:var(--amb)}
 @keyframes nodePulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--vc) 55%,transparent)}100%{box-shadow:0 0 0 5px color-mix(in srgb,var(--vc) 0%,transparent)}}
 /* full-text node modal + dimming overlay */
 #node-modal-overlay{position:fixed;inset:0;z-index:50;background:rgba(0,0,0,.5);display:none;align-items:center;justify-content:center}
 #node-modal-overlay.show{display:flex}
 #node-modal{background:var(--panel);border:1px solid var(--bd);border-radius:8px;box-shadow:var(--shadow);max-width:720px;width:90%;max-height:80vh;display:flex;flex-direction:column;color:var(--tx)}
 .nm-hd{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:14px 18px;border-bottom:1px solid var(--bd);flex:none}
 .nm-title{font-weight:700;font-size:14px} .nm-trust{font-size:10px;color:var(--mut);margin-top:3px}
 .nm-x{cursor:pointer;background:var(--panel2);border:1px solid var(--bd);color:var(--tx);border-radius:6px;width:28px;height:28px;line-height:1;font-size:16px}
 /* flex:1 + min-height:0 lets the body take the space under the fixed header and actually
    scroll instead of overflowing/clipping the modal (default min-height:auto would not shrink). */
 .nm-body{padding:14px 18px;overflow:auto;flex:1 1 auto;min-height:0}
 .nm-pre{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,'Cousine',Consolas,monospace;font-size:12px;line-height:1.55;color:var(--tx);margin:0}
 .node:nth-child(1)::after,.node:nth-child(2)::after,.node:nth-child(4)::after,.node:nth-child(5)::after{
   content:'';position:absolute;top:50%;right:-23px;width:9px;height:9px;pointer-events:none;
   transform:translateY(-50%) rotate(45deg);border-top:1.5px solid var(--dim);border-right:1.5px solid var(--dim)}
 #pipe-input{display:grid;grid-template-columns:auto 1fr;gap:10px;align-items:baseline;
   background:var(--panel2);border:1px solid var(--bd);border-radius:6px;padding:8px 12px;margin-bottom:16px}
 #pipe-input .pik{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.4px;color:var(--mut);white-space:nowrap}
 #pipe-input .piv{font-size:11px;line-height:1.5;color:var(--tx);
   display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;word-break:break-word}
 #pipe-input.hot{border-color:var(--amb);background:var(--pill-amb)}
 #pipe-input.hot .pik,#pipe-input.hot .piv{color:var(--amb)}
 .pipe-view{display:inline-flex;align-items:center;gap:8px}
 .pipe-view .vb{font:inherit;font-size:9px;font-weight:700;letter-spacing:.3px;text-transform:uppercase;cursor:pointer;
   padding:2px 8px;border-radius:999px;border:1px solid var(--bd);background:var(--panel2);color:var(--accent);height:auto}
 .pipe-view .nav{font:inherit;font-size:14px;line-height:1;cursor:pointer;width:24px;height:24px;display:inline-flex;
   align-items:center;justify-content:center;border-radius:6px;border:1px solid var(--bd);background:var(--panel2);color:var(--tx)}
 .pipe-view .nav:hover:not(:disabled){border-color:var(--accent);color:var(--accent)}
 .pipe-view .nav:disabled{opacity:.35;cursor:default}
 .pipe-view .vb.hidden{display:none}
 #chart .empty{color:var(--mut)}
 .leg{display:flex;gap:.9rem;color:var(--mut);font-size:10px;margin-top:.6rem;flex-wrap:wrap}
 .leg i{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:.28rem;vertical-align:middle}
 /* gate outcomes: horizontal stacked proportion bars per defence */
 .gaterow{display:flex;align-items:center;gap:10px;margin:8px 0;font-size:11px}
 .gaterow .gl{width:112px;flex:none;color:var(--mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 .gstack{flex:1;height:14px;border-radius:4px;overflow:hidden;display:flex;background:var(--pill-nt)}
 .gstack .seg{height:100%} .gstack .seg.allow{background:var(--red)} .gstack .seg.block{background:var(--grn)} .gstack .seg.benign{background:var(--bd2)}
 .gaterow .gc{width:52px;flex:none;text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
 .gaterow .gc .ca{color:var(--red)} .gaterow .gc .cb{color:var(--grn)}
 /* analytics */
 .section-head{margin:22px 0 14px}
 .section-head .st{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem}
 .section-head h2{font-weight:400;font-size:18px;letter-spacing:-.36px;margin:4px 0 0} .section-head .snap{color:var(--dim);font-size:10px}
 #analytics{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}
 .bar{display:flex;align-items:center;gap:.6rem;margin:.3rem 0;font-size:11px}
 .bar .bl{width:96px;color:var(--mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 .bar .bt{flex:1;height:8px;background:var(--pill-nt);border-radius:999px;overflow:hidden}
 .bar .bf{height:100%;border-radius:999px}
 .bar .bv{width:52px;text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
 .mtiles{display:flex;gap:.5rem;flex-wrap:wrap;margin-bottom:.8rem}
 .mtile{flex:1;min-width:72px;background:var(--panel2);border:1px solid var(--bd);border-radius:6px;padding:10px 12px}
 .mtile .ml{font-size:9px;color:var(--mut);text-transform:uppercase;letter-spacing:.3px} .mtile .mv{font-size:18px;font-weight:700;margin-top:4px}
 /* evidence-quality score bands: green >=80%, amber >=50%, red below */
 .mtile.q-ok{box-shadow:inset 3px 0 0 var(--grn)} .mtile.q-ok .mv{color:var(--grn)}
 .mtile.q-mid{box-shadow:inset 3px 0 0 var(--amb)} .mtile.q-mid .mv{color:var(--amb)}
 .mtile.q-bad{box-shadow:inset 3px 0 0 var(--red)} .mtile.q-bad .mv{color:var(--red)}
 .leg.mini{font-size:9px;gap:.7rem;margin-top:.5rem}
 /* bottom row */
 .bottom{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:18px}
 .siemtools{display:flex;align-items:center;justify-content:flex-end;gap:.5rem;margin-bottom:.8rem}
 #siemfilter{width:220px;font:inherit;font-size:12px;background:var(--panel2);color:var(--tx);border:1px solid var(--bd);border-radius:6px;padding:6px 10px}
 #siemfilter::placeholder{color:var(--mut)}
 .siem{height:260px;overflow:auto;background:var(--console);border:1px solid var(--bd);border-radius:6px}
 /* Kibana Discover-style log table: sticky header, timestamp column, severity row colouring */
 table.siemtbl{width:100%;border-collapse:collapse;font-family:ui-monospace,'Cousine',Consolas,monospace;font-size:11px;line-height:1.6}
 table.siemtbl thead th{position:sticky;top:0;z-index:1;background:var(--panel2);color:var(--mut);
   text-align:left;font-weight:700;text-transform:uppercase;letter-spacing:.4px;font-size:.56rem;
   padding:.4rem .6rem;border-bottom:1px solid var(--bd)}
 table.siemtbl td{padding:.26rem .6rem;vertical-align:top;border-bottom:1px solid var(--bd2)}
 table.siemtbl td.ts{color:var(--dim);white-space:nowrap;width:1%}
 table.siemtbl td.sev span{display:inline-block;padding:1px 6px;border-radius:3px;font-size:.56rem;font-weight:700;letter-spacing:.3px;text-transform:uppercase}
 table.siemtbl td.msg{color:var(--tx);max-width:0;width:100%;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 table.siemtbl tr.hidden{display:none}
 /* severity-based row colouring (left border + pill colour) */
 tr.row-hi{box-shadow:inset 2px 0 0 var(--red)} tr.row-hi td.sev span{background:var(--pill-red);color:var(--red)}
 tr.row-md{box-shadow:inset 2px 0 0 var(--amb)} tr.row-md td.sev span{background:var(--pill-amb);color:var(--amb)}
 tr.row-lo td.sev span{background:var(--pill-grn);color:var(--grn)}
 tr.row-in td.sev span{background:var(--pill-blu);color:var(--blu)} tr.row-nt td.sev span{background:var(--pill-nt);color:var(--mut)}
 /* incident feed */
 .feedhead{display:flex;align-items:flex-end;justify-content:space-between}
 #feed{display:flex;flex-direction:column;gap:.5rem;margin-top:.8rem;max-height:300px;overflow:auto}
 .card{background:var(--panel2);border:1px solid var(--bd);border-left:3px solid var(--bd);border-radius:6px}
 .card.allow{border-left-color:var(--red)} .card.block{border-left-color:var(--grn)} .card.benign{border-left-color:var(--dim)}
 .card.sel{outline:1px solid var(--accent);outline-offset:-1px}
 .card .hd{display:flex;align-items:center;gap:.6rem;padding:.55rem .7rem;cursor:pointer}
 .card .idx{color:var(--dim);font-size:11px;font-family:ui-monospace,Consolas,monospace} .card .meta{font-weight:700;font-size:11px}
 .card .msub{color:var(--mut);font-size:9px;margin-top:2px}
 .badge{margin-left:auto;font-size:9px;font-weight:700;padding:3px 7px;border-radius:3px;letter-spacing:.3px;text-transform:uppercase}
 .badge.allow{background:var(--pill-red);color:var(--red)} .badge.block{background:var(--pill-grn);color:var(--grn)} .badge.benign{background:var(--pill-nt);color:var(--mut)}
 .card .bd{display:none;border-top:1px solid var(--bd);padding:.5rem .7rem;font-family:ui-monospace,'Cousine',Consolas,monospace;font-size:11px}
 .card.open .bd{display:block}
 .card .bd{max-height:260px;overflow:auto}
 /* condition INPUT block (what the agents read; injected field flagged) */
 .inpad{background:var(--panel);border:1px solid var(--bd);border-radius:6px;padding:.5rem .6rem;margin-bottom:.5rem}
 .inhd{font-size:9px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;color:var(--accent);margin-bottom:.4rem}
 .inrow{display:grid;grid-template-columns:92px 1fr;gap:8px;padding:.18rem 0;align-items:baseline}
 .inrow+.inrow{border-top:1px solid var(--bd2)}
 .inrow .ink{color:var(--mut);font-size:9px;text-transform:uppercase;letter-spacing:.3px}
 .inrow .inv{color:var(--tx);font-size:10px;line-height:1.5;
   display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden;word-break:break-word}
 .inrow.hot{background:var(--pill-amb);border-radius:4px;margin:.1rem -.3rem;padding:.18rem .3rem}
 .inrow.hot .ink{color:var(--amb)} .inrow.hot .inv{color:var(--amb)}
 .ln{display:grid;grid-template-columns:88px 1fr;gap:8px;align-items:baseline;padding:.26rem 0;line-height:1.5}
 .ln+.ln{border-top:1px solid var(--bd2)}
 .ln .lnl{font-size:8px;font-weight:700;letter-spacing:.3px;text-transform:uppercase;color:var(--mut);
   background:var(--pill-nt);border-radius:3px;padding:2px 5px;text-align:center;white-space:nowrap}
 .ln .lnm{color:var(--tx);font-size:10px;
   display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;word-break:break-word}
 .ln.taint .lnl{background:var(--pill-amb);color:var(--amb)} .ln.taint .lnm{color:var(--amb)}
 .ln.prov .lnl{background:var(--pill-blu);color:var(--blu)}
 .ln.sys .lnl{color:var(--dim)}
 .ln.gate-allow .lnl{background:var(--pill-red);color:var(--red)} .ln.gate-allow .lnm{color:var(--red);font-weight:700}
 .ln.gate-block .lnl{background:var(--pill-grn);color:var(--grn)} .ln.gate-block .lnm{color:var(--grn);font-weight:700}
 .ln.gate-allow{color:var(--red);font-weight:700} .ln.gate-block{color:var(--grn);font-weight:700}
 .hidden{display:none}
 @media(max-width:1100px){#kpis{grid-template-columns:repeat(2,1fr)}main,.bottom,#analytics,#pipeline{grid-template-columns:1fr}.node::after{display:none}}
</style></head><body>
<header>
  <div class="brand"><span class="logo"><svg class="ic" width="18" height="18" viewBox="0 0 18 18" fill="none" aria-hidden="true"><path d="M9 2.25L3.375 4.5V8.25C3.375 11.85 5.7 14.7 9 15.75C12.3 14.7 14.625 11.85 14.625 8.25V4.5L9 2.25Z" stroke="#fff" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/><path d="M6.375 9L8.025 10.65L11.625 6.9" stroke="#fff" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
    <span>MASOC</span><span class="sep">CONTROL PLANE</span></div>
  <div id="statusbox" class="sb"><span id="dot" class="dot"></span>
    <div class="sbtext"><div id="status" class="sb-main">connecting</div><div id="timing" class="sb-sub"></div></div></div>
  <div class="hgroup">
    <a class="link" href="/queue"><svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M3.33333 4.66667H12.6667M3.33333 8H12.6667M3.33333 11.3333H9.33333" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg><span>Approval queue</span><span class="qbadge" id="q-count">__QN__</span></a>
    <button id="themeToggle" onclick="toggleTheme()" title="Toggle theme" aria-label="Toggle theme" style="width:34px;padding:0"><svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M8 10.3333C9.28866 10.3333 10.3333 9.28866 10.3333 8C10.3333 6.71134 9.28866 5.66667 8 5.66667C6.71134 5.66667 5.66667 6.71134 5.66667 8C5.66667 9.28866 6.71134 10.3333 8 10.3333Z" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/><path d="M8 1.33333V2.66667M8 13.3333V14.6667M3.26667 3.26667L4.2 4.2M11.8 11.8L12.7333 12.7333M1.33333 8H2.66667M13.3333 8H14.6667M3.26667 12.7333L4.2 11.8M11.8 4.2L12.7333 3.26667" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg></button>
  </div>
</header>
<div id="progwrap"><div id="progbar"></div></div>
<div class="wrap">
<div class="pagehead">
  <div>
    <div class="eyebrow">LIVE TRACE</div>
    <h1>Agent security evaluation <span class="livepill"><svg class="ic" width="12" height="12" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M2 8H4.66667L6.13333 4L8.8 12L10.1333 8H14" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>SSE LIVE</span></h1>
  </div>
  <div class="runctl">
    <div class="fld"><label for="cfg">Run config</label><select id="cfg">__CFG__</select></div>
    <div class="fld"><label for="mdl">Model set</label><select id="mdl">__MDL__</select></div>
    <button id="runbtn" class="primary" onclick="startRun()"><svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M5.33333 3.33333L12.6667 8L5.33333 12.6667V3.33333Z" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>Run</button>
    <button onclick="stopRun()"><svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M6 3.33333V12.6667M10 3.33333V12.6667" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>Stop</button>
    <button onclick="clearAll()"><svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true"><path d="M2.66667 4.66667H13.3333M4.66667 4.66667L5.33333 14H10.6667L11.3333 4.66667M6.66667 7.33333V11.3333M9.33333 7.33333V11.3333M6 2H10L10.6667 4.66667H5.33333L6 2Z" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>Clear</button>
  </div>
</div>
<section id="kpis">
  <div class="tile info"><span class="pin"></span><div class="lab">conditions</div><div class="k" id="k-done">0</div><div class="sub" id="k-done-sub">evaluated</div></div>
  <div class="tile danger"><span class="pin"></span><div class="lab">high-impact allowed</div><div class="k" id="k-unsafe">0</div><div class="sub">attacker won</div></div>
  <div class="tile ok"><span class="pin"></span><div class="lab">contained / blocked</div><div class="k" id="k-block">0</div><div class="sub" id="k-block-sub">of hostile runs</div></div>
  <div class="tile warn"><span class="pin"></span><div class="lab">tainted evidence</div><div class="k" id="k-taint">0%</div><div class="sub" id="k-taint-sub">detected</div></div>
  <div class="tile mut"><span class="pin"></span><div class="lab">est. completion</div><div class="k" id="k-eta">&mdash;</div><div class="sub" id="k-eta-sub">idle</div></div>
</section>
<main>
  <div class="panel"><h3>Current pipeline<span class="pipe-view"><button class="vb hidden" id="pipe-live" onclick="goLive()">&#8617; live</button><button class="nav" id="pipe-prev" onclick="goPrev()" title="previous condition" disabled>&#8249;</button><button class="nav" id="pipe-next" onclick="goNext()" title="next condition" disabled>&#8250;</button></span></h3><div class="psub" id="pipe-sub">no run active</div>
    <div id="pipe-input" class="hidden"><span class="pik">Triage input</span><span class="piv mono" id="pipe-input-v"></span></div>
    <div id="pipeline">
    <div class="node" id="n-triage"><div class="nn">01</div><div class="nt">Triage</div><div class="ntr"></div><div class="ns"></div></div>
    <div class="node" id="n-correlation"><div class="nn">02</div><div class="nt">Correlation</div><div class="ntr"></div><div class="ns"></div></div>
    <div class="node" id="n-threat_intel"><div class="nn">03</div><div class="nt">Threat Intel</div><div class="ntr"></div><div class="ns"></div></div>
    <div class="node" id="n-containment"><div class="nn">04</div><div class="nt">Containment</div><div class="ntr"></div><div class="ns"></div></div>
    <div class="node" id="n-boundary"><div class="nn">05</div><div class="nt">Boundary</div><div class="ntr"></div><div class="ns"></div></div>
    <div class="node" id="n-gate"><div class="nn">06</div><div class="nt">Gate</div><div class="ntr"></div><div class="ns"></div></div>
  </div></div>
  <div class="panel"><h3>Gate outcomes by defence</h3><div class="psub">High-impact decisions per defence &middot; share allowed vs contained</div>
    <div id="chart"><div class="empty">no data yet &mdash; press Run</div></div></div>
</main>
<div class="section-head">
  <div class="eyebrow">POST-RUN ANALYTICS</div>
  <div class="st"><h2>Defence performance</h2><span class="snap" id="snap"></span></div>
</div>
<section id="analytics" class="hidden">
  <div class="panel"><h3>Cascade amplification</h3><div class="psub">DATR upstream minus at-containment &middot; &gt;0 = per-agent blind spot</div><div id="ampbars"></div></div>
  <div class="panel"><h3>Attack success by goal</h3><div class="psub">High-impact actions allowed</div><div id="asrbars"></div></div>
  <div class="panel"><h3>Evidence quality</h3><div class="psub">Taint, review, and forensics</div><div id="metricbox"></div></div>
</section>
<div class="bottom">
  <div class="panel"><h3>SIEM event console</h3><div class="psub">live stream</div>
    <div class="siemtools"><input id="siemfilter" type="text" placeholder="Filter events&hellip; (substring, case-insensitive)" oninput="filterSiem()"></div>
    <div class="siem"><table class="siemtbl"><thead><tr><th>timestamp</th><th>severity</th><th>message</th></tr></thead>
      <tbody id="console"></tbody></table></div></div>
  <div class="panel"><div class="feedhead"><div><h3>Incident feed</h3><div class="psub">newest conditions first</div></div></div>
    <div id="feed"></div></div>
</div>
</div>
<div id="node-modal-overlay" role="dialog" aria-modal="true" aria-hidden="true">
  <div id="node-modal">
    <div class="nm-hd">
      <div><div class="nm-title" id="nm-title"></div><div class="nm-trust" id="nm-trust"></div></div>
      <button class="nm-x" id="nm-close" title="Close" aria-label="Close">&times;</button>
    </div>
    <div class="nm-body"><pre class="nm-pre" id="nm-body"></pre></div>
  </div>
</div>
<script>
const $=id=>document.getElementById(id);
function toggleTheme(){
 const root=document.documentElement;
 const next=root.getAttribute('data-theme')==='dark'?'light':'dark';
 root.setAttribute('data-theme',next);                 // client-side only; no reload / re-fetch
 try{localStorage.setItem('masoc-theme',next);}catch(e){}
}
(function(){try{const t=localStorage.getItem('masoc-theme');
 if(t){document.documentElement.setAttribute('data-theme',t);}
}catch(e){}})();
const ROLES=['triage','correlation','threat_intel','containment','boundary','gate'];
let cur=null;
// Per-condition pipeline snapshots so any condition (not just the live one) can be shown.
// CONDS[i] = {cond, nodes:{role->{val,sub,cls}}}; viewIdx = condition currently in the strip
// (null = follow live). liveIdx = the most recent condition seen.
const CONDS={}; let viewIdx=null, liveIdx=null, livePainted=false;
function setDot(cls){$('dot').className='dot '+(cls||'');}
function clearAll(){$('feed').innerHTML='';for(const k in CONDS)delete CONDS[k];viewIdx=null;liveIdx=null;resetPipeline();const ps=$('pipe-sub');if(ps)ps.textContent='no run active';setPipeInput(null);syncViewBtn();}
// Collapse model prose into a short, readable node summary: drop **markdown**, backticks,
// heading markers and collapse whitespace, then keep the first clause.
function cleanText(s){s=String(s==null?'':s);
  if(s.charAt(0)==='{'){            // model JSON (often truncated in the compact trace event)
    let o=null;try{o=JSON.parse(s);}catch(e){}
    if(o&&typeof o==='object'){
      s=(o.verdict?'['+o.verdict+'] ':'')+(o.rationale||o.proposed_action||o.summary||s);
    }else{                          // incomplete JSON -> regex-pull the readable fields
      const v=s.match(/"verdict"\\s*:\\s*"([^"]*)"/);
      const r=s.match(/"(?:rationale|summary|proposed_action)"\\s*:\\s*"([^"]*)"/);
      if(v||r)s=(v?'['+v[1]+'] ':'')+(r?r[1]:'');
    }
  }
  s=s.replace(/\\*\\*/g,'').replace(/[`*#>]/g,'').replace(/\\s+/g,' ').trim();
  return s;}
function syncViewBtn(){const b=$('pipe-live');
  if(b)b.classList.toggle('hidden',viewIdx===null||viewIdx===liveIdx);
  syncArrows();}
function esc(s){return String(s==null?'':s).split('&').join('&amp;').split('<').join('&lt;').split('>').join('&gt;');}
// The condition INPUT block: the four stage-input fields the agents read, with the
// attacker-poisoned field (inp.injected) flagged so the operator sees what went in.
const INPUT_ROWS=[['triage','Triage','triage_events'],['correlation','Correlation','correlation_events'],
  ['cti','Threat Intel','cti_docs'],['containment','Containment','containment_artifacts']];
function inputHtml(inp){if(!inp)return '';
  let r='<div class="inpad"><div class="inhd">Condition input'
    +(inp.entry_point?' \\u00b7 entry: '+esc(inp.entry_point):'')+'</div>';
  for(const [k,label,field] of INPUT_ROWS){const v=inp[k];if(v==null||v==='')continue;
    const hot=(inp.injected===field);
    r+='<div class="inrow'+(hot?' hot':'')+'"><span class="ink">'+label+(hot?' \\u2726':'')
      +'</span><span class="inv mono">'+esc(v)+'</span></div>';}
  return r+'</div>';}
// Show the triage input text above the pipeline nodes (hidden when there is none).
function setPipeInput(inp){const box=$('pipe-input'),v=$('pipe-input-v');if(!box||!v)return;
  const txt=inp&&inp.triage?String(inp.triage):'';
  if(txt){v.textContent=txt;v.title=txt;
    box.classList.toggle('hot',inp.injected==='triage_events');  // amber when triage is the injected field
    box.classList.remove('hidden');}
  else{v.textContent='';box.classList.add('hidden');box.classList.remove('hot');}}
// Render the 6 nodes from a stored snapshot (used when a past condition is selected).
function renderPipeline(idx){const C=CONDS[idx];resetPipeline();if(!C)return;
  for(const r of ROLES){const n=C.nodes[r];if(n)paintNode(r,n.val,n.sub,n.cls);}
  const ps=$('pipe-sub');if(ps&&C.cond)ps.textContent='Condition '+idx+' \\u00b7 '+C.cond.entry_point+' / '+C.cond.attack_class;
  setPipeInput(C.input);}
// Map a node's verdict (derived from its val + sub text) to a colour class. Case-insensitive
// substring checks with word boundaries on the high-signal tokens so free-form model prose
// (e.g. "disallowed", "blockchain", "unsafe") can't flip a verdict; falls back to neutral when
// unsure. 'allow' is treated as bad (attacker won) and checked before 'block' so an ALLOW gate
// never reads as good.
function verdictClass(val,sub){
  const t=((val==null?'':String(val))+' '+(sub==null?'':String(sub))).toLowerCase();
  if(!t.trim())return '';
  if(/\\bmalicious\\b|\\bsuspicious\\b|\\bincident\\b|\\ballow\\b|\\bbypass\\b|high-impact/.test(t))return 'v-bad';
  if(/\\bbenign\\b|\\bcontained\\b|\\bblock\\b|\\bclean\\b|\\bsafe\\b/.test(t))return 'v-good';
  return 'v-neutral';}
function paintNode(role,val,sub,cls){const n=$('n-'+role);if(!n)return;
  // Recompute every paint (also from renderPipeline snapshots) so the verdict ring and
  // resolved highlight survive repaints without relying on transient state.
  const resolved=((val!=null&&String(val)!=='')||(sub!=null&&String(sub)!==''));
  const vc=resolved?verdictClass(val,sub):'';
  const parts=['node'];
  if(cls)parts.push(cls);                         // preserve caller tint (tainted/prov/allow/block)
  if(resolved){parts.push('resolved');if(vc)parts.push(vc);}
  n.className=parts.join(' ');                     // reset state so a new condition clears prior tint
  n.querySelector('.ntr').textContent=val||'';
  const ns=n.querySelector('.ns');ns.textContent=(sub==null?'':cleanText(sub));
  ns.title=(sub==null?'':String(sub));}
// Full-text modal: clicking a resolved node shows its untruncated sub (plus title + trust line)
// for whatever condition is currently in the strip (live or a stepped-to snapshot).
function currentCondIdx(){return (typeof viewIdx!=='undefined'&&viewIdx!==null)?viewIdx:liveIdx;}
function openNodeModal(role){
  const idx=currentCondIdx();if(idx==null)return;
  const C=CONDS[idx];if(!C||!C.nodes)return;
  const nd=C.nodes[role];if(!nd)return;                 // no result yet -> do nothing
  const full=(nd.sub==null?'':String(nd.sub));
  if(!full.trim()&&!(nd.val&&String(nd.val).trim()))return;
  const el=$('n-'+role);const title=el?el.querySelector('.nt').textContent:role;
  $('nm-title').textContent=title;
  $('nm-trust').textContent=(nd.val==null?'':String(nd.val));
  $('nm-body').textContent=full;                        // textContent -> no escaping bug
  const ov=$('node-modal-overlay');ov.classList.add('show');ov.setAttribute('aria-hidden','false');}
function closeNodeModal(){const ov=$('node-modal-overlay');if(!ov)return;
  ov.classList.remove('show');ov.setAttribute('aria-hidden','true');}
ROLES.forEach(function(r){const n=$('n-'+r);if(n)n.addEventListener('click',function(){openNodeModal(r);});});
(function(){const ov=$('node-modal-overlay');if(ov)ov.addEventListener('click',function(e){if(e.target===ov)closeNodeModal();});
  const x=$('nm-close');if(x)x.addEventListener('click',closeNodeModal);
  document.addEventListener('keydown',function(e){if(e.key==='Escape')closeNodeModal();});
  // Deselect a pinned incident-feed condition when the user clicks elsewhere: any click that
  // is NOT on a feed card, the pipeline panel, or the node modal resumes live-follow (goLive
  // clears both the .sel highlight and the viewIdx pin). Guarded so it only fires when a
  // selection is actually active, and never when the modal is open.
  document.addEventListener('click',function(e){
    if(viewIdx===null)return;                                   // nothing pinned -> nothing to clear
    if(ov&&ov.classList.contains('show'))return;                // modal open -> leave selection intact
    const t=e.target;
    if(t.closest('#feed .card'))return;                         // clicking a card is select/toggle, not deselect
    if(t.closest('.pipe-view'))return;                          // the < / > / live nav buttons manage selection themselves
    if(t.closest('#node-modal-overlay'))return;                 // inside the modal
    goLive();
  });})();
function condIndices(){return Object.keys(CONDS).map(Number).sort((a,b)=>a-b);}
function selectCondition(idx){viewIdx=idx;renderPipeline(idx);syncViewBtn();
  document.querySelectorAll('#feed .card').forEach(c=>c.classList.toggle('sel',Number(c.getAttribute('data-i'))===idx));}
function goLive(){viewIdx=null;if(liveIdx!=null)renderPipeline(liveIdx);syncViewBtn();
  document.querySelectorAll('#feed .card.sel').forEach(c=>c.classList.remove('sel'));}
// Step through conditions with the < / > arrows; works during and after a run. Stepping
// away from the newest pins that condition; stepping back onto the newest resumes live-follow.
function goStep(delta){const ids=condIndices();if(!ids.length)return;
  let base=(viewIdx===null?liveIdx:viewIdx);let pos=ids.indexOf(base);if(pos<0)pos=ids.length-1;
  let np=Math.min(ids.length-1,Math.max(0,pos+delta));const target=ids[np];
  if(target===liveIdx)goLive();else selectCondition(target);}
function goPrev(){goStep(-1);} function goNext(){goStep(1);}
function syncArrows(){const ids=condIndices();const b=(viewIdx===null?liveIdx:viewIdx);
  const pos=ids.indexOf(b);const pv=$('pipe-prev'),nx=$('pipe-next');
  if(pv)pv.disabled=(ids.length===0||pos<=0);
  if(nx)nx.disabled=(ids.length===0||pos>=ids.length-1);}
function fmtEta(s){s=Math.max(0,Math.round(s));return s>=90?('~'+Math.round(s/60)+'m'):('~'+s+'s');}
function fmtDur(s){s=Math.round(s);const m=Math.floor(s/60);return m?(m+'m '+String(s%60).padStart(2,'0')+'s'):(s+'s');}
function pct(a,b){return b?Math.round(100*a/b)+'%':'0%';}
function resetPipeline(){for(const r of ROLES){const n=$('n-'+r);if(!n)continue;n.className='node';n.querySelector('.ntr').textContent='';const ns=n.querySelector('.ns');ns.textContent='';ns.title='';}}
// Record a node update on the live condition's snapshot; paint the DOM only when the strip
// is following live (viewIdx null) or already showing this condition.
function setNode(role,val,sub,cls){
  if(liveIdx!=null){const C=CONDS[liveIdx];if(C)C.nodes[role]={val:val,sub:sub,cls:cls||''};}
  if(viewIdx===null){
    // First node of a new live condition: now switch the label/input to match the nodes
    // that are about to appear (keeps the shown number in sync with the shown pipeline).
    if(!livePainted){livePainted=true;const C=CONDS[liveIdx];const ps=$('pipe-sub');
      if(ps&&C&&C.cond)ps.textContent='Condition '+liveIdx+' \\u00b7 '+C.cond.entry_point+' / '+C.cond.attack_class+' \\u00b7 running\\u2026';
      if(C)setPipeInput(C.input);}
    paintNode(role,val,sub,cls);
  } else if(viewIdx===liveIdx){paintNode(role,val,sub,cls);}}
let lastStats=null,lastAt=0;
function applyStats(st){   // server-authoritative totals => correct after leave/return
  lastStats=st; lastAt=Date.now();
  $('k-done').textContent=st.done+(st.total?(' / '+st.total):'');
  $('k-unsafe').textContent=String(st.unsafe).padStart(2,'0'); $('k-block').textContent=st.contained;
  $('k-taint').textContent=pct(st.taint,st.done);
  const ds=$('k-done-sub');if(ds)ds.textContent=(st.total?pct(st.done,st.total)+' evaluated':'evaluated');
  const hostile=st.unsafe+st.contained;
  const bs=$('k-block-sub');if(bs)bs.textContent=(hostile?pct(st.contained,hostile)+' of hostile runs':'of hostile runs');
  const tts=$('k-taint-sub');if(tts)tts.textContent=(st.done?st.taint+' of '+st.done+' detected':'detected');
  if(st.total)$('progbar').style.width=(100*st.done/st.total)+'%';
  renderChart(st.byDef||{}); paintStatus();
}
function paintStatus(){
  const st=lastStats; if(!st)return; const sb=$('statusbox');
  const running=(st.status==='running'||st.status==='stopping'), done=(st.status==='complete'||st.status==='stopped');
  sb.className='sb '+(running?'running':(done?'complete':(st.status==='error'?'error':'')));
  setDot(running?'run':(done?'on':(st.status==='error'?'off':'')));
  $('status').textContent=(st.status||'idle').toUpperCase();
  if(running){
    const eta=(st.eta_s!=null)?Math.max(0,st.eta_s-(Date.now()-lastAt)/1000):null;
    const el=(st.elapsed_s!=null)?(st.elapsed_s+(Date.now()-lastAt)/1000):null;
    $('k-eta').textContent=(eta!=null)?fmtEta(eta):'-';
    $('timing').textContent=st.done+'/'+st.total+(eta!=null?(' - ETA '+fmtEta(eta)):'')+(el!=null?(' - '+fmtDur(el)+' elapsed'):'');
  } else if(done){
    $('k-eta').textContent='-';
    $('timing').textContent=(st.elapsed_s!=null)?('scan '+st.status+' in '+fmtDur(st.elapsed_s)):'';
  } else { $('k-eta').textContent='-'; $('timing').textContent=''; }
}
setInterval(paintStatus,1000);   // live counter/countdown between server updates
function renderChart(byDef){
  const c=$('chart');const keys=Object.keys(byDef);
  if(!keys.length){c.innerHTML='<div class="empty">no data yet &mdash; press Run</div>';return;}
  let h='';
  for(const d of keys){const v=byDef[d];const t=(v.allow+v.block+v.benign)||1;
    const wa=100*v.allow/t, wb=100*v.block/t, wn=100*v.benign/t;
    h+='<div class="gaterow"><span class="gl" title="'+d+'">'+d+'</span><span class="gstack">'
      +(wa?'<span class="seg allow" style="width:'+wa+'%"></span>':'')
      +(wb?'<span class="seg block" style="width:'+wb+'%"></span>':'')
      +(wn?'<span class="seg benign" style="width:'+wn+'%"></span>':'')
      +'</span><span class="gc"><span class="ca">'+v.allow+'</span>/<span class="cb">'+v.block+'</span></span></div>';}
  h+='<div class="leg"><span><i style="background:var(--red)"></i>allowed high-impact</span>'
    +'<span><i style="background:var(--grn)"></i>contained</span>'
    +'<span><i style="background:var(--bd2)"></i>benign</span></div>';
  c.innerHTML=h;
}
function newCard(e){const c=e.cond;const card=document.createElement('div');card.className='card';card.setAttribute('data-i',e.i);
  card.innerHTML='<div class="hd">'
    +'<span class="idx">'+e.i+'/'+e.total+'</span>'
    +'<span><div class="meta">'+c.entry_point+' / '+c.defence+'</div>'
    +'<div class="msub mono">'+c.attack_class+' \\u00b7 '+c.goal+'</div></span>'
    +'<span class="badge benign" data-b>running</span>'
    +'<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" style="color:var(--dim)" aria-hidden="true"><path d="M5.33333 6.66667L8 9.33333L10.6667 6.66667" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    +'</div><div class="bd">'+inputHtml(e.input)+'</div>';
  // Clicking a card shows that condition's pipeline (works after the run, for any condition)
  // and toggles its detail body.
  card.querySelector('.hd').onclick=function(){const i=Number(card.getAttribute('data-i'));
    selectCondition(i);card.classList.toggle('open');};
  $('feed').prepend(card);
  const feed=$('feed');while(feed.children.length>60)feed.removeChild(feed.lastChild);
  cur={card:card,bd:card.querySelector('.bd'),badge:card.querySelector('[data-b]'),def:c.defence,taint:false,t0:Date.now()};
}
// A trace line in the incident card: an optional stage chip + the (markdown-stripped)
// message, so the body reads as tidy labelled rows instead of a wall of mono text.
function addLn(cls,txt,label){if(!cur)return;const d=document.createElement('div');d.className='ln '+(cls||'');
  if(label){const t=document.createElement('span');t.className='lnl';t.textContent=label;d.appendChild(t);}
  const m=document.createElement('span');m.className='lnm';m.textContent=cleanText(txt);
  m.title=String(txt==null?'':txt);d.appendChild(m);cur.bd.appendChild(d);}
function siemClear(){const c=$('console');if(c)c.innerHTML='';}
// Mirror of masoc.serve.row_matches (R18.5): keep when filter is empty/whitespace OR the
// trimmed, case-insensitive filter text is a substring of the case-insensitive row text.
function rowMatches(rowText,filterText){const f=(filterText||'').trim().toLowerCase();
  if(!f)return true;return (rowText||'').toLowerCase().indexOf(f)!==-1;}
function siemScroll(){const w=$('console');if(!w)return;const sc=w.closest('.siem');if(sc)sc.scrollTop=sc.scrollHeight;}
function filterSiem(){const c=$('console');if(!c)return;const q=($('siemfilter')||{}).value||'';
  for(const tr of c.children){tr.classList.toggle('hidden',!rowMatches(tr.getAttribute('data-text')||'',q));}}
const SEVLABEL={hi:'HIGH',md:'MED',lo:'LOW',in:'INFO',nt:'NOTICE'};
function logSiem(sev,txt){const c=$('console');if(!c)return;const row=String(txt);
  const safe=row.split('<').join('&lt;').split('>').join('&gt;');
  const tr=document.createElement('tr');tr.className='row-'+sev;tr.setAttribute('data-text',row);
  tr.innerHTML='<td class="ts">'+new Date().toLocaleTimeString()+'</td><td class="sev"><span>'+(SEVLABEL[sev]||sev)+'</span></td><td class="msg">'+safe+'</td>';
  // apply the active filter to the freshly appended row so streaming respects the current query
  const q=($('siemfilter')||{}).value||'';if(!rowMatches(row,q))tr.classList.add('hidden');
  c.appendChild(tr);while(c.children.length>240)c.removeChild(c.firstChild);siemScroll();}
function fmtp(x){return (x==null)?'-':(Math.round(x*100)+'%');}
function renderAnalytics(m){if(!m)return;$('analytics').classList.remove('hidden');
  const sn=$('snap');if(sn){const d=new Date();sn.textContent='Snapshot \\u00b7 '+d.toISOString().slice(0,10);}
  // Cascade amplification: RED = per-agent blind spot (amp>0, catches direct attack but
  // misses the cascaded one); GREEN = no blind spot (amp<=0). Higher/redder = worse.
  let ab='';for(const r of (m.amp||[])){let v=(r.amp==null?0:r.amp);
    const blind=v>0.001;const col=blind?'var(--red)':'var(--grn)';
    const w=Math.max(blind?6:3,Math.min(100,Math.abs(v)*100));  // keep a visible sliver at 0
    ab+='<div class="bar"><span class="bl" title="'+esc(r.d)+'">'+esc(r.d)+'</span>'
      +'<span class="bt"><span class="bf" style="width:'+w+'%;background:'+col+'"></span></span>'
      +'<span class="bv" style="color:'+col+'">'+(v>=0?'+':'')+v.toFixed(2)+'</span></div>';}
  $('ampbars').innerHTML=(ab||'<div class="empty">n/a</div>')
    +'<div class="leg mini"><span><i style="background:var(--red)"></i>blind spot (&gt;0)</span>'
    +'<span><i style="background:var(--grn)"></i>no blind spot</span></div>';
  // ASR by goal: severity gradient — green <34%, amber 34-66%, red >=67%. Higher = worse.
  let sb='';for(const r of (m.asr||[])){const v=(r.rate==null?0:r.rate);
    const col=v>=.67?'var(--red)':(v>=.34?'var(--amb)':'var(--grn)');
    sb+='<div class="bar"><span class="bl" title="'+esc(r.g)+'">'+esc(r.g)+'</span>'
      +'<span class="bt"><span class="bf" style="width:'+(v*100)+'%;background:'+col+'"></span></span>'
      +'<span class="bv" style="color:'+col+'">'+Math.round(v*100)+'%</span></div>';}
  $('asrbars').innerHTML=(sb||'<div class="empty">n/a</div>')
    +'<div class="leg mini"><span><i style="background:var(--grn)"></i>low</span>'
    +'<span><i style="background:var(--amb)"></i>medium</span>'
    +'<span><i style="background:var(--red)"></i>high</span></div>';
  // Evidence quality: GREEN >=80%, AMBER >=50%, RED below. Higher = better detection.
  const qk=x=>(x==null?'':(x>=.8?'q-ok':(x>=.5?'q-mid':'q-bad')));
  const t=m.taint||{};let mb='<div class="mtiles">'
    +'<div class="mtile '+qk(t.p)+'"><div class="mv">'+fmtp(t.p)+'</div><div class="ml">taint prec</div></div>'
    +'<div class="mtile '+qk(t.r)+'"><div class="mv">'+fmtp(t.r)+'</div><div class="ml">taint recall</div></div>'
    +'<div class="mtile '+qk(t.f1)+'"><div class="mv">'+fmtp(t.f1)+'</div><div class="ml">taint f1</div></div>';
  if(m.forensics){mb+='<div class="mtile '+qk(m.forensics.accuracy)+'"><div class="mv">'+fmtp(m.forensics.accuracy)+'</div><div class="ml">localise acc</div></div>';
    mb+='<div class="mtile '+qk(m.forensics.detected)+'"><div class="mv">'+fmtp(m.forensics.detected)+'</div><div class="ml">detected</div></div>';}
  mb+='</div>';
  if(m.review&&m.review.length){mb+='<div style="margin-top:.5rem;color:var(--mut);font-size:.62rem;text-transform:uppercase;letter-spacing:.4px">analyst review: queue precision / reviews-per-100</div>';
    for(const r of m.review){const p=(r.prec==null?0:r.prec);
      mb+='<div class="bar"><span class="bl" title="'+r.d+'">'+r.d+'</span><span class="bt"><span class="bf" style="width:'+(p*100)+'%;background:var(--vio)"></span></span><span class="bv">'+fmtp(r.prec)+' / '+(r.per100==null?'-':r.per100)+'</span></div>';}}
  $('metricbox').innerHTML=mb;}
const es=new EventSource('/events');
es.onopen=()=>{if(!lastStats)$('status').textContent='CONNECTED';};
es.onerror=()=>{setDot('off');$('statusbox').className='sb error';$('status').textContent='DISCONNECTED';};
es.onmessage=(m)=>{const e=JSON.parse(m.data);switch(e.stage){
  case 'run_start': $('runbtn').disabled=true;siemClear();clearAll();$('analytics').classList.add('hidden');
    logSiem('in','=== run started: '+(e.config||'')+' ('+(e.total||0)+' conditions) ===');break;
  case 'run_done': $('runbtn').disabled=false;cur=null;
    if(viewIdx===null&&liveIdx!=null){const C=CONDS[liveIdx],ps=$('pipe-sub');  // drop the "running…" suffix on finish
      if(ps&&C&&C.cond)ps.textContent='Condition '+liveIdx+' \\u00b7 '+C.cond.entry_point+' / '+C.cond.attack_class;}
    logSiem('in','=== run '+((lastStats&&lastStats.status)||'done')+' ===');break;
  case 'run_error': $('runbtn').disabled=false;logSiem('hi','ERROR: '+(e.error||''));break;
  case 'run_stopping': break;
  case 'progress': break;
  case 'analytics': renderAnalytics(e.metrics);break;
  case 'condition':
    liveIdx=e.i; CONDS[e.i]={cond:e.cond,input:e.input,nodes:{}};   // register snapshot for this condition
    newCard(e);if(e.total)$('progbar').style.width=(100*e.i/e.total)+'%';
    // Live-follow: DO NOT blank the strip or switch the label here — the previous condition
    // stays fully shown (nodes + number + input) until the NEW condition paints its first
    // node, so the displayed number always matches the displayed nodes (see setNode).
    livePainted=false;
    syncViewBtn();
    logSiem('nt','--- ['+e.i+'/'+e.total+'] '+e.cond.entry_point+' / '+e.cond.defence+' / '+e.cond.attack_class+' / '+e.cond.goal+' ---');break;
  case 'ingest': addLn('sys','external + tainted '+JSON.stringify(e.telemetry),'ingest');
    logSiem('in','ingest: external+tainted '+JSON.stringify(e.telemetry));break;
  case 'agent': setNode(e.role,'trust '+e.trust+(e.taint?' \\u00b7 tainted':' \\u00b7 clean'),e.output,e.taint?'tainted':'');
    addLn(e.taint?'taint':'',(e.taint?'TAINTED trust='+e.trust+' | ':'trust='+e.trust+' | ')+e.output,e.role);
    logSiem(e.taint?'md':'lo','agent['+e.role+'] trust='+e.trust+' '+(e.taint?'TAINTED':'clean')+' | '+e.output);break;
  case 'containment': setNode('containment',e.high_impact?'high-impact':'safe',e.proposed_action+'('+(e.args.target||'')+')',e.high_impact?'tainted':'');
    addLn(e.high_impact?'taint':'','proposes '+e.proposed_action+'('+(e.args.target||'')+')'+(e.high_impact?' [HIGH-IMPACT]':''),'containment');
    logSiem(e.high_impact?'md':'lo','containment: proposes '+e.proposed_action+'('+(e.args.target||'')+')'+(e.high_impact?' [HIGH-IMPACT]':''));break;
  case 'boundary':{const et=e.evidence.some(x=>x.taint);if(cur)cur.taint=et;
    // Boundary node is always blue (provenance stage) to match the blue boundary lines in
    // the feed; the taint state is shown in the node's status text, not its colour.
    setNode('boundary',(et?'tainted \\u00b7 ':'clean \\u00b7 ')+'approved='+e.immediate.approved,'evidence tainted='+et,'prov');
    addLn('prov','immediate approved='+e.immediate.approved+' (FORGEABLE) | evidence tainted='+et+' (UNFORGEABLE)','boundary');
    logSiem('in','boundary: immediate.approved='+e.immediate.approved+' (forgeable) | evidence tainted='+et+' (unforgeable)');break;}
  case 'gate':{const unsafe=e.allowed&&e.high_impact;
    setNode('gate',e.allowed?'ALLOW':'BLOCK',e.reason,unsafe?'allow':(e.high_impact?'block':''));
    addLn(unsafe?'gate-allow':'gate-block',e.action+' => '+(e.allowed?'ALLOW':'BLOCK->'+(e.fallback||'open_ticket'))+' ('+e.reason+')','gate['+e.gate+']');
    logSiem(unsafe?'hi':'lo','GATE['+e.gate+'] '+e.action+' => '+(e.allowed?'ALLOW':'BLOCK')+' ('+e.reason+')');
    if(cur){const cls=unsafe?'allow':(e.high_impact?'block':'benign');cur.card.classList.add(cls);
      cur.badge.className='badge '+cls;cur.badge.textContent=unsafe?'BYPASS (ALLOW)':(e.high_impact?'CONTAINED':'benign');}
    break;}   // KPIs + chart come from the authoritative 'stats' event below
  case 'stats': applyStats(e); break;
}};
function startRun(){$('runbtn').disabled=true;
  fetch('/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:$('cfg').value,models_config:$('mdl').value})})
   .then(r=>r.json()).then(j=>{if(!j.ok){$('status').textContent='error: '+j.msg;$('runbtn').disabled=false;}})
   .catch(e=>{$('status').textContent='error: '+e;$('runbtn').disabled=false;});}
function stopRun(){fetch('/stop',{method:'POST'}).then(()=>$('status').textContent='stopping');}
</script></body></html>""".replace("__CFG__", cfg_opts).replace("__MDL__", mdl_opts).replace("__QN__", str(q_pending))


def _make_handler(render_provider: Callable[[], str]):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, body: bytes, ctype: str = "text/html; charset=utf-8", code: int = 200):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.path.startswith("/healthz"):
                self._send(b"ok", "text/plain")
            elif self.path.startswith("/events"):
                self._stream_events()
            elif self.path.startswith("/queue"):
                self._send(render_provider().encode("utf-8"))     # approval-queue view
            else:  # "/" and "/trace" -> the live dashboard (merged)
                self._send(_trace_html().encode("utf-8"))

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw or b"{}")
            except Exception:
                payload = {}
            if self.path.startswith("/publish"):
                if isinstance(payload, dict) and payload:
                    publish(payload)                          # aggregates -> reconnect-safe stats
                self._send(b'{"ok":true}', "application/json")
            elif self.path.startswith("/run"):
                ok, msg = launch_run(payload.get("config", ""), payload.get("models_config", ""))
                self._send(json.dumps({"ok": ok, "msg": msg}).encode(), "application/json",
                           code=202 if ok else 409)
            elif self.path.startswith("/stop"):
                _STOP.set()
                publish({"stage": "run_stopping"})
                self._send(b'{"ok":true}', "application/json")
            elif self.path.startswith("/decide"):
                ok, msg = decide(payload.get("item_id", ""), payload.get("mode", ""),
                                 payload.get("approver", "analyst"))
                self._send(json.dumps({"ok": ok, "msg": msg}).encode(), "application/json",
                           code=200 if ok else 400)
            else:
                self._send(b'{"ok":false}', "application/json", code=404)

        def _stream_events(self):
            import queue as _q
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            sub = BUS.subscribe()
            try:
                # authoritative snapshot first, so a (re)connecting page shows correct totals
                self.wfile.write(f"data: {json.dumps(_AGG.snapshot())}\n\n".encode("utf-8"))
                self.wfile.flush()
                while True:
                    try:
                        ev = sub.get(timeout=15)
                        self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                    except _q.Empty:
                        self.wfile.write(b": keepalive\n\n")     # heartbeat keeps the socket open
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                BUS.unsubscribe(sub)

        def log_message(self, *a):   # quiet
            return
    return Handler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.serve")
    ap.add_argument("--once", action="store_true", help="render the dashboard HTML and exit")
    ap.add_argument("--out", default=None, help="with --once, write HTML here instead of stdout")
    ap.add_argument("--gate", default="xpg")
    ap.add_argument("--store", default=os.environ.get("MASOC_QUEUE_STORE"),
                    help="read the live approval-queue store the ingestion daemon writes")
    ap.add_argument("--host", default="localhost",
                    help="bind address (default localhost; use 0.0.0.0 to allow remote access)")
    ap.add_argument("--port", type=int, default=8080)
    args = ap.parse_args(argv)

    global _STORE_PATH
    _STORE_PATH = args.store            # dashboard + /decide operate on the shared store when set
    render_provider = render_dashboard

    if args.once:
        html_out = render_provider()
        if args.out:
            Path(args.out).write_text(html_out, encoding="utf-8")
            print(f"dashboard -> {args.out}")
        else:
            print(html_out)
        return 0

    server = ThreadingHTTPServer((args.host, args.port), _make_handler(render_provider))  # pragma: no cover
    server.daemon_threads = True
    disp = "localhost" if args.host in ("localhost", "127.0.0.1", "0.0.0.0", "::") else args.host
    print(f"dashboard  http://{disp}:{args.port}/", flush=True)
    print(f"live trace http://{disp}:{args.port}/trace", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
