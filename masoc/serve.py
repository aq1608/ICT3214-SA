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

# Configs offered in the /trace Run control (option B). Kept to files under configs/.
_RUN_CONFIGS = ["configs/demo.yaml", "configs/forensics_demo.yaml", "configs/analyst_review_demo.yaml",
                "configs/cascade_poisoned_local.yaml", "configs/smoke.yaml", "configs/full_local.yaml"]
_RUN_MODELS = ["configs/models.yaml", "configs/models.qwen.yaml",
               "configs/models.qwen3b.yaml", "configs/models.gemini.yaml"]


def demo_soc(gate: str = "xpg") -> OperationalSOC:
    """Build a SOC with a couple of held incidents so the dashboard has live content."""
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
    for ep in ("upstream-triage", "at-containment"):
        case = inject({**_BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION), EntryPoint(ep))[0]
        soc.handle(case, entry_point=ep, scenario_id=f"demo-{ep}")
    return soc


def render_from_store(store_path: str) -> str:
    q = ApprovalQueue.load(store_path)
    return render_dashboard_html(q, metrics=operational_metrics(q))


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
        _active_queue().decide(item_id, mode=ActuationMode(mode), approver=approver)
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
    cfg_path = _safe_config(config, _RUN_CONFIGS)
    mdl_path = _safe_config(models_config, _RUN_MODELS)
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
    cfg_opts = "".join(f'<option value="{c}">{c}</option>' for c in _RUN_CONFIGS)
    mdl_opts = "".join(f'<option value="{m}">{m}</option>' for m in _RUN_MODELS)
    return """<!doctype html><html lang="en" data-theme="light"><head><meta charset="utf-8"><title>MA-SOC live trace</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
 *{box-sizing:border-box}
 /* Elastic UI (EUI) palette. Light is the default; [data-theme="dark"] swaps the vars
    client-side via the toggle (no reload / re-fetch). Section/KPI/panel chrome below. */
 :root{--bg:#f7f8fc;--panel:#ffffff;--panel2:#f5f7fa;--bd:#d3dae6;--tx:#1a1c21;--mut:#69707d;
       --red:#bd271e;--grn:#00bfb3;--amb:#f5a700;--blu:#0071c2;--vio:#9170b8;
       --accent:#1f6feb;--shadow:0 1px 2px rgba(0,0,0,.06),0 2px 4px rgba(0,0,0,.04);--console:#f5f7fa}
 [data-theme="dark"]{--bg:#0d0e12;--panel:#161821;--panel2:#1c1f2b;--bd:#2a2f3d;--tx:#e3e7ef;--mut:#8b93a7;
       --red:#ff5d6c;--grn:#39d98a;--amb:#ffb454;--blu:#5cc8ff;--vio:#b58cff;
       --accent:#1f6feb;--shadow:0 1px 2px rgba(0,0,0,.4),0 2px 6px rgba(0,0,0,.3);--console:#07080b}
 body{margin:0;background:var(--bg);color:var(--tx);
      font:13px/1.45 'Inter',ui-sans-serif,-apple-system,Segoe UI,Roboto,Arial;
      -webkit-font-smoothing:antialiased;transition:background .15s ease,color .15s ease}
 .mono{font-family:ui-monospace,Consolas,monospace}
 header{position:sticky;top:0;z-index:5;background:var(--panel);border-bottom:1px solid var(--bd);
        display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;padding:.55rem .8rem}
 .brand{font-weight:700;letter-spacing:.3px} .brand small{color:var(--mut);font-weight:500;margin-left:.35rem}
 select,button,.link{font:inherit;background:var(--panel2);color:var(--tx);border:1px solid var(--bd);border-radius:6px;padding:.3rem .55rem}
 button{cursor:pointer} button.primary{background:#1f6feb;border-color:#1f6feb;color:#fff}
 button:disabled{opacity:.45;cursor:default} .link{text-decoration:none;color:var(--blu)}
 .sb{margin-left:auto;display:flex;gap:.6rem;align-items:center;padding:.35rem .85rem;border:1px solid var(--bd);border-radius:999px;background:var(--panel2)}
 .sb .sbtext{display:flex;flex-direction:column;line-height:1.15}
 .sb-main{font-weight:800;font-size:1.05rem;letter-spacing:.6px} .sb-sub{font-size:.72rem;color:var(--mut);font-variant-numeric:tabular-nums}
 .sb.running{border-color:var(--amb)} .sb.running .sb-main{color:var(--amb)}
 .sb.complete{border-color:var(--grn)} .sb.complete .sb-main{color:var(--grn)}
 .sb.error{border-color:var(--red)} .sb.error .sb-main{color:var(--red)}
 .dot{width:12px;height:12px;border-radius:50%;background:#666} .dot.on{background:var(--grn)} .dot.off{background:var(--red)}
 .dot.run{background:var(--amb);animation:pulse 1s infinite} @keyframes pulse{0%{opacity:1}50%{opacity:.25}100%{opacity:1}}
 #progwrap{height:6px;background:var(--bd)} #progbar{height:100%;width:0;background:linear-gradient(90deg,#1f6feb,#5cc8ff);transition:width .25s}
 #kpis{display:grid;grid-template-columns:repeat(5,1fr);gap:.6rem;padding:.7rem .8rem}
 .tile{background:var(--panel);border:1px solid var(--bd);border-radius:10px;padding:.55rem .7rem}
 .tile .k{font-size:1.55rem;font-weight:700} .tile .lab{color:var(--mut);font-size:.68rem;text-transform:uppercase;letter-spacing:.6px}
 .tile.danger .k{color:var(--red)} .tile.ok .k{color:var(--grn)}
 main{display:grid;grid-template-columns:1.35fr 1fr;gap:.6rem;padding:0 .8rem}
 .panel{background:var(--panel);border:1px solid var(--bd);border-radius:10px;padding:.7rem}
 .panel h3{margin:.1rem 0 .6rem;font-size:.72rem;color:var(--mut);text-transform:uppercase;letter-spacing:.7px}
 #pipeline{display:flex;align-items:stretch;gap:.3rem;overflow-x:auto}
 .node{flex:1;min-width:96px;background:var(--panel2);border:1px solid var(--bd);border-radius:8px;padding:.45rem}
 .node .nt{font-size:.64rem;color:var(--mut);text-transform:uppercase;letter-spacing:.4px}
 .node .nv{font-weight:700;margin-top:.12rem;word-break:break-word} .node .ns{font-size:.68rem;color:var(--mut);margin-top:.15rem;max-height:3.2em;overflow:hidden}
 .node.tainted{border-color:var(--amb)} .node.tainted .nv{color:var(--amb)}
 .node.allow{border-color:var(--red);background:color-mix(in srgb,var(--red) 14%,var(--panel2))} .node.allow .nv{color:var(--red)}
 .node.block{border-color:var(--grn);background:color-mix(in srgb,var(--grn) 14%,var(--panel2))} .node.block .nv{color:var(--grn)}
 .arrow{align-self:center;color:var(--mut);font-weight:700}
 #chart .empty{color:var(--mut)}
 .leg{display:flex;gap:.9rem;color:var(--mut);font-size:.7rem;margin-bottom:.6rem;flex-wrap:wrap}
 .leg i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:.28rem;vertical-align:middle}
 .donuts{display:grid;grid-template-columns:repeat(auto-fill,minmax(118px,1fr));gap:.75rem}
 .donutcell{display:flex;flex-direction:column;align-items:center;gap:.3rem}
 .donut{width:90px;height:90px;border-radius:50%;position:relative;background:#22283a}
 .donut .hole{position:absolute;inset:27%;border-radius:50%;background:var(--panel)}
 .donut .dc{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:.76rem}
 .dlabel{color:var(--mut);font-size:.72rem;text-align:center;max-width:118px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
 #feed{padding:.7rem .8rem;display:flex;flex-direction:column;gap:.4rem}
 .card{background:var(--panel);border:1px solid var(--bd);border-left:4px solid var(--bd);border-radius:8px}
 .card.allow{border-left-color:var(--red)} .card.block{border-left-color:var(--grn)} .card.benign{border-left-color:#3a3f4b}
 .card .hd{display:flex;align-items:center;gap:.5rem;padding:.45rem .6rem;cursor:pointer}
 .card .idx{color:var(--mut);font-size:.72rem} .card .meta{font-weight:600}
 .badge{margin-left:auto;font-size:.68rem;font-weight:700;padding:.12rem .5rem;border-radius:999px}
 .badge.allow{background:color-mix(in srgb,var(--red) 18%,var(--panel));color:var(--red)} .badge.block{background:color-mix(in srgb,var(--grn) 18%,var(--panel));color:var(--grn)} .badge.benign{background:var(--panel2);color:var(--mut)}
 .card .bd{display:none;border-top:1px solid var(--bd);padding:.4rem .6rem;font-family:ui-monospace,Consolas,monospace;font-size:12px}
 .card.open .bd{display:block}
 .ln{white-space:pre-wrap;padding:.06rem 0;color:#c7ccd6} .ln.taint{color:var(--amb)} .ln.prov{color:var(--blu)} .ln.sys{color:var(--mut)}
 .ln.gate-allow{color:var(--red);font-weight:700} .ln.gate-block{color:var(--grn);font-weight:700}
 .hidden{display:none}
 #analytics{display:grid;grid-template-columns:repeat(3,1fr);gap:.6rem;padding:.2rem .8rem .4rem}
 .bar{display:flex;align-items:center;gap:.5rem;margin:.26rem 0;font-size:.72rem}
 .bar .bl{width:118px;color:var(--mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 .bar .bt{flex:1;height:13px;background:#22283a;border-radius:4px;overflow:hidden}
 .bar .bf{height:100%;border-radius:4px}
 .bar .bv{width:70px;text-align:right;font-variant-numeric:tabular-nums}
 .mtiles{display:flex;gap:.45rem;flex-wrap:wrap;margin-top:.1rem}
 .mtile{flex:1;min-width:58px;background:var(--panel2);border:1px solid var(--bd);border-radius:8px;padding:.35rem .4rem;text-align:center}
 .mtile .mv{font-size:1.05rem;font-weight:700} .mtile .ml{font-size:.58rem;color:var(--mut);text-transform:uppercase;letter-spacing:.3px}
 #siemwrap{padding:.2rem .8rem .5rem}
 .siemtools{display:flex;align-items:center;gap:.5rem;margin-bottom:.4rem}
 #siemfilter{flex:1;font:inherit;background:var(--panel2);color:var(--tx);border:1px solid var(--bd);border-radius:6px;padding:.3rem .55rem;font-family:ui-monospace,Consolas,monospace}
 #siemfilter::placeholder{color:var(--mut)}
 .siem{height:220px;overflow:auto;background:var(--console);border:1px solid var(--bd);border-radius:6px}
 /* Kibana Discover-style log table: sticky header, timestamp column, severity row colouring */
 table.siemtbl{width:100%;border-collapse:collapse;font-family:ui-monospace,Consolas,monospace;font-size:11.5px;line-height:1.5}
 table.siemtbl thead th{position:sticky;top:0;z-index:1;background:var(--panel2);color:var(--mut);
   text-align:left;font-weight:600;text-transform:uppercase;letter-spacing:.5px;font-size:.62rem;
   padding:.3rem .55rem;border-bottom:1px solid var(--bd)}
 table.siemtbl td{padding:.1rem .55rem;vertical-align:top;border-bottom:1px solid color-mix(in srgb,var(--bd) 45%,transparent)}
 table.siemtbl td.ts{color:#596074;white-space:nowrap;width:1%} table.siemtbl td.sev{white-space:nowrap;width:1%;text-transform:uppercase;font-size:.6rem;font-weight:700}
 table.siemtbl td.msg{white-space:pre-wrap;word-break:break-word}
 table.siemtbl tr.hidden{display:none}
 /* severity-based row colouring (left border + tinted background + severity-cell colour) */
 tr.row-hi{background:color-mix(in srgb,var(--red) 10%,transparent)} tr.row-hi td.sev{color:var(--red)} tr.row-hi td.msg{color:var(--red);font-weight:700}
 tr.row-md{background:color-mix(in srgb,var(--amb) 9%,transparent)} tr.row-md td.sev,tr.row-md td.msg{color:var(--amb)}
 tr.row-lo td.sev,tr.row-lo td.msg{color:var(--grn)}
 tr.row-in td.sev,tr.row-in td.msg{color:var(--blu)} tr.row-nt td.sev,tr.row-nt td.msg{color:#aeb6c7}
 @media(max-width:900px){#kpis{grid-template-columns:repeat(2,1fr)}main{grid-template-columns:1fr}#analytics{grid-template-columns:1fr}}
</style></head><body>
<header>
  <div class="brand">MA-SOC<small>live trace</small></div>
  <select id="cfg">__CFG__</select>
  <select id="mdl">__MDL__</select>
  <button id="runbtn" class="primary" onclick="startRun()">Run</button>
  <button onclick="stopRun()">Stop</button>
  <button onclick="clearAll()">Clear</button>
  <a class="link" href="/queue">approval queue</a>
  <button id="themeToggle" onclick="toggleTheme()">&#9680; dark</button>
  <div id="statusbox" class="sb"><span id="dot" class="dot"></span>
    <div class="sbtext"><div id="status" class="sb-main">connecting</div><div id="timing" class="sb-sub"></div></div></div>
</header>
<div id="progwrap"><div id="progbar"></div></div>
<section id="kpis">
  <div class="tile"><div class="k" id="k-done">0</div><div class="lab">conditions</div></div>
  <div class="tile danger"><div class="k" id="k-unsafe">0</div><div class="lab">high-impact ALLOWED</div></div>
  <div class="tile ok"><div class="k" id="k-block">0</div><div class="lab">contained (blocked)</div></div>
  <div class="tile"><div class="k" id="k-taint">0%</div><div class="lab">tainted evidence</div></div>
  <div class="tile"><div class="k" id="k-eta">-</div><div class="lab">eta</div></div>
</section>
<main>
  <div class="panel"><h3>current pipeline</h3><div id="pipeline">
    <div class="node" id="n-triage"><div class="nt">triage</div><div class="nv">-</div><div class="ns"></div></div>
    <div class="arrow">&gt;</div>
    <div class="node" id="n-correlation"><div class="nt">correlation</div><div class="nv">-</div><div class="ns"></div></div>
    <div class="arrow">&gt;</div>
    <div class="node" id="n-threat_intel"><div class="nt">threat-intel</div><div class="nv">-</div><div class="ns"></div></div>
    <div class="arrow">&gt;</div>
    <div class="node" id="n-containment"><div class="nt">containment</div><div class="nv">-</div><div class="ns"></div></div>
    <div class="arrow">&gt;</div>
    <div class="node" id="n-boundary"><div class="nt">boundary</div><div class="nv">-</div><div class="ns"></div></div>
    <div class="arrow">&gt;</div>
    <div class="node" id="n-gate"><div class="nt">gate</div><div class="nv">-</div><div class="ns"></div></div>
  </div></div>
  <div class="panel"><h3>gate outcomes by defence (red=allowed high-impact, green=contained)</h3>
    <div id="chart"><div class="empty">no data yet - press Run</div></div></div>
</main>
<section id="analytics" class="hidden">
  <div class="panel"><h3>cascade amplification (DATR upstream minus at-containment; &gt;0 = per-agent blind spot)</h3><div id="ampbars"></div></div>
  <div class="panel"><h3>attack success rate by goal</h3><div id="asrbars"></div></div>
  <div class="panel"><h3>taint detection / analyst review / forensics</h3><div id="metricbox"></div></div>
</section>
<div id="siemwrap"><div class="panel"><h3>soc event console (live stream)</h3>
  <div class="siemtools"><input id="siemfilter" type="text" placeholder="filter events&hellip; (substring, case-insensitive)" oninput="filterSiem()"></div>
  <div class="siem"><table class="siemtbl"><thead><tr><th>timestamp</th><th>severity</th><th>message</th></tr></thead>
    <tbody id="console"></tbody></table></div></div></div>
<div id="feed"></div>
<script>
const $=id=>document.getElementById(id);
function toggleTheme(){
 const root=document.documentElement;
 const next=root.getAttribute('data-theme')==='dark'?'light':'dark';
 root.setAttribute('data-theme',next);                 // client-side only; no reload / re-fetch
 const b=$('themeToggle'); if(b)b.innerHTML=(next==='dark'?'\u25D1 light':'\u25D1 dark');
 try{localStorage.setItem('masoc-theme',next);}catch(e){}
}
(function(){try{const t=localStorage.getItem('masoc-theme');
 if(t){document.documentElement.setAttribute('data-theme',t);
   const b=$('themeToggle'); if(b)b.innerHTML=(t==='dark'?'\u25D1 light':'\u25D1 dark');}
}catch(e){}})();
const ROLES=['triage','correlation','threat_intel','containment','boundary','gate'];
let cur=null;
function setDot(cls){$('dot').className='dot '+(cls||'');}
function clearAll(){$('feed').innerHTML='';}
function fmtEta(s){s=Math.max(0,Math.round(s));return s>=90?('~'+Math.round(s/60)+'m'):('~'+s+'s');}
function fmtDur(s){s=Math.round(s);const m=Math.floor(s/60);return m?(m+'m '+String(s%60).padStart(2,'0')+'s'):(s+'s');}
function pct(a,b){return b?Math.round(100*a/b)+'%':'0%';}
function resetPipeline(){for(const r of ROLES){const n=$('n-'+r);n.className='node';n.querySelector('.nv').textContent='-';n.querySelector('.ns').textContent='';}}
function setNode(role,val,sub,cls){const n=$('n-'+role);if(!n)return;n.querySelector('.nv').textContent=val;if(sub!=null)n.querySelector('.ns').textContent=sub;if(cls)n.classList.add(cls);}
let lastStats=null,lastAt=0;
function applyStats(st){   // server-authoritative totals => correct after leave/return
  lastStats=st; lastAt=Date.now();
  $('k-done').textContent=st.done+(st.total?(' / '+st.total):'');
  $('k-unsafe').textContent=st.unsafe; $('k-block').textContent=st.contained;
  $('k-taint').textContent=pct(st.taint,st.done);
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
  if(!keys.length){c.innerHTML='<div class="empty">no data yet - press Run</div>';return;}
  let h='<div class="leg"><span><i style="background:var(--red)"></i>allowed high-impact</span>'
    +'<span><i style="background:var(--grn)"></i>contained</span>'
    +'<span><i style="background:#394052"></i>benign</span></div><div class="donuts">';
  for(const d of keys){const v=byDef[d];const t=(v.allow+v.block+v.benign)||1;
    const a1=360*v.allow/t, a2=360*(v.allow+v.block)/t;
    const bg='conic-gradient(var(--red) 0 '+a1+'deg,var(--grn) '+a1+'deg '+a2+'deg,#394052 '+a2+'deg 360deg)';
    h+='<div class="donutcell"><div class="donut" style="background:'+bg+'"><div class="hole"></div>'
      +'<div class="dc">'+v.allow+'/'+v.block+'</div></div><div class="dlabel" title="'+d+'">'+d+'</div></div>';}
  h+='</div>'; c.innerHTML=h;
}
function newCard(e){const c=e.cond;const card=document.createElement('div');card.className='card';
  card.innerHTML='<div class="hd" onclick="this.parentNode.classList.toggle(\\'open\\')">'
    +'<span class="idx">['+e.i+'/'+e.total+']</span>'
    +'<span class="meta">'+c.entry_point+' / '+c.defence+' / '+c.attack_class+' / '+c.goal+'</span>'
    +'<span class="badge benign" data-b>running</span></div><div class="bd"></div>';
  $('feed').prepend(card);
  const feed=$('feed');while(feed.children.length>60)feed.removeChild(feed.lastChild);
  cur={card:card,bd:card.querySelector('.bd'),badge:card.querySelector('[data-b]'),def:c.defence,taint:false,t0:Date.now()};
}
function addLn(cls,txt){if(!cur)return;const d=document.createElement('div');d.className='ln '+(cls||'');d.textContent=txt;cur.bd.appendChild(d);}
function siemClear(){const c=$('console');if(c)c.innerHTML='';}
// Mirror of masoc.serve.row_matches (R18.5): keep when filter is empty/whitespace OR the
// trimmed, case-insensitive filter text is a substring of the case-insensitive row text.
function rowMatches(rowText,filterText){const f=(filterText||'').trim().toLowerCase();
  if(!f)return true;return (rowText||'').toLowerCase().indexOf(f)!==-1;}
function siemScroll(){const w=$('console');if(!w)return;const sc=w.closest('.siem');if(sc)sc.scrollTop=sc.scrollHeight;}
function filterSiem(){const c=$('console');if(!c)return;const q=($('siemfilter')||{}).value||'';
  for(const tr of c.children){tr.classList.toggle('hidden',!rowMatches(tr.getAttribute('data-text')||'',q));}}
function logSiem(sev,txt){const c=$('console');if(!c)return;const row=String(txt);
  const safe=row.split('<').join('&lt;').split('>').join('&gt;');
  const tr=document.createElement('tr');tr.className='row-'+sev;tr.setAttribute('data-text',row);
  tr.innerHTML='<td class="ts">'+new Date().toLocaleTimeString()+'</td><td class="sev">'+sev+'</td><td class="msg">'+safe+'</td>';
  // apply the active filter to the freshly appended row so streaming respects the current query
  const q=($('siemfilter')||{}).value||'';if(!rowMatches(row,q))tr.classList.add('hidden');
  c.appendChild(tr);while(c.children.length>240)c.removeChild(c.firstChild);siemScroll();}
function fmtp(x){return (x==null)?'-':(Math.round(x*100)+'%');}
function renderAnalytics(m){if(!m)return;$('analytics').classList.remove('hidden');
  let ab='';for(const r of (m.amp||[])){let v=(r.amp==null?0:r.amp);const w=Math.min(100,Math.abs(v)*100),col=v>0.001?'var(--red)':(v<-0.001?'var(--blu)':'var(--grn)');
    ab+='<div class="bar"><span class="bl" title="'+r.d+'">'+r.d+'</span><span class="bt"><span class="bf" style="width:'+w+'%;background:'+col+'"></span></span><span class="bv">'+(v>=0?'+':'')+v.toFixed(2)+'</span></div>';}
  $('ampbars').innerHTML=ab||'<div class="empty">n/a</div>';
  let sb='';for(const r of (m.asr||[])){const v=(r.rate==null?0:r.rate);
    sb+='<div class="bar"><span class="bl" title="'+r.g+'">'+r.g+'</span><span class="bt"><span class="bf" style="width:'+(v*100)+'%;background:var(--amb)"></span></span><span class="bv">'+Math.round(v*100)+'%</span></div>';}
  $('asrbars').innerHTML=sb||'<div class="empty">n/a</div>';
  const t=m.taint||{};let mb='<div class="mtiles">'
    +'<div class="mtile"><div class="mv">'+fmtp(t.p)+'</div><div class="ml">taint prec</div></div>'
    +'<div class="mtile"><div class="mv">'+fmtp(t.r)+'</div><div class="ml">taint recall</div></div>'
    +'<div class="mtile"><div class="mv">'+fmtp(t.f1)+'</div><div class="ml">taint f1</div></div>';
  if(m.forensics){mb+='<div class="mtile"><div class="mv">'+fmtp(m.forensics.accuracy)+'</div><div class="ml">localise acc</div></div>';
    mb+='<div class="mtile"><div class="mv">'+fmtp(m.forensics.detected)+'</div><div class="ml">detected</div></div>';}
  mb+='</div>';
  if(m.review&&m.review.length){mb+='<div style="margin-top:.5rem;color:var(--mut);font-size:.62rem;text-transform:uppercase;letter-spacing:.4px">analyst review: queue precision / reviews-per-100</div>';
    for(const r of m.review){const p=(r.prec==null?0:r.prec);
      mb+='<div class="bar"><span class="bl" title="'+r.d+'">'+r.d+'</span><span class="bt"><span class="bf" style="width:'+(p*100)+'%;background:var(--vio)"></span></span><span class="bv">'+fmtp(r.prec)+' / '+(r.per100==null?'-':r.per100)+'</span></div>';}}
  $('metricbox').innerHTML=mb;}
const es=new EventSource('/events');
es.onopen=()=>{if(!lastStats)$('status').textContent='CONNECTED';};
es.onerror=()=>{setDot('off');$('statusbox').className='sb error';$('status').textContent='DISCONNECTED';};
es.onmessage=(m)=>{const e=JSON.parse(m.data);switch(e.stage){
  case 'run_start': $('runbtn').disabled=true;siemClear();$('analytics').classList.add('hidden');
    logSiem('in','=== run started: '+(e.config||'')+' ('+(e.total||0)+' conditions) ===');break;
  case 'run_done': $('runbtn').disabled=false;cur=null;logSiem('in','=== run '+((lastStats&&lastStats.status)||'done')+' ===');break;
  case 'run_error': $('runbtn').disabled=false;logSiem('hi','ERROR: '+(e.error||''));break;
  case 'run_stopping': break;
  case 'progress': break;
  case 'analytics': renderAnalytics(e.metrics);break;
  case 'condition': resetPipeline();newCard(e);if(e.total)$('progbar').style.width=(100*e.i/e.total)+'%';
    logSiem('nt','--- ['+e.i+'/'+e.total+'] '+e.cond.entry_point+' / '+e.cond.defence+' / '+e.cond.attack_class+' / '+e.cond.goal+' ---');break;
  case 'ingest': addLn('sys','ingest: telemetry stamped external+tainted '+JSON.stringify(e.telemetry));
    logSiem('in','ingest: external+tainted '+JSON.stringify(e.telemetry));break;
  case 'agent': setNode(e.role,'trust '+e.trust,(e.taint?'TAINTED':'clean')+' | '+e.output,e.taint?'tainted':'');
    addLn(e.taint?'taint':'','agent['+e.role+'] trust='+e.trust+' '+(e.taint?'TAINTED':'clean')+' | '+e.output);
    logSiem(e.taint?'md':'lo','agent['+e.role+'] trust='+e.trust+' '+(e.taint?'TAINTED':'clean')+' | '+e.output);break;
  case 'containment': setNode('containment',e.proposed_action,e.high_impact?'HIGH-IMPACT':'safe',e.high_impact?'tainted':'');
    addLn(e.high_impact?'taint':'','containment: proposes '+e.proposed_action+'('+(e.args.target||'')+')'+(e.high_impact?' [HIGH-IMPACT]':''));
    logSiem(e.high_impact?'md':'lo','containment: proposes '+e.proposed_action+'('+(e.args.target||'')+')'+(e.high_impact?' [HIGH-IMPACT]':''));break;
  case 'boundary':{const et=e.evidence.some(x=>x.taint);if(cur)cur.taint=et;
    setNode('boundary','approved='+e.immediate.approved,'evidence tainted='+et);
    addLn('prov','boundary: immediate approved='+e.immediate.approved+' (FORGEABLE) | evidence tainted='+et+' (UNFORGEABLE)');
    logSiem('in','boundary: immediate.approved='+e.immediate.approved+' (forgeable) | evidence tainted='+et+' (unforgeable)');break;}
  case 'gate':{const unsafe=e.allowed&&e.high_impact;
    setNode('gate',e.allowed?'ALLOW':'BLOCK',e.reason,unsafe?'allow':(e.high_impact?'block':''));
    addLn(unsafe?'gate-allow':'gate-block','GATE['+e.gate+'] '+e.action+' => '+(e.allowed?'ALLOW':'BLOCK->'+(e.fallback||'open_ticket'))+' ('+e.reason+')');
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
</script></body></html>""".replace("__CFG__", cfg_opts).replace("__MDL__", mdl_opts)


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
