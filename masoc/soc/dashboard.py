"""Analyst dashboard renderer (T-DASH-1, offline view).

Renders the live approval queue, gate reasons, provenance/taint status, and operational
metrics as a self-contained HTML snapshot. The approval workflow itself is driven by the
`ApprovalQueue.decide(...)` controller (decision-only | guarded execute | reject | override);
wiring this view to a live server + endpoints is the deployment step (T-DEPLOY-1). No
third-party deps; theme-neutral inline styles.

Visual language follows the "MASOC Control Plane" design: a dark-default Elastic-UI-flavoured
surface with a sticky brand header, a KPI strip (highlighted pending tile + operational
metrics), and a Discover-style incidents table with pill badges for impact / gate /
provenance / status. A light theme is kept behind the client-side toggle.
"""
from __future__ import annotations

import html
from typing import Any

from .queue import ApprovalQueue, ItemStatus
from .audit import operational_metrics

# --- inline chrome icons (downloaded from the design, redrawn with currentColor so they
#     inherit the surrounding text colour and theme). width/height left at the design's
#     16/18px natural size; wrappers never override them.
_IC_SHIELD = ('<svg class="ic" width="18" height="18" viewBox="0 0 18 18" fill="none" '
              'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
              '<path d="M9 2.25L3.375 4.5V8.25C3.375 11.85 5.7 14.7 9 15.75C12.3 14.7 '
              '14.625 11.85 14.625 8.25V4.5L9 2.25Z" stroke="currentColor" '
              'stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>'
              '<path d="M6.375 9L8.025 10.65L11.625 6.9" stroke="currentColor" '
              'stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>')
_IC_DASH = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
            'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
            '<path d="M2 8H4.66667L6.13333 4L8.8 12L10.1333 8H14" stroke="currentColor" '
            'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')
_IC_THEME = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
             'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
             '<path d="M8 10.3333C9.28866 10.3333 10.3333 9.28866 10.3333 8C10.3333 6.71134 '
             '9.28866 5.66667 8 5.66667C6.71134 5.66667 5.66667 6.71134 5.66667 8C5.66667 '
             '9.28866 6.71134 10.3333 8 10.3333Z" stroke="currentColor" stroke-width="1.2" '
             'stroke-linecap="round" stroke-linejoin="round"/>'
             '<path d="M8 1.33333V2.66667M8 13.3333V14.6667M3.26667 3.26667L4.2 4.2M11.8 '
             '11.8L12.7333 12.7333M1.33333 8H2.66667M13.3333 8H14.6667M3.26667 12.7333L4.2 '
             '11.8M11.8 4.2L12.7333 3.26667" stroke="currentColor" stroke-width="1.2" '
             'stroke-linecap="round" stroke-linejoin="round"/></svg>')
_IC_REFRESH = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
               'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
               '<path d="M13.3333 4.66667V8H10M2.66667 11.3333V8H6" stroke="currentColor" '
               'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/>'
               '<path d="M4.06667 5.33333C4.39278 4.64968 4.88041 4.05569 5.48744 '
               '3.60265C6.09446 3.14961 6.80264 2.85113 7.55082 2.733C8.299 2.61486 9.06469 '
               '2.68062 9.78178 2.92459C10.4989 3.16857 11.1458 3.58342 11.6667 4.13333L13.3333 '
               '6M2.66667 10L4.33333 11.8667C4.85325 12.4311 5.50433 12.8586 6.2289 '
               '13.1113C6.95348 13.364 7.7292 13.4341 8.48735 13.3154C9.2455 13.1968 9.96268 '
               '12.893 10.5754 12.431C11.1881 11.9689 11.6774 11.363 12 10.6667" '
               'stroke="currentColor" stroke-width="1.2" stroke-linecap="round" '
               'stroke-linejoin="round"/></svg>')
_IC_FILTER = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
              'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
              '<path d="M2.66667 3.33333H13.3333M4.66667 8H11.3333M6.66667 12.6667H9.33333" '
              'stroke="currentColor" stroke-width="1.2" stroke-linecap="round" '
              'stroke-linejoin="round"/></svg>')
_IC_INFO = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
            'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
            '<path d="M8 14.6667C11.6819 14.6667 14.6667 11.6819 14.6667 8C14.6667 4.3181 '
            '11.6819 1.33333 8 1.33333C4.3181 1.33333 1.33333 4.3181 1.33333 8C1.33333 '
            '11.6819 4.3181 14.6667 8 14.6667Z" stroke="currentColor" stroke-width="1.2" '
            'stroke-linecap="round" stroke-linejoin="round"/>'
            '<path d="M8 10.6667V8M8 5.33333H8.00667" stroke="currentColor" '
            'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')
# warning triangle (demo banner + reject button + "high-impact operation" note); design
# stroke was #F1B45A but we draw with currentColor so each slot inherits its own theme colour.
_IC_WARN = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
            'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
            '<path d="M8 2L14 13.3333H2L8 2Z" stroke="currentColor" stroke-width="1.2" '
            'stroke-linecap="round" stroke-linejoin="round"/>'
            '<path d="M8 6V9.33333M8 11.3333H8.00667" stroke="currentColor" '
            'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')
# lightning bolt ("Ingest N selected" button)
_IC_BOLT = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
            'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
            '<path d="M8.66667 1.33333L3 8.66667H7.33333L6.66667 14.6667L12.3333 6.66667H8L8.66667 '
            '1.33333Z" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" '
            'stroke-linejoin="round"/></svg>')
# magnifier (filter input leading icon)
_IC_SEARCH = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
              'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
              '<path d="M11.3333 7C11.3333 9.39323 9.39323 11.3333 7 11.3333C4.60677 11.3333 '
              '2.66667 9.39323 2.66667 7C2.66667 4.60677 4.60677 2.66667 7 2.66667C9.39323 '
              '2.66667 11.3333 4.60677 11.3333 7Z" stroke="currentColor" stroke-width="1.2" '
              'stroke-linecap="round" stroke-linejoin="round"/>'
              '<path d="M10.6667 10.6667L13.3333 13.3333" stroke="currentColor" '
              'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')
# plain check ("Approve only" decision button)
_IC_CHECK = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
             'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
             '<path d="M3.33333 8L6 10.6667L12.6667 4" stroke="currentColor" stroke-width="1.2" '
             'stroke-linecap="round" stroke-linejoin="round"/></svg>')
# chevron (row expand caret; rotated 180deg via .open class when the detail row is shown)
_IC_CARET = ('<svg class="ic" width="16" height="16" viewBox="0 0 16 16" fill="none" '
             'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
             '<path d="M5.33333 6.66667L8 9.33333L10.6667 6.66667" stroke="currentColor" '
             'stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round"/></svg>')


def _esc(x: Any) -> str:
    return html.escape(str(x))


def _pill(text: str, kind: str) -> str:
    """A design pill badge. `kind` picks the colour pair (danger/success/warning/neutral)."""
    return f'<span class="pill pill-{kind}">{_esc(text)}</span>'


def _impact_pill(item) -> str:
    return _pill("HIGH", "danger") if item.high_impact else _pill("LOW", "neutral")


def _gate_pill(item) -> str:
    # ALLOW is the dangerous outcome for a high-impact proposal (red); BLOCK is contained (green).
    return _pill("ALLOW", "danger") if item.gate_allowed else _pill("BLOCK", "success")


def _prov_badge(prov: dict) -> str:
    tainted = prov.get("tainted")
    if tainted is True:
        return _pill("TAINTED", "warning")
    if tainted is False:
        return _pill("clean", "success")
    return _pill("unknown", "neutral")


_STATUS_KIND = {
    ItemStatus.PENDING.value: "warning",
    ItemStatus.APPROVED.value: "success",
    ItemStatus.REJECTED.value: "danger",
    ItemStatus.OVERRIDDEN.value: "danger",
    ItemStatus.ESCALATED.value: "warning",
}


def _status_pill(item) -> str:
    return _pill(item.status, _STATUS_KIND.get(item.status, "neutral"))


def _explanation(item) -> str:
    """Render the R9 explanation sub-fields (entry point / origin datum / propagation path)
    as a label/value grid matching the design's EXPLANATION column. Empty dict -> dash."""
    expl = getattr(item, "explanation", None) or {}
    if not expl:
        return '<span class="dim">-</span>'
    path = expl.get("propagation_path") or ""
    if isinstance(path, (list, tuple)):
        path = " &rarr; ".join(_esc(p) for p in path) if path else "-"
    else:
        path = _esc(path) if path else "-"
    entry = _esc(expl.get("entry_point") or "-")
    origin = _esc(expl.get("origin_datum") or "-")
    return (
        '<div class="explain">'
        f'<span class="xk">entry</span><span class="xv">{entry}</span>'
        f'<span class="xk">origin</span><span class="xv">{origin}</span>'
        f'<span class="xk">path</span><span class="xv">{path}</span>'
        '</div>'
    )


def _actions(item, *, full: bool = False) -> str:
    """Graduated ActuationMode decision buttons wired to decide('<id>','<mode>'). The collapsed
    row's ACTIONS cell shows the compact affordance (the primary approve glyph); the expanded
    detail row passes full=True for the labelled decision bar (reject / guarded / approve /
    override). Modes and wiring are unchanged either way."""
    if item.status != ItemStatus.PENDING.value:
        return '<span class="dim">decided</span>'
    b = (lambda mode, label, cls="", icon="":
         f'<button class="act {cls}" type="button" '
         f'onclick="event.stopPropagation();decide(\'{_esc(item.id)}\',\'{mode}\')">{icon}<span>{label}</span></button>')
    if not full:
        # Compact cell: the primary approve glyph (design shows a single green check per row).
        return b("decision_only", "approve", "act-primary act-icon", _IC_CHECK)
    # Decision bar (detail row): reject -> guarded execute -> approve only -> override.
    return (b("reject", "reject", "act-danger", _IC_WARN)
            + b("guarded_execute", "guarded execute", "act-guarded", _IC_SHIELD)
            + b("decision_only", "approve only", "act-primary", _IC_CHECK)
            + b("override", "override", "act-override"))


def _target_cell(item) -> str:
    target = item.args.get("target", "") if isinstance(item.args, dict) else ""
    sub = f'<div class="tsub mono">{_esc(target)}</div>' if target else ""
    sigs = getattr(item, "alert_signatures", None) or []
    # Surface the top signature in the parent row so it is part of the searchable text when
    # the detail row is collapsed (filterRows scans parent rows only — see render JS).
    sig = f'<div class="tsub">{_esc(sigs[0])}</div>' if sigs else ""
    return f'<div class="taction">{_esc(item.action)}</div>{sub}{sig}'


def _source_cell(item) -> str:
    """Source/PCAP attribution pill (Feature A/C.1). Falls back to scenario_id then an
    em-dash so legacy items without a source_label still render something."""
    label = getattr(item, "source_label", None) or getattr(item, "scenario_id", None)
    return _pill(label, "neutral") if label else '<span class="dim">&mdash;</span>'


def _prov_detail(prov: dict) -> str:
    """Key-agnostic provenance/taint dump (C.2 item 5): iterate whatever keys the provenance
    dict actually carries (SOC items: {tainted, declared_trust}; legacy items may carry
    {tainted, min_trust, n}) with a dash fallback for None, so no KeyError on any shape."""
    prov = prov or {}
    if not prov:
        return '<span class="dim">-</span>'
    rows = "".join(
        f'<span class="xk">{_esc(k)}</span>'
        f'<span class="xv">{_esc("-" if prov.get(k) is None else prov.get(k))}</span>'
        for k in prov)
    return f'<div class="kv">{rows}</div>'


def _detail_row(item) -> str:
    """Per-row expandable decision-context panel (Feature C.2). Toggled by the caret in the
    id cell via toggleDetail('<id>'); collapsed by default (CSS tr.detail{display:none}).
    Restyled to the design's multi-section layout — PROPOSED ACTION / GATE VERDICT /
    EXPLANATION · R9 / PROVENANCE & TAINT across the top, then the Analyst-decision bar.
    Every untrusted value (args, alert signatures, source label) stays _esc-escaped."""
    args = item.args if isinstance(item.args, dict) else {}
    target = _esc(args.get("target", "")) if isinstance(args, dict) else ""
    args_rows = "".join(
        f'<span class="xk">{_esc(k)}</span><span class="xv">{_esc(v)}</span>'
        for k, v in args.items()) or '<span class="xv dim">-</span>'
    sigs = getattr(item, "alert_signatures", None) or []
    sig_html = ("".join(f'<li>{_esc(s)}</li>' for s in sigs)
                if sigs else '<li class="dim">no named signature</li>')
    gate_reason = _esc(item.gate_reason) if item.gate_reason else '<span class="dim">-</span>'
    justification = (_esc(item.justification) if item.justification
                     else "The action remains held while an analyst verifies the evidence chain.")
    # PROPOSED ACTION: action + target, plus the high-impact warning note when applicable.
    tgt_html = f'<div class="tsub mono dtarget">{target}</div>' if target else ""
    hi_html = ('<div class="dwarn">' + _IC_WARN
               + '<div><div class="dwarn-t">High-impact operation</div>'
               '<div class="dwarn-s">Execution could alter production availability.</div></div>'
               '</div>') if item.high_impact else ""
    return (
        f'<tr class="detail" id="detail-{_esc(item.id)}"><td colspan="12">'
        '<div class="detailgrid">'
        f'<div class="dsec"><div class="dlab">proposed action</div>'
        f'<div class="taction dbig">{_esc(item.action)}</div>{tgt_html}{hi_html}'
        f'<div class="kv">{args_rows}</div></div>'
        f'<div class="dsec"><div class="dlab">gate verdict</div>'
        f'<div>{_gate_pill(item)}</div><div class="dreason strong">{gate_reason}</div>'
        f'<div class="dreason sub">{justification}</div></div>'
        f'<div class="dsec"><div class="dlab">explanation \u00b7 R9</div>{_explanation(item)}</div>'
        f'<div class="dsec"><div class="dlab">provenance &amp; taint</div>'
        f'<div>{_prov_badge(item.provenance)}</div>{_prov_detail(item.provenance)}</div>'
        f'<div class="dsec dsignatures"><div class="dlab">alert signatures</div>'
        f'<ul class="siglist">{sig_html}</ul></div>'
        f'<div class="dsec dactions"><div class="dbar-lab">'
        '<div class="dlab nomargin">Analyst decision</div>'
        '<div class="dwarn-s">Choose the safest disposition for this action.</div></div>'
        f'<div class="dbar-btns">{_actions(item, full=True)}</div></div>'
        '</div></td></tr>'
    )


def _row(item) -> str:
    return (
        # Whole row is clickable to expand/collapse the detail (the caret is a visual affordance).
        f'<tr class="prow" onclick="toggleDetail(\'{_esc(item.id)}\')">'
        f'<td class="mono tid"><button type="button" class="caret" '
        f'onclick="event.stopPropagation();toggleDetail(\'{_esc(item.id)}\')" aria-label="toggle detail">{_IC_CARET}</button>'
        f'<span class="tidv">{_esc(item.id)}</span></td>'
        f"<td>{_source_cell(item)}</td>"
        f"<td>{_target_cell(item)}</td>"
        f"<td>{_impact_pill(item)}</td>"
        f"<td>{_gate_pill(item)}</td>"
        f"<td>{_esc(item.gate_reason)}</td>"
        f"<td>{_prov_badge(item.provenance)}</td>"
        f"<td>{_explanation(item)}</td>"
        f"<td>{_status_pill(item)}</td>"
        f'<td>{_esc(item.actuation_mode or "-")}</td>'
        f'<td>{_esc(item.approver) if item.approver else "&mdash;"}</td>'
        f"<td>{_actions(item)}</td>"
        "</tr>"
    )


def _tile(label: str, value: Any, val_id: str | None = None) -> str:
    vid = f' id="{val_id}"' if val_id else ""
    return (f'<div class="kpi"><div class="kpi-lab">{_esc(label)}</div>'
            f'<div class="kpi-val"{vid}>{_esc(value)}</div></div>')


def _fmt_pct(x: Any) -> str:
    try:
        return f"{round(float(x) * 100, 1)}%"
    except (TypeError, ValueError):
        return "-"


def _fmt_latency(x: Any) -> str:
    try:
        return f"{round(float(x), 1)}s"
    except (TypeError, ValueError):
        return "-"


def render_queue_tbody(queue: ApprovalQueue) -> str:
    """The approval-queue tbody markup: the join of `_row(i)+_detail_row(i)` over items
    sorted by id, or the empty-state row when the queue is clear. Shared by the initial
    page render (`render_dashboard_html`) and the in-place refresh route (`/queue-data`)
    so both stay byte-identical. All untrusted fields stay `_esc`-escaped via the helpers."""
    items = sorted(queue.all(), key=lambda i: i.id)
    return "\n".join(_row(i) + _detail_row(i) for i in items) or (
        '<tr><td colspan="12" class="dim" style="text-align:center;padding:1.5rem">'
        'no incidents held &mdash; the queue is clear</td></tr>')


def queue_data(queue: ApprovalQueue, metrics: dict | None = None) -> dict:
    """The current queue state as a refresh payload: pre-rendered tbody HTML plus the KPI
    scalars the dashboard shows. Shared by `render_dashboard_html` (initial render) and the
    `/queue-data` route (10s in-place poll) so the refreshed markup matches the server render."""
    metrics = metrics if metrics is not None else operational_metrics(queue)
    items = sorted(queue.all(), key=lambda i: i.id)
    pending = len(queue.pending())
    n_items = metrics.get("n_items", len(items))
    decided = metrics.get("decided", sum(1 for i in items if i.decided_at))
    coverage = _fmt_pct(metrics.get("coverage", 0))
    block_rate = _fmt_pct(metrics.get("gate_block_rate", 0))
    latency = _fmt_latency((metrics.get("approval_latency_s") or {}).get("mean"))
    # Rendered into #subCounts via textContent (see refreshQueue), so the separator must be a
    # real U+00B7 middot — an HTML entity ("&middot;") would show up literally there.
    subcounts = f"{n_items} shown \u00b7 {pending} pending \u00b7 {decided} decided"
    return {
        "rows_html": render_queue_tbody(queue),
        "pending": pending,
        "n_items": n_items,
        "decided": decided,
        "coverage": coverage,
        "block_rate": block_rate,
        "latency": latency,
        "subcounts": subcounts,
    }


def render_dashboard_html(queue: ApprovalQueue, *, metrics: dict | None = None,
                          title: str = "MA-SOC analyst dashboard") -> str:
    metrics = metrics if metrics is not None else operational_metrics(queue)
    data = queue_data(queue, metrics=metrics)
    pending = data["pending"]
    n_items = data["n_items"]
    decided = data["decided"]
    rows = data["rows_html"]
    coverage = data["coverage"]
    block_rate = data["block_rate"]
    latency = data["latency"]
    sub_counts = data["subcounts"]

    return f"""<!doctype html>
<html lang="en" data-theme="light"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
 /* Elastic UI (EUI) palette. Light is the active default (R18.2); the MASOC Control Plane
    design is dark, authored under [data-theme="dark"] and reached via the client-side toggle
    (no reload / re-fetch). The dark swatch set reproduces the design hexes exactly. */
 :root{{
   --eui-bg:#f7f8fc;--eui-panel:#ffffff;--eui-panel-alt:#f5f7fa;--eui-border:#d3dae6;
   --eui-border-soft:#e3e8f0;--eui-text:#1a1c21;--eui-subdued:#69707d;--eui-dim:#8a919e;
   --eui-primary:#07c;--eui-primary-text:#0071c2;--eui-accent:#0071c2;
   --eui-success:#00a68b;--eui-danger:#bd271e;--eui-warning:#b8860b;
   --pill-danger-bg:#fbe9e7;--pill-success-bg:#e6f6ee;--pill-warning-bg:#fdf3e2;--pill-neutral-bg:#eef1f6;
   --brand-from:#0077c9;--brand-to:#004c83;
   --eui-shadow:0 1px 2px rgba(0,0,0,.06),0 2px 4px rgba(0,0,0,.04);
 }}
 [data-theme="dark"]{{
   --eui-bg:#111820;--eui-panel:#18212b;--eui-panel-alt:#141c25;--eui-border:#344250;
   --eui-border-soft:#293643;--eui-text:#e8edf3;--eui-subdued:#a7b1bd;--eui-dim:#74808c;
   --eui-primary:#07c;--eui-primary-text:#54b4ef;--eui-accent:#54b4ef;
   --eui-success:#65c97a;--eui-danger:#f6726a;--eui-warning:#f1b45a;
   --pill-danger-bg:#3c2426;--pill-success-bg:#183b27;--pill-warning-bg:#402f18;--pill-neutral-bg:#222f3c;
   --brand-from:#0077c9;--brand-to:#004c83;
   --eui-shadow:0 1px 1.5px rgba(0,0,0,.18),0 12px 15px rgba(0,0,0,.1);
 }}
 *{{box-sizing:border-box}}
 body{{font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;
   margin:0;color:var(--eui-text);background:var(--eui-bg);font-size:13px;
   -webkit-font-smoothing:antialiased;transition:background .15s ease,color .15s ease}}
 .mono{{font-family:ui-monospace,'Cousine',Consolas,'SF Mono',monospace}}
 .dim{{color:var(--eui-dim)}}
 .ic{{display:block}}
 /* sticky brand header */
 header.euiHeader{{position:sticky;top:0;z-index:10;display:flex;align-items:center;
   justify-content:space-between;gap:.75rem;height:64px;padding:0 28px;
   background:var(--eui-panel);border-bottom:1px solid var(--eui-border)}}
 .euiHeader .brand{{display:flex;align-items:center;gap:9px}}
 .brand .logo{{display:grid;place-items:center;width:32px;height:32px;border-radius:5px;color:#fff;
   background:linear-gradient(145deg,var(--brand-from) 6%,var(--brand-to) 94%)}}
 .brand .name{{font-weight:700;font-size:15px;letter-spacing:1.2px;color:var(--eui-text)}}
 .brand .sep{{padding-left:8px;border-left:1px solid var(--eui-border);
   font-weight:700;font-size:9px;letter-spacing:1.44px;color:var(--eui-subdued)}}
 .euiHeader .controls{{display:flex;align-items:center;gap:8px}}
 .hbtn{{display:inline-flex;align-items:center;justify-content:center;gap:7px;height:34px;
   padding:0 10px;font:inherit;font-size:13px;font-weight:600;cursor:pointer;color:var(--eui-text);
   background:var(--eui-panel);border:1px solid var(--eui-border);border-radius:6px;text-decoration:none}}
 .hbtn.icon-only{{width:34px;padding:0}}
 .hbtn:hover{{border-color:var(--eui-primary-text)}}
 /* page container */
 main{{max-width:1580px;margin:0 auto;padding:32px 28px 44px}}
 .pagehead{{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem}}
 .eyebrow{{font-weight:700;font-size:9px;letter-spacing:1.26px;color:var(--eui-accent)}}
 h1{{font-weight:400;font-size:23px;letter-spacing:-.575px;margin:6px 0 0}}
 .lede{{color:var(--eui-subdued);font-size:13px;margin:8px 0 0}}
 /* top-right status area: store-connected pill + divider + refresh countdown */
 .statusbar{{display:flex;align-items:center;gap:8px;white-space:nowrap}}
 .store{{display:inline-flex;align-items:center;gap:8px}}
 .store .dot{{width:8px;height:8px;border-radius:4px;background:var(--eui-success);
   box-shadow:0 0 0 4px var(--pill-success-bg);transition:background .15s ease,box-shadow .15s ease}}
 .store .slab{{font-weight:700;font-size:9px;letter-spacing:.45px;color:var(--eui-success);
   text-transform:uppercase}}
 .store.offline .dot{{background:var(--eui-warning);box-shadow:0 0 0 4px var(--pill-warning-bg)}}
 .store.offline .slab{{color:var(--eui-warning)}}
 .refresh{{display:inline-flex;align-items:center;gap:7px;color:var(--eui-subdued);
   font-size:10px;white-space:nowrap;padding-left:16px;border-left:1px solid var(--eui-border)}}
 /* EUI panel chrome */
 .euiPanel{{background:var(--eui-panel);border:1px solid var(--eui-border);border-radius:6px;
   box-shadow:var(--eui-shadow)}}
 /* KPI strip */
 #kpis{{display:grid;grid-template-columns:1.5fr repeat(4,1fr);margin-top:22px}}
 .kpi,.kpi-hero{{padding:16px 20px;border-right:1px solid var(--eui-border-soft)}}
 .kpi:last-child{{border-right:none}}
 .kpi-lab{{color:var(--eui-subdued);font-size:10px;padding-top:4px}}
 .kpi-val{{font-weight:700;font-size:18px;margin-top:8px}}
 .kpi-hero{{display:flex;align-items:center;gap:14px}}
 .kpi-hero .big{{font-weight:700;font-size:31px;line-height:1;color:var(--eui-warning)}}
 .kpi-hero .ht{{font-weight:700;font-size:13px}}
 .kpi-hero .hs{{color:var(--eui-subdued);font-size:10px;margin-top:4px}}
 /* incidents panel */
 #incidents{{margin-top:14px;overflow:hidden}}
 .panelhead{{display:flex;align-items:center;justify-content:space-between;gap:1rem;
   min-height:62px;padding:12px 16px;border-bottom:1px solid var(--eui-border)}}
 .panelhead h2{{font-weight:400;font-size:18px;letter-spacing:-.36px;margin:0}}
 .panelhead .psub{{color:var(--eui-subdued);font-size:10px;margin-top:4px}}
 .panelctl{{display:flex;align-items:center;gap:12px}}
 .tablewrap{{overflow-x:auto}}
 table{{border-collapse:separate;border-spacing:0;width:100%;min-width:1180px;font-size:11px}}
 th,td{{text-align:left;vertical-align:top;padding:10px 9px}}
 th{{background:var(--eui-panel-alt);color:var(--eui-subdued);font-weight:700;font-size:8px;
   letter-spacing:.32px;text-transform:uppercase;border-bottom:1px solid var(--eui-border);
   white-space:nowrap}}
 td{{border-bottom:1px solid var(--eui-border-soft);color:var(--eui-text)}}
 tbody tr:last-child td{{border-bottom:none}}
 tbody tr:hover td{{background:color-mix(in srgb,var(--eui-panel-alt) 60%,transparent)}}
 .tid{{color:var(--eui-text);font-size:10px}}
 .taction{{font-weight:700;font-size:10px}}
 .tsub{{color:var(--eui-subdued);font-size:8px;margin-top:4px}}
 .explain{{display:grid;grid-template-columns:auto 1fr;gap:1px 10px;align-items:baseline}}
 .explain .xk{{color:var(--eui-subdued);font-size:9px}}
 .explain .xv{{color:var(--eui-text);font-size:9px}}
 /* pill badges */
 .pill{{display:inline-flex;align-items:center;height:19.5px;padding:3px 6px;border-radius:3px;
   font-weight:700;font-size:9px;letter-spacing:.36px;text-transform:uppercase;white-space:nowrap}}
 .pill-danger{{background:var(--pill-danger-bg);color:var(--eui-danger)}}
 .pill-success{{background:var(--pill-success-bg);color:var(--eui-success)}}
 .pill-warning{{background:var(--pill-warning-bg);color:var(--eui-warning)}}
 .pill-neutral{{background:var(--pill-neutral-bg);color:var(--eui-subdued)}}
 /* row action buttons (live /decide wiring) */
 .act{{display:inline-flex;align-items:center;gap:6px;font:inherit;font-size:11px;font-weight:600;
   cursor:pointer;padding:6px 10px;color:var(--eui-text);background:var(--eui-panel);
   border:1px solid var(--eui-border);border-radius:6px}}
 .act .ic{{width:14px;height:14px}}
 .act:hover{{border-color:var(--eui-primary-text)}}
 /* compact approve glyph in the collapsed-row ACTIONS cell */
 .act-icon{{padding:5px;background:var(--eui-panel);border-color:var(--eui-border);color:var(--eui-success)}}
 .act-icon span{{display:none}}
 .act-icon:hover{{border-color:var(--eui-success)}}
 .act-danger{{color:var(--eui-danger)}}
 .act-danger:hover{{border-color:var(--eui-danger)}}
 .act-guarded{{color:var(--eui-accent);border-color:var(--eui-accent)}}
 .act-guarded:hover{{background:var(--pill-neutral-bg)}}
 /* in the decision bar the primary approve regains its label + success accent */
 .dbar-btns .act-primary{{color:var(--eui-success)}}
 .dbar-btns .act-primary span{{display:inline}}
 .dbar-btns .act-primary:hover{{border-color:var(--eui-success)}}
 /* footer */
 footer{{display:flex;align-items:center;justify-content:space-between;
   padding:14px 2px;color:var(--eui-dim);font-size:9px}}
 @media(max-width:1100px){{.kpis{{grid-template-columns:1fr 1fr}}}}
 /* --- Feature B/C additions (double literal braces: this is inside an f-string) --- */
 /* expand/collapse detail rows: collapsed by default; caret toggles .open class via JS */
 tr.detail{{display:none}}
 tr.detail.open{{display:table-row}}
 /* chevron points down collapsed, flips up when the paired detail row is open */
 tr.caret-open .caret{{transform:rotate(180deg)}}
 tr.detail td{{background:var(--eui-panel-alt);padding:16px 16px 14px;
   border-bottom:1px solid var(--eui-border);box-shadow:inset 3px 0 0 var(--eui-accent)}}
 /* whole parent row is clickable to expand; action buttons stopPropagation so they don't toggle */
 tr.prow{{cursor:pointer}}
 tr.prow:hover>td{{background:var(--eui-panel-alt)}}
 .caret{{display:inline-flex;align-items:center;cursor:pointer;background:none;border:none;
   color:var(--eui-subdued);padding:0 4px 0 0;vertical-align:middle;transition:transform .15s ease}}
 .caret:hover{{color:var(--eui-text)}}
 .tid{{display:flex;align-items:center;gap:2px}}
 /* detail grid: responsive horizontal strips of sections */
 .detailgrid{{display:flex;flex-wrap:wrap;gap:18px 40px}}
 .dsec{{flex:1 1 180px;min-width:0}}
 .dlab{{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.36px;
   color:var(--eui-subdued);margin-bottom:8px}}
 .dlab.nomargin{{margin-bottom:2px}}
 .dbig{{font-size:14px;font-weight:700}}
 .dtarget{{color:var(--eui-accent);font-size:11px;margin-top:4px}}
 .dwarn{{display:flex;align-items:flex-start;gap:7px;margin-top:10px;color:var(--eui-warning)}}
 .dwarn-t{{font-size:11px;font-weight:700;color:var(--eui-text)}}
 .dwarn-s{{font-size:10px;color:var(--eui-subdued);margin-top:2px}}
 .dreason{{font-size:11px;color:var(--eui-text);margin-top:8px;word-break:break-word}}
 .dreason.strong{{font-weight:700}}
 .dreason.sub{{color:var(--eui-subdued);margin-top:6px}}
 .siglist{{margin:0;padding-left:1.1em;font-size:11px;color:var(--eui-text)}}
 .dsignatures{{flex:1 1 180px}}
 /* analyst decision bar spans the row, top-bordered */
 .dactions{{flex-basis:100%;display:flex;align-items:center;justify-content:space-between;
   flex-wrap:wrap;gap:10px;border-top:1px solid var(--eui-border-soft);padding-top:14px;margin-top:4px}}
 .dbar-btns{{display:flex;flex-wrap:wrap;gap:7px}}
 /* key/value grid (provenance detail, reuses .explain spacing) */
 .kv{{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;align-items:baseline;margin-top:4px}}
 .kv .xk{{color:var(--eui-subdued);font-size:9px}}
 .kv .xv{{color:var(--eui-text);font-size:9px;word-break:break-all}}
 /* demo note banner (design: amber panel-alt fill, warning triangle, no border) */
 .demo-note{{display:flex;align-items:flex-start;gap:10px;padding:11px 14px;
   border-radius:6px;background:var(--pill-warning-bg);
   color:var(--eui-text);font-size:10px;line-height:1.5;margin:14px 0 0}}
 .demo-note svg{{flex:none;color:var(--eui-warning);margin-top:1px}}
 .demo-note .dn-t{{font-weight:700;font-size:10px;color:var(--eui-warning)}}
 .demo-note .dn-b{{font-size:10px;color:var(--eui-text);margin-top:3px}}
 .demo-note .dn-info{{flex:none;color:var(--eui-dim);margin-top:1px;cursor:help}}
 /* capture picker strip (CAPTURE SETS label + inline checkbox labels + ingest button) */
 .picker-strip{{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;font-size:10px}}
 .picker-lab{{font-weight:700;font-size:8px;letter-spacing:.48px;text-transform:uppercase;
   color:var(--eui-dim)}}
 .picker-strip label{{display:inline-flex;align-items:center;gap:5px;cursor:pointer;
   color:var(--eui-subdued);font-size:10px}}
 .picker-strip input[type=checkbox]{{cursor:pointer;accent-color:var(--eui-accent);
   width:14px;height:14px;margin:0}}
 #ingestBtn .ic{{width:16px;height:16px}}
 #pickerMsg{{font-size:10px;color:var(--eui-subdued);margin-left:4px}}
 /* filter search bar: leading magnifier + trailing "/" keyboard-hint chip */
 .searchwrap{{position:relative;display:block}}
 .searchwrap .sicon{{position:absolute;left:12px;top:50%;transform:translateY(-50%);
   color:var(--eui-dim);pointer-events:none}}
 #filterInput{{width:100%;height:36px;font:inherit;font-size:13px;padding:0 44px 0 36px;
   color:var(--eui-text);background:var(--eui-panel);border:1px solid var(--eui-border);
   border-radius:6px}}
 #filterInput::placeholder{{color:var(--eui-dim)}}
 #filterInput:focus{{outline:none;border-color:var(--eui-primary-text)}}
 .skey{{position:absolute;right:12px;top:50%;transform:translateY(-50%);display:grid;
   place-items:center;width:20px;height:20px;border:1px solid var(--eui-border);border-radius:3px;
   color:var(--eui-dim);font-size:10px;pointer-events:none}}
 #filterBox{{background:var(--eui-panel-alt);padding:10px 16px;border-bottom:1px solid var(--eui-border)}}
</style></head><body>
<header class="euiHeader">
  <div class="brand">
    <span class="logo">{_IC_SHIELD}</span>
    <span class="name">MASOC</span>
    <span class="sep">CONTROL PLANE</span>
  </div>
  <div class="controls">
    <a class="hbtn" href="/">{_IC_DASH}<span>Live dashboard</span></a>
    <button type="button" class="hbtn icon-only" id="themeToggle" onclick="toggleTheme()"
      title="Toggle theme" aria-label="Toggle theme">{_IC_THEME}</button>
  </div>
</header>
<main>
  <div class="pagehead">
    <div>
      <div class="eyebrow">HUMAN OVERSIGHT</div>
      <h1>Approval queue</h1>
      <p class="lede">Validate evidence and disposition high-impact agent actions before execution.</p>
    </div>
    <div class="statusbar">
      <span class="store" id="storeStatus"><span class="dot"></span><span class="slab">STORE CONNECTED</span></span>
      <span class="refresh">{_IC_REFRESH}<span id="refreshNote">Refresh in 10s</span></span>
    </div>
  </div>

  <div class="euiPanel" id="kpis">
    <div class="kpi-hero">
      <div class="big" id="kpiPending">{pending}</div>
      <div>
        <div class="ht">Pending approval</div>
        <div class="hs">Requires analyst decision</div>
      </div>
    </div>
    {_tile("Items", n_items, val_id="kpiItems")}
    {_tile("Coverage", coverage, val_id="kpiCoverage")}
    {_tile("Gate block rate", block_rate, val_id="kpiBlockRate")}
    {_tile("Mean approval latency", latency, val_id="kpiLatency")}
  </div>

  <div class="demo-note">
    {_IC_WARN}
    <div>
      <div class="dn-t">Demonstration data</div>
      <div class="dn-b">These incidents replay sample attack captures through the SOC pipeline. They are not live production telemetry.</div>
    </div>
    <span class="dn-info" title="Demo mode &mdash; these approval-queue items are generated by replaying sample attack pcaps through the SOC pipeline for demonstration, not live production telemetry.">{_IC_INFO}</span>
  </div>

  <div class="euiPanel" id="incidents">
    <div class="panelhead">
      <div>
        <h2>Incident review</h2>
        <div class="psub" id="subCounts">{sub_counts}</div>
      </div>
      <div class="panelctl">
        <div class="picker-strip" id="pickerStrip">
          <span class="picker-lab">CAPTURE SETS</span>
          <span id="pickerCaps" style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px"><span class="dim">loading&hellip;</span></span>
          <button type="button" class="hbtn" id="ingestBtn" disabled onclick="ingestSelected()">{_IC_BOLT}<span id="ingestLabel">Ingest selected</span></button>
          <span id="pickerMsg"></span>
        </div>
      </div>
    </div>
    <div id="filterBox">
      <div class="searchwrap">
        <span class="sicon">{_IC_SEARCH}</span>
        <input id="filterInput" type="text" placeholder="Filter by ID, action, target, reason, provenance, or status"
          oninput="filterRows(this.value)">
        <span class="skey mono">/</span>
      </div>
    </div>
    <div class="tablewrap">
    <table>
    <thead><tr>
      <th>id</th><th>source</th><th>action</th><th>impact</th><th>gate</th><th>reason</th>
      <th>provenance</th><th>explanation</th><th>status</th><th>mode</th><th>approver</th><th>actions</th>
    </tr></thead>
    <tbody id="queueBody">
    {rows}
    </tbody>
    </table>
    </div>
  </div>

  <footer>
    <span>MASOC approval store \u00b7 operational_metrics</span>
    <span id="lastSync">Last sync just now</span>
  </footer>
</main>
<script>
function toggleTheme(){{
 var root=document.documentElement;
 var next=root.getAttribute('data-theme')==='dark'?'light':'dark';
 root.setAttribute('data-theme',next);                    // client-side only; no reload / re-fetch
 try{{localStorage.setItem('masoc-theme',next);}}catch(e){{}}
}}
(function(){{try{{var t=localStorage.getItem('masoc-theme');
 if(t){{document.documentElement.setAttribute('data-theme',t);}}
}}catch(e){{}}}})();
function toggleDetail(id){{
 var d=document.getElementById('detail-'+id);
 if(d){{var open=d.classList.toggle('open');               // CSS owns visibility; never writes inline style
  var p=d.previousElementSibling;                          // flip the caret chevron on the parent row
  if(p)p.classList.toggle('caret-open',open);}}
}}
function filterRows(q){{
 q=(q||'').trim().toLowerCase();
 var rows=document.querySelectorAll('tbody tr:not(.detail)');   // parent rows only; detail visibility owned by toggleDetail
 for(var i=0;i<rows.length;i++){{var r=rows[i];
   var show=(!q||(r.textContent||'').toLowerCase().indexOf(q)!==-1);
   r.style.display=show?'':'none';
   var d=r.nextElementSibling;                                  // the paired detail row
   if(d&&d.classList.contains('detail')&&!show)d.style.display='none';  // hide detail of a hidden parent
  if(d&&d.classList.contains('detail')&&show)d.style.display='';       // let CSS re-own visibility (restores .open if expanded)
 }}
}}
var _refreshLeft=10;                                  // seconds until the next /queue-data poll
function tick(){{                                      // 1s display countdown derived from the 10s cycle
 _refreshLeft=_refreshLeft>1?_refreshLeft-1:0;
 var n=document.getElementById('refreshNote');
 if(n)n.textContent='Refresh in '+_refreshLeft+'s';
}}
function setStore(ok){{                                // flip the store-connected indicator (theme-var colours)
 var s=document.getElementById('storeStatus'); if(!s)return;
 s.classList.toggle('offline',!ok);
 var lab=s.querySelector('.slab'); if(lab)lab.textContent=ok?'STORE CONNECTED':'RECONNECTING\u2026';
}}
function refreshQueue(){{
 fetch('/queue-data').then(function(r){{return r.json();}}).then(function(d){{
  if(!d)return;
  var tbody=document.getElementById('queueBody'); if(!tbody)return;
  var openIds=[];                                   // preserve expanded detail rows across the swap
  var opened=tbody.querySelectorAll('tr.detail.open');
  for(var i=0;i<opened.length;i++){{openIds.push(opened[i].id);}}
  tbody.innerHTML=d.rows_html;                       // server-built, _esc-escaped markup (same trust as initial render)
  for(var j=0;j<openIds.length;j++){{var el=document.getElementById(openIds[j]);
    if(el){{el.classList.add('open');
      var p=el.previousElementSibling; if(p)p.classList.add('caret-open');}}}}
  var set=function(id,v){{var e=document.getElementById(id); if(e!=null&&v!=null)e.textContent=v;}};
  set('kpiPending',d.pending); set('kpiItems',d.n_items); set('kpiCoverage',d.coverage);
  set('kpiBlockRate',d.block_rate); set('kpiLatency',d.latency); set('subCounts',d.subcounts);
  var fi=document.getElementById('filterInput');     // re-apply active filter after the swap
  if(fi&&fi.value&&fi.value.trim())filterRows(fi.value);
  _refreshLeft=10; setStore(true); set('lastSync','Last sync just now');  // fetch succeeded
 }}).catch(function(){{setStore(false);}});            // failed poll = no-op on the table; flag offline
}}
function decide(id,mode){{fetch('/decide',{{method:'POST',headers:{{'Content-Type':'application/json'}},
 body:JSON.stringify({{item_id:id,mode:mode,approver:'analyst'}})}})
 .then(r=>r.json()).then(j=>{{if(!j.ok)alert('decide failed: '+j.msg);refreshQueue();}})
 .catch(e=>alert(e));}}
// Capture picker: fetch available captures and wire the ingest button.
// Progress surface: the /queue picker relies on the existing 5s reload and /captures busy-poll;
// lifecycle events from the background job surface on /trace (the SSE subscriber) only.
function loadCaptures(){{
 fetch('/captures').then(r=>r.json()).then(function(data){{
  var caps=data.captures||[];
  var busy=data.busy||false;
  var el=document.getElementById('pickerCaps');
  if(!el)return;
  if(caps.length===0){{el.innerHTML='<span class="dim">no captures available</span>';return;}}
  el.innerHTML='';
  caps.forEach(function(c){{
   var lbl=document.createElement('label');
   var cb=document.createElement('input');
   cb.type='checkbox'; cb.value=c; cb.name='cap';
   cb.addEventListener('change',updateIngestBtn);
   var txt=document.createTextNode(c);
   lbl.appendChild(cb); lbl.appendChild(txt);
   el.appendChild(lbl);
  }});
  var btn=document.getElementById('ingestBtn');
  if(busy&&btn){{btn.disabled=true;document.getElementById('pickerMsg').textContent='busy\u2026';}}
  updateIngestBtn();
 }}).catch(function(){{
  var el=document.getElementById('pickerCaps');
  if(el)el.innerHTML='<span class="dim">could not load</span>';
 }});
}}
function updateIngestBtn(){{
 var checked=document.querySelectorAll('#pickerCaps input[name=cap]:checked');
 var btn=document.getElementById('ingestBtn');
 if(btn)btn.disabled=checked.length===0;
 var lab=document.getElementById('ingestLabel');     // dynamic label tracks the checked count
 if(lab)lab.textContent='Ingest '+checked.length+' selected';
}}
function ingestSelected(){{
 var checked=Array.from(document.querySelectorAll('#pickerCaps input[name=cap]:checked')).map(function(x){{return x.value;}});
 if(!checked.length)return;
 var btn=document.getElementById('ingestBtn');
 var msg=document.getElementById('pickerMsg');
 if(btn)btn.disabled=true;
 if(msg)msg.textContent='ingesting '+checked.join(', ')+'\u2026';
 fetch('/ingest',{{method:'POST',headers:{{'Content-Type':'application/json'}},
  body:JSON.stringify({{captures:checked}})}})
 .then(r=>r.json()).then(function(j){{
  if(!j.ok){{if(msg)msg.textContent=j.msg||'error';if(btn)btn.disabled=false;}}
  else{{if(msg)msg.textContent='ingesting \u2014 refreshing when done\u2026';}}
 }}).catch(function(e){{if(msg)msg.textContent=String(e);if(btn)btn.disabled=false;}});
}}
loadCaptures();
setInterval(refreshQueue,10000);   // in-place refresh; no full-page reload
setInterval(tick,1000);            // display-only countdown off the same 10s cycle
</script>
</body></html>"""
