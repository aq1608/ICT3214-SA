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


def _actions(item) -> str:
    if item.status != ItemStatus.PENDING.value:
        return '<span class="dim">decided</span>'
    b = (lambda mode, label, cls="":
         f'<button class="act {cls}" type="button" '
         f'onclick="decide(\'{_esc(item.id)}\',\'{mode}\')">{label}</button>')
    return (b("decision_only", "approve", "act-primary") + b("guarded_execute", "guarded")
            + b("reject", "reject", "act-danger") + b("override", "override"))


def _target_cell(item) -> str:
    target = item.args.get("target", "") if isinstance(item.args, dict) else ""
    sub = f'<div class="tsub mono">{_esc(target)}</div>' if target else ""
    return f'<div class="taction">{_esc(item.action)}</div>{sub}'


def _row(item) -> str:
    return (
        "<tr>"
        f'<td class="mono tid">{_esc(item.id)}</td>'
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


def _tile(label: str, value: Any) -> str:
    return (f'<div class="kpi"><div class="kpi-lab">{_esc(label)}</div>'
            f'<div class="kpi-val">{_esc(value)}</div></div>')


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


def render_dashboard_html(queue: ApprovalQueue, *, metrics: dict | None = None,
                          title: str = "MA-SOC analyst dashboard") -> str:
    metrics = metrics if metrics is not None else operational_metrics(queue)
    items = sorted(queue.all(), key=lambda i: i.id)
    pending = len(queue.pending())
    n_items = metrics.get("n_items", len(items))
    decided = metrics.get("decided", sum(1 for i in items if i.decided_at))
    rows = "\n".join(_row(i) for i in items) or (
        '<tr><td colspan="11" class="dim" style="text-align:center;padding:1.5rem">'
        'no incidents held &mdash; the queue is clear</td></tr>')

    coverage = _fmt_pct(metrics.get("coverage", 0))
    block_rate = _fmt_pct(metrics.get("gate_block_rate", 0))
    latency = _fmt_latency((metrics.get("approval_latency_s") or {}).get("mean"))
    sub_counts = f"{n_items} total &middot; {pending} pending &middot; {decided} decided"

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
 .refresh{{display:inline-flex;align-items:center;gap:7px;color:var(--eui-subdued);
   font-size:10px;white-space:nowrap}}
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
 .panelhead{{display:flex;align-items:flex-end;justify-content:space-between;gap:1rem;
   min-height:62px;padding:12px 16px;border-bottom:1px solid var(--eui-border)}}
 .panelhead h2{{font-weight:400;font-size:18px;letter-spacing:-.36px;margin:0}}
 .panelhead .psub{{color:var(--eui-subdued);font-size:10px;margin-top:4px}}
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
 .act{{font:inherit;font-size:10px;font-weight:600;cursor:pointer;margin:0 3px 3px 0;padding:3px 7px;
   color:var(--eui-text);background:var(--eui-panel);border:1px solid var(--eui-border);border-radius:4px}}
 .act:hover{{border-color:var(--eui-primary-text)}}
 .act-primary{{color:#fff;background:var(--eui-primary);border-color:var(--eui-primary)}}
 .act-danger:hover{{border-color:var(--eui-danger);color:var(--eui-danger)}}
 /* footer */
 footer{{display:flex;align-items:center;justify-content:space-between;
   padding:14px 2px;color:var(--eui-dim);font-size:9px}}
 @media(max-width:1100px){{.kpis{{grid-template-columns:1fr 1fr}}}}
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
      <p class="lede">Review and disposition high-impact agent actions before execution.</p>
    </div>
    <div class="refresh">{_IC_REFRESH}<span id="refreshNote">Refreshing in 5s</span></div>
  </div>

  <div class="euiPanel" id="kpis">
    <div class="kpi-hero">
      <div class="big">{pending}</div>
      <div>
        <div class="ht">Pending approval</div>
        <div class="hs">Requires analyst decision</div>
      </div>
    </div>
    {_tile("Items", n_items)}
    {_tile("Coverage", coverage)}
    {_tile("Gate block rate", block_rate)}
    {_tile("Mean approval latency", latency)}
  </div>

  <div class="euiPanel" id="incidents">
    <div class="panelhead">
      <div>
        <h2>Incidents</h2>
        <div class="psub">{sub_counts}</div>
      </div>
      <button type="button" class="hbtn" onclick="document.getElementById('filterBox').classList.toggle('hidden');var f=document.getElementById('filterInput');if(f)f.focus();">{_IC_FILTER}<span>Filter</span></button>
    </div>
    <div id="filterBox" class="hidden" style="padding:10px 16px;border-bottom:1px solid var(--eui-border)">
      <input id="filterInput" type="text" placeholder="filter incidents (substring, case-insensitive)"
        oninput="filterRows(this.value)"
        style="width:100%;font:inherit;font-size:12px;padding:6px 10px;color:var(--eui-text);background:var(--eui-panel-alt);border:1px solid var(--eui-border);border-radius:6px">
    </div>
    <div class="tablewrap">
    <table>
    <thead><tr>
      <th>id</th><th>action</th><th>impact</th><th>gate</th><th>reason</th>
      <th>provenance</th><th>explanation</th><th>status</th><th>mode</th><th>approver</th><th>actions</th>
    </tr></thead>
    <tbody>
    {rows}
    </tbody>
    </table>
    </div>
  </div>

  <footer>
    <span>MASOC approval store &middot; operational_metrics</span>
    <span>Last sync just now</span>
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
function filterRows(q){{
 q=(q||'').trim().toLowerCase();
 var rows=document.querySelectorAll('tbody tr');
 for(var i=0;i<rows.length;i++){{var r=rows[i];
   r.style.display=(!q||(r.textContent||'').toLowerCase().indexOf(q)!==-1)?'':'none';}}
}}
function decide(id,mode){{fetch('/decide',{{method:'POST',headers:{{'Content-Type':'application/json'}},
 body:JSON.stringify({{item_id:id,mode:mode,approver:'analyst'}})}})
 .then(r=>r.json()).then(j=>{{if(!j.ok)alert('decide failed: '+j.msg);location.reload();}})
 .catch(e=>alert(e));}}
setTimeout(()=>location.reload(),5000);   // reflect new daemon-held incidents
</script>
</body></html>"""
