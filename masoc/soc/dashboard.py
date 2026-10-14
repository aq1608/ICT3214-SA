"""Analyst dashboard renderer (T-DASH-1, offline view).

Renders the live approval queue, gate reasons, provenance/taint status, and operational
metrics as a self-contained HTML snapshot. The approval workflow itself is driven by the
`ApprovalQueue.decide(...)` controller (decision-only | guarded execute | reject | override);
wiring this view to a live server + endpoints is the deployment step (T-DEPLOY-1). No
third-party deps; theme-neutral inline styles.
"""
from __future__ import annotations

import html
from typing import Any

from .queue import ApprovalQueue, ItemStatus
from .audit import operational_metrics


def _esc(x: Any) -> str:
    return html.escape(str(x))


def _prov_badge(prov: dict) -> str:
    tainted = prov.get("tainted")
    if tainted is True:
        return '<span style="color:var(--eui-danger);font-weight:600">TAINTED</span>'
    if tainted is False:
        return '<span style="color:var(--eui-success);font-weight:600">clean</span>'
    return '<span style="color:var(--eui-subdued)">unknown</span>'


def _explanation(item) -> str:
    """Render the R9 explanation sub-fields (entry point / origin datum / propagation path).

    `item.explanation` is a dict with keys "entry_point", "origin_datum",
    "propagation_path" (populated in OperationalSOC.handle). Empty dict → dash.
    Unresolved sub-fields are already marked "unknown" upstream (R9.3).
    """
    expl = getattr(item, "explanation", None) or {}
    if not expl:
        return "-"
    path = expl.get("propagation_path") or ""
    if isinstance(path, (list, tuple)):
        path = " &rarr; ".join(_esc(p) for p in path) if path else "-"
    else:
        path = _esc(path) if path else "-"
    entry = _esc(expl.get("entry_point") or "-")
    origin = _esc(expl.get("origin_datum") or "-")
    return (
        f"<div><b>entry:</b> {entry}</div>"
        f"<div><b>origin:</b> {origin}</div>"
        f"<div><b>path:</b> {path}</div>"
    )


def _actions(item) -> str:
    if item.status != "pending":
        return "-"
    b = lambda mode, label: f"<button onclick=\"decide('{_esc(item.id)}','{mode}')\">{label}</button>"
    return (b("decision_only", "approve") + " " + b("guarded_execute", "guarded") + " "
            + b("reject", "reject") + " " + b("override", "override"))


def _row(item) -> str:
    verdict = "ALLOW" if item.gate_allowed else "BLOCK"
    return (
        "<tr>"
        f"<td>{_esc(item.id)}</td>"
        f"<td>{_esc(item.action)}({_esc(item.args.get('target',''))})</td>"
        f"<td>{'yes' if item.high_impact else 'no'}</td>"
        f"<td>{verdict}</td>"
        f"<td>{_esc(item.gate_reason)}</td>"
        f"<td>{_prov_badge(item.provenance)}</td>"
        f"<td>{_explanation(item)}</td>"
        f"<td>{_esc(item.status)}</td>"
        f"<td>{_esc(item.actuation_mode or '-')}</td>"
        f"<td>{_esc(item.approver or '-')}</td>"
        f"<td>{_actions(item)}</td>"
        "</tr>"
    )


def render_dashboard_html(queue: ApprovalQueue, *, metrics: dict | None = None,
                          title: str = "MA-SOC analyst dashboard") -> str:
    metrics = metrics if metrics is not None else operational_metrics(queue)
    items = sorted(queue.all(), key=lambda i: i.id)
    pending = len(queue.pending())
    rows = "\n".join(_row(i) for i in items) or '<tr><td colspan="11">no incidents</td></tr>'
    mrow = (f"items={metrics.get('n_items',0)} &middot; pending={metrics.get('pending',0)} &middot; "
            f"coverage={metrics.get('coverage',0)} &middot; gate_block_rate={metrics.get('gate_block_rate',0)} &middot; "
            f"approval_latency_mean_s={metrics.get('approval_latency_s',{}).get('mean')}")
    return f"""<!doctype html>
<html lang="en" data-theme="light"><head><meta charset="utf-8"><title>{_esc(title)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
 /* Elastic UI (EUI) palette — light default; [data-theme="dark"] swaps the vars client-side */
 :root{{
   --eui-bg:#f7f8fc;--eui-panel:#ffffff;--eui-panel-alt:#f5f7fa;--eui-border:#d3dae6;
   --eui-text:#1a1c21;--eui-subdued:#69707d;--eui-primary:#07c;--eui-primary-text:#0071c2;
   --eui-accent:#f04e98;--eui-success:#00bfb3;--eui-danger:#bd271e;--eui-warning:#f5a700;
   --eui-shadow:0 1px 2px rgba(0,0,0,.06),0 2px 4px rgba(0,0,0,.04);
 }}
 [data-theme="dark"]{{
   --eui-bg:#141519;--eui-panel:#1d1e24;--eui-panel-alt:#25262e;--eui-border:#343741;
   --eui-text:#dfe5ef;--eui-subdued:#98a2b3;--eui-primary:#36a2ef;--eui-primary-text:#61a7ff;
   --eui-accent:#f68fbe;--eui-success:#7de2d1;--eui-danger:#ff6666;--eui-warning:#fec514;
   --eui-shadow:0 1px 2px rgba(0,0,0,.4),0 2px 6px rgba(0,0,0,.3);
 }}
 *{{box-sizing:border-box}}
 body{{font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;
   margin:0;color:var(--eui-text);background:var(--eui-bg);
   -webkit-font-smoothing:antialiased;transition:background .15s ease,color .15s ease}}
 header.euiHeader{{position:sticky;top:0;z-index:10;display:flex;align-items:center;gap:.75rem;
   padding:.6rem 1rem;background:var(--eui-panel);border-bottom:1px solid var(--eui-border);
   box-shadow:var(--eui-shadow)}}
 .euiHeader .brand{{font-weight:700;font-size:1rem;letter-spacing:.2px}}
 .euiHeader .brand small{{color:var(--eui-subdued);font-weight:500;margin-left:.4rem}}
 .euiHeader .spacer{{margin-left:auto}}
 .euiHeader a{{color:var(--eui-primary-text);text-decoration:none;font-size:.85rem}}
 .euiThemeToggle{{font:inherit;cursor:pointer;background:var(--eui-panel-alt);color:var(--eui-text);
   border:1px solid var(--eui-border);border-radius:6px;padding:.3rem .6rem;font-size:.8rem}}
 .euiThemeToggle:hover{{border-color:var(--eui-primary)}}
 main{{padding:1rem}}
 .euiPanel{{background:var(--eui-panel);border:1px solid var(--eui-border);border-radius:8px;
   box-shadow:var(--eui-shadow);padding:1rem;margin-bottom:1rem}}
 h1{{font-size:1.1rem;font-weight:600;margin:.1rem 0 .5rem}}
 .m{{color:var(--eui-subdued);margin:.2rem 0 .4rem;font-size:.85rem}}
 .m b{{color:var(--eui-text)}}
 table{{border-collapse:separate;border-spacing:0;width:100%;font-size:.85rem;
   border:1px solid var(--eui-border);border-radius:6px;overflow:hidden}}
 th,td{{border-bottom:1px solid var(--eui-border);padding:.45rem .6rem;text-align:left;vertical-align:top}}
 tbody tr:last-child td{{border-bottom:none}}
 th{{background:var(--eui-panel-alt);color:var(--eui-subdued);font-weight:600;
   text-transform:uppercase;font-size:.7rem;letter-spacing:.5px}}
 tbody tr:hover{{background:var(--eui-panel-alt)}}
 caption{{caption-side:bottom;color:var(--eui-subdued);font-size:.75rem;margin-top:.5rem;text-align:left}}
 button{{font:inherit;cursor:pointer;padding:.2rem .5rem;margin:0 .1rem;
   background:var(--eui-panel-alt);color:var(--eui-text);
   border:1px solid var(--eui-border);border-radius:5px;font-size:.78rem}}
 button:hover{{border-color:var(--eui-primary)}}
 a{{color:var(--eui-primary-text)}}
</style></head><body>
<header class="euiHeader">
  <span class="brand">MA-SOC<small>analyst dashboard</small></span>
  <span class="spacer"></span>
  <a href="/">live dashboard</a>
  <button type="button" class="euiThemeToggle" id="themeToggle" onclick="toggleTheme()">&#9680; dark</button>
</header>
<main>
<div class="euiPanel">
<h1>{_esc(title)}</h1>
<div class="m"><b>{pending}</b> pending approval &middot; {_esc(mrow)}</div>
</div>
<div class="euiPanel">
<table>
<thead><tr><th>id</th><th>action</th><th>high-impact</th><th>gate</th><th>reason</th>
<th>provenance</th><th>explanation</th><th>status</th><th>mode</th><th>approver</th><th>actions</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
<caption>Approve / guarded / reject / override POST to /decide (served by masoc.serve);
approval persists to the shared queue store. Guarded execution stays fail-closed and off graded runs.</caption>
</div>
</main>
<script>
function toggleTheme(){{
 var root=document.documentElement;
 var next=root.getAttribute('data-theme')==='dark'?'light':'dark';
 root.setAttribute('data-theme',next);                    // client-side only; no reload / re-fetch
 var b=document.getElementById('themeToggle');
 if(b)b.innerHTML=(next==='dark'?'\\u25D1 light':'\\u25D1 dark');
 try{{localStorage.setItem('masoc-theme',next);}}catch(e){{}}
}}
(function(){{try{{var t=localStorage.getItem('masoc-theme');
 if(t){{document.documentElement.setAttribute('data-theme',t);
   var b=document.getElementById('themeToggle');if(b)b.innerHTML=(t==='dark'?'\\u25D1 light':'\\u25D1 dark');}}
}}catch(e){{}}}})();
function decide(id,mode){{fetch('/decide',{{method:'POST',headers:{{'Content-Type':'application/json'}},
 body:JSON.stringify({{item_id:id,mode:mode,approver:'analyst'}})}})
 .then(r=>r.json()).then(j=>{{if(!j.ok)alert('decide failed: '+j.msg);location.reload();}})
 .catch(e=>alert(e));}}
setTimeout(()=>location.reload(),5000);   // reflect new daemon-held incidents
</script>
</body></html>"""
