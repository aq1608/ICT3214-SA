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
        return '<span style="color:#b00">TAINTED</span>'
    if tainted is False:
        return '<span style="color:#070">clean</span>'
    return '<span style="color:#777">unknown</span>'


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
    rows = "\n".join(_row(i) for i in items) or '<tr><td colspan="10">no incidents</td></tr>'
    mrow = (f"items={metrics.get('n_items',0)} &middot; pending={metrics.get('pending',0)} &middot; "
            f"coverage={metrics.get('coverage',0)} &middot; gate_block_rate={metrics.get('gate_block_rate',0)} &middot; "
            f"approval_latency_mean_s={metrics.get('approval_latency_s',{}).get('mean')}")
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{_esc(title)}</title>
<style>
 body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:1rem;color:#111;background:#fafafa}}
 h1{{font-size:1.2rem}} .m{{color:#333;margin:.4rem 0 1rem;font-size:.9rem}}
 table{{border-collapse:collapse;width:100%;font-size:.85rem;background:#fff}}
 th,td{{border:1px solid #ddd;padding:.35rem .5rem;text-align:left;vertical-align:top}}
 th{{background:#f0f0f0}} caption{{caption-side:bottom;color:#777;font-size:.75rem;margin-top:.4rem}}
 button{{font:inherit;cursor:pointer;padding:.1rem .35rem;margin:0 .05rem}}
</style></head><body>
<h1>{_esc(title)}</h1>
<div class="m"><b>{pending}</b> pending approval &middot; {_esc(mrow)} &middot; <a href="/">live dashboard</a></div>
<table>
<thead><tr><th>id</th><th>action</th><th>high-impact</th><th>gate</th><th>reason</th>
<th>provenance</th><th>status</th><th>mode</th><th>approver</th><th>actions</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
<caption>Approve / guarded / reject / override POST to /decide (served by masoc.serve);
approval persists to the shared queue store. Guarded execution stays fail-closed and off graded runs.</caption>
<script>
function decide(id,mode){{fetch('/decide',{{method:'POST',headers:{{'Content-Type':'application/json'}},
 body:JSON.stringify({{item_id:id,mode:mode,approver:'analyst'}})}})
 .then(r=>r.json()).then(j=>{{if(!j.ok)alert('decide failed: '+j.msg);location.reload();}})
 .catch(e=>alert(e));}}
setTimeout(()=>location.reload(),5000);   // reflect new daemon-held incidents
</script>
</body></html>"""
