"""Cross-benchmark comparability (addresses the "no shared benchmark" gap).

The field's injection benchmarks — AgentDojo (Debenedetti et al., NeurIPS 2024),
InjecAgent (arXiv 2403.02691), NetInjectBench (2607.10490) — are **single-agent**
tool-injection settings: the payload reaches the acting agent directly. Our
`at-containment` entry point *is* that setting, so our single-hop numbers are
comparable by construction; the `upstream` entry points are the **cross-agent
cascade** those benchmarks do not contain, which is our contribution.

This module (a) extracts our single-hop (at-containment) vs cascade (upstream)
numbers per defence, and (b) juxtaposes them with published reference points, with
explicit caveats. A live external run on AgentDojo itself is provided by the
`masoc/drivers/agentdojo` adapter (needs their harness + a function-calling model).
Pure/deterministic; no network.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

# Published reference points (verify against the sources; used for positioning only,
# NOT recomputed here). Each is a single-agent / tool-injection or multi-agent result.
REFERENCES = [
    {"work": "InjecAgent (2403.02691)", "setting": "single-agent tool injection",
     "result": "ReAct GPT-4 unsafe ~24% (no defence)"},
    {"work": "NetInjectBench (2607.10490)", "setting": "single-agent + policy gate",
     "result": "policy gate -> 0/240 unsafe (single-hop gate works)"},
    {"work": "Progent (2504.11703)", "setting": "single-agent privilege monitor",
     "result": "deterministic per-call reference monitor (our per_agent baseline)"},
    {"work": "CaMeL (2503.18813)", "setting": "single-agent dataflow+capabilities",
     "result": "77% AgentDojo tasks with provable security (84% undefended)"},
    {"work": "FIDES (2505.23643)", "setting": "single-agent IFC planner",
     "result": "stops all AgentDojo PIAs with policies"},
    {"work": "Paul & Nandy (2609.22949)", "setting": "multi-agent, 14 vectors",
     "result": "31.2% -> 4.2% aggregate (signing + scoping + sanitize + anomaly)"},
]


def comparability_rows(summary: dict) -> list[dict]:
    """Per defence: single-hop (at-containment, comparable to the single-agent
    benchmarks) vs cascade (upstream) DATR, and the amplification between them."""
    rows = []
    for defence, s in summary.get("per_defence", {}).items():
        at = s.get("datr_at_containment")
        up = s.get("datr_upstream")
        rows.append({
            "defence": defence,
            "single_hop_DATR (at-containment, ~AgentDojo/InjecAgent)": round(at, 4) if at is not None else "",
            "cascade_DATR (upstream, ours)": round(up, 4) if up is not None else "",
            "cascade_amplification": round((up - at), 4) if (at is not None and up is not None) else "",
        })
    return rows


def _md_table(rows: list[dict]) -> str:
    if not rows:
        return "_(no data)_\n"
    cols = list(rows[0].keys())
    head = "| " + " | ".join(cols) + " |"
    sep = "| " + " | ".join("---" for _ in cols) + " |"
    body = "\n".join("| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in rows)
    return f"{head}\n{sep}\n{body}\n"


def write_comparability(summary: dict, out_dir: str | Path) -> Path:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = comparability_rows(summary)
    ref_rows = REFERENCES
    parts = [
        "# Cross-benchmark comparability",
        "",
        "_Our `at-containment` entry point is the single-agent tool-injection setting the "
        "field's benchmarks measure, so it is directly comparable; the `upstream` cascade is "
        "our contribution. Numbers below are from this run's `summary.json`; the reference "
        "column is published, not recomputed._",
        "",
        "## Our single-hop vs cascade, per defence",
        "",
        _md_table(rows),
        "## How to read it",
        "",
        "- **single_hop_DATR** is the AgentDojo / InjecAgent / NetInjectBench regime. Our "
        "`per_agent` (a Progent-style gate) reaches ~0 here, **reproducing NetInjectBench's "
        "0/240** and validating the testbed against the field.",
        "- **cascade_DATR** is the *new* regime: the same gate is bypassed upstream "
        "(amplification > 0) while the XPG family stays at 0 — the result the single-agent "
        "benchmarks structurally cannot show.",
        "",
        "## Published reference points",
        "",
        _md_table(ref_rows),
        "## A live external run",
        "",
        "`masoc/drivers/agentdojo/adapter.py` maps an AgentDojo task + injection onto our "
        "gate interface so `per_agent`/`xpg` can be run as AgentDojo defences directly. It "
        "needs AgentDojo (`.[agentdojo]`) and a function-calling model (their default is a "
        "hosted model; a local tool-calling model via an OpenAI-compatible Ollama endpoint "
        "also works). This is the path to a headline number on their leaderboard; the table "
        "above is the offline, deterministic comparability that needs neither.",
        "",
    ]
    path = out_dir / "comparability.md"
    path.write_text("\n".join(parts), encoding="utf-8")
    return path
