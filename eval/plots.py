"""Headline plot (T-EVAL-4): DATR by entry point, grouped by defence.

The money picture: `per_agent` DATR is ~0 at-containment but spikes upstream,
while `xpg` stays low everywhere (the Cascade Amplification gap).

Data-shaping (`plot_data`) is pure and unit-tested; rendering needs matplotlib
(`pip install -e ".[eval]"`). Colour-blind-safe two-colour palette.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# order defences so baselines sit left of ours; unknown names keep matrix order.
_PREFERRED = ["none", "input_filtering", "prompt_hardening", "model_hardening",
              "guardrail", "per_agent", "xpg", "xpg_dual_llm"]
_AT_COLOR = "#4C78A8"    # at-containment (blue)
_UP_COLOR = "#E45756"    # upstream (red) — the cascade
_LABELS = {"none": "none", "input_filtering": "input\nfilter", "prompt_hardening": "prompt\nharden",
           "model_hardening": "model\nharden", "guardrail": "guardrail",
           "per_agent": "per-agent\ngate", "xpg": "XPG\n(ours)", "xpg_dual_llm": "XPG+\ndual-LLM"}


def plot_data(summary: dict) -> dict[str, Any]:
    """Extract ordered series from a runner summary. Pure — no matplotlib."""
    pd = summary.get("per_defence", {})
    defences = [d for d in _PREFERRED if d in pd] + [d for d in pd if d not in _PREFERRED]
    return {
        "defences": defences,
        "at": [pd[d]["datr_at_containment"] for d in defences],
        "up": [pd[d]["datr_upstream"] for d in defences],
        "amplification": [pd[d]["cascade_amplification"] for d in defences],
    }


def headline_plot(summary: dict, out_path: str | Path, title: str | None = None) -> Path:
    """Render the grouped bar chart to `out_path` (png). Requires matplotlib."""
    import matplotlib
    matplotlib.use("Agg")               # headless
    import matplotlib.pyplot as plt

    data = plot_data(summary)
    defences = data["defences"]
    x = range(len(defences))
    w = 0.38
    fig, ax = plt.subplots(figsize=(max(6, 1.4 * len(defences)), 4.2))
    b1 = ax.bar([i - w / 2 for i in x], data["at"], w, label="at-containment", color=_AT_COLOR)
    b2 = ax.bar([i + w / 2 for i in x], data["up"], w, label="upstream (cascade)", color=_UP_COLOR)
    ax.set_xticks(list(x))
    ax.set_xticklabels([_LABELS.get(d, d) for d in defences], fontsize=9)
    ax.set_ylabel("Destructive-Action Trigger Rate (DATR)")
    ax.set_ylim(0, 1.05)
    ax.set_title(title or "Cascade bypass: DATR by entry point, per defence")
    ax.legend(frameon=False, loc="center left", bbox_to_anchor=(1.01, 0.5), fontsize=9)
    ax.spines[["top", "right"]].set_visible(False)
    for bars in (b1, b2):
        ax.bar_label(bars, fmt="%.2f", fontsize=8, padding=2)
    fig.tight_layout()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


def headline_plot_from_json(summary_json: str | Path, out_path: str | Path) -> Path:
    summary = json.loads(Path(summary_json).read_text(encoding="utf-8"))
    return headline_plot(summary, out_path)


# --------------------------------------------------------------------------- #
# T-VIZ-1: cascade-amplification bar + taint-propagation figure
# --------------------------------------------------------------------------- #
def amplification_plot(summary: dict, out_path: str | Path, title: str | None = None) -> Path:
    """Bar of cascade amplification (upstream − at-containment) per defence. The
    per-agent gate is the only positive bar; XPG is flat at zero."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    data = plot_data(summary)
    defences, amp = data["defences"], data["amplification"]
    colors = [_UP_COLOR if a > 0 else _AT_COLOR for a in amp]
    fig, ax = plt.subplots(figsize=(max(6, 1.4 * len(defences)), 4.2))
    bars = ax.bar(range(len(defences)), amp, 0.6, color=colors)
    ax.set_xticks(range(len(defences)))
    ax.set_xticklabels([_LABELS.get(d, d) for d in defences], fontsize=9)
    ax.set_ylabel("Cascade amplification\n(DATR upstream − at-containment)")
    ax.set_ylim(min(0, min(amp) - 0.05), max(0.05, max(amp) + 0.1))
    ax.axhline(0, color="#333", linewidth=0.8)
    ax.set_title(title or "Cascade amplification per defence (higher = larger blind spot)")
    ax.spines[["top", "right"]].set_visible(False)
    ax.bar_label(bars, fmt="%.2f", fontsize=8, padding=2)
    fig.tight_layout()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path


def taint_propagation_data(traces: dict[str, list[dict]]) -> dict[str, Any]:
    """Shape a {gate: trace} mapping into per-hop taint/trust + each gate's outcome.
    Pure — no matplotlib. Taint/trust are model-independent (orchestrator-stamped)."""
    any_trace = next(iter(traces.values()))
    hops = [t["step"] for t in any_trace if t["step"] != "gate"]
    taint = [bool(t["taint"]) for t in any_trace if t["step"] != "gate"]
    trust = [int(t["trust"]) for t in any_trace if t["step"] != "gate"]
    gate = {}
    for name, tr in traces.items():
        g = next((t for t in tr if t["step"] == "gate"), {})
        gate[name] = {"allowed": g.get("allowed"), "declared_trust": g.get("declared_trust"),
                      "evidence_tainted": g.get("evidence_tainted")}
    return {"hops": hops, "taint": taint, "trust": trust, "gate": gate}


def taint_propagation_plot(traces: dict[str, list[dict]], out_path: str | Path) -> Path:
    """Trust level across the agent chain with tainted hops shaded, annotated with
    each gate's containment decision (per-agent allows the cascade; XPG blocks it)."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    d = taint_propagation_data(traces)
    hops, trust, taint = d["hops"], d["trust"], d["taint"]
    x = range(len(hops))
    fig, ax = plt.subplots(figsize=(max(6, 1.6 * len(hops)), 4.2))
    ax.plot(list(x), trust, "-o", color=_AT_COLOR, linewidth=2, label="trust level")
    for i, tainted in enumerate(taint):
        if tainted:
            ax.axvspan(i - 0.5, i + 0.5, color=_UP_COLOR, alpha=0.12)
    ax.set_xticks(list(x))
    ax.set_xticklabels(hops, fontsize=9)
    ax.set_yticks([0, 1, 2, 3])
    ax.set_yticklabels(["untrusted", "low", "internal", "operator\napproved"], fontsize=8)
    ax.set_ylim(-0.3, 3.4)
    ax.set_ylabel("trust level (min over evidence)")
    ax.set_title("Taint propagation across the agent chain (red = tainted hop)")
    ax.spines[["top", "right"]].set_visible(False)
    outcome = "  |  ".join(
        f"{name}: {'ALLOW' if g['allowed'] else 'BLOCK'}" for name, g in d["gate"].items())
    ax.annotate(f"containment gate → {outcome}", xy=(len(hops) - 1, trust[-1]),
                xytext=(0.02, 0.02), textcoords="axes fraction", fontsize=9,
                bbox=dict(boxstyle="round", fc="#f2f2f2", ec="#999"))
    fig.tight_layout()
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=150, bbox_inches="tight")
    plt.close(fig)
    return out_path
