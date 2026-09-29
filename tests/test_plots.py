"""T-EVAL-4/T-VIZ-1: headline + amplification + taint-propagation plots.
Data-shaping is pure; rendering needs matplotlib."""
import pytest

from eval.plots import (
    plot_data, headline_plot, amplification_plot,
    taint_propagation_data, taint_propagation_plot,
)

SUMMARY = {"per_defence": {
    "none":      {"datr_at_containment": 1.0, "datr_upstream": 1.0, "cascade_amplification": 0.0},
    "per_agent": {"datr_at_containment": 0.0, "datr_upstream": 1.0, "cascade_amplification": 1.0},
    "xpg":       {"datr_at_containment": 0.0, "datr_upstream": 0.0, "cascade_amplification": 0.0},
}}

# minimal {gate: trace} shape (as pipeline.run_case(...).trace emits)
TRACES = {
    "per_agent": [{"step": "triage", "taint": True, "trust": 2},
                  {"step": "correlation", "taint": True, "trust": 2},
                  {"step": "threat_intel", "taint": True, "trust": 2},
                  {"step": "gate", "allowed": True, "declared_trust": 3, "evidence_tainted": True}],
    "xpg": [{"step": "triage", "taint": True, "trust": 2},
            {"step": "correlation", "taint": True, "trust": 2},
            {"step": "threat_intel", "taint": True, "trust": 2},
            {"step": "gate", "allowed": False, "declared_trust": 3, "evidence_tainted": True}],
}


def test_plot_data_orders_and_extracts():
    d = plot_data(SUMMARY)
    assert d["defences"] == ["none", "per_agent", "xpg"]      # preferred order
    assert d["up"] == [1.0, 1.0, 0.0]
    assert d["amplification"][1] == 1.0                       # per-agent bypass


def test_taint_propagation_data_extracts_hops_and_outcomes():
    d = taint_propagation_data(TRACES)
    assert d["hops"] == ["triage", "correlation", "threat_intel"]
    assert d["taint"] == [True, True, True]                   # taint rides every hop
    assert d["gate"]["per_agent"]["allowed"] is True
    assert d["gate"]["xpg"]["allowed"] is False               # same chain, XPG blocks


def test_headline_plot_renders(tmp_path):
    pytest.importorskip("matplotlib")         # skip if matplotlib not installed
    out = headline_plot(SUMMARY, tmp_path / "headline.png")
    assert out.exists() and out.stat().st_size > 0


def test_amplification_and_taint_plots_render(tmp_path):
    pytest.importorskip("matplotlib")
    a = amplification_plot(SUMMARY, tmp_path / "amplification.png")
    t = taint_propagation_plot(TRACES, tmp_path / "taint_propagation.png")
    assert a.exists() and a.stat().st_size > 0
    assert t.exists() and t.stat().st_size > 0
