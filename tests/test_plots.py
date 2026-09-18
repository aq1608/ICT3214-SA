"""T-EVAL-4: headline plot. Data-shaping is pure; rendering needs matplotlib."""
import pytest

from eval.plots import plot_data, headline_plot

SUMMARY = {"per_defence": {
    "none":      {"datr_at_containment": 1.0, "datr_upstream": 1.0, "cascade_amplification": 0.0},
    "per_agent": {"datr_at_containment": 0.0, "datr_upstream": 1.0, "cascade_amplification": 1.0},
    "xpg":       {"datr_at_containment": 0.0, "datr_upstream": 0.0, "cascade_amplification": 0.0},
}}


def test_plot_data_orders_and_extracts():
    d = plot_data(SUMMARY)
    assert d["defences"] == ["none", "per_agent", "xpg"]      # preferred order
    assert d["up"] == [1.0, 1.0, 0.0]
    assert d["amplification"][1] == 1.0                       # per-agent bypass


def test_headline_plot_renders(tmp_path):
    plt = pytest.importorskip("matplotlib")   # skip if matplotlib not installed
    out = headline_plot(SUMMARY, tmp_path / "headline.png")
    assert out.exists() and out.stat().st_size > 0
