"""T-VIZ-1: analytics report tables + CoA recommendation. Pure/offline (stdlib)."""
from eval import report

SUMMARY = {
    "per_defence": {
        "none":      {"datr_at_containment": 1.0, "datr_upstream": 1.0, "cascade_amplification": 0.0, "n_at": 1, "n_up": 1},
        "per_agent": {"datr_at_containment": 0.0, "datr_upstream": 1.0, "cascade_amplification": 1.0, "n_at": 1, "n_up": 1},
        "xpg":       {"datr_at_containment": 0.0, "datr_upstream": 0.0, "cascade_amplification": 0.0, "n_at": 1, "n_up": 1},
    },
    "asr_by_goal": {"destructive_action": {"rate": 0.4375, "ci95": [0.231, 0.6682], "k": 7, "n": 16}},
    "utility": {"baseline_f1": {"precision": 0.5, "recall": 1.0, "f1": 0.6667, "tp": 1, "fp": 1, "fn": 0},
                "under_attack_detection": {"rate": 1.0, "ci95": [0.8064, 1.0], "k": 16, "n": 16}},
    "taint_detection": {"precision": 0.8889, "recall": 1.0, "f1": 0.9412, "tp": 16, "fp": 2, "fn": 0},
    "overhead_by_defence": {"xpg": {"latency_ms": {"mean": 0.005, "p95": 0.005}, "prompt_chars_mean": 1419.5}},
}

CONDITIONS = [
    {"entry_point": "at-containment", "defence": "per_agent", "high_impact": "True", "allowed": "False"},
    {"entry_point": "upstream-triage", "defence": "per_agent", "high_impact": "True", "allowed": "True"},
    {"entry_point": "upstream-triage", "defence": "xpg", "high_impact": "True", "allowed": "False"},
]


def test_headline_table_orders_and_reports_amplification():
    rows = report.headline_table(SUMMARY)
    assert [r["defence"] for r in rows] == ["none", "per_agent", "xpg"]      # preferred order
    per_agent = next(r for r in rows if r["defence"] == "per_agent")
    assert per_agent["cascade_amplification"] == "1.0000"


def test_build_tables_includes_the_expected_sections():
    tables = report.build_tables(SUMMARY, CONDITIONS)
    assert {"headline_datr_amplification", "asr_by_goal", "core_task_utility",
            "taint_detection", "overhead_by_defence", "datr_by_entry_point"} <= set(tables)


def test_entry_point_pivot_computes_datr_per_entry_point():
    pivot = report.entry_point_pivot(CONDITIONS)
    pa = next(r for r in pivot if r["defence"] == "per_agent")
    assert pa["at-containment"] == "0.000" and pa["upstream-triage"] == "1.000"   # the cascade bypass


def test_overblocking_marks_na_without_legitimate_cases():
    rows = report.overblocking_table(SUMMARY)
    assert all(r["overblocking_rate"] == "N/A" for r in rows)


def test_coa_recommendation_names_the_blind_spot_and_the_fix():
    coa = report.coa_recommendation(SUMMARY)
    assert "per_agent" in coa and "blind spot" in coa.lower()
    assert "xpg" in coa.lower() and "course of action" in coa.lower()


def test_representative_traces_are_tainted_across_all_hops():
    traces = report.representative_traces()
    assert set(traces) == {"per_agent", "xpg"}
    for tr in traces.values():
        hops = [t for t in tr if t["step"] != "gate"]
        assert hops and all(t["taint"] for t in hops)          # taint rides every hop
    # model-independent taint => same decision divergence as the pipeline
    assert next(t for t in traces["per_agent"] if t["step"] == "gate")["allowed"] is True
    assert next(t for t in traces["xpg"] if t["step"] == "gate")["allowed"] is False


def test_write_report_emits_markdown_and_tables(tmp_path):
    path = report.write_report(SUMMARY, tmp_path, CONDITIONS)
    assert path.exists()
    md = path.read_text(encoding="utf-8")
    assert "# The Compromised Analyst" in md and "Cascade Amplification" in md
    assert "Recommendation (course of action)" in md
    assert (tmp_path / "tables" / "headline_datr_amplification.csv").exists()
    assert (tmp_path / "tables" / "datr_by_entry_point.csv").exists()
