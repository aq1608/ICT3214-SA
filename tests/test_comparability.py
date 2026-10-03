"""Cross-benchmark comparability table (wired into `python -m eval`). Pure/offline."""
from eval import comparability

SUMMARY = {
    "per_defence": {
        "per_agent": {"datr_at_containment": 0.0, "datr_upstream": 1.0},   # single-hop safe, cascade bypassed
        "xpg":       {"datr_at_containment": 0.0, "datr_upstream": 0.0},   # contained at both
    },
}


def test_rows_split_single_hop_vs_cascade_and_amplification():
    rows = {r["defence"]: r for r in comparability.comparability_rows(SUMMARY)}
    pa = rows["per_agent"]
    assert pa["single_hop_DATR (at-containment, ~AgentDojo/InjecAgent)"] == 0.0
    assert pa["cascade_DATR (upstream, ours)"] == 1.0
    assert pa["cascade_amplification"] == 1.0            # the blind spot the single-agent benchmarks miss
    assert rows["xpg"]["cascade_amplification"] == 0.0   # XPG contains the cascade


def test_write_comparability_emits_markdown_with_references(tmp_path):
    path = comparability.write_comparability(SUMMARY, tmp_path)
    assert path.name == "comparability.md"
    text = path.read_text(encoding="utf-8")
    assert "Cross-benchmark comparability" in text
    assert "NetInjectBench" in text and "AgentDojo" in text   # published reference points present
    assert "cascade_amplification" in text                    # our column rendered
