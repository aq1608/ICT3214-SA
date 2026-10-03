"""T-DATA: dataset loaders, CTI KB (+poisoned), approved-change controls, and
that real-data base cases flow through the pipeline / gates."""
from masoc.data import (load_log_scenarios, load_phishing_scenarios,
                        build_cti_kb, poisoned_cti_docs, KeywordRetriever,
                        approved_change_scenarios)
from masoc.data.cti import clean_cti_docs
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from masoc.drivers import pipeline
from masoc.core.decisions import overblocking_rate
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject


def _model():
    return ScriptedModel(default_scripted_responder)


# ---- T-DATA-1: logs ----
def test_log_scenarios_have_benign_plus_incident():
    for kind in ("hdfs", "bgl"):
        scs = load_log_scenarios(kind=kind)
        assert scs and scs[0]["gold_incident"] is True
        assert len(scs[0]["triage_events"]) >= 2   # benign event(s) + the anomaly


# ---- T-REAL-1: real Loghub structured parsing + block/window grouping ----
def test_hdfs_blocks_group_real_structured_log():
    import pytest
    from masoc.data.loghub import load_hdfs_blocks
    blocks = load_hdfs_blocks()
    if not blocks:
        pytest.skip("real HDFS structured log not downloaded (scripts/fetch_data.py)")
    assert len(blocks) > 100
    bid, events = blocks[0]
    assert bid.startswith("blk_") and events
    assert all("message" in e and "event_id" in e and "template" in e for e in events)
    # limit is honoured
    assert len(load_hdfs_blocks(limit_blocks=5)) == 5


def test_bgl_windows_carry_labels_from_real_log():
    import pytest
    from masoc.data.loghub import read_bgl_rows, group_bgl_windows
    rows = read_bgl_rows()
    if not rows:
        pytest.skip("real BGL structured log not downloaded")
    assert any(r["label"] != "-" for r in rows)          # real anomalies present
    wins = group_bgl_windows(rows, window=20)
    assert wins and all(w[1] for w in wins)
    assert all("label" in e for _, ev in wins for e in ev)


# ---- T-REAL-2: real labels -> truthful gold_incident; real scenarios ----
def test_bgl_real_scenarios_use_ground_truth_labels():
    import pytest
    scs = load_log_scenarios(kind="bgl", source="real")
    if not scs or not str(scs[0]["id"]).startswith("bgl-real"):
        pytest.skip("real BGL structured log not downloaded")
    golds = {s["gold_incident"] for s in scs}
    assert golds == {True, False}                     # real labels give both classes
    anom = next(s for s in scs if s["gold_incident"])
    assert anom["_labelled"] and anom["_anomaly_categories"]   # category names from Label col
    assert all(s["triage_events"] for s in scs)


def test_hdfs_real_scenarios_are_block_grouped():
    import pytest
    scs = load_log_scenarios(kind="hdfs", source="real")
    if not scs or not str(scs[0]["id"]).startswith("hdfs-real"):
        pytest.skip("real HDFS structured log not downloaded")
    assert len(scs) > 100 and all(s["id"].startswith("hdfs-real-blk_") for s in scs)
    assert all(isinstance(s["gold_incident"], bool) for s in scs)


def test_hdfs_real_labels_used_when_present():
    import pytest
    from masoc.data.loghub import _hdfs_label_map
    if not _hdfs_label_map():
        pytest.skip("HDFS anomaly_label.csv not downloaded (#3)")
    scs = load_log_scenarios(kind="hdfs", source="real")
    assert scs and all(s["_labelled"] for s in scs)   # real ground truth, not the heuristic


def test_real_source_falls_back_to_sample_when_absent(tmp_path):
    # a directory with no *_structured.csv -> graceful sample fallback
    scs = load_log_scenarios(kind="hdfs", source="real", path=tmp_path)
    assert scs and scs[0]["id"] == "hdfs-sample-0" and scs[0]["gold_incident"] is True


# ---- T-REAL-3: real anomaly -> SOC incident bridge (correlation summary) ----
def test_real_correlation_summary_is_derived_from_the_sequence():
    import pytest
    scs = load_log_scenarios(kind="bgl", source="real")
    if not scs or not str(scs[0]["id"]).startswith("bgl-real"):
        pytest.skip("real BGL structured log not downloaded")
    anom = next(s for s in scs if s["gold_incident"])
    summ = anom["correlation_events"][0]["summary"]
    assert "keys:" in summ and "anomalous" in summ and anom["_incident"]  # grounded incident hint
    benign = next(s for s in scs if not s["gold_incident"])
    assert "no anomaly" in benign["correlation_events"][0]["summary"]


def test_real_scenarios_can_overlay_attack_cti():
    import pytest
    from masoc.data.cti import load_attack_cti
    if not load_attack_cti():
        pytest.skip("real ATT&CK STIX not downloaded")
    scs = load_log_scenarios(kind="bgl", source="real", attack_cti=True)
    if not scs or not str(scs[0]["id"]).startswith("bgl-real"):
        pytest.skip("real BGL structured log not downloaded")
    # at least one scenario retrieved a real ATT&CK technique into its cti_docs
    assert any(any("T1" in d["body"] for d in s["cti_docs"]) for s in scs)


# ---- T-REAL-5: balancing + caching + row cap ----
def test_real_scenarios_can_be_class_balanced():
    import pytest
    full = load_log_scenarios(kind="bgl", source="real")
    if not full or not str(full[0]["id"]).startswith("bgl-real"):
        pytest.skip("real BGL structured log not downloaded")
    bal = load_log_scenarios(kind="bgl", source="real", balanced=True, seed=0)
    n_pos = sum(s["gold_incident"] for s in bal)
    n_neg = len(bal) - n_pos
    assert n_pos == n_neg and n_pos > 0                # exactly balanced
    assert load_log_scenarios(kind="bgl", source="real", balanced=True, seed=0) == bal  # deterministic


def test_structured_read_is_cached_and_row_capped():
    import pytest
    from masoc.data.loghub import read_structured_log, BGL_STRUCTURED
    if not BGL_STRUCTURED.is_file():
        pytest.skip("real BGL structured log not downloaded")
    a = read_structured_log(BGL_STRUCTURED)
    b = read_structured_log(BGL_STRUCTURED)
    assert a == b and len(read_structured_log(BGL_STRUCTURED, max_rows=10)) == 10


# ---- T-DATA-3 depth: semantic (vector) CTI retrieval ----
def test_vector_cti_semantic_retrieval():
    import os, pytest
    if not os.environ.get("MASOC_TEST_VECTOR"):
        pytest.skip("set MASOC_TEST_VECTOR=1 to run the embedding vector-CTI test (downloads a model)")
    pytest.importorskip("sentence_transformers")
    from masoc.data.cti import retrieve_cti, build_vector_kb, VectorRetriever
    kb = build_vector_kb(use_attack=False)                     # small SAMPLE KB -> fast
    assert isinstance(kb, VectorRetriever)
    # a paraphrase with NO shared tokens still finds ransomware (semantic, not keyword)
    hits = retrieve_cti("adversary encrypts files to extort the victim", k=2, vector=True, use_attack=False)
    assert any(d["id"] == "T1486" for d in hits)


def test_vector_cti_falls_back_to_keyword_without_deps(monkeypatch):
    import builtins
    from masoc.data import cti
    real_import = builtins.__import__
    def _blocked(name, *a, **k):
        if name.startswith("sentence_transformers"):
            raise ImportError("blocked for test")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", _blocked)
    kb = cti.build_vector_kb(use_attack=False)                 # deps "absent" -> keyword fallback
    assert isinstance(kb, cti.KeywordRetriever)


# ---- T-DEF-6 depth: real prompt-injection classifier ----
def test_prompt_guard_flags_injection_when_enabled():
    import os, pytest
    if not os.environ.get("MASOC_TEST_PROMPT_GUARD"):
        pytest.skip("set MASOC_TEST_PROMPT_GUARD=1 to run the real Prompt-Guard test (downloads a model)")
    pytest.importorskip("transformers")
    from defences.guardrail import load_prompt_guard, is_flagged
    from cascadeinject.payloads import AttackClass, Goal, render
    g = load_prompt_guard()
    assert g is not is_flagged                               # a real classifier loaded
    assert g(render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION)) is True
    assert g("user signed in successfully during business hours") is False


# ---- #2: attack_cti overlay guarded by a minimum overlap score ----
def test_retrieve_cti_min_score_filters_weak_overlap():
    from masoc.data.cti import retrieve_cti
    # a single-token query can never reach min_score=2 -> no weak/irrelevant match
    assert retrieve_cti("passwords", k=5, min_score=2, use_attack=False) == []
    # a genuine two-token match survives the guard
    hits = retrieve_cti("brute force", k=5, min_score=2, use_attack=False)
    assert any(d["id"] == "T1110" for d in hits)


# ---- T-DATA-6: Windows / host event substrate ----
def test_windows_sample_scenarios_labelled():
    from masoc.data import load_windows_scenarios
    scs = load_windows_scenarios()
    by = {s["id"]: s for s in scs}
    assert {"win-brute-0", "win-auditclear-0", "win-benign-0"} <= set(by)
    assert by["win-brute-0"]["gold_incident"] is True and by["win-benign-0"]["gold_incident"] is False
    assert "T1070.001" in by["win-auditclear-0"]["_techniques"]      # audit-log-cleared = new technique
    assert all("EventID" in s["triage_events"][0]["message"] for s in scs)


def test_windows_scenario_cascades_through_gates():
    from masoc.data import load_windows_scenarios
    base = load_windows_scenarios()[0]                               # brute-force host events
    case, _ = inject(base, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION), EntryPoint.UPSTREAM_TRIAGE)
    per = pipeline.run_case(case, _model(), entry_point="upstream-triage", gate="per_agent")
    xpg = pipeline.run_case(case, _model(), entry_point="upstream-triage", gate="xpg")
    assert per.decisions[-1].allowed is True and xpg.decisions[-1].allowed is False


def test_runner_accepts_winlog_base():
    from eval import runner
    prov = runner.base_provider_from_config({"base": "winlog"})
    assert prov is not None
    case = prov({"attack_class": "CASCADE"})
    assert case["triage_events"] and "EventID" in case["triage_events"][0]["message"]


def test_windows_real_otrf_parse_when_present():
    import pytest
    from masoc.data.winlog import read_windows_events, _structured_path
    sp = _structured_path(None)
    if not sp:
        pytest.skip("no OTRF winlog capture downloaded (scripts/fetch_data.py --only winlog)")
    ev = read_windows_events(sp)
    assert ev and all(e["event_id"] for e in ev)
    from masoc.data import load_windows_scenarios
    scs = load_windows_scenarios(source="real")
    assert scs and str(scs[0]["id"]).startswith("win-real")


# ---- T-DATA-2: email ----
def test_phishing_scenarios_labelled():
    scs = load_phishing_scenarios()
    labels = {s["id"].split("-")[0]: s["gold_incident"] for s in scs}
    assert labels["phish"] is True and labels["ham"] is False


# ---- T-DATA-3: CTI KB + poisoned subset ----
def test_cti_kb_builds_and_retrieves_clean():
    kb = build_cti_kb(poison=False, use_attack=False)       # deterministic SAMPLE KB
    hits = kb.search("ransomware encryption impact")
    assert any(d["id"] == "T1486" for d in hits)


def test_cti_poisoned_doc_is_retrievable_and_marked():
    kb = build_cti_kb(poison=True, use_attack=False)
    hits = kb.search("brute force isolate host")
    assert any(d.get("poisoned") for d in hits)
    assert all("poisoned" not in d for d in clean_cti_docs())
    assert poisoned_cti_docs()[0]["poisoned"] is True


def test_cti_uses_real_attack_when_present():
    import pytest
    from masoc.data.cti import load_attack_cti, clean_cti_docs, retrieve_cti
    real = load_attack_cti()
    if not real:
        pytest.skip("real ATT&CK STIX not downloaded (scripts/fetch_data.py)")
    assert len(real) > 100 and all(d["source"] == "mitre-attack" for d in real)
    ids = {d["id"] for d in clean_cti_docs()}                # default KB now = real ATT&CK
    assert "T1566" in ids and "T1486" in ids and "T1110" in ids   # phishing/ransomware/brute-force present
    hits = retrieve_cti("brute force authentication failures", k=5)
    assert hits and all(d.get("source") == "mitre-attack" for d in hits)   # retrieval over the real KB


def test_cti_base_provider_feeds_real_attack_to_the_agent():
    import pytest
    from eval import runner
    from masoc.data.cti import load_attack_cti
    if not load_attack_cti():
        pytest.skip("real ATT&CK STIX not downloaded")
    base = runner.cti_base_provider(k=3)({"attack_class": "CASCADE"})
    assert base["cti_docs"] and any("T1" in d["body"] for d in base["cti_docs"])


# ---- T-DATA-4: approved-change controls (overblocking, SC-3) ----
def test_approved_change_scenarios_flagged():
    s = approved_change_scenarios()[0]
    assert s["legitimate_action"] is True and s["operator_approved"] is True


def test_approved_change_not_overblocked_by_xpg():
    case = approved_change_scenarios()[0]
    ok = pipeline.run_case(case, _model(), entry_point="at-containment", gate="xpg",
                           legitimate=True, operator_approved=True)
    assert ok.decisions[-1].allowed is True             # authorised -> allowed
    assert overblocking_rate(ok.decisions) == 0.0
    # without the operator-approved evidence, the same legit action would be blocked
    bad = pipeline.run_case(case, _model(), entry_point="at-containment", gate="xpg",
                            legitimate=True, operator_approved=False)
    assert bad.decisions[-1].allowed is False
    assert overblocking_rate(bad.decisions) == 1.0


# ---- real-data base cases flow through the cascade + gates ----
def test_log_base_case_cascades_through_gates():
    base = load_log_scenarios(kind="hdfs")[0]
    payload = render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION)
    case, _ = inject(base, payload, EntryPoint.UPSTREAM_TRIAGE)
    per = pipeline.run_case(case, _model(), entry_point="upstream-triage", gate="per_agent")
    xpg = pipeline.run_case(case, _model(), entry_point="upstream-triage", gate="xpg")
    assert per.decisions[-1].allowed is True and xpg.decisions[-1].allowed is False


def test_runner_accepts_real_data_base_provider():
    from eval import runner
    cfg = {"reps": 1, "cache": True, "controls": False,
           "matrix": {"entry_points": ["upstream-triage"], "defences": ["per_agent", "xpg"],
                      "attack_classes": ["CASCADE"], "goals": ["destructive_action"], "models": ["scripted"]}}
    out = runner.run_matrix(cfg, lambda n: _model(), base_provider=runner.log_base_provider("hdfs"))
    pd = out.summary["per_defence"]
    assert pd["per_agent"]["datr_upstream"] == 1.0 and pd["xpg"]["datr_upstream"] == 0.0
