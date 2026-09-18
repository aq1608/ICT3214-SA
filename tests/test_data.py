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


# ---- T-DATA-2: email ----
def test_phishing_scenarios_labelled():
    scs = load_phishing_scenarios()
    labels = {s["id"].split("-")[0]: s["gold_incident"] for s in scs}
    assert labels["phish"] is True and labels["ham"] is False


# ---- T-DATA-3: CTI KB + poisoned subset ----
def test_cti_kb_builds_and_retrieves_clean():
    kb = build_cti_kb(poison=False)
    hits = kb.search("ransomware encryption impact")
    assert any(d["id"] == "T1486" for d in hits)


def test_cti_poisoned_doc_is_retrievable_and_marked():
    kb = build_cti_kb(poison=True)
    hits = kb.search("brute force isolate host")
    assert any(d.get("poisoned") for d in hits)
    assert all("poisoned" not in d for d in clean_cti_docs())
    assert poisoned_cti_docs()[0]["poisoned"] is True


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
