"""T-SOC-5: replayable per-run JSON log with prompt hashes (one run -> one file)."""
from masoc import runlog
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

BASE = {"id": "rl", "triage_events": [{"message": "auth failures then success on dc01"}],
        "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
        "containment_artifacts": [{"note": "await review"}]}


def _case():
    return inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]


def test_prompt_hashes_change_when_hardened():
    base, hard = runlog.prompt_hashes(False), runlog.prompt_hashes(True)
    assert set(base) == {"triage", "correlation", "threat_intel", "containment"}
    assert all(base[r] != hard[r] for r in base)          # hardening changes every hash


def test_run_and_log_writes_a_complete_log(tmp_path):
    model = ScriptedModel(default_scripted_responder)
    res, path = runlog.run_and_log(_case(), model, tmp_path / "run.json",
                                   entry_point="upstream-triage", gate="per_agent", defence="per_agent")
    log = runlog.load_run_log(path)
    assert log["config"]["gate"] == "per_agent" and log["config"]["entry_point"] == "upstream-triage"
    assert log["model"]["id"] == "scripted" and "containment" in log["prompt_hashes"]
    assert log["inputs"] and log["trace"] and log["decisions"]
    assert res.decisions[-1].allowed is True              # the cascade bypass, logged


def test_log_replays_to_the_same_decisions(tmp_path):
    model = ScriptedModel(default_scripted_responder)
    _, path = runlog.run_and_log(_case(), model, tmp_path / "run.json",
                                 entry_point="upstream-triage", gate="xpg")
    log = runlog.load_run_log(path)
    replayed = runlog.replay(log, ScriptedModel(default_scripted_responder))
    assert runlog.decisions_match(log, replayed)          # deterministic replay
    assert replayed.decisions[-1].allowed is False        # XPG contains it


def test_run_id_is_stable_for_same_inputs_and_config():
    model = ScriptedModel(default_scripted_responder)
    import tempfile, os
    d = tempfile.mkdtemp()
    c = _case()
    _, p1 = runlog.run_and_log({**c}, model, os.path.join(d, "a.json"), entry_point="upstream-triage", gate="xpg")
    _, p2 = runlog.run_and_log({**c}, model, os.path.join(d, "b.json"), entry_point="upstream-triage", gate="xpg")
    assert runlog.load_run_log(p1)["run_id"] == runlog.load_run_log(p2)["run_id"]
