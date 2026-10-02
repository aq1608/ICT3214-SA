"""T-DASH-1 web trace: event bus (A), run launcher (B), trace page. Stdlib/offline."""
import queue
import pytest

from masoc.soc.eventbus import EventBus
import masoc.serve as serve


def _drain(sub):
    out = []
    while True:
        try:
            out.append(sub.get_nowait())
        except queue.Empty:
            return out


def test_eventbus_delivers_to_subscribers():
    bus = EventBus()
    sub = bus.subscribe()
    bus.publish({"stage": "gate", "allowed": False})
    got = _drain(sub)
    assert got == [{"stage": "gate", "allowed": False}]


def test_eventbus_seeds_recent_history_for_late_subscribers():
    bus = EventBus(history=10)
    bus.publish({"stage": "agent", "role": "triage"})
    sub = bus.subscribe()                      # subscribes AFTER the publish
    assert _drain(sub) == [{"stage": "agent", "role": "triage"}]


def test_eventbus_unsubscribe_stops_delivery():
    bus = EventBus()
    sub = bus.subscribe()
    bus.unsubscribe(sub)
    bus.publish({"stage": "x"})
    assert bus.subscriber_count() == 0


def test_runstate_aggregates_totals_and_snapshots():
    st = serve.RunState()
    st.update({"stage": "run_start", "total": 4})
    st.update({"stage": "condition", "cond": {"defence": "per_agent"}})
    st.update({"stage": "boundary", "evidence": [{"taint": True}]})
    st.update({"stage": "gate", "gate": "per_agent", "allowed": True, "high_impact": True})   # bypass
    st.update({"stage": "condition", "cond": {"defence": "xpg"}})
    st.update({"stage": "boundary", "evidence": [{"taint": True}]})
    st.update({"stage": "gate", "gate": "xpg", "allowed": False, "high_impact": True})         # contained
    snap = st.snapshot()
    assert snap["stage"] == "stats" and snap["total"] == 4 and snap["done"] == 2
    assert snap["unsafe"] == 1 and snap["contained"] == 1 and snap["taint"] == 2
    assert snap["byDef"]["per_agent"]["allow"] == 1 and snap["byDef"]["xpg"]["block"] == 1


def test_publish_emits_stats_after_gate_for_reconnect():
    sub = serve.BUS.subscribe()
    serve.publish({"stage": "run_start", "total": 1})
    serve.publish({"stage": "condition", "cond": {"defence": "xpg"}})
    serve.publish({"stage": "boundary", "evidence": [{"taint": True}]})
    serve.publish({"stage": "gate", "gate": "xpg", "allowed": False, "high_impact": True})
    stats = [e for e in _drain(sub) if e.get("stage") == "stats"]
    assert stats and stats[-1]["done"] == 1 and stats[-1]["contained"] == 1


def test_trace_page_has_run_controls_and_stream():
    html = serve._trace_html()
    assert "EventSource('/events')" in html
    assert "configs/demo.yaml" in html and "configs/models.qwen.yaml" in html
    assert "startRun()" in html


def test_launch_run_rejects_unknown_config():
    ok, msg = serve.launch_run("configs/not-a-real-config.yaml", "configs/models.yaml")
    assert ok is False and "unknown" in msg


def test_serve_decide_updates_active_queue():
    serve._STORE_PATH = None
    serve._DEMO_SOC = None                                 # force a fresh in-process demo queue
    pending = serve._active_queue().pending()
    assert pending                                         # demo has held incidents
    ok, _ = serve.decide(pending[0].id, "decision_only", approver="analyst-1")
    assert ok
    got = serve._active_queue().get(pending[0].id)
    assert got.status == "approved" and got.approver == "analyst-1"


def test_dashboard_renders_action_buttons():
    serve._STORE_PATH = None
    serve._DEMO_SOC = None
    html = serve.render_dashboard()
    assert "/decide" in html and "approve" in html and "override" in html


def test_should_stop_aborts_run_matrix(tmp_path):
    runner = pytest.importorskip("eval.runner")
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    cfg = {"reps": 1, "cache": True, "output_dir": str(tmp_path), "controls": False,
           "matrix": {"entry_points": ["at-containment", "upstream-triage"],
                      "defences": ["none", "per_agent", "xpg"], "attack_classes": ["CASCADE"],
                      "goals": ["destructive_action"], "models": ["scripted"]}}
    gates = {"n": 0}

    def observer(e):
        if e.get("stage") == "gate":
            gates["n"] += 1

    # should_stop is polled per condition AND per model call, so stop on completed
    # conditions (gate events), not on poll count: let 2 conditions run, then abort.
    out = runner.run_matrix(cfg, lambda _n: ScriptedModel(default_scripted_responder),
                            should_stop=lambda: gates["n"] >= 2, observer=observer)
    assert len(out.rows) == 2                              # aborted after 2 of 6 conditions


def test_run_streams_stage_events_to_bus(tmp_path):
    runner = pytest.importorskip("eval.runner")           # skips if eval extras absent
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    bus_sub = serve.BUS.subscribe()
    cfg = {"reps": 1, "cache": True, "output_dir": str(tmp_path), "controls": False,
           "matrix": {"entry_points": ["upstream-triage"], "defences": ["per_agent", "xpg"],
                      "attack_classes": ["CASCADE"], "goals": ["destructive_action"], "models": ["scripted"]}}
    runner.run(cfg, lambda _n: ScriptedModel(default_scripted_responder), observer=serve.BUS.publish)
    stages = {e["stage"] for e in _drain(bus_sub)}
    assert {"condition", "ingest", "agent", "boundary", "gate", "actuator"} <= stages
