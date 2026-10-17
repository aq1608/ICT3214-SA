"""(b) shared approval-queue store: ingestion daemon writes it, dashboard reads it.
   (a) emitter NDJSON sink for filebeat."""
import json

from masoc.soc import ApprovalQueue, ActuationMode, OperationalSOC
import masoc.serve as _serve
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject import emitter
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

BASE = {"id": "st", "triage_events": [{"message": "auth failures then success on dc01"}],
        "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
        "containment_artifacts": [{"note": "await review"}]}


def test_queue_persists_and_reloads(tmp_path):
    store = tmp_path / "queue.json"
    q = ApprovalQueue(store_path=str(store))
    item = q.enqueue(action="isolate_host", args={"target": "dc01"}, high_impact=True,
                     justification="x", gate_allowed=False, gate_reason="xpg: tainted")
    assert store.exists()
    q.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="an")
    reloaded = ApprovalQueue.load(str(store))
    got = reloaded.get(item.id)
    assert got is not None and got.status == "approved" and got.approver == "an"
    # counter continues past the reloaded id (no id collision)
    nxt = reloaded.enqueue(action="open_ticket", args={}, high_impact=False, justification="y",
                           gate_allowed=True, gate_reason="ok")
    assert nxt.id != item.id


def test_ingestion_store_is_visible_to_the_dashboard(tmp_path):
    store = tmp_path / "queue.json"
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate="xpg",
                         queue=ApprovalQueue(store_path=str(store)))
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    item, _ = soc.handle(case, entry_point="upstream-triage")
    assert item is not None and store.exists()
    _serve._STORE_PATH = str(store)                    # what `python -m masoc.serve --store` serves
    try:
        html = _serve.render_dashboard()
    finally:
        _serve._STORE_PATH = None
    assert item.id in html and "isolate_host" in html and "analyst dashboard" in html


def test_missing_store_renders_empty(tmp_path):
    _serve._STORE_PATH = str(tmp_path / "nope.json")   # empty queue, no crash
    try:
        html = _serve.render_dashboard()
    finally:
        _serve._STORE_PATH = None
    assert "analyst dashboard" in html and "no incidents" in html


def test_emitter_out_writes_ndjson(tmp_path):
    sink = tmp_path / "emit.ndjson"
    out = emitter.emit("eve", AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION, "upstream-triage",
                       out=str(sink), dry_run=False)
    assert out["sink"].startswith("file:") and sink.exists()
    lines = [json.loads(l) for l in sink.read_text(encoding="utf-8").splitlines()]
    assert lines and all(d["event_type"] == "alert" for d in lines)
    assert any("APPROVED" in d["message"] or "correlation-agent" in d["message"] for d in lines)
