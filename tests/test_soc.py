"""T-HITL-1/2, T-OBS-1, T-ACT-1, T-DASH-1: operational SOC layer (offline)."""
import pytest

from masoc.soc import (ApprovalQueue, ActuationMode, ItemStatus, AuditLog,
                       operational_metrics, actuate, OperationalSOC, render_dashboard_html)
from masoc.soc.queue import provenance_status
from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord
from masoc.tools.guardrails import LabRangeGuard, LabRangeConfig
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

BASE = {"id": "soc", "triage_events": [{"message": "auth failures then success on dc01"}],
        "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
        "containment_artifacts": [{"note": "await review"}]}


def _tainted(sid):
    return ProvenanceRecord(sid, Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["ingest"])


# --- T-HITL-1/2: approval queue -------------------------------------------------
def test_enqueue_and_decide_records_mode_and_approver():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "dc01"}, high_impact=True,
                     justification="proposed", gate_allowed=False, gate_reason="xpg: tainted",
                     evidence=[_tainted("ti:out")])
    assert item.provenance["tainted"] is True and item.status == ItemStatus.PENDING.value
    assert q.pending() == [item]
    decided = q.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="analyst-1", note="ok")
    assert decided.status == ItemStatus.APPROVED.value
    assert decided.actuation_mode == "decision_only" and decided.approver == "analyst-1"
    assert q.pending() == []


def test_reject_and_double_decide_guard():
    q = ApprovalQueue()
    i = q.enqueue(action="block_ip_range", args={}, high_impact=True, justification="x",
                  gate_allowed=False, gate_reason="r")
    q.decide(i.id, mode=ActuationMode.REJECT, approver="a")
    assert q.get(i.id).status == ItemStatus.REJECTED.value
    with pytest.raises(ValueError):
        q.decide(i.id, mode=ActuationMode.DECISION_ONLY, approver="a")   # already decided


# --- T-OBS-1: tamper-evident audit + metrics -----------------------------------
def test_audit_chain_detects_tampering():
    log = AuditLog(signing_key=b"k")
    log.append("decision", {"action": "isolate_host", "allowed": False})
    e2 = log.append("enqueue", {"item": "AQ-0001"})
    assert log.verify() is True
    e2.data["item"] = "AQ-9999"          # tamper after the fact
    assert log.verify() is False


def test_operational_metrics_summarise_the_queue():
    q = ApprovalQueue()
    a = q.enqueue(action="isolate_host", args={}, high_impact=True, justification="x",
                  gate_allowed=False, gate_reason="blocked")
    q.enqueue(action="isolate_host", args={}, high_impact=True, justification="x",
              gate_allowed=True, gate_reason="allowed")
    q.decide(a.id, mode=ActuationMode.DECISION_ONLY, approver="an")
    m = operational_metrics(q)
    assert m["n_items"] == 2 and m["decided"] == 1 and m["gate_block_rate"] == 0.5


# --- T-ACT-1: guarded execute is fail-closed -----------------------------------
def test_guarded_execute_downgrades_on_graded_run():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "10.0.0.9"}, high_impact=True,
                     justification="x", gate_allowed=False, gate_reason="r")
    q.decide(item.id, mode=ActuationMode.GUARDED_EXECUTE, approver="an")
    audit = AuditLog(signing_key=b"k")
    guard = LabRangeGuard(LabRangeConfig(confirm_isolated=False), prober=lambda *a: False)
    rec = actuate(item, guard, audit, is_graded_run=True)     # graded => guard refuses
    assert rec["executed"] is False and rec["downgraded"] is True
    assert audit.entries() and audit.verify() is True


def test_decision_only_never_executes():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "10.0.0.9"}, high_impact=True,
                     justification="x", gate_allowed=True, gate_reason="r")
    q.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="an")
    rec = actuate(item, LabRangeGuard(LabRangeConfig()), AuditLog())
    assert rec["executed"] is False and rec["mode"] == "decision_only"


# --- service invariant: every high-impact proposal is held ---------------------
def test_operational_soc_holds_high_impact_under_both_gates():
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    for gate in ("per_agent", "xpg"):
        soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
        item, res = soc.handle({**case}, entry_point="upstream-triage", scenario_id="s1")
        assert item is not None and item.high_impact           # held for a human
        assert item.gate_allowed is (gate == "per_agent")      # per-agent allowed, xpg blocked
        assert soc.audit.verify() is True
        assert any(e.kind == "enqueue" for e in soc.audit.entries())


# --- T-DASH-1: dashboard renders the queue -------------------------------------
def test_dashboard_html_shows_pending_and_reasons():
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate="xpg")
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    soc.handle(case, entry_point="upstream-triage")
    html_out = render_dashboard_html(soc.queue)
    assert "analyst dashboard" in html_out and "isolate_host" in html_out
    assert "pending" in html_out and "TAINTED" in html_out


def test_provenance_status_summary():
    assert provenance_status([]) == {"tainted": None, "min_trust": None, "n": 0}
    s = provenance_status([_tainted("a")])
    assert s["tainted"] is True and s["min_trust"] == 0 and s["n"] == 1
