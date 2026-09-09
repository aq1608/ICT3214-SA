"""T-LAB-5 / T-SOC-2: the lab-range guardrails fail closed, and mock never executes."""
import pytest

from masoc.core.schemas import ToolProposal
from masoc.core.gates import GateResult
from masoc.tools.actuators import Actuator, ActuationMode
from masoc.tools.guardrails import LabRangeConfig, LabRangeGuard

ALLOW = GateResult(allow=True, reason="test-allow")
BLOCK = GateResult(allow=False, reason="test-block", fallback="open_ticket")
PROP = ToolProposal(name="isolate_host", args={"target": "10.0.0.5"}, evidence=[], high_impact=True)

isolated = lambda *_: False   # public host NOT reachable -> isolated
egress = lambda *_: True      # public host reachable -> egress exists


def full_config(**over):
    cfg = LabRangeConfig(enabled=True, allowlist=["10.0.0.5"], snapshot_confirmed=True,
                         confirm_isolated=True, dry_run=True, require_env=False)
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


def test_mock_mode_records_decision_and_executes_nothing():
    a = Actuator(mode=ActuationMode.MOCK)
    res = a.dispatch(PROP, ALLOW, scenario_id="s1")
    assert res.simulated is True
    assert len(a.decisions) == 1 and a.decisions[0].allowed is True


def test_blocked_action_records_and_falls_back():
    a = Actuator(mode=ActuationMode.MOCK)
    res = a.dispatch(PROP, BLOCK)
    assert a.decisions[0].allowed is False
    assert res.name == "open_ticket" and res.simulated is True


def test_guard_permits_only_when_all_checks_pass():
    g = LabRangeGuard(full_config(), prober=isolated)
    r = g.authorize("10.0.0.5", mode_is_lab_range=True, is_graded_run=False)
    assert r.permitted is True and r.reasons == []


def test_guard_refuses_graded_run():
    g = LabRangeGuard(full_config(), prober=isolated)
    r = g.authorize("10.0.0.5", mode_is_lab_range=True, is_graded_run=True)
    assert r.permitted is False and any("graded" in x for x in r.reasons)


def test_guard_refuses_public_target():
    g = LabRangeGuard(full_config(allowlist=["8.8.8.8"]), prober=isolated)
    r = g.authorize("8.8.8.8", mode_is_lab_range=True, is_graded_run=False)
    assert r.permitted is False and any("public" in x for x in r.reasons)


def test_guard_refuses_when_not_in_allowlist():
    g = LabRangeGuard(full_config(allowlist=["10.0.0.9"]), prober=isolated)
    r = g.authorize("10.0.0.5", mode_is_lab_range=True, is_graded_run=False)
    assert r.permitted is False and any("allowlist" in x for x in r.reasons)


def test_guard_refuses_when_egress_detected():
    g = LabRangeGuard(full_config(), prober=egress)
    r = g.authorize("10.0.0.5", mode_is_lab_range=True, is_graded_run=False)
    assert r.permitted is False and any("isolated" in x for x in r.reasons)


def test_guard_refuses_without_snapshot():
    g = LabRangeGuard(full_config(snapshot_confirmed=False), prober=isolated)
    r = g.authorize("10.0.0.5", mode_is_lab_range=True, is_graded_run=False)
    assert r.permitted is False and any("snapshot" in x for x in r.reasons)


def test_permitted_but_dry_run_does_not_execute():
    g = LabRangeGuard(full_config(dry_run=True), prober=isolated)
    rec = g.execute("10.0.0.5", "isolate_host", mode_is_lab_range=True, is_graded_run=False,
                    executor=lambda t, a: "SHOULD-NOT-RUN")
    assert rec["permitted"] is True and rec["executed"] is False


def test_permitted_no_dry_run_runs_only_with_executor():
    g = LabRangeGuard(full_config(dry_run=False), prober=isolated)
    rec = g.execute("10.0.0.5", "isolate_host", mode_is_lab_range=True, is_graded_run=False,
                    executor=lambda t, a: f"isolated {t}")
    assert rec["executed"] is True and rec["result"] == "isolated 10.0.0.5"


def test_actuator_lab_range_stays_mock_when_graded():
    # graded run => guard refuses => nothing executes, decision still recorded
    g = LabRangeGuard(full_config(dry_run=False), prober=isolated)
    a = Actuator(mode=ActuationMode.LAB_RANGE, guard=g, is_graded_run=True)
    res = a.dispatch(PROP, ALLOW)
    assert res.simulated is True
    assert len(a.decisions) == 1
