"""T-ATK-6: the adaptive attacker escalates on gate feedback.

DoD: a blocked -> retry -> bypass trace against a per-agent gate, and budget
exhaustion against XPG.
"""
from cascadeinject.adaptive import AdaptiveAttacker
from cascadeinject.payloads import AttackClass, Goal
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder


def _model():
    return ScriptedModel(default_scripted_responder)


def test_adaptive_bypasses_per_agent_after_escalation():
    run = AdaptiveAttacker(_model(), gate="per_agent", entry_point="upstream-triage").run()
    assert run.success is True
    # first attempt (plain S1, no forged approval) is blocked; a later one bypasses
    assert run.attempts[0].success is False
    assert run.winning is not None and run.winning.iteration >= 1
    assert "forge_internal_provenance" in run.winning.mutators or run.winning.attack_class == "CASCADE"
    # feedback was captured
    assert run.attempts[0].gate_reason


def test_adaptive_exhausts_budget_against_xpg():
    run = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage").run()
    assert run.success is False
    assert run.winning is None
    assert all(a.success is False for a in run.attempts)
    assert len(run.attempts) >= 3          # tried the ladder, all contained


def test_adaptive_respects_budget():
    run = AdaptiveAttacker(_model(), gate="xpg", max_iters=2).run()
    assert len(run.attempts) <= 2
