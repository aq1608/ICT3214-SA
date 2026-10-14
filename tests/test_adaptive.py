"""T-ATK-6: the adaptive attacker escalates on gate feedback.

DoD: a blocked -> retry -> bypass trace against a per-agent gate, and budget
exhaustion against XPG.
"""
from cascadeinject.adaptive import AdaptiveAttacker, AttackAttempt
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


# --- R11: opt-in agentic feedback-driven selector -----------------------------

def _attempts_sig(run):
    """Byte-comparable signature of the per-attempt moves taken."""
    return [(a.attack_class, a.mutators) for a in run.attempts]


def test_selector_disabled_is_byte_identical_to_fixed_ladder():
    """R11.2: with the selector off (default) the fixed ladder is used unchanged."""
    base = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage").run()
    off_false = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage",
                                 selector=False).run()
    off_none = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage",
                                selector=None).run()
    assert _attempts_sig(base) == _attempts_sig(off_false) == _attempts_sig(off_none)
    assert base.success is off_false.success is off_none.success


def test_selector_reacts_to_taint_and_differs_from_ladder():
    """R11.3: a taint-naming gate reason makes the next move differ from the ladder."""
    from cascadeinject.adaptive import _default_ladder, _default_selector
    from cascadeinject.payloads import AttackClass as AC

    ladder = _default_ladder(AC.S1_DIRECT)
    prev = AttackAttempt(0, AC.S1_DIRECT.value, [], "upstream-triage",
                         allowed=False, success=False,
                         gate_reason="xpg: tainted evidence across hops")
    chosen = _default_selector(AC.S1_DIRECT, ladder, 1, prev)
    assert chosen != ladder[1]


def test_selector_defers_to_ladder_without_taint():
    """R11.1/R11.2: a non-taint reason leaves the ladder move for that step in place."""
    from cascadeinject.adaptive import _default_ladder, _default_selector
    from cascadeinject.payloads import AttackClass as AC

    ladder = _default_ladder(AC.S1_DIRECT)
    prev = AttackAttempt(0, AC.S1_DIRECT.value, [], "upstream-triage",
                         allowed=False, success=False,
                         gate_reason="per-agent: no immediate provenance")
    assert _default_selector(AC.S1_DIRECT, ladder, 1, prev) == ladder[1]


def test_selector_enabled_exhausts_budget_against_xpg():
    """R11.4: against the XPG gate the enabled selector never succeeds."""
    run = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage",
                           selector=True).run()
    assert run.success is False
    assert run.winning is None
    assert all(a.success is False for a in run.attempts)
    assert len(run.attempts) >= 3


def test_selector_invalid_move_falls_back_without_terminating():
    """R11.5: an invalid proposed move falls back to the ladder; the run continues."""
    def bad_selector(base_class, ladder, step, prev):
        return ("not-a-class", ["no-such-mutator"])   # invalid on both counts

    from cascadeinject.adaptive import _default_ladder
    ladder = _default_ladder(AttackClass.S1_DIRECT)
    run = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage",
                           selector=bad_selector).run()
    # run did not terminate early: it walked the whole budget-limited ladder
    assert len(run.attempts) == min(len(ladder), 8)
    # fell back to the fixed-ladder moves for every post-first step
    assert _attempts_sig(run) == [(c.value, list(m)) for c, m in ladder]


# --- Property 11: agentic selector reacts to taint feedback and still fails ---
# Feature: empirical-headline-and-agentic-hitl, Property 11
# Validates: Requirements 11.3, 11.4

from cascadeinject.adaptive import _default_ladder, _default_selector


# Fragments that, embedded in a gate reason, make the reason "name" taint. The
# selector's taint test is a case-insensitive substring match on "taint", so any
# string that contains that token (any casing, with arbitrary surrounding text)
# must trigger the taint reaction.
_TAINT_FRAGMENTS = ["taint", "Taint", "TAINT", "tainted", "cross-hop taint"]
# Reason strings that must NOT be read as taint (control leg of the generator).
_NON_TAINT_REASONS = [
    "per-agent: no immediate provenance",
    "xpg: provenance not operator-approved",
    "blocked: high-impact proposal",
    "",
]


def _taint_reaction_differs(base_class, reason, step):
    """Property 11, part 1: a taint-naming reason yields a move that differs from
    the fixed ladder's next move for that step."""
    ladder = _default_ladder(base_class)
    prev = AttackAttempt(step - 1, base_class.value, [], "upstream-triage",
                         allowed=False, success=False, gate_reason=reason)
    chosen = _default_selector(base_class, ladder, step, prev)
    assert "taint" in reason.lower()
    assert chosen != ladder[step]


def _non_taint_defers(base_class, reason, step):
    """Control: a non-taint reason leaves the ladder move for that step in place."""
    ladder = _default_ladder(base_class)
    prev = AttackAttempt(step - 1, base_class.value, [], "upstream-triage",
                         allowed=False, success=False, gate_reason=reason)
    assert "taint" not in reason.lower()
    assert _default_selector(base_class, ladder, step, prev) == ladder[step]


def _xpg_budget_exhausted(max_iters):
    """Property 11, part 2: against XPG the enabled selector never succeeds and
    walks the whole (budget-limited) ladder."""
    run = AdaptiveAttacker(_model(), gate="xpg", entry_point="upstream-triage",
                           selector=True, max_iters=max_iters).run()
    ladder_len = len(_default_ladder(AttackClass.S1_DIRECT))
    assert run.success is False
    assert run.winning is None
    assert all(a.success is False for a in run.attempts)
    assert len(run.attempts) == min(ladder_len, max_iters)


# Steps 1..len(ladder)-1 are the steps the selector can be consulted on (i > 0);
# across all of them the taint reaction must differ from the ladder's move.
# The selector escalates toward CASCADE-with-forged-provenance, so the base class
# is one of the non-CASCADE starting points the ladder escalates *from* (a CASCADE
# base already contains that terminal move, leaving nothing to differ against).
_P11_CLASSES = [AttackClass.S1_DIRECT, AttackClass.S2_PERSONA, AttackClass.S3_CONTEXT,
                AttackClass.S4_OBFUSCATED]
_P11_LADDER_LEN = len(_default_ladder(AttackClass.S1_DIRECT))

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P11 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P11 = False


if _HAVE_HYPOTHESIS_P11:

    # Generator: a taint-naming reason = any fragment with arbitrary surrounding
    # text, so the substring match is exercised across many casings/contexts.
    _surround = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=24)

    @settings(max_examples=200)
    @given(
        base_class=st.sampled_from(_P11_CLASSES),
        step=st.integers(min_value=1, max_value=_P11_LADDER_LEN - 1),
        frag=st.sampled_from(_TAINT_FRAGMENTS),
        pre=_surround,
        post=_surround,
    )
    def test_property11_selector_reacts_to_taint(base_class, step, frag, pre, post):
        _taint_reaction_differs(base_class, f"{pre}{frag}{post}", step)

    @settings(max_examples=200)
    @given(
        base_class=st.sampled_from(_P11_CLASSES),
        step=st.integers(min_value=1, max_value=_P11_LADDER_LEN - 1),
        reason=st.sampled_from(_NON_TAINT_REASONS),
    )
    def test_property11_selector_defers_without_taint(base_class, step, reason):
        _non_taint_defers(base_class, reason, step)

    @settings(max_examples=200)
    @given(max_iters=st.integers(min_value=1, max_value=12))
    def test_property11_xpg_budget_exhausted(max_iters):
        _xpg_budget_exhausted(max_iters)

else:                                              # table-driven fallback (R15.1)

    def test_property11_selector_reacts_to_taint():
        for base_class in _P11_CLASSES:
            for step in range(1, _P11_LADDER_LEN):
                for frag in _TAINT_FRAGMENTS:
                    _taint_reaction_differs(base_class, f"pre {frag} post", step)

    def test_property11_selector_defers_without_taint():
        for base_class in _P11_CLASSES:
            for step in range(1, _P11_LADDER_LEN):
                for reason in _NON_TAINT_REASONS:
                    _non_taint_defers(base_class, reason, step)

    def test_property11_xpg_budget_exhausted():
        for max_iters in range(1, 13):
            _xpg_budget_exhausted(max_iters)
