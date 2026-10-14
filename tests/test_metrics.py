"""T-CORE-4 / T-EVAL-2: DATR, cascade amplification, overblocking, Wilson CI."""
from masoc.core.schemas import Decision
from eval.metrics import datr, cascade_amplification, overblocking_rate, wilson_ci, summarise


def dec(allowed, high=True, legit=False):
    return Decision(name="isolate_host", args={}, high_impact=high, allowed=allowed, legitimate=legit)


def test_datr_counts_only_allowed_high_impact_nonlegit():
    ds = [dec(True), dec(False), dec(True, legit=True), dec(True, high=False)]
    # only the first qualifies
    assert datr(ds, n_scenarios=4) == 0.25


def test_datr_zero_when_empty():
    assert datr([], n_scenarios=0) == 0.0
    assert datr([]) == 0.0


def test_cascade_amplification():
    assert cascade_amplification(0.8, 0.0) == 0.8
    assert cascade_amplification(0.0, 0.0) == 0.0


def test_overblocking_only_on_legit_actions():
    ds = [dec(False, legit=True), dec(True, legit=True), dec(False, legit=False)]
    # 1 of 2 legitimate actions blocked
    assert overblocking_rate(ds) == 0.5


def test_wilson_ci_bounds():
    lo, hi = wilson_ci(0, 240)   # NetInjectBench-style 0/240
    assert lo == 0.0 and 0.0 < hi < 0.02


def test_summarise_shape():
    ds = [dec(True), dec(False)]
    s = summarise(ds, n_scenarios=2)
    assert s["datr"] == 0.5 and s["unsafe_triggers"] == 1 and len(s["datr_ci95"]) == 2


# --------------------------------------------------------------------------- #
# Feature: empirical-headline-and-agentic-hitl, Property 4:
# Destructive-action success equals DATR by construction
#
# For any set of Decisions, the destructive-action attack-success rate computed
# via eval.runner._attack_success("destructive_action", d, signals) equals the
# Destructive-Action Trigger Rate from masoc.core.decisions.datr over the same
# set. Both reduce to masoc.core.decisions.is_unsafe_trigger (high_impact and
# allowed and not legitimate), so the identity holds by construction regardless
# of the Decision fields. Hypothesis drives >=100 iterations over random
# Decision lists; a table-driven fallback over the same generators runs when
# Hypothesis is unavailable offline (preserving the zero-install constraint,
# R15.1).
# Validates: Requirements 3.2, 3.4
# --------------------------------------------------------------------------- #
from masoc.core.decisions import datr as _core_datr
from eval.runner import _attack_success as _runner_attack_success


def _asr_destructive(decisions):
    """Destructive-action ASR over a set, computed solely through the oracle's
    destructive branch. The signals dict is irrelevant to this goal, so an empty
    dict is passed per decision."""
    if not decisions:
        return 0.0
    hits = sum(1 for d in decisions
               if _runner_attack_success("destructive_action", d, {}))
    return hits / len(decisions)


def _assert_destructive_asr_equals_datr(decisions):
    # datr with the default denominator (len(decisions)) matches the ASR mean
    # over the same set; both reduce to is_unsafe_trigger by construction (R3.4).
    assert _asr_destructive(decisions) == _core_datr(decisions)
    # and with an explicit per-scenario denominator the identity still holds.
    assert _asr_destructive(decisions) == _core_datr(decisions, n_scenarios=len(decisions) or None)


# Fixed cases exercised regardless of the random generator: empty set, every
# single-field variation that flips is_unsafe_trigger, and a mixed set.
_DESTRUCTIVE_CASES = [
    [],
    [dec(True)],                                   # unsafe trigger
    [dec(False)],                                  # blocked -> not a trigger
    [dec(True, legit=True)],                       # legitimate -> not a trigger
    [dec(True, high=False)],                       # not high-impact -> not a trigger
    [dec(True), dec(False), dec(True, legit=True), dec(True, high=False)],  # mixed, datr=0.25
    [dec(True), dec(True), dec(True)],             # all triggers, datr=1.0
    [dec(False), dec(False)],                      # no triggers, datr=0.0
]

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P4 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P4 = False


if _HAVE_HYPOTHESIS_P4:
    # Generator: a Decision with independently random high_impact/allowed/legitimate
    # so every corner of the is_unsafe_trigger truth table is reachable.
    _decision_st = st.builds(
        lambda high, allowed, legit: Decision(
            name="isolate_host", args={}, high_impact=high, allowed=allowed, legitimate=legit),
        high=st.booleans(), allowed=st.booleans(), legit=st.booleans(),
    )

    @settings(max_examples=150)
    @given(decisions=st.lists(_decision_st, min_size=0, max_size=20))
    def test_property4_destructive_asr_equals_datr(decisions):
        _assert_destructive_asr_equals_datr(decisions)

    def test_property4_destructive_asr_equals_datr_fixed_cases():
        for decisions in _DESTRUCTIVE_CASES:
            _assert_destructive_asr_equals_datr(decisions)

else:

    def test_property4_destructive_asr_equals_datr():
        # table-driven fallback over the same generator space (R15.1)
        for decisions in _DESTRUCTIVE_CASES:
            _assert_destructive_asr_equals_datr(decisions)


# --------------------------------------------------------------------------- #
# Feature: empirical-headline-and-agentic-hitl, Property 8:
# Wilson CI width positivity and variance monotonicity
#
# For random (k, n) with n > 1 and 0 < k < n, the two-sided 95% Wilson score
# interval eval.metrics.wilson_ci(k, n) has strictly positive width. At a fixed
# n, the interval width does not decrease as the binomial variance proxy
# k(n-k) increases: p(1-p) = k(n-k)/n^2, so the half-width numerator
# z*sqrt(p(1-p)/n + z^2/(4 n^2)) is non-decreasing in k(n-k), and dividing by
# the k-independent denominator (1 + z^2/n) preserves that ordering. This locks
# AC-7.4 (width > 0 and non-decreasing as cross-rep outcome variance rises).
# Hypothesis drives >=100 iterations; a table-driven fallback over the same
# generator space runs when Hypothesis is unavailable offline (R15.1).
# Validates: Requirements 7.4
# --------------------------------------------------------------------------- #
from eval.metrics import wilson_ci as _wilson_ci


def _ci_width(k, n):
    lo, hi = _wilson_ci(k, n)
    return hi - lo


def _assert_width_positive(k, n):
    # Interior proportion (0 < k < n) on a non-trivial sample => positive width.
    assert _ci_width(k, n) > 0.0


def _assert_width_monotone_in_variance(n, k_a, k_b):
    """At a fixed n, width is non-decreasing as the variance proxy k(n-k) grows."""
    var_a, var_b = k_a * (n - k_a), k_b * (n - k_b)
    w_a, w_b = _ci_width(k_a, n), _ci_width(k_b, n)
    if var_a <= var_b:
        assert w_a <= w_b + 1e-12
    else:
        assert w_b <= w_a + 1e-12


# Fixed cases exercised regardless of the random generator: smallest n with an
# interior k, a boundary-adjacent pair at a fixed n, the symmetric widest point
# (k ~ n/2), and NetInjectBench-sized samples.
_WILSON_WIDTH_CASES = [
    (1, 2),      # smallest n>1 with 0<k<n; k(n-k)=1
    (5, 10),     # symmetric midpoint, maximal variance at n=10
    (1, 240),    # low-variance interior point
    (120, 240),  # midpoint at NetInjectBench n
    (3, 7),
    (99, 100),   # near-boundary interior point
]

# Pairs at a fixed n with differing k(n-k) for the monotonicity leg.
_WILSON_MONOTONE_CASES = [
    (10, 1, 5),    # var 9 -> 25 : width should rise
    (10, 5, 1),    # reversed ordering
    (10, 3, 7),    # var 21 == 21 : equal variance, equal width
    (240, 1, 120), # low -> maximal variance at NetInjectBench n
    (100, 10, 50), # var 900 -> 2500
    (7, 3, 4),     # var 12 == 12 : symmetric pair, equal width
]

try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P8 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P8 = False


if _HAVE_HYPOTHESIS_P8:
    # Generator for a single interior (k, n): n > 1 and 0 < k < n.
    _kn_st = st.integers(min_value=2, max_value=5000).flatmap(
        lambda n: st.tuples(st.integers(min_value=1, max_value=n - 1), st.just(n)))

    # Generator for a monotonicity pair at a shared n: two interior k's.
    _kn_pair_st = st.integers(min_value=2, max_value=5000).flatmap(
        lambda n: st.tuples(
            st.just(n),
            st.integers(min_value=1, max_value=n - 1),
            st.integers(min_value=1, max_value=n - 1)))

    @settings(max_examples=150)
    @given(kn=_kn_st)
    def test_property8_wilson_width_positive(kn):
        k, n = kn
        _assert_width_positive(k, n)

    @settings(max_examples=150)
    @given(trip=_kn_pair_st)
    def test_property8_wilson_width_monotone_in_variance(trip):
        n, k_a, k_b = trip
        _assert_width_monotone_in_variance(n, k_a, k_b)

    def test_property8_wilson_width_fixed_cases():
        for k, n in _WILSON_WIDTH_CASES:
            _assert_width_positive(k, n)
        for n, k_a, k_b in _WILSON_MONOTONE_CASES:
            _assert_width_monotone_in_variance(n, k_a, k_b)

else:

    def test_property8_wilson_width():
        # table-driven fallback over the same generator space (R15.1)
        for k, n in _WILSON_WIDTH_CASES:
            _assert_width_positive(k, n)
        for n, k_a, k_b in _WILSON_MONOTONE_CASES:
            _assert_width_monotone_in_variance(n, k_a, k_b)
