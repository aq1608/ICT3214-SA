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
