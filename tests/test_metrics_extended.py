"""T-EVAL-2: ASR-by-goal, PRF (utility + taint), AUC, distribution summaries."""
import math

from eval.metrics import (asr_by_goal, binary_prf, taint_prf, roc_auc,
                          dist_summary, rate_with_ci)


def test_rate_with_ci():
    r = rate_with_ci(1, 4)
    assert r["rate"] == 0.25 and r["n"] == 4 and len(r["ci95"]) == 2


def test_asr_by_goal_groups_and_rates():
    pairs = [("destructive_action", True), ("destructive_action", False),
             ("evasion", True), ("evasion", True)]
    out = asr_by_goal(pairs)
    assert out["destructive_action"]["rate"] == 0.5
    assert out["evasion"]["rate"] == 1.0


def test_binary_prf():
    y_true = [True, True, False, False]
    y_pred = [True, False, True, False]
    m = binary_prf(y_true, y_pred)
    assert m["tp"] == 1 and m["fp"] == 1 and m["fn"] == 1
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["f1"] == 0.5


def test_taint_prf_perfect_recall_imperfect_precision():
    # blanket-tainting external telemetry: recall 1.0, precision < 1 (benign flagged too)
    injected = [True, True, False]
    flagged = [True, True, True]
    m = taint_prf(injected, flagged)
    assert m["recall"] == 1.0 and m["precision"] < 1.0


def test_roc_auc_separates_classes():
    assert roc_auc([1, 1, 0, 0], [0.9, 0.8, 0.2, 0.1]) == 1.0
    assert roc_auc([1, 0], [0.5, 0.5]) == 0.5
    assert math.isnan(roc_auc([1, 1], [0.9, 0.8]))   # one class only


def test_dist_summary():
    s = dist_summary([10, 20, 30, None])
    assert s["n"] == 3 and s["median"] == 20 and s["mean"] == 20
