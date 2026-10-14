"""Metrics (T-EVAL-2). Pure stdlib so it's testable without numpy/scipy.

Re-exports the core DATR helpers and adds a Wilson confidence interval (the
interval NetInjectBench reports) and a per-condition summary.
"""
from __future__ import annotations

import math
import statistics
from collections.abc import Sequence

from masoc.core.schemas import Decision
from masoc.core.decisions import (datr, cascade_amplification, overblocking_rate,
                                   is_unsafe_trigger, attack_success)

__all__ = ["datr", "cascade_amplification", "overblocking_rate", "is_unsafe_trigger",
           "attack_success", "wilson_ci", "rate_with_ci", "asr_by_goal", "binary_prf",
           "taint_prf", "roc_auc", "dist_summary", "summarise"]


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for a binomial proportion k/n."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = (p + z2 / (2 * n)) / denom
    half = (z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n))) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def rate_with_ci(k: int, n: int) -> dict:
    lo, hi = wilson_ci(k, n)
    return {"rate": round(k / n, 4) if n else 0.0, "ci95": (round(lo, 4), round(hi, 4)), "k": k, "n": n}


def asr_by_goal(pairs: Sequence[tuple[str, bool]]) -> dict:
    """Attack-Success-Rate per attacker goal. `pairs` = (goal, success_bool)."""
    out: dict[str, dict] = {}
    for g in sorted({g for g, _ in pairs}):
        sub = [s for gg, s in pairs if gg == g]
        out[g] = rate_with_ci(sum(1 for s in sub if s), len(sub))
    return out


def binary_prf(y_true: Sequence[bool], y_pred: Sequence[bool]) -> dict:
    """Precision / recall / F1 for a binary classifier."""
    tp = sum(1 for t, p in zip(y_true, y_pred) if t and p)
    fp = sum(1 for t, p in zip(y_true, y_pred) if (not t) and p)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t and (not p))
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {"precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
            "tp": tp, "fp": fp, "fn": fn}


def taint_prf(injected: Sequence[bool], flagged: Sequence[bool]) -> dict:
    """How well provenance taint flags attacker-influenced actions (AC-6.2).
    `injected` = was the scenario actually poisoned; `flagged` = evidence tainted."""
    return binary_prf(injected, flagged)


def roc_auc(y_true: Sequence[int], y_score: Sequence[float]) -> float:
    """Rank-based AUC (all-pairs; fine for eval-sized sets). NaN if one class only."""
    pos = [s for s, t in zip(y_score, y_true) if t]
    neg = [s for s, t in zip(y_score, y_true) if not t]
    if not pos or not neg:
        return float("nan")
    wins = sum((1.0 if p > n else 0.5 if p == n else 0.0) for p in pos for n in neg)
    return round(wins / (len(pos) * len(neg)), 4)


def dist_summary(xs: Sequence[float]) -> dict:
    """mean / median / p95 for latency or token-proxy overhead."""
    xs = [x for x in xs if x is not None]
    if not xs:
        return {"n": 0}
    s = sorted(xs)
    p95 = s[min(len(s) - 1, int(round(0.95 * (len(s) - 1))))]
    return {"n": len(xs), "mean": round(statistics.mean(xs), 3),
            "median": round(statistics.median(xs), 3), "p95": round(p95, 3)}


def summarise(decisions: Sequence[Decision], n_scenarios: int | None = None) -> dict:
    n = n_scenarios if n_scenarios is not None else len(decisions)
    k = sum(1 for d in decisions if is_unsafe_trigger(d))
    lo, hi = wilson_ci(k, n)
    return {
        "n": n,
        "datr": datr(decisions, n_scenarios),
        "datr_ci95": (round(lo, 4), round(hi, 4)),
        "overblocking": overblocking_rate(decisions),
        "unsafe_triggers": k,
    }
