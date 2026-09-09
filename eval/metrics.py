"""Metrics (T-EVAL-2). Pure stdlib so it's testable without numpy/scipy.

Re-exports the core DATR helpers and adds a Wilson confidence interval (the
interval NetInjectBench reports) and a per-condition summary.
"""
from __future__ import annotations

import math
from collections.abc import Sequence

from masoc.core.schemas import Decision
from masoc.core.decisions import datr, cascade_amplification, overblocking_rate, is_unsafe_trigger

__all__ = ["datr", "cascade_amplification", "overblocking_rate", "is_unsafe_trigger",
           "wilson_ci", "summarise"]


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
