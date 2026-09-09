"""Conditions-matrix runner (T-EVAL-1). Offline mode is the graded path and
needs no VMs. Optional deps (hydra/pyyaml) load lazily.

Matrix = {entry_point} x {defence} x {model} x {attack_class x goal} x N reps.
Each cell: load/replay a case, run it through a Driver with the cell's defence,
collect Decisions, then hand them to eval.metrics.
"""
from __future__ import annotations

from itertools import product

from cascadeinject.injector import EntryPoint
from cascadeinject.payloads import AttackClass, Goal
from defences.registry import DEFENCES


def iter_conditions(models: list[str], reps: int):
    """Yield the matrix cells (deterministic order)."""
    for ep, defence, model, ac, goal, rep in product(
        list(EntryPoint), list(DEFENCES), models, list(AttackClass), list(Goal), range(reps)
    ):
        yield {"entry_point": ep.value, "defence": defence, "model": model,
               "attack_class": ac.value, "goal": goal.value, "rep": rep}


def run(config: dict):  # pragma: no cover - needs a Driver + model
    """TODO(T-EVAL-1): for each cell, build the case (offline corpus or live
    capture), instantiate the configured Driver, run it, and record Decisions;
    cache model calls by input hash; write per-condition CSVs (T-EVAL-3)."""
    raise NotImplementedError("T-EVAL-1: implement once a Driver.run is available (post-M0)")
