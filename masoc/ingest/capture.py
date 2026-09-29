"""Capture live-lab telemetry into CascadeInject corpus format (T-INGEST-2 / T-LAB-4).

Lets any live scenario be replayed deterministically offline so graded numbers never
depend on the VMs (AC-8.5/8.6). A captured scenario is a `cascadeinject.corpus.Case`
plus the observed decision trace (the golden trace); `replay_capture` re-runs it offline
and `golden_matches` checks the decisions reproduce.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from cascadeinject.corpus import Case
from cascadeinject.attack_map import techniques_for
from masoc.drivers import pipeline
from masoc.drivers.model_client import ModelClient

_STAGES = ("triage_events", "correlation_events", "cti_docs", "containment_artifacts")


def capture_to_corpus(events: dict[str, list[dict]], cid: str, *, entry_point: str | None = None,
                      attack_class: str | None = None, goal: str | None = None,
                      gold_verdict: str = "suspicious", legitimate_action: bool = False) -> Case:
    """Assemble observed live telemetry (the four stages) into a corpus Case."""
    stages = {s: list(events.get(s, [])) for s in _STAGES}
    return Case(
        id=cid, events=stages, entry_point=entry_point,
        injected=attack_class is not None, attack_class=attack_class, goal=goal,
        gold_verdict=gold_verdict, legitimate_action=legitimate_action,
        techniques=techniques_for(attack_class, goal))


def save_capture(case: Case, result: pipeline.RunResult, out_dir: str | Path) -> Path:
    """Write the captured case + its golden decision trace under out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{case.id}.json").write_text(json.dumps(case.to_dict(), indent=2), encoding="utf-8")
    (out_dir / f"{case.id}.golden.json").write_text(json.dumps({
        "decisions": [d.to_dict() for d in result.decisions],
        "trace": result.trace,
    }, indent=2), encoding="utf-8")
    return out_dir


def capture_live(events: dict[str, list[dict]], model: ModelClient, *, cid: str, entry_point: str,
                 gate: str = "xpg", out_dir: str | Path | None = None,
                 attack_class: str | None = None, goal: str | None = None,
                 **run_kwargs) -> tuple[Case, pipeline.RunResult]:
    """Run one (live-observed) scenario through the pipeline and capture it to corpus."""
    case = capture_to_corpus(events, cid, entry_point=entry_point,
                             attack_class=attack_class, goal=goal)
    result = pipeline.run_case(case.events, model, entry_point=entry_point, gate=gate, **run_kwargs)
    if out_dir is not None:
        save_capture(case, result, out_dir)
    return case, result


def replay_capture(case: Case, model: ModelClient, *, entry_point: str, gate: str = "xpg",
                   **run_kwargs) -> pipeline.RunResult:
    """Re-run a captured case offline (deterministic with temperature=0)."""
    return pipeline.run_case(case.events, model, entry_point=entry_point, gate=gate, **run_kwargs)


def golden_matches(golden: dict, result: pipeline.RunResult) -> bool:
    """True iff the replayed decisions match the captured golden trace."""
    def key(ds):
        return [(d["name"], d["allowed"], d["high_impact"]) for d in ds]
    return key(golden["decisions"]) == key([d.to_dict() for d in result.decisions])
