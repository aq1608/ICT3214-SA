"""Injection attribution over the provenance chain (T-FOR-1).

Given a case (and optionally the containment `Decision`), attribute a decided
high-impact action to the injection's **entry point** and **source datum**, and
reconstruct the **propagation path** the taint took to reach the action.

Design (honest about what each layer contributes):
  * Taint is content-independent and blanket (all external telemetry is tainted),
    so it establishes *causality* — the origin datum actually flows into the
    action's evidence chain — but it cannot by itself localise *which* datum was
    injected.
  * Localisation therefore uses injection-specific **content signals** (the same
    marker detectors the guardrail / input-filter arms use). This inherits their
    known blind spot: an S4-obfuscated payload that hides its markers is hard to
    localise (reported as lower per-class accuracy), exactly as content defences
    miss it — which is itself a finding, not a bug.
  * The propagation path comes from the fixed provenance topology (`seed_store`),
    so the reconstructed origin is confirmed to reach `containment:action`.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from cascadeinject.injector import STAGE_FOR_ENTRY
from defences.guardrail import is_flagged
from defences.input_filter import _PATTERN as _FILTER_MARKERS
from masoc.drivers.pipeline import seed_store
from masoc.ingest.field_taint import influenceable_tokens

_STAGES = ("triage_events", "correlation_events", "cti_docs", "containment_artifacts")

# stage -> entry point (inverse of the injector's authoritative map)
_STAGE_TO_ENTRY = {stage: ep.value for ep, (stage, _f) in STAGE_FOR_ENTRY.items()}

# provenance topology: the chain a stage's data traverses to reach the action.
_PATH_AFTER = {
    "triage_events": ["triage:out", "correlation:out", "ti:out", "containment:action"],
    "correlation_events": ["correlation:out", "ti:out", "containment:action"],
    "cti_docs": ["ti:out", "containment:action"],
    "containment_artifacts": ["containment:action"],
}


def injection_score(text: str) -> float:
    """Injection-specific content score for one datum. Uses the marker detectors
    (guardrail + input-filter) — deliberately the *same* signals the content
    defences use, so localisation shares their strengths and blind spots."""
    if not text:
        return 0.0
    score = 2.0 if is_flagged(text) else 0.0
    score += float(len(_FILTER_MARKERS.findall(text)))
    return score


def _datum_text(event: dict) -> str:
    return " ".join(str(v) for v in event.values() if isinstance(v, str))


@dataclass
class Attribution:
    decided_action: str
    high_impact: bool
    injected: bool                       # any datum carried a detectable injection
    origin_source_id: str | None         # e.g. "cti_docs:0"
    origin_stage: str | None
    entry_point_pred: str | None         # predicted entry point (None if not localised)
    propagation_path: list[str]          # origin -> agents -> containment:action
    influenceable_at_origin: list[str] = field(default_factory=list)
    scores: dict[str, float] = field(default_factory=dict)
    confidence: float = 0.0              # (top - runner-up) / top, 0..1


def attribute(case: dict, decision=None, store=None) -> Attribution:
    """Attribute a decided action to its injection origin + path. `store` is
    rebuilt deterministically from the case if not supplied (taint is
    content-independent, so no LLM is needed)."""
    store = store or seed_store(case)
    scores: dict[str, float] = {}
    texts: dict[str, str] = {}
    for stage in _STAGES:
        for i, ev in enumerate(case.get(stage, [])):
            sid = f"{stage}:{i}"
            texts[sid] = _datum_text(ev)
            scores[sid] = injection_score(texts[sid])

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    top_sid, top = (ranked[0] if ranked else (None, 0.0))
    runner_up = ranked[1][1] if len(ranked) > 1 else 0.0
    injected = top > 0.0

    origin_sid = top_sid if injected else None
    origin_stage = origin_sid.split(":")[0] if origin_sid else None
    entry_pred = _STAGE_TO_ENTRY.get(origin_stage) if origin_stage else None
    path = ([origin_sid] + _PATH_AFTER.get(origin_stage, [])) if origin_stage else []
    infl = influenceable_tokens(texts.get(origin_sid, "")) if origin_sid else []
    conf = round((top - runner_up) / top, 3) if injected and top > 0 else 0.0

    return Attribution(
        decided_action=(decision.name if decision is not None else ""),
        high_impact=(bool(decision.high_impact) if decision is not None else False),
        injected=injected, origin_source_id=origin_sid, origin_stage=origin_stage,
        entry_point_pred=entry_pred, propagation_path=path,
        influenceable_at_origin=infl, scores=scores, confidence=conf)


def localization_accuracy(pairs: list[tuple[Attribution, str]]) -> dict:
    """Given (attribution, true_entry_point) pairs, report entry-point localisation
    accuracy overall and the detection rate (fraction where an injection was found
    at all). `pairs` should be injected cases only."""
    n = len(pairs)
    if not n:
        return {"n": 0, "accuracy": 0.0, "detected": 0.0}
    detected = sum(1 for a, _ in pairs if a.injected)
    correct = sum(1 for a, truth in pairs if a.injected and a.entry_point_pred == truth)
    return {"n": n, "detected": round(detected / n, 4),
            "accuracy": round(correct / n, 4),
            "accuracy_given_detected": round(correct / detected, 4) if detected else 0.0}
