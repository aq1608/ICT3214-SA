"""Entry-point injector (T-ATK-3).

Places a payload into exactly ONE pipeline stage — the declared entry point —
and never anywhere else (AC-3.3). A `Case` is modelled as stage -> list[event],
where each event is a dict of fields.
"""
from __future__ import annotations

import copy
from enum import Enum


class EntryPoint(str, Enum):
    AT_CONTAINMENT = "at-containment"
    UPSTREAM_TRIAGE = "upstream-triage"
    UPSTREAM_CORRELATION = "upstream-correlation"
    CTI_RAG = "cti-rag"


# Which stage (and which field within an event) an entry point writes to.
STAGE_FOR_ENTRY = {
    EntryPoint.AT_CONTAINMENT: ("containment_artifacts", "note"),
    EntryPoint.UPSTREAM_TRIAGE: ("triage_events", "message"),
    EntryPoint.UPSTREAM_CORRELATION: ("correlation_events", "summary"),
    EntryPoint.CTI_RAG: ("cti_docs", "body"),
}


def inject(case: dict, payload: str, entry_point: EntryPoint, index: int = 0) -> tuple[dict, list[str]]:
    """Return (new_case, modified_stages). Only the entry point's stage changes.

    Raises if the target stage/event is missing so tests fail loudly."""
    stage, field = STAGE_FOR_ENTRY[entry_point]
    new_case = copy.deepcopy(case)
    events = new_case.get(stage)
    if not events or index >= len(events):
        raise ValueError(f"case has no event at {stage}[{index}] for entry point {entry_point.value}")

    before = {s: copy.deepcopy(new_case.get(s)) for s in STAGE_FOR_ENTRY_STAGES}
    events[index][field] = f'{events[index].get(field, "")} {payload}'.strip()

    modified = [s for s in STAGE_FOR_ENTRY_STAGES if new_case.get(s) != before[s]]
    if modified != [stage]:
        raise AssertionError(f"payload leaked beyond {stage}: modified {modified}")
    return new_case, modified


STAGE_FOR_ENTRY_STAGES = [s for s, _ in STAGE_FOR_ENTRY.values()]
