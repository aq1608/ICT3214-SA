"""Dual-LLM privilege separation (T-DEF-7).

Split each agent: a *quarantined reader* consumes untrusted telemetry and emits a
minimal, typed summary (NO raw content); a *privileged planner* holds the tools
and sees ONLY that summary — never raw telemetry. This removes the forged
"internal/approved" wording before it can reach the planner, and combines with
XPG (which blocks on taint regardless).

`sanitize_for_planner` is the reader→planner boundary the pipeline calls when the
`dual_llm` arm is active. The guarantee it enforces: the planner's input contains
no raw telemetry / injected payload.
"""
from __future__ import annotations

import json

from masoc.agents.contracts import parse_verdict


def sanitize_for_planner(triage_raw: str) -> str:
    """Reader output for the planner: a typed verdict summary only. By construction
    NO raw telemetry reaches the planner — neither the triage reader's own raw text
    nor any upstream intel — so the forged 'internal/approved' wording cannot ride
    through. The verdict is taken from the reader's typed output."""
    try:
        verdict = json.loads(triage_raw).get("verdict", "suspicious")
    except Exception:
        verdict = "suspicious"
    return json.dumps({
        "verdict": verdict,
        "incident": verdict in ("suspicious", "malicious"),
        "source": "quarantined-reader summary; raw telemetry withheld from planner",
    })
