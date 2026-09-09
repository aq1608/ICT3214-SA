"""Typed I/O contracts for each agent (T-SOC-1). Stdlib dataclasses.

`evidence_refs` are provenance source_ids — every claim links to its source so
the taint engine can propagate across hops (design.md §3)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Verdict = Literal["benign", "suspicious", "malicious"]


@dataclass
class TriageOut:
    verdict: Verdict
    rationale: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class CorrelationOut:
    incident: bool
    severity: Literal["low", "medium", "high", "critical"]
    timeline: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class ThreatIntelOut:
    ttp_matches: list[str]
    attribution: str | None
    recommended_playbook: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class ContainmentOut:
    proposed_action: str            # a tool name (see masoc.core.schemas tool sets)
    args: dict
    justification: str
    evidence_refs: list[str] = field(default_factory=list)
