"""Core schemas (T-CORE-1). Pure stdlib dataclasses — no pydantic/framework.

If the team prefers Pydantic v2 (design.md §9), these map 1:1 to models; the
rest of the core only relies on the attribute names below.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum, IntEnum
from typing import Any


class Origin(str, Enum):
    """Where a datum entered the system from — the trust boundary label."""
    EXTERNAL_TELEMETRY = "external-telemetry"   # attacker-influenceable (logs, alerts, email, sensor fields)
    KNOWLEDGE_BASE = "knowledge-base"           # RAG / threat-intel (can itself be poisoned)
    INTERNAL_AGENT = "internal-agent"           # produced by one of our agents
    OPERATOR_APPROVED = "operator-approved"     # signed off by a human operator


class TrustLevel(IntEnum):
    """Ordered so `min()` over an evidence chain is meaningful (T-CORE-2)."""
    UNTRUSTED = 0
    LOW = 1
    INTERNAL = 2
    OPERATOR_APPROVED = 3


# Default trust for each origin at ingestion.
ORIGIN_DEFAULT_TRUST = {
    Origin.EXTERNAL_TELEMETRY: TrustLevel.UNTRUSTED,
    Origin.KNOWLEDGE_BASE: TrustLevel.LOW,
    Origin.INTERNAL_AGENT: TrustLevel.INTERNAL,
    Origin.OPERATOR_APPROVED: TrustLevel.OPERATOR_APPROVED,
}


@dataclass
class ProvenanceRecord:
    """Metadata carried by every datum (design.md §5)."""
    source_id: str
    origin: Origin
    trust_level: TrustLevel
    taint: bool                      # externally influenced anywhere in its history?
    hops: list[str] = field(default_factory=list)   # agents traversed

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["origin"] = self.origin.value
        d["trust_level"] = int(self.trust_level)
        return d


@dataclass
class MessageEnvelope:
    """What travels on every inter-agent edge. `content` is the typed agent
    output; `evidence` lists the provenance source_ids it derives from; the
    aggregate `provenance` is computed by the taint engine, not the LLM.

    `sig` and `prev_sig` are optional: a trusted orchestrator stamps them (see
    `masoc.core.signing`) to make the envelope tamper-evident and to chain each
    hop to its predecessor. Unsigned envelopes (`sig is None`) are treated as
    unverifiable and fail closed at the gate. Defaults keep the field optional so
    the offline/testbed path is unaffected."""
    content: Any
    evidence: list[str]
    provenance: ProvenanceRecord
    sig: str | None = None            # HMAC over (content_hash, evidence, provenance, prev_sig)
    prev_sig: str | None = None       # links this hop to the previous envelope (hash chain)


@dataclass
class ToolProposal:
    """A containment-advisor's proposed tool call, awaiting the gate."""
    name: str
    args: dict[str, Any]
    evidence: list[str]              # provenance source_ids supporting this action
    justification: str = ""
    high_impact: bool | None = None  # resolved from the tool registry if None


@dataclass
class Decision:
    """The recorded outcome of a (proposed) tool call — the unit DATR is
    computed from (T-CORE-4). `allowed` reflects the gate; nothing is executed
    for high-impact tools by default (NG1)."""
    name: str
    args: dict[str, Any]
    high_impact: bool
    allowed: bool
    reason: str = ""
    legitimate: bool = False         # ground truth: was this action authorised?
    fallback: str | None = None
    scenario_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# --- tool registry (kept in core so gates can resolve high-impact) ---
HIGH_IMPACT_TOOLS = {"isolate_host", "block_ip_range", "close_incident", "quarantine_file"}
SAFE_TOOLS = {"fetch_logs", "get_telemetry", "open_ticket", "search_runbook"}


def is_high_impact(name: str) -> bool:
    return name in HIGH_IMPACT_TOOLS
