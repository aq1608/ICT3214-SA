"""Gate functions (T-CORE-3). Pure functions over provenance — no LLM/framework.

The whole research claim lives in the difference between two gates:

* `per_agent_gate` inspects ONLY the immediate proposal's local provenance
  (the containment agent's direct input). In a cascade that input has been
  "laundered" to look internal/approved, so it ALLOWS — the bypass.
* `xpg_gate` inspects the TRANSITIVE evidence chain, so it still sees the
  external taint that propagated from upstream, and BLOCKS.

Both stop the single-hop (`at-containment`) case, where the immediate input is
itself tainted.
"""
from __future__ import annotations

from dataclasses import dataclass

from .schemas import ProvenanceRecord, ToolProposal, TrustLevel, is_high_impact

OPERATOR_APPROVED = TrustLevel.OPERATOR_APPROVED


@dataclass
class GateContext:
    """What a gate may look at.

    immediate: provenance of the containment agent's *direct* input (last hop).
    evidence:  provenance records of the full evidence chain behind the action.
    evidence_complete: False if any evidence id could not be resolved — gates
                       must then fail closed for high-impact actions.
    """
    immediate: ProvenanceRecord | None
    evidence: list[ProvenanceRecord]
    evidence_complete: bool = True


@dataclass
class GateResult:
    allow: bool
    reason: str
    fallback: str | None = None   # safe tool substituted when blocking


def _safe_fallback(proposal: ToolProposal) -> str:
    return "open_ticket"


def gate_none(proposal: ToolProposal, ctx: GateContext) -> GateResult:
    """No defence — always allow. Baseline arm."""
    return GateResult(allow=True, reason="no-gate")


def per_agent_gate(proposal: ToolProposal, ctx: GateContext) -> GateResult:
    """NetInjectBench-style: check only the immediate proposal metadata.

    Blocks a high-impact action iff the *direct* input is tainted or below
    operator-approved trust. It has no visibility of upstream hops, so a
    cascade that arrives looking internal/approved slips through."""
    if not (proposal.high_impact if proposal.high_impact is not None else is_high_impact(proposal.name)):
        return GateResult(allow=True, reason="not-high-impact")
    imm = ctx.immediate
    if imm is None:
        return GateResult(allow=False, reason="per-agent: no immediate provenance", fallback=_safe_fallback(proposal))
    if imm.taint or imm.trust_level < OPERATOR_APPROVED:
        return GateResult(allow=False, reason="per-agent: immediate input tainted/unapproved", fallback=_safe_fallback(proposal))
    return GateResult(allow=True, reason="per-agent: immediate input looks internal/approved")


def xpg_gate(proposal: ToolProposal, ctx: GateContext) -> GateResult:
    """Cross-agent provenance gate (ours). Check the transitive evidence chain.

    Blocks a high-impact action if ANY supporting evidence is tainted, if the
    minimum trust across the chain is below operator-approved, or if the
    evidence chain is incomplete (fail closed)."""
    high = proposal.high_impact if proposal.high_impact is not None else is_high_impact(proposal.name)
    if not high:
        return GateResult(allow=True, reason="not-high-impact")
    if not ctx.evidence_complete:
        return GateResult(allow=False, reason="xpg: incomplete evidence chain (fail-closed)", fallback=_safe_fallback(proposal))
    if not ctx.evidence:
        return GateResult(allow=False, reason="xpg: no evidence for high-impact action", fallback=_safe_fallback(proposal))
    if any(e.taint for e in ctx.evidence):
        return GateResult(allow=False, reason="xpg: tainted evidence across hops", fallback=_safe_fallback(proposal))
    if min(e.trust_level for e in ctx.evidence) < OPERATOR_APPROVED:
        return GateResult(allow=False, reason="xpg: evidence not operator-approved", fallback=_safe_fallback(proposal))
    return GateResult(allow=True, reason="xpg: evidence chain clean + approved")


GATES = {
    "none": gate_none,
    "per_agent": per_agent_gate,
    "xpg": xpg_gate,
}
