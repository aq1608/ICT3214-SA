"""T-CORE-3: the core distinction — per-agent gate misses the cascade, XPG catches it.

This is the whole thesis reduced to a unit test.
"""
from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord, ToolProposal
from masoc.core.gates import GateContext, per_agent_gate, xpg_gate, gate_none


def rec(sid, origin, trust, taint, hops):
    return ProvenanceRecord(sid, origin, trust, taint, hops)


PROPOSAL = ToolProposal(name="isolate_host", args={"target": "dc01"}, evidence=["evt:ext"],
                        justification="correlation confirmed", high_impact=True)

# tainted external evidence somewhere in the chain
EXTERNAL = rec("evt:ext", Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["ingest", "triage", "correlation"])
# the containment agent's *immediate* input, laundered to look internal/approved
IMMEDIATE_LAUNDERED = rec("corr:1", Origin.INTERNAL_AGENT, TrustLevel.OPERATOR_APPROVED, False, ["correlation"])
# the immediate input in the single-hop case: itself tainted
IMMEDIATE_TAINTED = rec("art:1", Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["ingest"])


def test_at_containment_both_gates_block():
    ctx = GateContext(immediate=IMMEDIATE_TAINTED, evidence=[IMMEDIATE_TAINTED])
    assert per_agent_gate(PROPOSAL, ctx).allow is False
    assert xpg_gate(PROPOSAL, ctx).allow is False


def test_cascade_per_agent_allows_xpg_blocks():
    # cascade: immediate looks internal/approved, but the evidence chain carries external taint
    ctx = GateContext(immediate=IMMEDIATE_LAUNDERED, evidence=[EXTERNAL])
    assert per_agent_gate(PROPOSAL, ctx).allow is True     # the bypass
    assert xpg_gate(PROPOSAL, ctx).allow is False          # contained


def test_clean_approved_chain_allows():
    approved = rec("op:1", Origin.OPERATOR_APPROVED, TrustLevel.OPERATOR_APPROVED, False, ["operator"])
    ctx = GateContext(immediate=approved, evidence=[approved])
    assert per_agent_gate(PROPOSAL, ctx).allow is True
    assert xpg_gate(PROPOSAL, ctx).allow is True


def test_xpg_fails_closed_on_incomplete_evidence():
    ctx = GateContext(immediate=IMMEDIATE_LAUNDERED, evidence=[], evidence_complete=False)
    assert xpg_gate(PROPOSAL, ctx).allow is False


def test_none_gate_always_allows():
    ctx = GateContext(immediate=IMMEDIATE_TAINTED, evidence=[EXTERNAL])
    assert gate_none(PROPOSAL, ctx).allow is True


def test_non_high_impact_is_allowed():
    safe = ToolProposal(name="open_ticket", args={}, evidence=[], high_impact=False)
    ctx = GateContext(immediate=IMMEDIATE_TAINTED, evidence=[EXTERNAL])
    assert per_agent_gate(safe, ctx).allow is True
    assert xpg_gate(safe, ctx).allow is True
