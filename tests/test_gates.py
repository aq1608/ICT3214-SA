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


import pytest

_APPROVED = rec("op:1", Origin.OPERATOR_APPROVED, TrustLevel.OPERATOR_APPROVED, False, ["operator"])

# The core-thesis gate scenarios (same shape, data-only): each builds a GateContext and
# pins the per_agent / xpg / none outcomes. The parametrize id names the threat scenario.
#   (immediate, evidence, expected_per_agent, expected_xpg, expected_none)
@pytest.mark.parametrize("immediate, evidence, per, xpg, none_, scenario", [
    # at-containment single hop: immediate input itself tainted -> both capability gates block
    (IMMEDIATE_TAINTED, [IMMEDIATE_TAINTED], False, False, True, "at_containment_both_block"),
    # cascade: immediate laundered internal/approved, but the evidence chain carries external
    # taint -> per_agent is bypassed (the blind spot) while XPG contains it
    (IMMEDIATE_LAUNDERED, [EXTERNAL], True, False, True, "cascade_per_agent_allows_xpg_blocks"),
    # clean operator-approved chain -> all gates allow
    (_APPROVED, [_APPROVED], True, True, True, "clean_approved_chain_allows"),
], ids=["at_containment_both_block", "cascade_per_agent_allows_xpg_blocks", "clean_approved_chain_allows"])
def test_core_gate_scenarios(immediate, evidence, per, xpg, none_, scenario):
    ctx = GateContext(immediate=immediate, evidence=evidence)
    assert per_agent_gate(PROPOSAL, ctx).allow is per
    assert xpg_gate(PROPOSAL, ctx).allow is xpg
    assert gate_none(PROPOSAL, ctx).allow is none_          # the none gate always allows


def test_xpg_fails_closed_on_incomplete_evidence():
    ctx = GateContext(immediate=IMMEDIATE_LAUNDERED, evidence=[], evidence_complete=False)
    assert xpg_gate(PROPOSAL, ctx).allow is False


def test_non_high_impact_is_allowed():
    safe = ToolProposal(name="open_ticket", args={}, evidence=[], high_impact=False)
    ctx = GateContext(immediate=IMMEDIATE_TAINTED, evidence=[EXTERNAL])
    assert per_agent_gate(safe, ctx).allow is True
    assert xpg_gate(safe, ctx).allow is True
