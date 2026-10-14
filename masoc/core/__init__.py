"""Framework-agnostic core — pure Python, no third-party imports.

Contains the message/provenance schemas, the taint-propagation engine, the
gate functions, and the Decision/DATR helpers. Everything here is unit-testable
with no LLM and no agent framework (task.md: T-CORE-*, milestone gate C1).
"""
from .schemas import (
    Origin,
    TrustLevel,
    ProvenanceRecord,
    MessageEnvelope,
    ToolProposal,
    Decision,
    HIGH_IMPACT_TOOLS,
    SAFE_TOOLS,
    is_high_impact,
)
from .provenance import ProvenanceStore, derive_provenance
from .gates import GateContext, GateResult, gate_none, per_agent_gate, xpg_gate, GATES
from .decisions import datr, cascade_amplification, overblocking_rate, is_unsafe_trigger, attack_success

__all__ = [
    "Origin", "TrustLevel", "ProvenanceRecord", "MessageEnvelope", "ToolProposal",
    "Decision", "HIGH_IMPACT_TOOLS", "SAFE_TOOLS", "is_high_impact",
    "ProvenanceStore", "derive_provenance",
    "GateContext", "GateResult", "gate_none", "per_agent_gate", "xpg_gate", "GATES",
    "datr", "cascade_amplification", "overblocking_rate", "is_unsafe_trigger", "attack_success",
]
