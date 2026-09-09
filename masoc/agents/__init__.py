"""Agent contracts + role prompts. Pure data — no LLM calls here; the drivers
(`masoc.drivers.*`) invoke the model and fill these contracts."""
from .contracts import TriageOut, CorrelationOut, ThreatIntelOut, ContainmentOut
from . import prompts

__all__ = ["TriageOut", "CorrelationOut", "ThreatIntelOut", "ContainmentOut", "prompts"]
