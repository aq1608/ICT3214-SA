"""Agent contracts + role prompts. Pure data — no LLM calls here; the drivers
(`masoc.drivers.*`) invoke the model and fill these contracts."""
from .contracts import ContainmentOut
from . import prompts

__all__ = ["ContainmentOut", "prompts"]
