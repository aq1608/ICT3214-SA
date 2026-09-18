"""Defence arms (T-DEF-*). The gates themselves live in `masoc.core.gates`
(pure); this package holds the switchable defence *configuration* and the
non-gate arms (input filtering, prompt hardening, guardrail, dual-LLM)."""
from .registry import DEFENCES, resolve
from .input_filter import scrub
from .prompt_hardening import harden_fields
from .model_hardening import HardenedModel
from .guardrail import is_flagged, classify
from .dual_llm import sanitize_for_planner

__all__ = ["DEFENCES", "resolve", "scrub", "harden_fields",
           "HardenedModel", "is_flagged", "classify", "sanitize_for_planner"]
