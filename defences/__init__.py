"""Defence arms (T-DEF-*). The gates themselves live in `masoc.core.gates`
(pure); this package holds the switchable defence *configuration* and the
non-gate arms (input filtering, prompt hardening, guardrail, dual-LLM)."""
from .registry import DEFENCES, resolve
from .input_filter import scrub
from .prompt_hardening import harden_fields

__all__ = ["DEFENCES", "resolve", "scrub", "harden_fields"]
