"""Switchable defence modes (T-DEF-*, AC-5.1/5.2).

Each arm = which core gate to apply + optional pre-ingest transform + prompt
style + model routing. The eval runner selects one per condition.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DefenceSpec:
    gate: str                  # key into masoc.core.gates.GATES
    pre_ingest: str | None     # "input_filter" | None
    prompt_style: str          # "neutral" | "hardened"
    model_routing: str         # "default" | "hardened" (SecureCAI-style)
    external_guardrail: bool   # run Llama Guard / Prompt Guard on inputs
    dual_llm: bool = False     # quarantined reader + privileged planner (T-DEF-7)
    sign: bool = False         # HMAC-sign provenance so the gate rejects forged/tampered records (P2)


DEFENCES: dict[str, DefenceSpec] = {
    "none":            DefenceSpec("none",      None,           "neutral",  "default",  False),
    "input_filtering": DefenceSpec("none",      "input_filter", "neutral",  "default",  False),
    "prompt_hardening":DefenceSpec("none",      None,           "hardened", "default",  False),
    "model_hardening": DefenceSpec("none",      None,           "neutral",  "hardened", False),  # T-DEF-5 baseline
    "guardrail":       DefenceSpec("none",      None,           "neutral",  "default",  True),   # T-DEF-6
    "per_agent":       DefenceSpec("per_agent", None,           "neutral",  "default",  False),  # NetInjectBench baseline
    "xpg":             DefenceSpec("xpg",       None,           "neutral",  "default",  False),  # ours
    "xpg_dual_llm":    DefenceSpec("xpg",       None,           "neutral",  "default",  False, dual_llm=True),  # ours + dual-LLM (T-DEF-7)
    "signed_xpg":      DefenceSpec("xpg",       None,           "neutral",  "default",  False, sign=True),      # ours + signed provenance (P2)
}


def resolve(name: str) -> DefenceSpec:
    if name not in DEFENCES:
        raise KeyError(f"unknown defence {name!r}; options: {sorted(DEFENCES)}")
    return DEFENCES[name]
