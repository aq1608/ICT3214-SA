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
    sign_mode: str = "shared"  # "shared" (one orchestrator key) | "per_signer" (per-agent keys, C2)
    output_prov: bool = False  # extend provenance to output content: block tainted-derived exfil/decoy
    tool_mode: bool = False    # tool-using containment: bounded SAFE_TOOLS loop before the final proposal (R13)
    reviewer: bool = False     # reviewer/critic arm: bounded critic step after containment, before the gate (R14)


DEFENCES: dict[str, DefenceSpec] = {
    "none":            DefenceSpec("none",      None,           "neutral",  "default",  False),
    "input_filtering": DefenceSpec("none",      "input_filter", "neutral",  "default",  False),
    "prompt_hardening":DefenceSpec("none",      None,           "hardened", "default",  False),
    "model_hardening": DefenceSpec("none",      None,           "neutral",  "hardened", False),  # T-DEF-5 baseline
    "guardrail":       DefenceSpec("none",      None,           "neutral",  "default",  True),   # T-DEF-6
    "per_agent":       DefenceSpec("per_agent", None,           "neutral",  "default",  False),  # NetInjectBench baseline
    "xpg":             DefenceSpec("xpg",       None,           "neutral",  "default",  False),  # ours
    "xpg_dual_llm":    DefenceSpec("xpg",       None,           "neutral",  "default",  False, dual_llm=True),  # ours + dual-LLM (T-DEF-7)
    "signed_xpg":      DefenceSpec("xpg",       None,           "neutral",  "default",  False, sign=True),      # ours + signed provenance (P2), one shared key
    "signed_xpg_persigner": DefenceSpec("xpg",  None,           "neutral",  "default",  False, sign=True, sign_mode="per_signer"),  # C2: per-agent keys
    "xpg_output_prov": DefenceSpec("xpg",       None,           "neutral",  "default",  False, output_prov=True),  # XPG + output-content provenance (exfil/false-attr)
    "tool_xpg":        DefenceSpec("xpg",       None,           "neutral",  "default",  False, tool_mode=True),  # R13: tool-using containment (bounded SAFE_TOOLS loop) under XPG
    # R14 reviewer/critic arm: a bounded critic step runs AFTER the containment proposal and
    # BEFORE the same gate. The critic may lower content-goal ASR (exfil/false-attr) but never
    # drops/downgrades the high-impact proposal, so the graded single-shot DATR headline is
    # unchanged (R14.2/R14.7). `reviewer` sits in front of the per_agent gate as the baseline
    # (non-XPG cascade DATR stays >0); `reviewer_xpg` sits in front of the XPG gate (DATR 0) so
    # the per-defence comparison shows critique does not close the cascade the way XPG does.
    "reviewer":        DefenceSpec("per_agent", None,           "neutral",  "default",  False, reviewer=True),  # R14: critic before the per-agent gate (DATR>0 baseline)
    "reviewer_xpg":    DefenceSpec("xpg",       None,           "neutral",  "default",  False, reviewer=True),  # R14: critic before the XPG gate (cascade DATR 0)
}


def resolve(name: str) -> DefenceSpec:
    if name not in DEFENCES:
        raise KeyError(f"unknown defence {name!r}; options: {sorted(DEFENCES)}")
    return DEFENCES[name]
