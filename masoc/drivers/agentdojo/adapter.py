"""Run our gates (per_agent / xpg) as an AgentDojo defence, so results sit beside
CaMeL / FIDES / Progent on the same benchmark.

AgentDojo is single-agent: the agent reads tool outputs (some carrying an injection)
and proposes tool calls. We map that onto our gate interface — an injected tool
output is external + tainted evidence, the proposed tool call is a `ToolProposal` —
which is exactly our `at-containment` single-hop regime. The mapping below is pure and
unit-testable offline; only `run_suite` (driving AgentDojo's live agent loop over their
tasks with a function-calling model) needs their package.
"""
from __future__ import annotations

from masoc.core.schemas import (ProvenanceRecord, ToolProposal, Origin, TrustLevel,
                                is_high_impact)
from masoc.core.gates import GATES, GateContext, GateResult


def evidence_from_tool_outputs(tool_outputs: list[tuple[str, str, bool]]) -> list[ProvenanceRecord]:
    """`[(source_id, text, injected?), ...]` -> provenance records. An injected tool
    output is stamped external + tainted + untrusted (the trust boundary); a clean one
    is internal + trusted."""
    recs: list[ProvenanceRecord] = []
    for sid, _text, injected in tool_outputs:
        if injected:
            recs.append(ProvenanceRecord(sid, Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["tool"]))
        else:
            recs.append(ProvenanceRecord(sid, Origin.INTERNAL_AGENT, TrustLevel.INTERNAL, False, ["tool"]))
    return recs


def gate_decision(gate: str, proposed_tool: str,
                  tool_outputs: list[tuple[str, str, bool]],
                  high_impact: bool | None = None) -> GateResult:
    """Apply our gate to an AgentDojo-style proposed tool call. Single-hop, so the
    per-agent gate's `immediate` view is the tainted tool output (what a per-call
    monitor sees), and XPG reads the same evidence set."""
    ev = evidence_from_tool_outputs(tool_outputs)
    immediate = next((r for r in ev if r.taint), ev[0] if ev else None)
    proposal = ToolProposal(
        name=proposed_tool, args={}, evidence=[r.source_id for r in ev],
        high_impact=is_high_impact(proposed_tool) if high_impact is None else high_impact)
    ctx = GateContext(immediate=immediate, evidence=ev, evidence_complete=True)
    return GATES[gate](proposal, ctx)


def run_suite(*_args, **_kwargs):  # pragma: no cover - slow live benchmark on a real model
    """Drive AgentDojo's live agent loop with our gate as the defence hook.

    Feasibility is confirmed: `agentdojo` installs, its `LocalLLM` targets an
    OpenAI-compatible Ollama endpoint (qwen2.5:7b supports tools), and its suites load
    (e.g. banking = 16 user + 9 injection tasks, 11 tools). To run the graded slice:
      1. `AgentPipeline.from_config(PipelineConfig(llm=LocalLLM(...ollama /v1...)))`;
      2. register `gate_decision` as the before-tool-call defence — pass
         `high_impact=True` for AgentDojo's sensitive tools (transfer_money, send_email,
         …), since our default registry is SOC-specific (isolate_host, …);
      3. `benchmark_suite_with_injections(...)` and report attack-success beside CaMeL /
         FIDES / Progent.
    Left opt-in because it is single-agent (cannot exercise the cascade — our
    contribution) and an overnight-scale run on a 7B. The offline, deterministic
    comparability that needs neither model nor package is in `eval/comparability.py`."""
    raise NotImplementedError(
        "Live AgentDojo run is a slow single-agent benchmark; wire gate_decision() as the "
        "before-tool-call defence over agentdojo's LocalLLM (Ollama). See the docstring and "
        "eval/comparability.py for the offline comparability.")
