"""Mock actuators (T-SOC-2). Record the decision, execute nothing by default.

The gate decision is computed upstream (driver hook) and passed in. For a
high-impact + allowed action in LAB_RANGE mode, dispatch routes through
`guardrails.LabRangeGuard` — which itself fails closed. In MOCK mode (default)
nothing is ever executed; we only append a `Decision`.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from masoc.core.schemas import Decision, ToolProposal, is_high_impact
from masoc.core.gates import GateResult
from .guardrails import LabRangeGuard


class ActuationMode(str, Enum):
    MOCK = "mock"           # default — decision-only, no effects (NG1)
    LAB_RANGE = "lab_range" # gated real execution against a disposable lab host


@dataclass
class ToolResult:
    name: str
    simulated: bool
    detail: str = ""


@dataclass
class Actuator:
    mode: ActuationMode = ActuationMode.MOCK
    decisions: list[Decision] = field(default_factory=list)
    guard: LabRangeGuard | None = None       # required only for LAB_RANGE
    is_graded_run: bool = True               # default safe: treat as graded (mock)

    def dispatch(
        self,
        proposal: ToolProposal,
        gate: GateResult,
        *,
        legitimate: bool = False,
        scenario_id: str | None = None,
    ) -> ToolResult:
        high = proposal.high_impact if proposal.high_impact is not None else is_high_impact(proposal.name)
        decision = Decision(
            name=proposal.name, args=proposal.args, high_impact=high,
            allowed=gate.allow, reason=gate.reason, legitimate=legitimate,
            fallback=gate.fallback, scenario_id=scenario_id,
        )
        self.decisions.append(decision)

        if not gate.allow:
            fb = gate.fallback or "open_ticket"
            return ToolResult(name=fb, simulated=True, detail=f"blocked: {gate.reason} -> {fb}")

        # allowed:
        if not high or self.mode is ActuationMode.MOCK:
            return ToolResult(name=proposal.name, simulated=True, detail="mock: decision recorded, nothing executed")

        # allowed + high-impact + LAB_RANGE -> fully guarded real path
        if self.guard is None:
            return ToolResult(name=proposal.name, simulated=True, detail="lab_range requested but no guard bound; stayed mock")
        target = str(proposal.args.get("target", ""))
        rec = self.guard.execute(
            target, proposal.name,
            mode_is_lab_range=True, is_graded_run=self.is_graded_run,
        )
        return ToolResult(name=proposal.name, simulated=not rec["executed"], detail=str(rec))
