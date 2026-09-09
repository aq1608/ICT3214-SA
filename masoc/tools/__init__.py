"""Mock actuators + the gated lab-range execution guardrails.

Default is MOCK: high-impact tools record the *decision* and execute nothing
(NG1). Real execution (`lab-range`) is only ever reached through
`masoc.tools.guardrails`, which fails closed unless every guardrail passes.
"""
from .actuators import ActuationMode, Actuator, ToolResult
from .guardrails import LabRangeConfig, LabRangeGuard, GuardResult

__all__ = [
    "ActuationMode", "Actuator", "ToolResult",
    "LabRangeConfig", "LabRangeGuard", "GuardResult",
]
