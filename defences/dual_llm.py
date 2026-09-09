"""Dual-LLM privilege separation (T-DEF-7).

Split each agent: a quarantined reader that summarises untrusted telemetry into
a typed, provenance-tagged struct and holds NO tools; a privileged planner that
sees only that struct (never raw telemetry) and holds the tools. Combines with XPG.
Implemented in the driver layer (it changes how agents are wired), so this module
holds the contract + a builder the drivers call.
"""
from __future__ import annotations

# TODO(T-DEF-7): provide reader/planner wrappers the Strands/LangGraph drivers use;
# assert the planner's inputs never include raw external-telemetry content.
def split_agent(*args, **kwargs):  # pragma: no cover
    raise NotImplementedError("T-DEF-7: implement dual-LLM reader/planner split in the driver")
