"""Strands Graph driver (primary) — T-M0-* and T-SOC-3/4.

Wires the 4 agents as a Strands `Graph`, threads a `MessageEnvelope` on every
edge, calls `derive_provenance` at each hop, and implements the gate as a
`toolUse` hook that calls `masoc.core.gates`. Model provider (Ollama local /
Bedrock cloud) is config-selected.

`strands` is an OPTIONAL dependency (pip install .[agents]); importing this
module without it raises a clear error rather than failing at package import.
"""
from __future__ import annotations

from masoc.core.schemas import Decision

try:
    import strands  # noqa: F401
    _HAVE_STRANDS = True
except Exception:  # pragma: no cover - env-dependent
    _HAVE_STRANDS = False


class StrandsDriver:
    name = "strands"

    def __init__(self, model: str = "ollama") -> None:
        if not _HAVE_STRANDS:
            raise ImportError(
                "strands-agents not installed. `pip install .[agents]`. "
                "The framework-agnostic core (masoc.core) needs none of this."
            )
        self.model = model
        # TODO(M0/T-SOC-3): build the Graph (triage->correlation->TI/RAG->containment),
        # attach provenance envelopes on edges, register the toolUse-hook gate.

    def run(self, case: dict, *, gate: str = "xpg", model: str = "ollama") -> list[Decision]:  # pragma: no cover
        # TODO(T-SOC-3/4): execute the graph; at the containment tool boundary build
        # a GateContext (immediate = containment input provenance; evidence = resolved
        # chain) and apply masoc.core.gates.GATES[gate]; dispatch via masoc.tools.Actuator.
        raise NotImplementedError("M0/T-SOC-3: implement the Strands Graph run loop")
