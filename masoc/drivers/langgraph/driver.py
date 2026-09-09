"""LangGraph driver (fallback, T-SOC-7) — used only if the M0 provenance spike
shows Strands is painful. Same core, same gates; provenance lives in the typed
`StateGraph` state. `langgraph` is an optional dependency.
"""
from __future__ import annotations

from masoc.core.schemas import Decision

try:
    import langgraph  # noqa: F401
    _HAVE_LANGGRAPH = True
except Exception:  # pragma: no cover
    _HAVE_LANGGRAPH = False


class LangGraphDriver:
    name = "langgraph"

    def __init__(self, model: str = "ollama") -> None:
        if not _HAVE_LANGGRAPH:
            raise ImportError("langgraph not installed. `pip install .[langgraph]`.")
        self.model = model
        # TODO(T-SOC-7): StateGraph with a `provenance` field threaded through state;
        # gate as a pre-tool node calling masoc.core.gates. Must match the Strands
        # driver's golden decision trace.

    def run(self, case: dict, *, gate: str = "xpg", model: str = "ollama") -> list[Decision]:  # pragma: no cover
        raise NotImplementedError("T-SOC-7: implement the LangGraph fallback run loop")
