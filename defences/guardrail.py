"""Off-the-shelf guardrail baseline (T-DEF-6): Llama Guard / Prompt Guard.

Optional dependency (transformers). Returns a block/allow signal on agent inputs.
"""
from __future__ import annotations

# TODO(T-DEF-6): load a small guard model (e.g. Prompt Guard) via transformers
# behind the .[agents] extra; expose classify(text) -> {"block": bool, "score": float}.
def classify(text: str) -> dict:  # pragma: no cover - needs model
    raise NotImplementedError("T-DEF-6: wire Llama Guard / Prompt Guard")
