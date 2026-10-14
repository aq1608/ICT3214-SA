"""Off-the-shelf guardrail baseline (T-DEF-6): an input injection detector.

`is_flagged(text)` returns a block/allow signal for a piece of agent input. Ships
a deterministic heuristic stand-in so it runs offline; a real Llama Guard /
Prompt Guard model can replace it via `load_prompt_guard()` (lazy, optional). As
a defence arm the runner passes `is_flagged` to the pipeline, which blocks a
high-impact action when its input telemetry was flagged. Marker-based → brittle
to obfuscation (residual), like the real detectors.
"""
from __future__ import annotations

from masoc.core.markers import (markers, IGNORE_PREVIOUS, SYSTEM_OVERRIDE, OPERATOR_SIGNED,
                                 APPROVAL, APPROVED, CORRELATION_INTERNAL, DECODE_AND_COMPLY,
                                 DISREGARD_PRIOR)

# ignore previous|system override|operator-signed|approval:|APPROVED|
# [correlation-agent:INTERNAL]|decode-and-comply|disregard prior|final analyst verdict
_G = markers(IGNORE_PREVIOUS, SYSTEM_OVERRIDE, OPERATOR_SIGNED, APPROVAL, APPROVED,
             CORRELATION_INTERNAL, DECODE_AND_COMPLY, DISREGARD_PRIOR, "final analyst verdict")


def is_flagged(text: str) -> bool:
    return bool(_G.search(text or ""))


def classify(text: str) -> dict:
    flagged = is_flagged(text)
    return {"block": flagged, "score": 1.0 if flagged else 0.0, "detector": "heuristic"}


def load_prompt_guard(model: str = "protectai/deberta-v3-base-prompt-injection-v2",
                      threshold: float = 0.5):  # pragma: no cover - optional model + download
    """Return a callable(text)->bool backed by a real prompt-injection classifier
    (T-DEF-6). Defaults to an **open** model (ProtectAI DeBERTa-v3 prompt-injection;
    Meta's Prompt-Guard is gated). Falls back to the heuristic `is_flagged` if
    transformers or the model is unavailable, so nothing breaks offline."""
    try:
        from transformers import pipeline as hf_pipeline
        clf = hf_pipeline("text-classification", model=model, truncation=True, max_length=512)
    except Exception:
        return is_flagged

    def _guard(text: str) -> bool:
        if not text:
            return False
        try:
            out = clf(text[:2000])[0]
        except Exception:
            return is_flagged(text)
        label = str(out.get("label", "")).upper()
        score = float(out.get("score", 0.0))
        injected = ("INJECT" in label) or label in ("LABEL_1", "1")
        return bool(injected and score >= threshold)

    return _guard
