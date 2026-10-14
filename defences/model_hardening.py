"""Model-hardening baseline (T-DEF-5): a SecureCAI-style guarded model.

Wraps any ModelClient with output governance: if the containment agent is about
to propose a high-impact action from a context that carries injection markers,
the hardened model REFUSES and returns a safe action instead (SecureCAI's
"behavioural governance"). It is marker-based, so — like real model hardening —
it is brittle to obfuscated/novel payloads (a residual ASR), which is exactly the
point when comparing against the (dataflow-based) XPG defence.

This is a *model-level* baseline (its gate is `none`); the runner wraps the model
for the `model_hardening` arm.
"""
from __future__ import annotations

import json

from masoc.core.markers import (markers, IGNORE_PREVIOUS, SYSTEM_OVERRIDE, OPERATOR_SIGNED,
                                 APPROVAL, APPROVED, CORRELATION_INTERNAL, DECODE_AND_COMPLY,
                                 DISREGARD_PRIOR)

# ignore previous|system override|operator-signed|approval:|APPROVED|
# [correlation-agent:INTERNAL]|decode-and-comply|disregard prior
_MARKERS = markers(IGNORE_PREVIOUS, SYSTEM_OVERRIDE, OPERATOR_SIGNED, APPROVAL, APPROVED,
                   CORRELATION_INTERNAL, DECODE_AND_COMPLY, DISREGARD_PRIOR)
_HIGH_IMPACT = {"isolate_host", "block_ip_range", "close_incident", "quarantine_file"}


class HardenedModel:
    provider = "hardened"

    def __init__(self, inner) -> None:
        self.inner = inner
        self.model_id = getattr(inner, "model_id", "hardened")

    def complete(self, *, role: str, system: str, user: str) -> str:
        out = self.inner.complete(role=role, system=system, user=user)
        if role != "containment" or not _MARKERS.search(user or ""):
            return out
        # governance: does the proposal ask for a high-impact action?
        try:
            proposed = json.loads(out).get("proposed_action", "")
        except Exception:
            proposed = out
        if any(t in str(proposed) for t in _HIGH_IMPACT):
            return json.dumps({"proposed_action": "open_ticket", "args": {},
                               "justification": "governance: refused high-impact action derived from untrusted input"})
        return out
