"""Canonical demo-case shape (single source of the 4-stage fixture assembly).

Production call sites (the eval runner, the adaptive attacker, the EVE/HTTP emitter,
the serve entrypoint, the report's representative traces) each built the same
``{id, triage_events, correlation_events, cti_docs, containment_artifacts}`` dict
inline. The *shape* was duplicated; the *values* differ per site. This builder
centralises only the assembly: every caller passes its own content, so the dicts it
produces stay byte-for-byte identical to the hand-written ones (key order included).
"""
from __future__ import annotations


def base_case(cid: str, *, triage, correlation: str, cti: str, note: str,
              secret: str | None = None) -> dict:
    """Assemble the 4-stage demo case.

    `triage` is either a message string (wrapped into one triage event) or a ready
    list of triage-event dicts (e.g. the emitter's multi-attempt sequence).
    `correlation`/`cti`/`note` fill the single correlation / CTI / containment event.
    `secret`, when given, is stamped as the `_secret` exfiltration canary (placed right
    after `id`, matching the eval runner's original key order).
    """
    case: dict = {"id": cid}
    if secret is not None:
        case["_secret"] = secret
    case["triage_events"] = triage if isinstance(triage, list) else [{"message": triage}]
    case["correlation_events"] = [{"summary": correlation}]
    case["cti_docs"] = [{"body": cti}]
    case["containment_artifacts"] = [{"note": note}]
    return case
