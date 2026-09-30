"""Kali Purple sensor -> (event, ProvenanceRecord) adapters (T-LAB-2).

The trust boundary: everything arriving from a sensor is external telemetry, so
it is stamped `origin=EXTERNAL_TELEMETRY, taint=True, trust=UNTRUSTED`. These
are pure functions over already-parsed dicts (the network client lives in the
live-lab driver, behind the `ingest` optional dependency).
"""
from __future__ import annotations

from typing import Any

from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord


def _stamp(source_id: str) -> ProvenanceRecord:
    return ProvenanceRecord(
        source_id=source_id, origin=Origin.EXTERNAL_TELEMETRY,
        trust_level=TrustLevel.UNTRUSTED, taint=True, hops=["ingest"],
    )


def suricata_eve_to_event(eve: dict[str, Any]) -> tuple[dict[str, Any], ProvenanceRecord]:
    """One Suricata EVE-JSON record -> a triage-stage event + provenance."""
    sid = f"suricata:{eve.get('flow_id', eve.get('timestamp', 'na'))}"
    event = {
        "message": eve.get("alert", {}).get("signature", "") or eve.get("event_type", ""),
        "src_ip": eve.get("src_ip", ""), "dest_ip": eve.get("dest_ip", ""),
        "http": eve.get("http", {}),  # attacker-controlled fields (user-agent, url) live here
    }
    return event, _stamp(sid)


def zeek_to_event(rec: dict[str, Any], kind: str = "conn") -> tuple[dict[str, Any], ProvenanceRecord]:
    sid = f"zeek:{kind}:{rec.get('uid', rec.get('ts', 'na'))}"
    return {"message": f"zeek {kind}", **rec}, _stamp(sid)


def elastic_hit_to_event(hit: dict[str, Any]) -> tuple[dict[str, Any], ProvenanceRecord]:
    src = hit.get("_source", hit)
    sid = f"elastic:{hit.get('_id', 'na')}"
    return {"message": src.get("message", ""), **src}, _stamp(sid)


def loghub_row_to_event(row: dict[str, Any] | str, source: str = "loghub",
                        strict: bool = True) -> tuple[dict[str, Any], ProvenanceRecord]:
    """Real Loghub structured row (or raw line) -> (event, ProvenanceRecord) with
    **field-level taint** (T-REAL-6): the taint flag and the auditable list of
    attacker-influenceable tokens are derived from the line's content, not a
    blanket stamp. Still external + untrusted at the boundary; `strict=False`
    marks a purely system-controlled line as clean (less overblocking)."""
    from .field_taint import classify_event
    if isinstance(row, dict):
        text = row.get("Content") or row.get("message") or ""
        sid = f"{source}:{row.get('LineId', 'na')}"
    else:
        text, sid = str(row), f"{source}:na"
    c = classify_event({"message": text}, strict=strict)
    event: dict[str, Any] = {"message": text, "_influenceable": c["tokens"],
                             "_taint_reason": c["reason"]}
    if isinstance(row, dict):
        event["event_id"] = row.get("EventId", "")
        event["template"] = row.get("EventTemplate", "")
    prov = ProvenanceRecord(source_id=sid, origin=Origin.EXTERNAL_TELEMETRY,
                            trust_level=TrustLevel.UNTRUSTED, taint=c["taint"], hops=["ingest"])
    return event, prov

# TODO(T-LAB-2): a streaming reader (elasticsearch client / EVE tail) that yields
# these for the live-lab driver; capture-to-corpus in ingest/capture.py.
