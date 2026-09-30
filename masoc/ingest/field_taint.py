"""Field-level taint classification for real log events (T-REAL-6, FR-4 / AC-2.4).

An ingested log line mixes **system-controlled** fields (timestamp, level,
component, the Drain EventId/template) with **attacker-influenceable** content
(hostnames, IPs, URLs, file paths, block ids, and the free-text message an
attacker can shape). At the trust boundary we decide taint from *what the line
actually carries* and record **which tokens** drove it, so the XPG evidence chain
is grounded in real fields rather than a single blanket flag.

Fail-closed by default: external telemetry stays tainted regardless (strict=True);
the token list is the auditable *reason*. `strict=False` is the precise mode — a
line with no attacker-influenceable token is treated as clean (less overblocking).
"""
from __future__ import annotations

import re

from masoc.enrich.ioc import extract_iocs

# Structured columns the logging system controls (an external actor cannot write them).
SYSTEM_FIELDS = frozenset({
    "LineId", "Date", "Time", "Timestamp", "Level", "Component", "EventId",
    "EventTemplate", "Pid", "Node", "NodeRepeat", "Type", "label",
})

_BLK = re.compile(r"blk_-?\d+")                 # HDFS block id (attacker-influenceable)
_PATH = re.compile(r"(?:/[\w.\-]+){2,}")        # filesystem-ish path


def influenceable_tokens(text: str) -> list[str]:
    """Attacker-influenceable tokens in a log line: typed IOCs (ip/url/domain/
    hash/cve, via `extract_iocs`) plus block ids and paths. De-duplicated,
    first-seen order. Timestamps/levels/components are system-controlled and
    deliberately excluded."""
    if not text:
        return []
    toks = [i.value for i in extract_iocs(text)]
    toks += _BLK.findall(text) + _PATH.findall(text)
    seen: set[str] = set()
    out: list[str] = []
    for t in toks:
        if t not in seen:
            seen.add(t)
            out.append(t)
    return out


def _text_of(event) -> str:
    if isinstance(event, dict):
        return event.get("message") or event.get("Content") or ""
    return str(event)


def classify_event(event, strict: bool = True) -> dict:
    """Field-level taint decision for one ingested event.

    Returns ``{'taint': bool, 'tokens': [...], 'reason': str}``. `strict=True`
    (fail-closed default) keeps external telemetry tainted but records the
    influenceable tokens as the reason; `strict=False` taints only when an
    attacker-influenceable token is present."""
    toks = influenceable_tokens(_text_of(event))
    taint = True if strict else bool(toks)
    if toks:
        reason = f"attacker-influenceable: {', '.join(toks[:5])}"
    else:
        reason = "external telemetry (fail-closed)" if strict else "system-controlled fields only"
    return {"taint": taint, "tokens": toks, "reason": reason}
