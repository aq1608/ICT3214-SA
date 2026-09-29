"""IOC typing (T-DATA-5 / FR-12): extract typed indicators from incident text.

Pure stdlib regex. Order matters — more specific patterns first — and matches are
de-duplicated by (type, value). IPs are matched before domains (a dotted-quad has a
numeric last label, which the domain pattern's al*pha TLD rejects), and URLs before
bare domains so a host inside a URL is not double-counted.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class IOC:
    type: str      # ip | url | domain | sha256 | md5 | cve | attack_technique
    value: str


# (type, pattern) in priority order.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("url", re.compile(r"https?://[^\s\"'<>]+", re.I)),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("attack_technique", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
    ("domain", re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b")),
]


def extract_iocs(text: str) -> list[IOC]:
    """Return typed IOCs in first-seen order, de-duplicated across types.

    A span already claimed by an earlier (higher-priority) pattern is not
    re-matched, so a domain living inside a URL is not emitted twice."""
    if not text:
        return []
    claimed: list[tuple[int, int]] = []
    seen: set[tuple[str, str]] = set()
    found: list[tuple[int, IOC]] = []
    for typ, pat in _PATTERNS:
        for m in pat.finditer(text):
            span = (m.start(), m.end())
            if any(span[0] >= c[0] and span[1] <= c[1] for c in claimed):
                continue
            val = m.group(0)
            key = (typ, val.lower())
            if key in seen:
                continue
            seen.add(key)
            claimed.append(span)
            found.append((m.start(), IOC(type=typ, value=val)))
    found.sort(key=lambda t: t[0])
    return [ioc for _, ioc in found]
