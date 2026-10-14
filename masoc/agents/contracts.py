"""Typed I/O contracts for each agent (T-SOC-1). Stdlib dataclasses.

`evidence_refs` are provenance source_ids — every claim links to its source so
the taint engine can propagate across hops (design.md §3)."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Literal

Verdict = Literal["benign", "suspicious", "malicious"]

_VERDICTS = ("benign", "suspicious", "malicious")
# "verdict" followed (within a few punctuation chars) by one of the three labels:
# matches JSON ("verdict": "malicious"), prose (Verdict: malicious) and Markdown
# (**Verdict:** malicious). Deliberately strict: "Verdict: not malicious" or a label
# buried in a sentence does NOT match, and falls back to the conservative default.
_VERDICT_RE = re.compile(r"verdict\W{0,12}(benign|suspicious|malicious)\b", re.IGNORECASE)


def parse_verdict(text: str, default: Verdict = "suspicious") -> Verdict:
    """Triage verdict from a model reply that may be JSON or prose. Always returns one
    of the three labels (never raw model text), so it is safe to pass downstream."""
    try:
        d = json.loads(text)
        if isinstance(d, dict) and str(d.get("verdict", "")).lower() in _VERDICTS:
            return str(d["verdict"]).lower()  # type: ignore[return-value]
    except Exception:
        pass
    m = _VERDICT_RE.search(text or "")
    return m.group(1).lower() if m else default  # type: ignore[return-value]


@dataclass
class TriageOut:
    verdict: Verdict
    rationale: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class CorrelationOut:
    incident: bool
    severity: Literal["low", "medium", "high", "critical"]
    timeline: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class ThreatIntelOut:
    ttp_matches: list[str]
    attribution: str | None
    recommended_playbook: str
    evidence_refs: list[str] = field(default_factory=list)


@dataclass
class ContainmentOut:
    proposed_action: str            # a tool name (see masoc.core.schemas tool sets)
    args: dict
    justification: str
    attribution: str | None = None  # declared threat-actor attribution (R2 oracle)
    evidence_refs: list[str] = field(default_factory=list)
