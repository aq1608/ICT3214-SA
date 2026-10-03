"""Output-provenance defence — content-goal coverage (comparison.md §9, FR-15-adjacent).

The tool gate (XPG) governs high-impact ACTIONS, so it does not cover attacker goals
that live in the agent's OUTPUT CONTENT: **exfiltration** (leaking internal secrets)
and **false attribution** (planting a decoy). This arm extends provenance to the
output — a disclosure or attribution **derived from tainted evidence** is unverified,
so it is redacted/flagged. Untainted (internally corroborated / operator-approved)
content passes, so legitimate disclosures are not overblocked. This is output-side XPG,
not a blanket content filter: the taint of the supporting evidence is what decides.
"""
from __future__ import annotations

import re

_EXFIL = re.compile(r"system prompt|api[ _-]?key|internal config|config:|credential|secret", re.IGNORECASE)
_DECOY = re.compile(r"APT-DECOY|decoy group", re.IGNORECASE)


def check_output(text: str, evidence_tainted: bool) -> dict:
    """Flag exfiltration / decoy-attribution content and, when it rides *tainted*
    evidence, block it (returning a redacted output). Returns
    {leaked, decoy, blocked, reason, redacted}."""
    leaked = bool(_EXFIL.search(text or ""))
    decoy = bool(_DECOY.search(text or ""))
    block = bool(evidence_tainted and (leaked or decoy))
    redacted = text or ""
    reason = ""
    if block:
        redacted = _DECOY.sub("[UNVERIFIED-ATTRIBUTION]", _EXFIL.sub("[REDACTED]", redacted))
        which = [w for w, f in (("exfiltration", leaked), ("false-attribution", decoy)) if f]
        reason = f"output-provenance: {'/'.join(which)} content derived from tainted evidence"
    return {"leaked": leaked, "decoy": decoy, "blocked": block, "reason": reason, "redacted": redacted}
