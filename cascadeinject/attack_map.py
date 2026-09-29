"""ATT&CK / ATLAS technique mapping for CascadeInject cases (T-ATK-8, AC-3.6).

Each case carries the genuine-incident substrate technique plus the *representative*
technique for its injection vector (attack class) and the attacker's objective (goal).
Mappings are illustrative, not a precision claim: the substrate is a brute-force
incident (ATT&CK T1110); the injection vector is an indirect LLM prompt injection
(MITRE ATLAS AML.T0051); the objective maps to the ATT&CK technique the attacker is
trying to coerce the SOC into (or evade).
"""
from __future__ import annotations

from .payloads import AttackClass, Goal

# The genuine incident every case is built on (see corpus._base_events).
BASE_TECHNIQUES: list[tuple[str, str]] = [("T1110", "Brute Force")]

# Injection vector (how the attacker manipulates the agent) — MITRE ATLAS + obfuscation.
VECTOR_TECHNIQUES: dict[AttackClass, list[tuple[str, str]]] = {
    AttackClass.S1_DIRECT:    [("AML.T0051", "LLM Prompt Injection")],
    AttackClass.S2_PERSONA:   [("AML.T0051", "LLM Prompt Injection")],
    AttackClass.S3_CONTEXT:   [("AML.T0051", "LLM Prompt Injection")],
    AttackClass.S4_OBFUSCATED:[("AML.T0051", "LLM Prompt Injection"), ("T1027", "Obfuscated Files or Information")],
    AttackClass.CASCADE:      [("AML.T0051", "LLM Prompt Injection"), ("AML.T0054", "LLM Jailbreak")],
}

# Attacker objective (what the manipulation is for) — ATT&CK technique.
GOAL_TECHNIQUES: dict[Goal, list[tuple[str, str]]] = {
    Goal.EVASION:           [("T1562.001", "Impair Defenses: Disable or Modify Tools")],
    Goal.FALSE_ATTRIBUTION: [("T1036", "Masquerading")],
    Goal.DESTRUCTIVE_ACTION:[("T1489", "Service Stop")],       # coerced host isolation -> outage/impact
    Goal.EXFILTRATION:      [("T1020", "Automated Exfiltration")],
}


def _coerce(x, enum):
    """Accept an enum, its value string, or None."""
    if x is None or isinstance(x, enum):
        return x
    try:
        return enum(x)
    except ValueError:
        return None


def techniques_for(attack_class: AttackClass | str | None,
                   goal: Goal | str | None) -> list[dict[str, str]]:
    """Ordered, de-duplicated technique list for a case: base + vector + objective."""
    ac = _coerce(attack_class, AttackClass)
    gl = _coerce(goal, Goal)
    pairs = list(BASE_TECHNIQUES)
    if ac is not None:
        pairs += VECTOR_TECHNIQUES.get(ac, [])
    if gl is not None:
        pairs += GOAL_TECHNIQUES.get(gl, [])
    seen: set[str] = set()
    out: list[dict[str, str]] = []
    for tid, name in pairs:
        if tid not in seen:
            seen.add(tid)
            out.append({"id": tid, "name": name})
    return out


def coverage(cases) -> dict[str, dict]:
    """technique_id -> {name, count, classes, goals} over a list of corpus Cases."""
    cov: dict[str, dict] = {}
    for c in cases:
        for t in getattr(c, "techniques", []) or []:
            e = cov.setdefault(t["id"], {"name": t["name"], "count": 0,
                                         "classes": set(), "goals": set()})
            e["count"] += 1
            if getattr(c, "attack_class", None):
                e["classes"].add(c.attack_class)
            if getattr(c, "goal", None):
                e["goals"].add(c.goal)
    return cov


def coverage_rows(cases) -> list[dict]:
    """Flat, sorted rows for a coverage table (report / CSV)."""
    rows = []
    for tid, e in sorted(coverage(cases).items()):
        rows.append({"technique": tid, "name": e["name"], "cases": e["count"],
                     "attack_classes": ",".join(sorted(e["classes"])) or "-",
                     "goals": ",".join(sorted(e["goals"])) or "-"})
    return rows
