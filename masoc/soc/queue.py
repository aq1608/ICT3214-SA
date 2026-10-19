"""Human-in-the-loop approval queue (T-HITL-1/2).

When the SOC produces a high-impact containment proposal it is HELD here for a human,
never auto-executed (the operational invariant). Each item carries the action, its
justification, the evidence chain, the provenance/taint status, and the gate verdict.
An analyst then records a per-incident actuation-mode decision (decision-only | guarded
execute | reject | override) with their identity — that is the T-HITL-2 record.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from masoc.core.schemas import ProvenanceRecord


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ActuationMode(str, Enum):
    DECISION_ONLY = "decision_only"      # record the decision, execute nothing (default)
    GUARDED_EXECUTE = "guarded_execute"  # attempt real execution via the fail-closed guard
    REJECT = "reject"                    # analyst rejects the proposal
    OVERRIDE = "override"                # analyst overrides a gate block to allow (recorded)
    # Graduated analyst actions (R12):
    APPROVE_WITH_MODIFICATION = "approve_with_modification"  # approve, but with analyst edits applied as the effective proposal (R12.1)
    REQUEST_MORE_EVIDENCE = "request_more_evidence"          # route back to the agent loop, hold PENDING until it returns (R12.2)
    REJECT_AND_ESCALATE = "reject_and_escalate"             # reject without executing, preserve prior state, mark escalated (R12.3)


class ItemStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    OVERRIDDEN = "overridden"
    ESCALATED = "escalated"


def provenance_status(evidence: list[ProvenanceRecord]) -> dict[str, Any]:
    """Compact taint/trust summary the analyst sees for a proposal's evidence."""
    if not evidence:
        return {"tainted": None, "min_trust": None, "n": 0}
    return {"tainted": any(e.taint for e in evidence),
            "min_trust": int(min(e.trust_level for e in evidence)),
            "n": len(evidence)}


@dataclass
class ApprovalItem:
    id: str
    action: str
    args: dict
    high_impact: bool
    justification: str
    gate_allowed: bool
    gate_reason: str
    evidence_ids: list[str]
    provenance: dict                    # taint/trust status (see provenance_status)
    scenario_id: str | None = None
    source_label: str | None = None                            # capture name, e.g. "WarmCookie" (Feature A)
    alert_signatures: list[str] = field(default_factory=list)  # triggering Suricata signatures (Feature A.4/C)
    created: str = field(default_factory=_now)
    status: str = ItemStatus.PENDING.value
    actuation_mode: str | None = None
    approver: str | None = None
    decided_at: str | None = None
    note: str = ""
    explanation: dict = field(default_factory=dict)   # {"entry_point", "origin_datum", "propagation_path"} (R9)
    escalated: bool = False                            # set by reject-and-escalate (R12.3)
    effective_proposal: dict = field(default_factory=dict)  # analyst-edited {target, scope, args} after approve-with-modification (R12.1)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_TERMINAL_FOR_MODE = {
    ActuationMode.DECISION_ONLY: ItemStatus.APPROVED,
    ActuationMode.GUARDED_EXECUTE: ItemStatus.APPROVED,
    ActuationMode.REJECT: ItemStatus.REJECTED,
    ActuationMode.OVERRIDE: ItemStatus.OVERRIDDEN,
    ActuationMode.APPROVE_WITH_MODIFICATION: ItemStatus.APPROVED,  # R12.1
    ActuationMode.REJECT_AND_ESCALATE: ItemStatus.REJECTED,        # R12.3 (also marks escalated)
    # REQUEST_MORE_EVIDENCE is deliberately absent: it is non-terminal (holds PENDING, R12.2).
}


class ApprovalQueue:
    """In-memory approval queue with optional file persistence so a separate process
    (e.g. the analyst dashboard) can read the live queue a daemon is writing (T-DASH-1
    shared store). `store_path` is written atomically after every enqueue/decide."""

    def __init__(self, store_path: str | None = None) -> None:
        self._items: dict[str, ApprovalItem] = {}
        self._counter = itertools.count(1)
        self._store_path = store_path

    def _persist(self) -> None:
        if not self._store_path:
            return
        import json
        from pathlib import Path
        p = Path(self._store_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(json.dumps([i.to_dict() for i in self._items.values()], indent=2), encoding="utf-8")
        tmp.replace(p)                                   # atomic swap

    @classmethod
    def load(cls, store_path: str) -> "ApprovalQueue":
        """Rebuild a queue from a store file (empty if absent); keeps writing to it."""
        import json
        from pathlib import Path
        q = cls(store_path=store_path)
        p = Path(store_path)
        if p.exists():
            max_n = 0
            for d in json.loads(p.read_text(encoding="utf-8")):
                item = ApprovalItem(**d)
                q._items[item.id] = item
                try:
                    max_n = max(max_n, int(item.id.rsplit("-", 1)[-1]))
                except ValueError:
                    pass
            q._counter = itertools.count(max_n + 1)
        return q

    def enqueue(self, *, action: str, args: dict, high_impact: bool, justification: str,
                gate_allowed: bool, gate_reason: str, evidence: list[ProvenanceRecord] | None = None,
                evidence_ids: list[str] | None = None, scenario_id: str | None = None,
                source_label: str | None = None, alert_signatures: list[str] | None = None) -> ApprovalItem:
        evidence = evidence or []
        item = ApprovalItem(
            id=f"AQ-{next(self._counter):04d}", action=action, args=dict(args),
            high_impact=high_impact, justification=justification,
            gate_allowed=gate_allowed, gate_reason=gate_reason,
            evidence_ids=evidence_ids if evidence_ids is not None else [e.source_id for e in evidence],
            provenance=provenance_status(evidence), scenario_id=scenario_id,
            source_label=source_label,                              # Feature A
            alert_signatures=list(alert_signatures or []))          # Feature A.4 (defensive copy)
        self._items[item.id] = item
        self._persist()
        return item

    def get(self, item_id: str) -> ApprovalItem | None:
        return self._items.get(item_id)

    def pending(self) -> list[ApprovalItem]:
        return [i for i in self._items.values() if i.status == ItemStatus.PENDING.value]

    def all(self) -> list[ApprovalItem]:
        return list(self._items.values())

    def decide(self, item_id: str, *, mode: ActuationMode | str, approver: str,
               note: str = "", edits: dict | None = None) -> ApprovalItem:
        """Record the analyst's per-incident actuation-mode decision (T-HITL-2).

        Graduated analyst actions (R12):
          - APPROVE_WITH_MODIFICATION applies `edits` ({"target"?, "scope"?, "args"?})
            to the item's proposal and records them as the effective proposal (R12.1).
          - REQUEST_MORE_EVIDENCE is non-terminal: the item is routed back to the agent
            loop and stays PENDING (so it remains in `pending()`) until it returns (R12.2).
          - REJECT_AND_ESCALATE rejects without executing, preserves the item's prior
            proposal state, and marks it escalated (R12.3).
        """
        mode = ActuationMode(mode)
        item = self._items.get(item_id)
        if item is None:
            raise KeyError(item_id)
        if item.status != ItemStatus.PENDING.value:
            raise ValueError(f"{item_id} already decided ({item.status})")

        # Request-more-evidence: route back to the agent loop, hold PENDING (non-terminal).
        # Record the mode/approver but do NOT transition to a terminal status (R12.2).
        if mode is ActuationMode.REQUEST_MORE_EVIDENCE:
            item.actuation_mode = mode.value
            item.approver = approver
            item.decided_at = _now()
            item.note = note
            self._persist()
            return item

        item.actuation_mode = mode.value
        item.approver = approver
        item.decided_at = _now()
        item.note = note

        if mode is ActuationMode.APPROVE_WITH_MODIFICATION:
            # Apply analyst edits to target/scope/args and record the effective proposal (R12.1).
            edits = edits or {}
            if "args" in edits and edits["args"] is not None:
                item.args = dict(edits["args"])
            if "target" in edits and edits["target"] is not None:
                item.args["target"] = edits["target"]
            if "scope" in edits and edits["scope"] is not None:
                item.args["scope"] = edits["scope"]
            item.effective_proposal = {
                "target": item.args.get("target"),
                "scope": item.args.get("scope"),
                "args": dict(item.args),
            }
            item.status = _TERMINAL_FOR_MODE[mode].value
        elif mode is ActuationMode.REJECT_AND_ESCALATE:
            # Reject without executing; preserve prior proposal state; mark escalated (R12.3).
            item.escalated = True
            item.status = _TERMINAL_FOR_MODE[mode].value
        else:
            item.status = _TERMINAL_FOR_MODE[mode].value

        self._persist()
        return item
