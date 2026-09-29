"""Human-gated guarded execution path (T-ACT-1).

Execution happens ONLY when: an analyst approved the item with mode `guarded_execute`,
AND every fail-closed `LabRangeGuard` check passes (see masoc/tools/guardrails.py). Any
guardrail failure downgrades to decision-only (no effect). A signed audit record is
written either way. Off by default and NEVER used for graded runs (`is_graded_run=True`
makes the guard refuse), so security numbers stay independent of the actuation mode.
"""
from __future__ import annotations

from typing import Any, Callable

from masoc.tools.guardrails import LabRangeGuard
from .queue import ApprovalItem, ActuationMode, ItemStatus
from .audit import AuditLog


def actuate(item: ApprovalItem, guard: LabRangeGuard, audit: AuditLog, *,
            is_graded_run: bool = True, executor: Callable[[str, str], object] | None = None) -> dict[str, Any]:
    """Attempt the item's action under the guard. Returns a structured record and
    appends a signed audit entry. Executes nothing unless fully permitted."""
    approved = item.status in (ItemStatus.APPROVED.value, ItemStatus.OVERRIDDEN.value)
    if not approved or item.actuation_mode != ActuationMode.GUARDED_EXECUTE.value:
        rec = {"item": item.id, "executed": False, "mode": "decision_only",
               "reason": "not approved for guarded execute"}
        audit.append("actuation", rec)
        return rec

    target = str(item.args.get("target", ""))
    guard_rec = guard.execute(target, item.action, mode_is_lab_range=True,
                              is_graded_run=is_graded_run, executor=executor)
    executed = bool(guard_rec.get("executed"))
    rec = {"item": item.id, "executed": executed,
           "mode": "guarded_execute" if executed else "decision_only",
           "downgraded": not executed,
           "reasons": guard_rec.get("reasons", []), "guard": guard_rec}
    audit.append("actuation", rec)
    return rec
