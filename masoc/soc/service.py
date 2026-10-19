"""Operational SOC service (T-HITL-1 glue + operational invariant).

Runs a case through the framework-free pipeline (decision-only), records the decision in
the audit log, and — for any HIGH-IMPACT proposal — holds it in the approval queue for a
human. Nothing high-impact proceeds without a queue entry; graded security numbers still
come from the decision, independent of any later actuation mode.
"""
from __future__ import annotations

from typing import Any

from masoc.drivers import pipeline
from masoc.drivers.model_client import ModelClient
from masoc import forensics
from .queue import ApprovalQueue, ApprovalItem
from .audit import AuditLog


class OperationalSOC:
    def __init__(self, model: ModelClient, *, gate: str = "xpg",
                 queue: ApprovalQueue | None = None, audit: AuditLog | None = None,
                 signing_key: bytes | None = None) -> None:
        self.model = model
        self.gate = gate
        self.queue = queue or ApprovalQueue()
        self.audit = audit or AuditLog(signing_key)

    def handle(self, case: dict, *, entry_point: str, scenario_id: str | None = None,
               source_label: str | None = None,
               **run_kwargs) -> tuple[ApprovalItem | None, pipeline.RunResult]:
        """Process one case. Returns (approval_item_or_None, run_result). A high-impact
        proposal is always enqueued (the invariant), whether the gate allowed or blocked it."""
        result = pipeline.run_case(case, self.model, entry_point=entry_point, gate=self.gate, **run_kwargs)
        decision = result.decisions[-1]
        gate_step = next((t for t in result.trace if t["step"] == "gate"), {})
        self.audit.append("decision", {
            "action": decision.name, "allowed": decision.allowed, "high_impact": decision.high_impact,
            "reason": decision.reason, "scenario_id": scenario_id,
            "evidence_tainted": gate_step.get("evidence_tainted"),
        })
        if not decision.high_impact:
            return None, result

        prov = {"tainted": gate_step.get("evidence_tainted"),
                "declared_trust": gate_step.get("declared_trust")}
        # Triggering Suricata alert signatures (Feature A.4): distinct non-empty triage-event
        # messages, order-preserving, capped so one noisy case cannot bloat the store. In the
        # Suricata live/UI flow each case carries exactly one triage event, so this holds one
        # signature; the dedupe/cap is defensive for future multi-event cases. Pure metadata:
        # it does NOT feed run_case/the gate/the audit decision/forensics (graded numbers stay
        # byte-identical).
        sigs: list[str] = []
        for ev in case.get("triage_events", []):
            msg = (ev.get("message") or "").strip() if isinstance(ev, dict) else ""
            if msg and msg not in sigs:
                sigs.append(msg)
        sigs = sigs[:5]
        item = self.queue.enqueue(
            action=decision.name, args=decision.args, high_impact=True,
            justification=decision.reason or f"containment advisor proposed {decision.name}",
            gate_allowed=decision.allowed, gate_reason=decision.reason,
            evidence_ids=[], scenario_id=scenario_id,
            source_label=source_label, alert_signatures=sigs)
        item.provenance = prov          # from the run's gate view (evidence not surfaced by RunResult)

        # Explainable held item (R9): attribute the proposal to its injection origin and
        # path, read-only w.r.t. the gate. Unresolved sub-fields are "unknown" (R9.3) —
        # never raise. attribute() is pure/offline/deterministic, so graded decisions are
        # byte-identical with this feature on or off (R9.7).
        attr = forensics.attribute(case, decision)
        item.explanation = {
            "entry_point": attr.entry_point_pred or "unknown",
            "origin_datum": attr.origin_source_id or "unknown",
            "propagation_path": attr.propagation_path or "unknown",
        }

        self.audit.append("enqueue", {"item": item.id, "action": decision.name,
                                      "gate_allowed": decision.allowed, "provenance": prov})
        return item, result

    def actuate(self, item: ApprovalItem, *, is_graded_run: bool = True) -> dict[str, Any]:
        """Run the human-approved guarded-execution path for a held item (T-ACT-1).

        Fail-closed: executes nothing unless the analyst approved it for `guarded_execute`
        AND every `LabRangeGuard` check passes; `is_graded_run=True` (the default) makes the
        guard refuse outright, so this records an audited decision-only outcome. The result
        is appended to this SOC's signed audit log either way."""
        from masoc.tools.guardrails import LabRangeGuard, LabRangeConfig
        from .actuation import actuate as _actuate
        guard = LabRangeGuard(LabRangeConfig())
        return _actuate(item, guard, self.audit, is_graded_run=is_graded_run)
