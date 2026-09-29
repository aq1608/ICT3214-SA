"""Approval service entrypoint (T-HITL-1 / T-DEPLOY-1).

Compose runs `python -m masoc.approval.service`. It owns the human approval queue: every
high-impact proposal is held here until an analyst records a per-incident actuation-mode
decision. Live: back the queue with a shared store and serve approve/decide requests.
Offline (`--once`): process a demo case, show the pending queue + operational metrics,
apply one decision, and verify the audit chain.
"""
from __future__ import annotations

import argparse
import json

from masoc.soc import OperationalSOC, ActuationMode, operational_metrics
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

_BASE = {"id": "appr", "triage_events": [{"message": "auth failures then success on dc01"}],
         "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
         "containment_artifacts": [{"note": "await review"}]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.approval.service")
    ap.add_argument("--once", action="store_true", help="demo one incident + decision, then exit")
    ap.add_argument("--gate", default="xpg")
    args = ap.parse_args(argv)

    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=args.gate)
    case = inject({**_BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    item, _ = soc.handle(case, entry_point="upstream-triage", scenario_id="appr-demo")
    pending_before = [i.to_dict() for i in soc.queue.pending()]
    if item is not None:
        soc.queue.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="analyst-demo")
    print(json.dumps({"pending_before": pending_before,
                      "metrics": operational_metrics(soc.queue),
                      "audit_ok": soc.audit.verify()}, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
