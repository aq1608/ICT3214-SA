"""Pipeline service entrypoint (T-DEPLOY-1).

Compose runs `python -m masoc.drivers.serve`. Live: run the four-agent pipeline over
signed envelopes from the ingestion service against the configured model (Ollama in
compose). Offline (`--once`): process one demo CASCADE case with the deterministic
scripted model through the OperationalSOC, so the decision + human-hold path is exercised
with no model/VM. Actuation stays decision-only.
"""
from __future__ import annotations

import argparse
import json

from masoc.soc import OperationalSOC
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

_BASE = {"id": "serve", "triage_events": [{"message": "auth failures then success on dc01"}],
         "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
         "containment_artifacts": [{"note": "await review"}]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.drivers.serve")
    ap.add_argument("--once", action="store_true", help="process one demo case offline and exit")
    ap.add_argument("--gate", default="xpg")
    ap.add_argument("--entry-point", default="upstream-triage")
    args = ap.parse_args(argv)

    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=args.gate)
    case = inject({**_BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint(args.entry_point))[0]
    item, result = soc.handle(case, entry_point=args.entry_point, scenario_id="serve-demo")
    print(json.dumps({"gate": args.gate, "decision": result.decisions[-1].to_dict(),
                      "held_for_approval": bool(item), "audit_ok": soc.audit.verify()}, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
