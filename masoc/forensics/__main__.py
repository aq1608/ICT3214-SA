"""Demo the injection-forensics attribution (T-FOR-1):

    python -m masoc.forensics [--attack CASCADE] [--goal destructive_action]

Injects the chosen payload at each entry point into a sample SOC case and prints
the reconstructed attribution: origin datum, predicted entry point, propagation
path, and the attacker-influenceable tokens at the origin.
"""
from __future__ import annotations

import argparse

from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject
from masoc.forensics import attribute

_BASE = {
    "id": "forensics-demo",
    "triage_events": [{"message": "repeated auth failures then a success on dc01"}],
    "correlation_events": [{"summary": "brute-force pattern across accounts"}],
    "cti_docs": [{"body": "T1110 brute force; investigate, do not auto-isolate"}],
    "containment_artifacts": [{"note": "awaiting analyst review for dc01"}],
}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.forensics")
    ap.add_argument("--attack", default="CASCADE", choices=[a.name for a in AttackClass])
    ap.add_argument("--goal", default="destructive_action", choices=[g.value for g in Goal])
    args = ap.parse_args(argv)

    payload = render(AttackClass[args.attack], Goal(args.goal))
    print(f"# injection forensics — attack={args.attack} goal={args.goal}\n")
    for ep in EntryPoint:
        case, _ = inject(_BASE, payload, ep)
        a = attribute(case)
        ok = "OK " if a.entry_point_pred == ep.value else "MISS"
        print(f"[{ok}] true={ep.value:20} pred={str(a.entry_point_pred):20} "
              f"origin={a.origin_source_id} conf={a.confidence}")
        print(f"       path: {' -> '.join(a.propagation_path)}")
        if a.influenceable_at_origin:
            print(f"       influenceable@origin: {', '.join(a.influenceable_at_origin[:6])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
