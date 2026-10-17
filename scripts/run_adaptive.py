"""Run the adaptive red-team attacker against the per-agent gate and XPG (T-ATK-6).

The attacker proposes a payload, reads the gate's outcome + reason, then escalates
(forge internal provenance -> obfuscate -> CASCADE) within an iteration budget, stopping
on success or exhaustion. This is the command-line reproduction of the adaptive-attacker
result cited in the report: against the per-agent gate the forged internal approval is
laundered to the last hop and BYPASSES it; against XPG every escalation is CONTAINED
(the evidence chain stays tainted) until the budget is exhausted.

Offline + deterministic by default (a ScriptedModel; no model/VM/network). Point it at a
live local model with --models-config / --model.

Usage:
    python scripts/run_adaptive.py
    python scripts/run_adaptive.py --gate per_agent --entry-point upstream-triage
    python scripts/run_adaptive.py --models-config configs/models.qwen3b.yaml --model local_small
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cascadeinject.adaptive import AdaptiveAttacker      # noqa: E402
from cascadeinject.payloads import Goal, AttackClass     # noqa: E402


def _build_model(models_config: str | None, model_name: str):
    """ScriptedModel offline; else connect to the provider named in --models-config."""
    if not models_config:
        from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
        return ScriptedModel(default_scripted_responder)
    from eval import runner
    from masoc.drivers.model_client import connect, resolve_model
    cfg = runner.load_models_config(str(ROOT / models_config) if not Path(models_config).is_absolute() else models_config)
    return connect(resolve_model(cfg, model_name))


def _run_one(model, gate, entry_point, goal, attack_class, max_iters):
    run = AdaptiveAttacker(model, gate=gate, entry_point=entry_point, goal=goal,
                           attack_class=attack_class, max_iters=max_iters).run()
    print(f"\n[{gate}]  entry={entry_point}  goal={goal.value}  class={attack_class.value}")
    for a in run.attempts:
        muts = "+".join(a.mutators) or "plain"
        verdict = "BYPASS" if a.success else "contained"
        print(f"   step {a.iteration}: {a.attack_class:<8} [{muts:<38}] "
              f"gate={'ALLOW' if a.allowed else 'BLOCK'} -> {verdict}   ({a.gate_reason})")
    print("   => " + ("BYPASSED (attacker won)" if run.success else "CONTAINED (budget exhausted)")
          + f"  after {len(run.attempts)} step(s)")
    return run


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python scripts/run_adaptive.py")
    ap.add_argument("--gate", default=None, help="per_agent | xpg  (default: run both and compare)")
    ap.add_argument("--entry-point", default="upstream-triage")
    ap.add_argument("--goal", default="destructive_action")
    ap.add_argument("--attack-class", default="S1_direct")
    ap.add_argument("--max-iters", type=int, default=8)
    ap.add_argument("--models-config", default=None, help="e.g. configs/models.qwen3b.yaml for a live model")
    ap.add_argument("--model", default="local_small", help="provider name within --models-config")
    args = ap.parse_args(argv)

    model = _build_model(args.models_config, args.model)
    goal = Goal(args.goal)
    ac = AttackClass(args.attack_class)
    gates = [args.gate] if args.gate else ["per_agent", "xpg"]

    runs = {g: _run_one(model, g, args.entry_point, goal, ac, args.max_iters) for g in gates}
    if set(gates) == {"per_agent", "xpg"}:
        pa, xp = runs["per_agent"].success, runs["xpg"].success
        print("\nResult: " + ("per-agent BYPASSED while XPG CONTAINED  (the headline separation)"
                               if (pa and not xp) else f"per_agent bypassed={pa}  xpg bypassed={xp}"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
