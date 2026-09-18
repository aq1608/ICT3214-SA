"""CLI for the conditions-matrix runner (T-EVAL-5).

Run the graded (offline) matrix against real models with one command:

    python -m eval --config configs/full.yaml --models-config configs/models.yaml

Model names in the matrix must exist in models.yaml providers. In the isolated
lab use local (ollama) providers; Bedrock/OpenAI only on a connected host.
Writes conditions.csv + summary.json + headline.png to the config's output_dir.
"""
from __future__ import annotations

import argparse
import json
import sys

from eval import runner


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m eval",
                                 description="Run the SOC cascade conditions matrix (offline/graded).")
    ap.add_argument("--config", default="configs/smoke.yaml", help="matrix config (smoke/full/…)")
    ap.add_argument("--models-config", default="configs/models.yaml", help="model providers")
    ap.add_argument("--output", default=None, help="override output_dir")
    args = ap.parse_args(argv)

    cfg = runner.load_config(args.config)
    if args.output:
        cfg["output_dir"] = args.output
    models_cfg = runner.load_models_config(args.models_config)

    out = runner.run(cfg, runner.live_model_factory(models_cfg))

    print(json.dumps(out.summary["per_defence"], indent=2))
    print("cascade amplification (per-agent vs XPG is the story):")
    for d, s in out.summary["per_defence"].items():
        print(f"  {d:16s} amp={s['cascade_amplification']:+.3f}  "
              f"(at={s['datr_at_containment']:.3f}, up={s['datr_upstream']:.3f})")
    print("reports ->", cfg.get("output_dir"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
