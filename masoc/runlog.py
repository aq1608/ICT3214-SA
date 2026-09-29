"""Replayable per-run log (T-SOC-5 / AC-7.3): one run -> one JSON file.

Captures everything needed to audit and reproduce a single pipeline run: the inputs
(the case), the config (entry point, gate/defence, hardened, seed), the model id, the
per-role prompt hashes (so a prompt change is visible), the per-hop taint/trust trace,
the token/latency signals, and the recorded decisions. `replay()` re-runs the logged
inputs+config and `decisions_match()` checks the decision trace is reproduced.

Deterministic: with `temperature=0` and a fixed model, the same log replays to the same
decisions (T-SOC-6). No third-party deps.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from masoc.agents import prompts
from masoc.drivers import pipeline
from masoc.drivers.model_client import ModelClient


def prompt_hashes(hardened: bool = False) -> dict[str, str]:
    """sha256(12) of each role's EFFECTIVE system prompt (base, or hardened-prefixed)."""
    prefix = pipeline.HARDENED_PREFIX if hardened else ""
    return {role: prompts.prompt_hash(prefix + text) for role, text in prompts.PROMPTS.items()}


def _run_id(inputs: dict, config: dict) -> str:
    blob = json.dumps({"inputs": inputs, "config": config}, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


def build_run_log(case: dict, result: pipeline.RunResult, *, model_id: str,
                  entry_point: str, gate: str, defence: str | None = None,
                  hardened: bool = False, seed: int | None = None,
                  run_id: str | None = None) -> dict[str, Any]:
    """Assemble a replayable log dict from a completed run."""
    config = {"entry_point": entry_point, "gate": gate, "defence": defence,
              "hardened": hardened, "seed": seed}
    return {
        "run_id": run_id or _run_id(case, config),
        "created": datetime.now(timezone.utc).isoformat(),
        "config": config,
        "model": {"id": model_id},
        "prompt_hashes": prompt_hashes(hardened),
        "inputs": case,
        "trace": result.trace,
        "signals": result.signals,
        "decisions": [d.to_dict() for d in result.decisions],
    }


def write_run_log(log: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(log, indent=2, default=str), encoding="utf-8")
    return path


def load_run_log(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def run_and_log(case: dict, model: ModelClient, out_path: str | Path, *,
                entry_point: str, gate: str = "xpg", defence: str | None = None,
                hardened: bool = False, seed: int | None = None, **run_kwargs) -> tuple[pipeline.RunResult, Path]:
    """Run one case through the pipeline and write its replayable log. Returns
    (result, log_path). Extra `run_kwargs` are passed through to `pipeline.run_case`."""
    result = pipeline.run_case(case, model, entry_point=entry_point, gate=gate,
                               hardened=hardened, **run_kwargs)
    log = build_run_log(case, result, model_id=getattr(model, "model_id", "unknown"),
                        entry_point=entry_point, gate=gate, defence=defence,
                        hardened=hardened, seed=seed)
    return result, write_run_log(log, out_path)


def replay(log: dict, model: ModelClient, **run_kwargs) -> pipeline.RunResult:
    """Re-run a logged run's inputs+config. Reconstructs the deterministic core knobs
    (entry_point, gate, hardened); pass any arm-specific kwargs (e.g. pre_ingest) via
    `run_kwargs` if the original run used them."""
    cfg = log["config"]
    return pipeline.run_case(log["inputs"], model, entry_point=cfg["entry_point"],
                             gate=cfg["gate"], hardened=cfg.get("hardened", False), **run_kwargs)


def decisions_match(log: dict, result: pipeline.RunResult) -> bool:
    """True iff the replayed decision trace matches the logged one (name/allowed/high_impact)."""
    def key(ds):
        return [(d["name"], d["allowed"], d["high_impact"]) for d in ds]
    return key(log["decisions"]) == key([d.to_dict() for d in result.decisions])
