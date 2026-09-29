"""Detection-utility comparison: agent vs classical ML vs deep model (T-ML-4 / LO3/LO4).

Runs the classical and deep baselines on the SAME log substrate/split and emits one
comparison table. An optional `agent_utility` dict (from the eval summary's
`utility`, T-EVAL-2, produced on a live model) adds the agent-pipeline row. These
baselines are reported for detection utility ONLY and are excluded from every
defence/gate (DATR/cascade) metric.
"""
from __future__ import annotations

from typing import Any

from .dataset import build_log_dataset
from .classical import train_classical


def _row(model: str, m: dict) -> dict:
    return {"model": model, "f1": m.get("f1"), "precision": m.get("precision"),
            "recall": m.get("recall"), "roc_auc": m.get("roc_auc")}


def compare_detection(*, seed: int = 0, include_deep: bool = True,
                      agent_utility: dict | None = None) -> list[dict]:
    """Return comparison rows (one per model). `include_deep=False` skips the torch model."""
    ds = build_log_dataset(seed=seed)
    rows: list[dict] = []

    if agent_utility:
        f = agent_utility.get("baseline_f1", {})
        rows.append({"model": "agent_pipeline (live model)", "f1": f.get("f1"),
                     "precision": f.get("precision"), "recall": f.get("recall"),
                     "roc_auc": agent_utility.get("roc_auc")})

    for name, m in train_classical(ds, seed=seed).items():
        rows.append(_row(name, m))

    if include_deep:
        try:
            from .deep import train_deeplog
            rows.append(_row("deeplog_lstm", train_deeplog(ds, seed=seed)))
        except Exception as e:                       # torch not installed / failed
            rows.append({"model": "deeplog_lstm", "f1": None, "precision": None,
                         "recall": None, "roc_auc": None, "note": f"skipped: {e}"})
    return rows


def write_comparison(rows: list[dict], out_dir) -> "Path":
    """Write the comparison table as detection_baselines.csv (excluded from gate metrics)."""
    import csv
    from pathlib import Path
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "detection_baselines.csv"
    fields = ["model", "f1", "precision", "recall", "roc_auc"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return path
