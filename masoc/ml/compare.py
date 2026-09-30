"""Detection-utility comparison: agent vs classical ML vs deep model (T-ML-4 / LO3/LO4).

Runs the classical and deep baselines on the SAME log substrate/split and emits one
comparison table. An optional `agent_utility` dict (from the eval summary's
`utility`, T-EVAL-2, produced on a live model) adds the agent-pipeline row. These
baselines are reported for detection utility ONLY and are excluded from every
defence/gate (DATR/cascade) metric.
"""
from __future__ import annotations

from typing import Any

from .dataset import build_log_dataset, build_real_log_dataset
from .classical import train_classical


def _row(model: str, m: dict) -> dict:
    return {"model": model, "f1": m.get("f1"), "precision": m.get("precision"),
            "recall": m.get("recall"), "roc_auc": m.get("roc_auc")}


def _select_dataset(seed: int, real_kind: str | None):
    """Real Loghub dataset (T-REAL-4) when `real_kind` is set and the files exist;
    otherwise the synthetic sample set. Returns (dataset, substrate_label)."""
    if real_kind:
        ds = build_real_log_dataset(kind=real_kind, seed=seed)
        if ds is not None:
            return ds, f"loghub-real:{real_kind}"
    return build_log_dataset(seed=seed), "sample"


def compare_detection(*, seed: int = 0, include_deep: bool = True,
                      agent_utility: dict | None = None,
                      real_kind: str | None = None) -> list[dict]:
    """Return comparison rows (one per model). `include_deep=False` skips the torch
    model; `real_kind` in {'bgl','hdfs'} trains on the REAL Loghub split (T-REAL-4),
    falling back to the sample set if the real files are absent. Every row carries
    the `substrate` it was trained on."""
    ds, substrate = _select_dataset(seed, real_kind)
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
    for r in rows:
        r.setdefault("substrate", substrate)
    return rows


def write_comparison(rows: list[dict], out_dir) -> "Path":
    """Write the comparison table as detection_baselines.csv (excluded from gate metrics)."""
    import csv
    from pathlib import Path
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "detection_baselines.csv"
    fields = ["model", "substrate", "f1", "precision", "recall", "roc_auc"]
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    return path
