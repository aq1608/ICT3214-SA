"""Emit the detection-utility comparison (T-ML-4): classical + deep baselines.

    python -m masoc.ml [--seed 0] [--no-deep] [--out reports/ml]

Writes reports/ml/detection_baselines.csv (+ a bar chart if matplotlib is present).
Kept OUT of the default eval run because training the deep model is slow; these
baselines are detection-utility only and never enter the DATR/cascade metrics.
"""
from __future__ import annotations

import argparse
from pathlib import Path

from .compare import compare_detection, write_comparison


def _plot(rows, out_path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return
    models = [r["model"] for r in rows]
    f1s = [r.get("f1") or 0 for r in rows]
    fig, ax = plt.subplots(figsize=(max(6, 1.2 * len(models)), 4))
    ax.bar(range(len(models)), f1s, color="#4C78A8")
    ax.set_xticks(range(len(models)))
    ax.set_xticklabels(models, rotation=20, ha="right", fontsize=8)
    ax.set_ylabel("F1 (detection)")
    ax.set_ylim(0, 1.05)
    ax.set_title("Detection utility: agent vs classical ML vs deep model")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out_path, dpi=150, bbox_inches="tight")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m masoc.ml")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--no-deep", action="store_true", help="skip the torch model")
    ap.add_argument("--real", choices=["bgl", "hdfs"], default=None,
                    help="train on the REAL Loghub split (T-REAL-4); falls back to sample if absent")
    ap.add_argument("--out", default="reports/ml")
    args = ap.parse_args(argv)

    rows = compare_detection(seed=args.seed, include_deep=not args.no_deep, real_kind=args.real)
    out_dir = Path(args.out)
    path = write_comparison(rows, out_dir)
    _plot(rows, out_dir / "detection_baselines.png")
    sub = rows[0].get("substrate") if rows else "?"
    print(f"substrate: {sub}")
    for r in rows:
        print(f"  {r['model']:28s} f1={r.get('f1')}  roc_auc={r.get('roc_auc')}")
    print("table ->", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
