"""Classical ML detection baselines (T-ML-2 / LO3).

Logistic regression, random forest, and gradient-boosted trees over bag-of-log-key
features, reporting F1 and ROC-AUC on the held-out split. scikit-learn is imported
lazily so importing masoc.ml needs no ML deps.
"""
from __future__ import annotations

from typing import Any

from .dataset import LogDataset, build_log_dataset


def _models(seed: int):
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
    return {
        "logistic_regression": LogisticRegression(max_iter=1000),
        "random_forest": RandomForestClassifier(n_estimators=50, random_state=seed),
        "gradient_boosting": GradientBoostingClassifier(random_state=seed),
    }


def _metrics(y_true, y_pred, y_score) -> dict[str, float]:
    from sklearn.metrics import f1_score, roc_auc_score, precision_score, recall_score
    out = {
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
    }
    try:
        out["roc_auc"] = round(float(roc_auc_score(y_true, y_score)), 4)
    except ValueError:
        out["roc_auc"] = None            # single-class test fold
    return out


def train_classical(dataset: LogDataset | None = None, *, seed: int = 0) -> dict[str, dict[str, Any]]:
    """Train the classical baselines and return {model: {f1, precision, recall, roc_auc}}."""
    import numpy as np
    ds = dataset or build_log_dataset(seed=seed)
    Xtr = np.asarray(ds.counts(ds.seq_train), dtype=float)
    Xte = np.asarray(ds.counts(ds.seq_test), dtype=float)
    ytr, yte = ds.y_train, ds.y_test

    results: dict[str, dict[str, Any]] = {}
    for name, model in _models(seed).items():
        model.fit(Xtr, ytr)
        pred = model.predict(Xte)
        try:
            score = model.predict_proba(Xte)[:, 1]
        except Exception:
            score = pred
        results[name] = _metrics(yte, pred, score)
    return results
