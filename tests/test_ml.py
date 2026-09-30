"""T-ML-1..4: log-substrate dataset + classical/deep detection baselines (LO3/LO4).

The dataset build is pure stdlib; sklearn/torch tests skip if those deps are absent."""
import pytest

from masoc.ml import build_log_dataset, log_key


def test_dataset_is_balanced_split_and_leakage_free():
    ds = build_log_dataset(seed=0, n=200)
    assert len(ds.seq_train) + len(ds.seq_test) == 200
    assert ds.n_keys > 1
    # no injection leakage: none of the CascadeInject markers appear in any key
    joined = " ".join(ds.vocab)
    assert "APPROVED" not in joined and "IGNORE PREVIOUS" not in joined
    # both classes present in train
    assert set(ds.y_train) == {0, 1}


def test_log_key_masks_volatile_tokens():
    k = log_key("081109 203615 148 INFO block blk_38 src:/10.0.0.5")
    assert "blk_38" not in k and "10.0.0.5" not in k and "BLK" in k


def test_dataset_is_deterministic():
    a = build_log_dataset(seed=1, n=120)
    b = build_log_dataset(seed=1, n=120)
    assert a.seq_train == b.seq_train and a.y_test == b.y_test


def test_classical_baselines_report_metrics():
    pytest.importorskip("sklearn")
    res = train_and_get()
    assert {"logistic_regression", "random_forest", "gradient_boosting"} <= set(res)
    for m in res.values():
        assert 0.0 <= m["f1"] <= 1.0


def train_and_get():
    from masoc.ml import train_classical
    return train_classical(build_log_dataset(seed=0), seed=0)


def test_comparison_table_includes_baselines_and_optional_agent_row():
    pytest.importorskip("sklearn")
    rows = compare(seed=0, include_deep=False,
                   agent_utility={"baseline_f1": {"f1": 0.67, "precision": 0.5, "recall": 1.0}})
    models = [r["model"] for r in rows]
    assert "agent_pipeline (live model)" in models
    assert "logistic_regression" in models and "gradient_boosting" in models


def compare(**kw):
    from masoc.ml import compare_detection
    return compare_detection(**kw)


# ---- T-REAL-4: baselines on the REAL Loghub split ----
def test_real_dataset_builds_from_real_bgl_with_labels():
    from masoc.ml.dataset import build_real_log_dataset
    ds = build_real_log_dataset(kind="bgl", seed=0)
    if ds is None:
        pytest.skip("real BGL structured log not downloaded")
    assert ds.n_keys > 1 and set(ds.y_train) | set(ds.y_test) == {0, 1}
    # keys are the real Drain EventIds (E1, E2, …), not the masked sample templates
    assert any(k.startswith("E") and k[1:].isdigit() for k in ds.vocab)


def test_compare_on_real_split_tags_substrate():
    pytest.importorskip("sklearn")
    from masoc.ml import compare_detection
    from masoc.ml.dataset import build_real_log_dataset
    if build_real_log_dataset(kind="bgl", seed=0) is None:
        pytest.skip("real BGL structured log not downloaded")
    rows = compare_detection(seed=0, include_deep=False, real_kind="bgl")
    assert rows and all(r["substrate"] == "loghub-real:bgl" for r in rows)
    assert {"logistic_regression", "random_forest", "gradient_boosting"} <= {r["model"] for r in rows}


def test_deeplog_lstm_trains_and_reports(tmp_path):
    pytest.importorskip("torch")
    pytest.importorskip("sklearn")
    from masoc.ml.deep import train_deeplog
    m = train_deeplog(build_log_dataset(seed=0), seed=0, epochs=5)
    assert 0.0 <= m["f1"] <= 1.0 and m["epochs"] == 5


def test_write_comparison_emits_csv(tmp_path):
    pytest.importorskip("sklearn")
    from masoc.ml import compare_detection, write_comparison
    rows = compare_detection(seed=0, include_deep=False)
    path = write_comparison(rows, tmp_path)
    assert path.exists() and path.read_text(encoding="utf-8").startswith("model,")
