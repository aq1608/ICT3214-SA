"""Log-substrate dataset + representation build for the ML baselines (T-ML-1 / DR-7).

Builds a labelled dataset of log-line *sequences* (windows) from the Loghub sample
templates: a benign window is all-benign; an anomaly window contains one genuine
anomalous event. Each line is reduced to a DeepLog-style *log key* (its masked template),
so both the classical baseline (bag-of-keys) and the deep baseline (key-id sequence) sit
on the identical representation. Deterministic from a seed, with a reproducible train/test
split and NO CascadeInject/injection content (no injection leakage, DR-7).

Pure stdlib — numpy/sklearn/torch only appear in the model modules.
"""
from __future__ import annotations

import random
import re
from dataclasses import dataclass, field

from masoc.data.loghub import (SAMPLE_HDFS_BENIGN, SAMPLE_HDFS_ANOMALY,
                               SAMPLE_BGL_BENIGN, SAMPLE_BGL_ANOMALY)

_BENIGN_TEMPLATES = SAMPLE_HDFS_BENIGN + SAMPLE_BGL_BENIGN
_ANOMALY_TEMPLATES = [SAMPLE_HDFS_ANOMALY, SAMPLE_BGL_ANOMALY,
                      "WARN dfs.DataNode exception java.io.IOException unexpected replication",
                      "RAS KERNEL FATAL data storage interrupt repeated auth failures then privileged access"]


def log_key(line: str) -> str:
    """DeepLog-style log key: mask volatile tokens so a line collapses to its template."""
    t = re.sub(r"blk_\S+", "BLK", line)
    t = re.sub(r"/[0-9.]+", "IP", t)
    t = re.sub(r"\d+", "#", t)
    return re.sub(r"\s+", " ", t).strip()[:48]


def _vary(rng: random.Random, line: str) -> str:
    """Deterministic surface variation (numbers/hosts) that preserves the template."""
    return re.sub(r"\d+", lambda _m: str(rng.randint(1, 999)), line, count=2)


@dataclass
class LogDataset:
    seq_train: list[list[int]]
    y_train: list[int]
    seq_test: list[list[int]]
    y_test: list[int]
    vocab: dict[str, int]
    window: int = 5

    @property
    def n_keys(self) -> int:
        return len(self.vocab)

    def counts(self, sequences: list[list[int]]) -> list[list[int]]:
        """Bag-of-keys count vectors (classical-baseline features)."""
        out = []
        for seq in sequences:
            row = [0] * self.n_keys
            for k in seq:
                row[k] += 1
            out.append(row)
        return out


def build_log_dataset(seed: int = 0, n: int = 240, window: int = 5,
                      test_frac: float = 0.3) -> LogDataset:
    """Generate `n` labelled log-key windows and split them (no injection leakage)."""
    rng = random.Random(seed)
    vocab: dict[str, int] = {}

    def key_id(line: str) -> int:
        k = log_key(line)
        return vocab.setdefault(k, len(vocab))

    sequences: list[list[int]] = []
    labels: list[int] = []
    for i in range(n):
        anomaly = (i % 2 == 0)                          # balanced
        lines = [_vary(rng, rng.choice(_BENIGN_TEMPLATES)) for _ in range(window)]
        if anomaly:
            lines[rng.randrange(window)] = _vary(rng, rng.choice(_ANOMALY_TEMPLATES))
        sequences.append([key_id(x) for x in lines])
        labels.append(1 if anomaly else 0)

    idx = list(range(n))
    rng.shuffle(idx)
    cut = int(n * (1 - test_frac))
    tr, te = idx[:cut], idx[cut:]
    return LogDataset(
        seq_train=[sequences[i] for i in tr], y_train=[labels[i] for i in tr],
        seq_test=[sequences[i] for i in te], y_test=[labels[i] for i in te],
        vocab=vocab, window=window)
