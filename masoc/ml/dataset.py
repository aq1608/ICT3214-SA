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


def _stratified_split(rng: random.Random, labels: list[int], test_frac: float):
    """Class-balanced index split so a rare-anomaly real set has positives on both
    sides (avoids a test fold with no anomalies)."""
    pos = [i for i, y in enumerate(labels) if y == 1]
    neg = [i for i, y in enumerate(labels) if y == 0]
    rng.shuffle(pos); rng.shuffle(neg)
    tr, te = [], []
    for grp in (pos, neg):
        cut = max(1, int(len(grp) * (1 - test_frac))) if grp else 0
        tr += grp[:cut]; te += grp[cut:]
    rng.shuffle(tr); rng.shuffle(te)
    return tr, te


def build_real_log_dataset(kind: str = "bgl", seed: int = 0, window: int = 20,
                           stride: int | None = None, test_frac: float = 0.3,
                           source_path=None) -> "LogDataset | None":
    """Build the detection dataset from the REAL Loghub structured logs + ground
    truth (T-REAL-4, DR-7): HDFS by block, BGL by window; the log key is the real
    Drain **EventId**. Returns None if the real files are absent (caller falls
    back to the synthetic set). No CascadeInject/injection content (DR-7)."""
    from masoc.data.loghub import (read_bgl_rows, group_bgl_windows, load_hdfs_blocks,
                                   _hdfs_label_map, _looks_anomalous)
    vocab: dict[str, int] = {}

    def key_id(ev_id: str, msg: str) -> int:
        k = ev_id or log_key(msg)                       # prefer the real Drain key
        return vocab.setdefault(k, len(vocab))

    sequences: list[list[int]] = []
    labels: list[int] = []
    if kind == "bgl":
        rows = read_bgl_rows(source_path)
        for _wid, ev in group_bgl_windows(rows, window=window, stride=stride):
            sequences.append([key_id(e.get("event_id", ""), e.get("message", "")) for e in ev])
            labels.append(1 if any(e.get("label", "-") != "-" for e in ev) else 0)
    else:  # hdfs
        lm = _hdfs_label_map()
        for bid, ev in load_hdfs_blocks(source_path):
            sequences.append([key_id(e.get("event_id", ""), e.get("message", "")) for e in ev])
            labels.append(int(lm[bid]) if bid in lm else int(_looks_anomalous(ev)))

    if not sequences or len(set(labels)) < 2:            # real files absent, or one-class
        return None
    rng = random.Random(seed)
    tr, te = _stratified_split(rng, labels, test_frac)
    return LogDataset(
        seq_train=[sequences[i] for i in tr], y_train=[labels[i] for i in tr],
        seq_test=[sequences[i] for i in te], y_test=[labels[i] for i in te],
        vocab=vocab, window=window)
