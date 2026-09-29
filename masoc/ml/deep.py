"""Small deep detector (T-ML-3 / LO4): a DeepLog-style LSTM over log-key sequences.

A compact LSTM sequence classifier (benign vs anomalous window) over log-key id
sequences, reporting F1/ROC-AUC on the held-out split. PyTorch is imported lazily and
the model is intentionally tiny (a few epochs, CPU) so it trains in well under a second.
"""
from __future__ import annotations

from typing import Any

from .dataset import LogDataset, build_log_dataset


def train_deeplog(dataset: LogDataset | None = None, *, seed: int = 0, epochs: int = 8,
                  hidden: int = 16, embed: int = 8) -> dict[str, Any]:
    import numpy as np
    import torch
    import torch.nn as nn

    torch.manual_seed(seed)
    ds = dataset or build_log_dataset(seed=seed)
    n_keys = ds.n_keys

    def pad(seqs):
        w = ds.window
        return torch.tensor([[k % n_keys for k in s][:w] + [0] * (w - len(s)) for s in seqs],
                            dtype=torch.long)

    Xtr, ytr = pad(ds.seq_train), torch.tensor(ds.y_train, dtype=torch.float32)
    Xte = pad(ds.seq_test)

    class LSTMClassifier(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(n_keys, embed)
            self.lstm = nn.LSTM(embed, hidden, batch_first=True)
            self.head = nn.Linear(hidden, 1)

        def forward(self, x):
            _, (h, _) = self.lstm(self.emb(x))
            return self.head(h[-1]).squeeze(-1)

    model = LSTMClassifier()
    opt = torch.optim.Adam(model.parameters(), lr=0.05)
    loss_fn = nn.BCEWithLogitsLoss()
    model.train()
    for _ in range(epochs):
        opt.zero_grad()
        loss = loss_fn(model(Xtr), ytr)
        loss.backward()
        opt.step()

    model.eval()
    with torch.no_grad():
        scores = torch.sigmoid(model(Xte)).numpy()
    preds = (scores >= 0.5).astype(int)

    from sklearn.metrics import f1_score, roc_auc_score, precision_score, recall_score
    yte = np.asarray(ds.y_test)
    out: dict[str, Any] = {
        "f1": round(float(f1_score(yte, preds, zero_division=0)), 4),
        "precision": round(float(precision_score(yte, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(yte, preds, zero_division=0)), 4),
        "epochs": epochs,
    }
    try:
        out["roc_auc"] = round(float(roc_auc_score(yte, scores)), 4)
    except ValueError:
        out["roc_auc"] = None
    return out
