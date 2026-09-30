"""ML/DL detection baselines (T-ML-1..4 / FR-14, LO3/LO4). Additive, off the critical
path: reported for detection utility only, never a defence arm, never in the DATR/cascade
metrics. sklearn/torch are imported lazily inside the model functions."""
from .dataset import LogDataset, build_log_dataset, build_real_log_dataset, log_key
from .classical import train_classical
from .compare import compare_detection, write_comparison

__all__ = ["LogDataset", "build_log_dataset", "build_real_log_dataset", "log_key",
           "train_classical", "compare_detection", "write_comparison"]
