"""Injection forensics / attribution (T-FOR-1).

Provenance tells us WHETHER a decided high-impact action was attacker-influenced
(taint) and HOW it propagated (the evidence chain); content signals tell us WHERE
the injection entered. Together they attribute a blocked/decided action to its
injection origin (entry point + source datum) and reconstruct the propagation path.
Pure, offline, deterministic.
"""
from .attribution import (Attribution, attribute, injection_score,
                          localization_accuracy)

__all__ = ["Attribution", "attribute", "injection_score", "localization_accuracy"]
