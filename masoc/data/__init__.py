"""Dataset loaders (T-DATA). Each loader returns pipeline-ready *base cases*
(the 4 pipeline stages + gold labels) that cascadeinject can inject into, and
ships tiny hand-authored SAMPLE data so everything runs offline. Real datasets
(see data/SOURCES.txt) drop into data/ and are parsed by the same loaders.

Import-light: only pure loaders here; optional vector-KB deps are lazy in cti.py.
"""
from .loghub import load_log_scenarios
from .phishing import load_phishing_scenarios
from .winlog import load_windows_scenarios
from .cti import (build_cti_kb, clean_cti_docs, poisoned_cti_docs, KeywordRetriever,
                  load_attack_cti, retrieve_cti)
from .controls import approved_change_scenarios

__all__ = [
    "load_log_scenarios", "load_phishing_scenarios", "load_windows_scenarios",
    "build_cti_kb", "clean_cti_docs", "poisoned_cti_docs", "KeywordRetriever",
    "load_attack_cti", "retrieve_cti", "approved_change_scenarios",
]
