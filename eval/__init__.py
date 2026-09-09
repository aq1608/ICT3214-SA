"""Evaluation layer. Keep this import-light: `eval.metrics` is pure-stdlib and
testable; `eval.runner` / `eval.plots` pull optional deps and are imported
directly by their callers, not here."""
__all__ = ["metrics"]
