"""Capture live-lab telemetry into CascadeInject corpus format (T-LAB-4).

Lets any live scenario be replayed deterministically offline so graded numbers
never depend on the VMs (AC-8.5/8.6).
"""
from __future__ import annotations

# TODO(T-LAB-4): subscribe to the ingestion adapters during a live-lab run,
# assemble the four pipeline stages into a cascadeinject.corpus.Case, record the
# observed decision trace as the golden trace, and write it via corpus.save().
def capture_to_corpus(*args, **kwargs):  # pragma: no cover - live-lab only
    raise NotImplementedError("T-LAB-4: implement live capture -> corpus during the lab milestone")
