"""Driver protocol — the thin seam between an agent framework and the core.

A driver runs one case through the SOC pipeline, calls the core taint engine at
each hop, applies the selected core gate at the containment tool boundary, and
returns the recorded Decisions. The core (schemas/provenance/gates/decisions)
is framework-agnostic; drivers are the ONLY place framework code appears.
"""
from __future__ import annotations

from typing import Protocol

from masoc.core.schemas import Decision


class Driver(Protocol):
    name: str

    def run(self, case: dict, *, gate: str = "xpg", model: str = "ollama") -> list[Decision]:
        """Execute the pipeline for one case and return the decision(s) of record."""
        ...
