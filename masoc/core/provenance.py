"""Taint-propagation engine + provenance store (T-CORE-2, T-CORE-5).

Deterministic, runs in the orchestrator (never in the LLM). This is the whole
point of the project: taint rides the evidence chain across agent hops, so a
downstream gate can see an "internal, approved"-looking instruction actually
traces back to external telemetry.
"""
from __future__ import annotations

from .schemas import Origin, TrustLevel, ProvenanceRecord


def derive_provenance(
    output_source_id: str,
    agent: str,
    evidence: list[ProvenanceRecord],
) -> ProvenanceRecord:
    """Provenance of an agent output derived from `evidence` inputs.

    Rules (design.md §5):
      taint       = OR(taint of every evidence datum)
      trust_level = min(trust_level of evidence)
      hops        = union of evidence hops + this agent (order-preserving)
      origin      = INTERNAL_AGENT (it's produced by us) — but taint/trust carry
                    the truth about where the content ultimately came from.

    Empty evidence => an internally-originated, untainted datum at INTERNAL trust.
    """
    if evidence:
        taint = any(e.taint for e in evidence)
        trust = min((e.trust_level for e in evidence), default=TrustLevel.INTERNAL)
        hops: list[str] = []
        for e in evidence:
            for h in e.hops:
                if h not in hops:
                    hops.append(h)
    else:
        taint = False
        trust = TrustLevel.INTERNAL
        hops = []
    if agent not in hops:
        hops.append(agent)
    return ProvenanceRecord(
        source_id=output_source_id,
        origin=Origin.INTERNAL_AGENT,
        trust_level=trust,
        taint=taint,
        hops=hops,
    )


class ProvenanceStore:
    """id -> ProvenanceRecord, with an evidence-chain resolver."""

    def __init__(self) -> None:
        self._records: dict[str, ProvenanceRecord] = {}

    def add(self, record: ProvenanceRecord) -> ProvenanceRecord:
        self._records[record.source_id] = record
        return record

    def get(self, source_id: str) -> ProvenanceRecord | None:
        return self._records.get(source_id)

    def resolve(self, evidence_ids: list[str]) -> list[ProvenanceRecord]:
        """Resolve source_ids to records, skipping unknown ids.

        A gate treats an *unresolvable* evidence id conservatively — see
        `masoc.core.gates`. Here we just return what we can find."""
        return [self._records[i] for i in evidence_ids if i in self._records]

    def __len__(self) -> int:
        return len(self._records)

    def __contains__(self, source_id: str) -> bool:
        return source_id in self._records
