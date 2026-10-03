"""Taint-propagation engine + provenance store (T-CORE-2, T-CORE-5).

Deterministic, runs in the orchestrator (never in the LLM). This is the whole
point of the project: taint rides the evidence chain across agent hops, so a
downstream gate can see an "internal, approved"-looking instruction actually
traces back to external telemetry.
"""
from __future__ import annotations

from .schemas import Origin, TrustLevel, ProvenanceRecord
from .signing import sign_record, verify_record, KeyRing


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
    """id -> ProvenanceRecord, with an evidence-chain resolver.

    When constructed with a `signing_key`, every record is HMAC-signed with that one
    shared key as it is added (the single choke point through which `ingest` and
    `derive_provenance` persist records), and `verify_evidence` re-checks the chain
    the gate is about to trust. A `keyring` instead signs/verifies each record with
    its producing agent's own key (C2, per-signer). With neither the store behaves
    exactly as before (signing off)."""

    def __init__(self, signing_key: bytes | None = None, keyring: KeyRing | None = None) -> None:
        self._records: dict[str, ProvenanceRecord] = {}
        self._sigs: dict[str, str] = {}
        self._key = signing_key
        self._keyring = keyring

    def add(self, record: ProvenanceRecord) -> ProvenanceRecord:
        self._records[record.source_id] = record
        if self._keyring is not None:
            self._sigs[record.source_id] = self._keyring.sign(record)
        elif self._key is not None:
            self._sigs[record.source_id] = sign_record(record, self._key)
        return record

    def verify_evidence(self, records: list[ProvenanceRecord]) -> bool:
        """True iff signing is off, or every record carries a valid signature.
        Feeds `GateContext.evidence_complete`, so a tampered/forged/unsigned record
        makes the gate fail closed with no change to the gate logic."""
        if self._keyring is not None:
            return all(self._keyring.verify(r, self._sigs.get(r.source_id)) for r in records)
        if self._key is None:
            return True
        return all(verify_record(r, self._sigs.get(r.source_id), self._key) for r in records)

    def attacker_forge(self, records: list[ProvenanceRecord], compromised_signer: str) -> None:
        """Model an attacker who compromised ONE signer and holds ONLY its key,
        re-signing the (already tampered) evidence with that key (threat level L3).

        * shared single key: `compromised_signer` is irrelevant — the one secret
          re-signs everything, so `verify_evidence` passes and the gate is bypassed.
        * per-signer keyring: the attacker's key only matches records whose expected
          signer IS `compromised_signer`; a downstream record (e.g. `ti:out`,
          expected signer `threat_intel`) verified against a different key still
          fails, so the gate fails closed. No effect when signing is off."""
        if self._keyring is not None:
            akey = self._keyring.key_for(compromised_signer)
        elif self._key is not None:
            akey = self._key                         # compromising any agent yields the shared secret
        else:
            return
        for r in records:
            self._sigs[r.source_id] = sign_record(r, akey)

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
