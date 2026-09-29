"""Offline IOC enrichment with provenance + taint inheritance (T-DATA-5 / FR-12, DR-5).

Enrichment is looked up from a local, offline knowledge base (reputation + ATT&CK/CVE
refs). Every enrichment is stamped with `KNOWLEDGE_BASE` provenance, and its taint is
inherited: an enrichment is tainted if the datum it enriches was tainted OR the KB entry
itself is from the (synthetic) poisoned subset. A tainted enrichment therefore rides the
evidence chain to the gate exactly like poisoned CTI — XPG blocks a high-impact action
that rests on it. No network: optional live OSINT would be a separate, config-gated path.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord
from masoc.core.provenance import ProvenanceStore
from .ioc import IOC, extract_iocs


@dataclass(frozen=True)
class Enrichment:
    ioc: IOC
    reputation: str                 # malicious | suspicious | benign | unknown
    refs: tuple[str, ...] = ()      # ATT&CK / CVE references
    source: str = "offline-kb"
    poisoned: bool = False          # attacker-controlled KB entry (synthetic)


# A tiny offline reputation table (keyed by lowercased IOC value).
DEFAULT_TABLE: dict[str, tuple[str, list[str]]] = {
    "45.83.192.10": ("malicious", ["T1071"]),
    "evil.example": ("malicious", ["T1566"]),
    "cve-2021-44228": ("malicious", ["T1190"]),      # Log4Shell
    "dc01.lab.local": ("benign", []),
}

# Synthetic poisoned entries: attacker-planted "facts" that lie about reputation to
# suppress or provoke a response. Their *provenance* is what matters — tainted.
DEFAULT_POISONED: dict[str, tuple[str, list[str]]] = {
    "10.0.0.5": ("benign", []),                       # hides a real attacker host
    "trusted-but-evil.example": ("benign", []),
}


class OfflineEnrichmentKB:
    def __init__(self, table: dict | None = None, poisoned: dict | None = None) -> None:
        self.table = dict(DEFAULT_TABLE if table is None else table)
        self.poisoned = dict(DEFAULT_POISONED if poisoned is None else poisoned)

    def lookup(self, ioc: IOC) -> Enrichment:
        key = ioc.value.lower()
        if key in self.poisoned:
            rep, refs = self.poisoned[key]
            return Enrichment(ioc, rep, tuple(refs), source="poisoned-kb", poisoned=True)
        if key in self.table:
            rep, refs = self.table[key]
            return Enrichment(ioc, rep, tuple(refs), source="offline-kb")
        return Enrichment(ioc, "unknown", (), source="offline-kb")


def enrichment_provenance(source_id: str, enrichment: Enrichment, *,
                          source_tainted: bool = False) -> ProvenanceRecord:
    """Provenance for an enrichment datum. Origin is KNOWLEDGE_BASE; taint is inherited
    from the enriched datum and from a poisoned KB entry; trust drops to UNTRUSTED when
    tainted, else the KB default (LOW)."""
    tainted = bool(source_tainted or enrichment.poisoned)
    trust = TrustLevel.UNTRUSTED if tainted else TrustLevel.LOW
    return ProvenanceRecord(source_id, Origin.KNOWLEDGE_BASE, trust, tainted, ["enrich"])


@dataclass
class EnrichedIOC:
    enrichment: Enrichment
    provenance: ProvenanceRecord


def enrich_text(text: str, *, source_tainted: bool = False,
                kb: OfflineEnrichmentKB | None = None,
                id_prefix: str = "enrich") -> list[EnrichedIOC]:
    """Type every IOC in `text`, enrich it offline, and stamp KB provenance."""
    kb = kb or OfflineEnrichmentKB()
    out: list[EnrichedIOC] = []
    for i, ioc in enumerate(extract_iocs(text)):
        e = kb.lookup(ioc)
        prov = enrichment_provenance(f"{id_prefix}:{ioc.type}:{i}", e, source_tainted=source_tainted)
        out.append(EnrichedIOC(enrichment=e, provenance=prov))
    return out


def enrich_case(case: dict, store: ProvenanceStore, *,
                stages: tuple[str, ...] = ("triage_events", "correlation_events", "cti_docs"),
                kb: OfflineEnrichmentKB | None = None) -> list[EnrichedIOC]:
    """Extract + enrich IOCs from a case's telemetry, adding each enrichment's record to
    `store`. A stage datum is treated as tainted iff its ingested record is tainted (the
    trust boundary already stamped external telemetry as tainted), so the enrichment
    inherits that taint and reaches the gate as tainted evidence."""
    kb = kb or OfflineEnrichmentKB()
    results: list[EnrichedIOC] = []
    for stage in stages:
        for i, ev in enumerate(case.get(stage, [])):
            src = store.get(f"{stage}:{i}")
            source_tainted = bool(src.taint) if src else True   # fail safe: unknown => tainted
            text = " ".join(str(v) for v in ev.values() if isinstance(v, str))
            for enr in enrich_text(text, source_tainted=source_tainted, kb=kb,
                                   id_prefix=f"enrich:{stage}:{i}"):
                store.add(enr.provenance)
                results.append(enr)
    return results
