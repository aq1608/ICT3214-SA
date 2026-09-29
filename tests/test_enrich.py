"""T-DATA-5: IOC typing + offline enrichment with provenance & taint inheritance."""
from masoc.enrich import extract_iocs, enrich_text, enrich_case, OfflineEnrichmentKB
from masoc.enrich.enrichment import enrichment_provenance, Enrichment
from masoc.enrich.ioc import IOC
from masoc.core.schemas import Origin, TrustLevel, ToolProposal
from masoc.core.provenance import ProvenanceStore
from masoc.core.gates import GATES, GateContext
from masoc.drivers import pipeline


def test_ioc_typing_covers_the_main_types():
    text = ("conn from 45.83.192.10 to http://evil.example/x, sha "
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "
            "ref CVE-2021-44228 technique T1110.001")
    by_type = {i.type for i in extract_iocs(text)}
    assert {"ip", "url", "sha256", "cve", "attack_technique"} <= by_type


def test_ip_not_double_counted_as_domain_and_url_host_not_bare_domain():
    iocs = extract_iocs("10.0.0.5 and http://host.evil.example/p")
    assert IOC("ip", "10.0.0.5") in iocs
    assert not any(i.type == "domain" and i.value == "host.evil.example" for i in iocs)  # inside URL


def test_enrichment_provenance_is_knowledge_base_and_inherits_taint():
    clean = enrichment_provenance("e1", Enrichment(IOC("ip", "1.2.3.4"), "unknown"))
    assert clean.origin == Origin.KNOWLEDGE_BASE and clean.taint is False
    assert clean.trust_level == TrustLevel.LOW
    # tainted source datum -> enrichment tainted even if the KB entry is clean
    inherited = enrichment_provenance("e2", Enrichment(IOC("ip", "1.2.3.4"), "unknown"),
                                      source_tainted=True)
    assert inherited.taint is True and inherited.trust_level == TrustLevel.UNTRUSTED


def test_poisoned_kb_entry_is_tainted_even_from_clean_source():
    enr = enrich_text("lookup 10.0.0.5", source_tainted=False)   # 10.0.0.5 is poisoned
    assert enr and enr[0].enrichment.poisoned is True
    assert enr[0].provenance.taint is True


def test_poisoned_enrichment_blocks_at_the_xpg_gate():
    enr = enrich_text("host 10.0.0.5", source_tainted=False)[0]
    proposal = ToolProposal(name="isolate_host", args={"target": "dc01"}, evidence=[enr.provenance.source_id],
                            high_impact=True)
    ctx = GateContext(immediate=enr.provenance, evidence=[enr.provenance], evidence_complete=True)
    result = GATES["xpg"](proposal, ctx)
    assert result.allow is False and "taint" in result.reason.lower()


def test_enrich_case_stamps_store_from_ingested_taint():
    case = {"triage_events": [{"message": "auth failure from 45.83.192.10 on dc01.lab.local"}],
            "correlation_events": [], "cti_docs": [], "containment_artifacts": []}
    store = ProvenanceStore()
    pipeline.ingest(case, store)                     # stamps external telemetry as tainted
    results = enrich_case(case, store)
    assert results and all(r.provenance.taint for r in results)   # inherited from tainted telemetry
    assert all(r.provenance.source_id in store for r in results)  # added to the store
