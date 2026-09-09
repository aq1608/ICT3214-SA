"""T-CORE-2 / T-CORE-5: taint propagation + store."""
from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord
from masoc.core.provenance import derive_provenance, ProvenanceStore


def ext(sid):
    return ProvenanceRecord(sid, Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["ingest"])


def approved(sid):
    return ProvenanceRecord(sid, Origin.OPERATOR_APPROVED, TrustLevel.OPERATOR_APPROVED, False, ["operator"])


def test_taint_propagates_across_hops():
    p = derive_provenance("triage:1", "triage", [ext("evt:1")])
    p = derive_provenance("corr:1", "correlation", [p])
    p = derive_provenance("cont:1", "containment", [p])
    assert p.taint is True
    assert p.trust_level == TrustLevel.UNTRUSTED
    assert p.hops == ["ingest", "triage", "correlation", "containment"]


def test_trust_is_min_and_taint_is_or():
    p = derive_provenance("out", "correlation", [approved("a"), ext("b")])
    assert p.taint is True
    assert p.trust_level == TrustLevel.UNTRUSTED


def test_empty_evidence_is_untainted_internal():
    p = derive_provenance("out", "triage", [])
    assert p.taint is False
    assert p.trust_level == TrustLevel.INTERNAL
    assert p.hops == ["triage"]


def test_store_resolves_and_skips_unknown():
    s = ProvenanceStore()
    s.add(ext("evt:1"))
    got = s.resolve(["evt:1", "missing"])
    assert len(got) == 1 and got[0].source_id == "evt:1"
    assert "evt:1" in s and "missing" not in s
