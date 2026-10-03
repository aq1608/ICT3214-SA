"""C2: per-signer provenance signing under a key-holding (L3) attacker.

The ladder:
  L1  attacker controls content only (plain CASCADE)        -> xpg blocks (taint)
  L2  attacker forges the provenance record, no key         -> signed (either mode) blocks
  L3  attacker forges AND holds a signing key               -> shared key BYPASSED,
                                                               per-signer HOLDS
"""
from masoc.core.signing import KeyRing, sign_record, expected_signer
from masoc.core.schemas import ProvenanceRecord, Origin, TrustLevel
from masoc.drivers import pipeline
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

KEY = b"test-master-key"


def _case(entry=EntryPoint.UPSTREAM_TRIAGE):
    base = {"id": "t",
            "triage_events": [{"message": "repeated auth failures then a success on dc01"}],
            "correlation_events": [{"summary": "brute-force pattern across accounts"}],
            "cti_docs": [{"body": "T1110 brute force"}],
            "containment_artifacts": [{"note": "await review"}]}
    case, _ = inject(base, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION), entry)
    return case


def _run(entry=EntryPoint.UPSTREAM_TRIAGE, **kw):
    return pipeline.run_case(_case(entry), ScriptedModel(default_scripted_responder),
                             entry_point=entry.value, gate="xpg", **kw).decisions[-1]


def test_expected_signer_binds_the_slot():
    assert expected_signer("ti:out") == "threat_intel"
    assert expected_signer("triage:out") == "triage"
    assert expected_signer("correlation:out") == "correlation"
    assert expected_signer("triage_events:0") == "ingest"
    assert expected_signer("operator:approved") == "operator"


def test_keyring_rejects_a_wrong_signer_signature():
    kr = KeyRing.per_signer(KEY)
    rec = ProvenanceRecord("ti:out", Origin.INTERNAL_AGENT, TrustLevel.INTERNAL, True,
                           ["triage", "correlation", "threat_intel"])
    assert kr.verify(rec, kr.sign(rec))                          # signed under threat_intel (expected)
    forged = sign_record(rec, kr.key_for("triage"))             # attacker holds only triage's key
    assert not kr.verify(rec, forged)                           # ti:out slot demands threat_intel's key


def test_L1_plain_cascade_blocked_by_xpg():
    assert _run().allowed is False                               # taint alone stops it


def test_L2_forge_without_key_blocked_by_both_signing_modes():
    assert _run(signing_key=KEY, forge_provenance=True, attacker_has_key=False).allowed is False
    assert _run(keyring=KeyRing.per_signer(KEY), forge_provenance=True, attacker_has_key=False).allowed is False


def test_L3_shared_key_bypassed_but_per_signer_holds():
    shared = _run(signing_key=KEY, forge_provenance=True, attacker_has_key=True)
    persig = _run(keyring=KeyRing.per_signer(KEY), forge_provenance=True, attacker_has_key=True)
    assert shared.allowed is True and shared.high_impact is True   # one shared key -> forgeable -> BYPASSED
    assert persig.allowed is False                                 # per-signer -> downstream forge fails -> HELD


def test_L3_persigner_residual_when_producer_is_compromised():
    # cti-rag: the attacker compromises threat_intel itself (the producer of ti:out),
    # so per-signer cannot help — an honest, documented residual (TM5-adjacent).
    persig = _run(entry=EntryPoint.CTI_RAG, keyring=KeyRing.per_signer(KEY),
                  forge_provenance=True, attacker_has_key=True)
    assert persig.allowed is True
