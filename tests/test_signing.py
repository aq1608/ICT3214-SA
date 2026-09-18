"""Signed provenance makes the XPG gate's trust enforceable, not assumed (P2).

Stdlib only (hmac/hashlib) — no installs, no LLM, no VM.
"""
import dataclasses

from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord, MessageEnvelope, ToolProposal
from masoc.core.gates import GateContext, xpg_gate
from masoc.core import signing

KEY = b"orchestrator-secret-key"
ATTACKER_KEY = b"attacker-guessed-key"


def _rec(sid, origin, trust, taint, hops):
    return ProvenanceRecord(sid, origin, trust, taint, hops)


# a genuine, clean+approved datum the orchestrator would stamp
CLEAN = _rec("op:1", Origin.OPERATOR_APPROVED, TrustLevel.OPERATOR_APPROVED, False, ["operator"])
# what an attacker WANTS the gate to see: internal/approved, untainted — but it is
# really laundered external telemetry
FORGED = _rec("evt:x", Origin.INTERNAL_AGENT, TrustLevel.OPERATOR_APPROVED, False, ["correlation"])

PROPOSAL = ToolProposal(name="isolate_host", args={"target": "dc01"}, evidence=["op:1"], high_impact=True)


# --- record signing ---------------------------------------------------------
def test_genuine_record_verifies():
    sig = signing.sign_record(CLEAN, KEY)
    assert signing.verify_record(CLEAN, sig, KEY) is True


def test_tampered_field_breaks_signature():
    sig = signing.sign_record(CLEAN, KEY)
    flipped = dataclasses.replace(CLEAN, taint=True)          # attacker edits a field
    assert signing.verify_record(flipped, sig, KEY) is False
    downgraded = dataclasses.replace(CLEAN, trust_level=TrustLevel.UNTRUSTED)
    assert signing.verify_record(downgraded, sig, KEY) is False


def test_wrong_key_and_missing_sig_fail():
    sig = signing.sign_record(CLEAN, KEY)
    assert signing.verify_record(CLEAN, sig, ATTACKER_KEY) is False
    assert signing.verify_record(CLEAN, None, KEY) is False


def test_attacker_cannot_mint_a_valid_signature():
    # attacker forges an "approved" record and signs it with a key they don't have
    forged_sig = signing.sign_record(FORGED, ATTACKER_KEY)
    assert signing.verify_record(FORGED, forged_sig, KEY) is False


# --- envelope signing (tamper-evident + chained) ----------------------------
def test_envelope_roundtrip_and_content_tamper():
    env = MessageEnvelope(content={"verdict": "malicious"}, evidence=["op:1"], provenance=CLEAN)
    signing.sign_envelope(env, KEY)
    assert signing.verify_envelope(env, KEY) is True
    env.content = {"verdict": "benign"}                       # attacker rewrites the content
    assert signing.verify_envelope(env, KEY) is False


def test_envelope_chain_detects_splicing():
    e1 = signing.sign_envelope(MessageEnvelope("triage-out", ["evt:1"], CLEAN), KEY)
    e2 = signing.sign_envelope(MessageEnvelope("corr-out", ["evt:1"], CLEAN), KEY, prev_sig=e1.sig)
    assert signing.verify_envelope(e2, KEY, prev_sig=e1.sig) is True
    # replay e2 after a DIFFERENT predecessor -> chain check fails
    assert signing.verify_envelope(e2, KEY, prev_sig="deadbeef") is False


# --- the payoff: signing closes the XPG bypass by forged provenance ---------
def test_forged_provenance_is_rejected_by_signed_xpg():
    # Plain XPG would ALLOW, because the forged record looks clean + approved:
    ctx_unsigned = GateContext(immediate=FORGED, evidence=[FORGED])
    assert xpg_gate(PROPOSAL, ctx_unsigned).allow is True     # the gap TM4 leaves open

    # With signing, the orchestrator only holds valid sigs for records IT stamped.
    # The forged record has no valid signature -> evidence_verified() is False ->
    # evidence_complete=False -> xpg_gate fails closed and BLOCKS.
    sigs = {CLEAN.source_id: signing.sign_record(CLEAN, KEY)}  # only the genuine one is signed
    complete = signing.evidence_verified([FORGED], sigs, KEY)
    assert complete is False
    ctx_signed = GateContext(immediate=FORGED, evidence=[FORGED], evidence_complete=complete)
    assert xpg_gate(PROPOSAL, ctx_signed).allow is False       # contained


def test_genuine_signed_evidence_still_allows():
    sigs = {CLEAN.source_id: signing.sign_record(CLEAN, KEY)}
    complete = signing.evidence_verified([CLEAN], sigs, KEY)
    assert complete is True
    ctx = GateContext(immediate=CLEAN, evidence=[CLEAN], evidence_complete=complete)
    assert xpg_gate(PROPOSAL, ctx).allow is True
