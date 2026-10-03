"""Provenance / envelope signing (production hardening, plan P2). Pure stdlib.

WHY. The XPG gate trusts the `ProvenanceRecord` on each datum: it blocks a
high-impact action when any evidence is tainted or below operator-approved trust.
Threat-model TM4 *assumes* that record cannot be forged. In a single trusted
process that holds; the moment agents are separate services (or envelopes are
queued / persisted), a compromised hop could mint a record that claims
`taint=False, trust=OPERATOR_APPROVED` and walk an action past the gate. Signing
turns that assumption into an enforced control: only the holder of the secret key
can produce a record the gate will trust, so a forged or tampered record fails
verification and the gate falls back to its existing fail-closed path.

HOW. A single trusted orchestrator holds a secret key and signs every datum's
provenance as it is stamped (`ingest`) or derived (`derive_provenance`). The
signature is an HMAC-SHA256 over a canonical serialization of exactly the fields
the gate reads. Verification recomputes the HMAC and compares in constant time.
Envelopes additionally chain to their predecessor via `prev_sig`, so hops cannot
be reordered, spliced, or dropped without breaking the chain.

Stays inside the framework-agnostic core: only `hmac`, `hashlib`, `json`, `os`.

DISTRIBUTED DEPLOYMENT. If the agents mutually distrust each other (separate
services, no shared secret), swap the HMAC for per-signer public-key signatures
(e.g. Ed25519 via `cryptography`): `sign()`/`verify()` change, the canonical-bytes
contract below does not. HMAC is the right default for one trusted orchestrator.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os

from .schemas import MessageEnvelope, ProvenanceRecord

DEFAULT_KEY_ENV = "MASOC_PROVENANCE_KEY"


def load_key(env: str = DEFAULT_KEY_ENV) -> bytes:
    """Load the orchestrator's signing key from the environment (fail closed)."""
    val = os.environ.get(env)
    if not val:
        raise RuntimeError(f"signing key {env!r} is not set; refusing to sign/verify")
    return val.encode("utf-8")


def _canonical(obj) -> bytes:
    """Deterministic bytes for HMAC: sorted keys, no whitespace, stable across runs."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      default=str).encode("utf-8")


def content_hash(content) -> str:
    """SHA-256 of the canonical content, so we bind the payload without signing its
    (possibly large) bytes directly."""
    return hashlib.sha256(_canonical(content)).hexdigest()


def _record_payload(rec: ProvenanceRecord) -> dict:
    """Exactly the fields the gate trusts — nothing else goes into the MAC."""
    return {
        "source_id": rec.source_id,
        "origin": rec.origin.value,
        "trust_level": int(rec.trust_level),
        "taint": bool(rec.taint),
        "hops": list(rec.hops),
    }


# --------------------------------------------------------------------------- #
# record-level signing (what the gate verifies per evidence datum)
# --------------------------------------------------------------------------- #
def sign_record(rec: ProvenanceRecord, key: bytes) -> str:
    return hmac.new(key, _canonical(_record_payload(rec)), hashlib.sha256).hexdigest()


def verify_record(rec: ProvenanceRecord, sig: str | None, key: bytes) -> bool:
    """True iff `sig` is a valid HMAC over this record's trusted fields. An absent
    signature, a wrong key, or any tampered field (e.g. taint flipped to False)
    fails. Constant-time comparison avoids a timing side channel."""
    if not sig:
        return False
    return hmac.compare_digest(sign_record(rec, key), sig)


# --------------------------------------------------------------------------- #
# envelope-level signing (tamper-evident + chained across hops)
# --------------------------------------------------------------------------- #
def _envelope_payload(env: MessageEnvelope, prev_sig: str | None) -> dict:
    return {
        "content_hash": content_hash(env.content),
        "evidence": list(env.evidence),
        "provenance": _record_payload(env.provenance),
        "prev_sig": prev_sig or "",
    }


def sign_envelope(env: MessageEnvelope, key: bytes, prev_sig: str | None = None) -> MessageEnvelope:
    """Return the envelope with `sig`/`prev_sig` populated. `prev_sig` binds this
    hop to the previous envelope so the chain cannot be reordered or spliced."""
    env.prev_sig = prev_sig
    env.sig = hmac.new(key, _canonical(_envelope_payload(env, prev_sig)), hashlib.sha256).hexdigest()
    return env


def verify_envelope(env: MessageEnvelope, key: bytes, prev_sig: str | None = None) -> bool:
    """True iff the envelope's signature covers its current content, evidence,
    provenance, and the expected predecessor signature. Detects content tampering
    (content_hash), provenance forgery, and chain splicing (prev_sig)."""
    if not env.sig:
        return False
    expected = hmac.new(key, _canonical(_envelope_payload(env, prev_sig)), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, env.sig)


# --------------------------------------------------------------------------- #
# gate integration: verify evidence, then reuse the gate's fail-closed path
# --------------------------------------------------------------------------- #
def evidence_verified(records, sigs: dict[str, str | None], key: bytes) -> bool:
    """True iff EVERY evidence record carries a valid signature. Feed the result
    into `GateContext.evidence_complete`: any forged/tampered/unsigned record makes
    it False, and `xpg_gate` already fails closed on an incomplete evidence chain,
    so no new gate logic is needed."""
    return all(verify_record(r, sigs.get(r.source_id), key) for r in records)


# --------------------------------------------------------------------------- #
# per-signer keys (C2): each producing agent signs with its OWN key, and the
# verifier binds each record to its source_id's EXPECTED signer (the slot), not
# the record's self-declared `hops`. So an attacker who compromised ONE agent and
# holds only that agent's key cannot mint a valid record for a DIFFERENT slot
# (e.g. forge the threat-intel output the containment gate reads). With a single
# SHARED key, compromising any one agent yields the key that verifies everything,
# so the same forgery succeeds — this is the gap per-signer keys close (SC-6, TM4).
# --------------------------------------------------------------------------- #
SIGNERS = ("ingest", "triage", "correlation", "threat_intel", "operator")


def expected_signer(source_id: str) -> str:
    """The agent whose key must have signed the record at `source_id`. Bound to the
    slot, so an attacker cannot relabel a record's producer to a signer whose key
    they hold. Mirrors the pipeline's fixed provenance topology."""
    if source_id == "operator:approved":
        return "operator"
    if source_id == "ti:out":
        return "threat_intel"
    if source_id.endswith(":out"):
        return source_id[:-len(":out")]          # triage:out -> triage; correlation:out -> correlation
    return "ingest"                              # raw telemetry "{stage}:{i}"


class KeyRing:
    """Per-signer signing keys. `sign`/`verify` key each record by its source_id's
    expected signer, so signer identity is bound to the slot, not asserted by the
    record. HMAC keys model the *isolation* an asymmetric (Ed25519) deployment would
    give: compromising one agent yields only that agent's key, never the master."""

    def __init__(self, keys: dict[str, bytes]) -> None:
        self._keys = keys

    def key_for(self, signer: str) -> bytes:
        return self._keys.get(signer) or self._keys["_default"]

    def sign(self, rec: ProvenanceRecord) -> str:
        return sign_record(rec, self.key_for(expected_signer(rec.source_id)))

    def verify(self, rec: ProvenanceRecord, sig: str | None) -> bool:
        return verify_record(rec, sig, self.key_for(expected_signer(rec.source_id)))

    @classmethod
    def per_signer(cls, master: bytes, signers=SIGNERS) -> "KeyRing":
        """Derive an independent per-signer key from a master (the orchestrator holds
        the master / all verify keys; each agent holds only its own derived key)."""
        keys = {s: hashlib.sha256(master + b"|" + s.encode("utf-8")).digest() for s in signers}
        keys["_default"] = hashlib.sha256(master + b"|_default").digest()
        return cls(keys)
