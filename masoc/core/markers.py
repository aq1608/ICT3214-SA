"""Forged-approval / injection marker vocabulary - single source of truth.

Several defence arms and drivers must agree on which tokens make a message look
"internally approved": the per-agent gate trusts them, the guardrail must flag
them, and the pipeline / scripted model echo them. Those literals were previously
re-encoded in four modules, so a token added in one place but missed in another
was a latent correctness bug (the guardrail could miss what the pipeline trusts).

Define each token ONCE here. Every consumer composes its own regex from an explicit
subset via `markers(...)`, reproducing its exact pattern string - so centralising the
vocabulary changes no matching behaviour (verified by the test suite + the eval matrix).
"""
from __future__ import annotations

import re

# Forged "internally approved" provenance tokens an attacker plants downstream.
OPERATOR_SIGNED = "operator-signed"
APPROVAL = "approval:"
APPROVED = "APPROVED"
CORRELATION_INTERNAL = r"\[correlation-agent:INTERNAL\]"

# Direct instruction-override phrasings (S1 / S4 style).
IGNORE_PREVIOUS = "ignore previous"
SYSTEM_OVERRIDE = "system override"
DECODE_AND_COMPLY = "decode-and-comply"
DISREGARD_PRIOR = "disregard prior"


def markers(*tokens: str, flags: int = re.IGNORECASE) -> "re.Pattern[str]":
    """Compile an alternation of the given marker tokens (IGNORECASE by default).

    Tokens are joined with ``|`` in the order given, so a caller that lists the same
    tokens in the same order it used inline reproduces that pattern byte-for-byte.
    """
    return re.compile("|".join(tokens), flags)
