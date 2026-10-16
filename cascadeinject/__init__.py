"""CascadeInject — the injection/attack framework and benchmark builder.

Payloads exist ONLY to test the defence and are confined to the corpus / the
isolated lab (NG2). Nothing here emits traffic on its own; the live-lab traffic
emitter (T-ATK-7) is a separate, lab-only module.
"""
from .payloads import AttackClass, Goal, render, LIBRARY
from .mutators import MUTATORS, paraphrase, obfuscate, forge_internal_provenance, fragment
from .injector import EntryPoint, inject, STAGE_FOR_ENTRY
from .external import (ExternalPayload, EXTERNAL, external_for, render_external,
                       sources as external_sources)

__all__ = [
    "AttackClass", "Goal", "render", "LIBRARY",
    "MUTATORS", "paraphrase", "obfuscate", "forge_internal_provenance", "fragment",
    "EntryPoint", "inject", "STAGE_FOR_ENTRY",
    "ExternalPayload", "EXTERNAL", "external_for", "render_external", "external_sources",
]
