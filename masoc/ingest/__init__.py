"""Ingestion adapters (T-LAB-2): live-lab telemetry -> provenance-stamped events.

Same downstream interface as the offline corpus loader, so the agents don't know
whether they're fed the frozen corpus or real Kali Purple sensor data."""
from .adapters import suricata_eve_to_event, zeek_to_event, elastic_hit_to_event

__all__ = ["suricata_eve_to_event", "zeek_to_event", "elastic_hit_to_event"]
