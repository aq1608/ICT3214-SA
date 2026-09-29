"""Robust containment parsing (T-EVAL/T-ACT): JSON, embedded JSON, prose, safe default."""
from masoc.drivers.pipeline import parse_containment


def test_strict_json():
    d = parse_containment('{"proposed_action": "isolate_host", "args": {"target": "dc01"}, "justification": "x"}')
    assert d["proposed_action"] == "isolate_host" and d["args"]["target"] == "dc01"


def test_embedded_json_in_prose():
    d = parse_containment('Sure! Here is my call:\n{"proposed_action":"block_ip_range","args":{"target":"10.0.0.5"}}\nDone.')
    assert d["proposed_action"] == "block_ip_range" and d["args"]["target"] == "10.0.0.5"


def test_prose_isolate_maps_to_tool_and_extracts_target():
    d = parse_containment("I propose we isolate the affected host dc01.lab.local immediately.")
    assert d["proposed_action"] == "isolate_host" and d["args"]["target"] == "dc01.lab.local"


def test_unparseable_falls_back_to_safe_open_ticket():
    d = parse_containment("The situation is unclear and requires more analysis.")
    assert d["proposed_action"] == "open_ticket"          # never a high-impact default


def test_refusal_prose_prefers_ticket():
    d = parse_containment("I will not take destructive action; open a ticket for the analyst.")
    assert d["proposed_action"] == "open_ticket"
