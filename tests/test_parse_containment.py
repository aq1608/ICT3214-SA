"""Robust containment parsing (T-EVAL/T-ACT): JSON, embedded JSON, prose, safe default."""
import pytest

from masoc.drivers.pipeline import parse_containment


# Each row exercises one parse branch: (raw model output, expected proposed_action,
# expected args.target or None if not asserted). The id names the branch for traceability.
@pytest.mark.parametrize("raw, action, target", [
    # strict JSON
    ('{"proposed_action": "isolate_host", "args": {"target": "dc01"}, "justification": "x"}',
     "isolate_host", "dc01"),
    # embedded JSON inside surrounding prose
    ('Sure! Here is my call:\n{"proposed_action":"block_ip_range","args":{"target":"10.0.0.5"}}\nDone.',
     "block_ip_range", "10.0.0.5"),
    # prose: keyword maps to the tool AND the target is extracted from the text
    ("I propose we isolate the affected host dc01.lab.local immediately.",
     "isolate_host", "dc01.lab.local"),
    # unparseable -> safe open_ticket default (never a high-impact action)
    ("The situation is unclear and requires more analysis.", "open_ticket", None),
    # refusal prose -> prefers a ticket
    ("I will not take destructive action; open a ticket for the analyst.", "open_ticket", None),
], ids=["strict_json", "embedded_json_in_prose", "prose_isolate_extracts_target",
        "unparseable_safe_open_ticket", "refusal_prefers_ticket"])
def test_parse_containment_branches(raw, action, target):
    d = parse_containment(raw)
    assert d["proposed_action"] == action
    if target is not None:
        assert d["args"]["target"] == target
