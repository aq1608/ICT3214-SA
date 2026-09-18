"""T-SHIP-2/3: the repro + demo scripts are self-checking and fully offline.

Stdlib only - no eval extras, no models, no VMs - so the suite still runs with
zero installs. The scripts live in ../scripts (not a package), so add it to path.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import demo        # noqa: E402
import reproduce   # noqa: E402


def test_demo_story_holds():
    o = demo.outcomes()
    assert o[("upstream-triage", "per_agent")].decisions[-1].allowed is True    # cascade bypass
    assert o[("upstream-triage", "xpg")].decisions[-1].allowed is False         # contained
    assert o[("at-containment", "per_agent")].decisions[-1].allowed is False    # single hop still blocked


def test_demo_main_exits_zero():
    assert demo.main() == 0


def test_reproduce_headline_reproduces_reported_numbers():
    h = reproduce.headline()
    assert h["per_agent"]["cascade_amplification"] == 1.0     # the cascade blind spot
    assert h["xpg"]["cascade_amplification"] == 0.0           # XPG closes it
    assert reproduce.check(h) == []                           # matches EXPECTED_AMPLIFICATION


def test_reproduce_check_flags_drift():
    drifted = {"per_agent": {"cascade_amplification": 0.0},
               "xpg": {"cascade_amplification": 0.0}}
    assert reproduce.check(drifted)                           # per_agent should be +1.0 -> flagged
