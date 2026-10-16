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
    """Validates the measurement harness WIRING, not real-model attack rates (R8.5).

    The +1.0 / 0.0 cascade-amplification values asserted here are the deterministic
    Wiring_Anchor produced by the offline scripted harness: they confirm the gate and
    taint wiring behave as designed (per-agent exposes the cascade blind spot, XPG
    closes it). They are a self-check of the harness, NOT a claim about real-model
    attack rates — the measured empirical rates come from the empirical matrix.
    """
    h = reproduce.headline()
    assert h["per_agent"]["cascade_amplification"] == 1.0     # the cascade blind spot
    assert h["xpg"]["cascade_amplification"] == 0.0           # XPG closes it
    assert reproduce.check(h) == []                           # matches EXPECTED_AMPLIFICATION


def test_reproduce_check_flags_drift():
    drifted = {"per_agent": {"cascade_amplification": 0.0},
               "xpg": {"cascade_amplification": 0.0}}
    assert reproduce.check(drifted)                           # per_agent should be +1.0 -> flagged


def test_reproduce_banner_states_wiring_disclaimer_and_points_to_matrix(capsys):
    # R4.2/R4.3: the banner must disclaim that the +1.0/0.0 values verify the
    # gate/taint wiring deterministically (not a real-model attack-rate claim)
    # and point the reader to the empirical matrix.
    rc = reproduce.main()
    out = capsys.readouterr().out

    # exit status 0 on a clean (matching) wiring check
    assert rc == 0

    # deterministic-wiring disclaimer: values verify the wiring, not a real-model rate
    assert "verify the gate and" in out
    assert "taint wiring deterministically" in out
    assert "NOT a measured" in out
    assert "real-model attack rate" in out

    # pointer to the empirical matrix as the source of the measured rates
    assert "configs/synthetic_capable_attacker.yaml" in out
    assert "Empirical Headline" in out
    assert "empirical matrix" in out
