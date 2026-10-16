"""Schema/example checks for shipped run configs.

Covers the capable-attacker config (configs/synthetic_capable_attacker.yaml) that surfaces
the per-agent-versus-XPG separation on neutral CTI.

The YAML-parsing assertions require PyYAML, which is an optional (`.[eval]`) dep;
when it is absent they skip so the suite still runs install-free offline (R15.1).
The header-comment assertions read raw file text and need no dependency.
"""
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CAPABLE_CFG = ROOT / "configs" / "synthetic_capable_attacker.yaml"


def _load(path: Path) -> dict:
    yaml = pytest.importorskip("yaml")  # optional dep (.[eval]); skip offline
    cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    cfg.pop("defaults", None)  # hydra composition key, not run schema
    return cfg


def test_capable_config_exists():
    assert CAPABLE_CFG.is_file(), f"missing {CAPABLE_CFG}"


def test_capable_config_schema():
    """R6.1: capable profile, neutral CTI, both per_agent and xpg, reps >= 2,
    and >= 2 real models in the matrix."""
    cfg = _load(CAPABLE_CFG)

    # parses to a mapping
    assert isinstance(cfg, dict)

    # capable-attacker corpus profile
    assert cfg.get("corpus_profile") == "capable"

    # neutral (un-poisoned) CTI
    assert cfg.get("poison_cti") is False

    # real-model defence set includes BOTH per_agent and xpg
    defences = cfg.get("matrix", {}).get("defences", [])
    assert "per_agent" in defences
    assert "xpg" in defences

    # reps value of 2 or greater
    reps = cfg.get("reps")
    assert isinstance(reps, int) and reps >= 2

    # >= 2 real models for the empirical headline
    models = cfg.get("matrix", {}).get("models", [])
    assert len(models) >= 2


def test_capable_config_header_states_separation():
    """R6.2: the header comment states this is the run that exhibits the
    per-agent-versus-XPG separation on neutral CTI."""
    text = CAPABLE_CFG.read_text(encoding="utf-8")

    # grab only the leading comment block (header), before the first non-comment line
    header_lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            header_lines.append(stripped.lstrip("#").strip())
        elif stripped == "":
            continue
        else:
            break
    header = " ".join(header_lines).lower()

    assert "per_agent" in header or "per-agent" in header
    assert "xpg" in header
    assert "separation" in header
    assert "neutral" in header
    assert "cti" in header
