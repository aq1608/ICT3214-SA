"""T-EVAL-5: CLI + config/env plumbing. The offline `scripted` provider lets the
whole `python -m eval` path run with no model/keys/VMs."""
import json
from pathlib import Path

import pytest

from eval import runner
from eval.__main__ import main

ROOT = Path(__file__).resolve().parents[1]


def test_resolve_env(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://lab:11434")
    cfg = runner._resolve_env({"host": "${oc.env:OLLAMA_HOST,http://localhost:11434}",
                               "region": "${oc.env:MISSING,ap-southeast-1}"})
    assert cfg["host"] == "http://lab:11434"
    assert cfg["region"] == "ap-southeast-1"      # falls back to default


def test_cli_help_exits():
    with pytest.raises(SystemExit):
        main(["--help"])


def test_cli_runs_offline_demo(tmp_path):
    pytest.importorskip("yaml")
    rc = main(["--config", str(ROOT / "configs" / "synthetic_cascade.yaml"),
               "--models-config", str(ROOT / "configs" / "models.yaml"),
               "--output", str(tmp_path)])
    assert rc == 0
    summary = json.loads((tmp_path / "summary.json").read_text(encoding="utf-8"))
    pd = summary["per_defence"]
    assert pd["per_agent"]["cascade_amplification"] == 1.0   # bypass
    assert pd["xpg"]["cascade_amplification"] == 0.0          # contained
    assert (tmp_path / "conditions.csv").exists()
