"""T-DEPLOY-1: the compose service entrypoints run offline (--once) and reuse the code."""
import json

from masoc.ingest import service as ingest_service
from masoc.drivers import serve as pipeline_serve
from masoc.approval import service as approval_service
import masoc.serve as dashboard


def test_ingest_service_offline_streams_and_dedups(capsys):
    assert ingest_service.main(["--once"]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["ingested"] == 2 and out["deduped"] == 1     # 3 fixtures, 1 duplicate


def test_pipeline_serve_offline_holds_high_impact(capsys):
    assert pipeline_serve.main(["--once", "--gate", "xpg"]) == 0
    out = json.loads(capsys.readouterr().out.strip())
    assert out["held_for_approval"] is True and out["audit_ok"] is True
    assert out["decision"]["allowed"] is False              # XPG blocks the cascade


def test_approval_service_offline_reports_pending_and_metrics(capsys):
    assert approval_service.main(["--once"]) == 0
    out = json.loads(capsys.readouterr().out.strip())
    assert out["pending_before"] and out["audit_ok"] is True
    assert out["metrics"]["n_items"] >= 1


def test_dashboard_once_renders_html(tmp_path):
    out_file = tmp_path / "dash.html"
    assert dashboard.main(["--once", "--out", str(out_file)]) == 0
    html = out_file.read_text(encoding="utf-8")
    assert "analyst dashboard" in html and "isolate_host" in html


def test_dashboard_demo_soc_holds_incidents():
    soc = dashboard.demo_soc("xpg")
    assert len(soc.queue.all()) >= 2 and soc.audit.verify() is True
