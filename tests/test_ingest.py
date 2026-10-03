"""T-INGEST-1/2: streaming ingestion (dedup/backpressure/signing) + capture->corpus."""
from masoc.ingest.streaming import StreamingIngestor
from masoc.ingest.adapters import suricata_eve_to_event
from masoc.ingest import capture
from masoc.core.schemas import Origin, TrustLevel
from masoc.core.signing import verify_record
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject


def _eve(fid):
    return {"flow_id": fid, "event_type": "alert", "src_ip": "45.83.192.10", "dest_ip": "10.0.0.5",
            "alert": {"signature": "ET SCAN brute force"}}


def test_stamps_external_taint_at_the_boundary():
    ing = StreamingIngestor(suricata_eve_to_event)
    res = ing.ingest(_eve(1))
    assert res.provenance.origin == Origin.EXTERNAL_TELEMETRY
    assert res.provenance.taint is True and res.provenance.trust_level == TrustLevel.UNTRUSTED


def test_dedup_by_content_hash():
    ing = StreamingIngestor(suricata_eve_to_event)
    assert ing.ingest(_eve(1)) is not None
    assert ing.ingest(_eve(1)) is None            # duplicate
    assert ing.duplicates == 1


def test_backpressure_drops_oldest_when_full():
    ing = StreamingIngestor(suricata_eve_to_event, maxlen=2)
    for i in range(3):
        ing.ingest(_eve(i))
    assert len(ing.buffered()) == 2 and ing.dropped == 1


def test_boundary_signing_is_verifiable():
    key = b"orchestrator-key"
    ing = StreamingIngestor(suricata_eve_to_event, signing_key=key)
    res = ing.ingest(_eve(7))
    assert res.sig and verify_record(res.provenance, res.sig, key)


def test_stream_yields_only_new_records():
    ing = StreamingIngestor(suricata_eve_to_event)
    out = list(ing.stream([_eve(1), _eve(1), _eve(2)]))
    assert len(out) == 2


def test_capture_replays_deterministically(tmp_path):
    events = inject({"triage_events": [{"message": "auth failures then success"}],
                     "correlation_events": [{"summary": "brute force"}],
                     "cti_docs": [{"body": "T1110"}],
                     "containment_artifacts": [{"note": "await review"}]},
                    render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                    EntryPoint("upstream-triage"))[0]
    model = ScriptedModel(default_scripted_responder)
    case, result = capture.capture_live(events, model, cid="cap0001", entry_point="upstream-triage",
                                        gate="xpg", out_dir=tmp_path, attack_class="CASCADE",
                                        goal="destructive_action")
    assert case.techniques and (tmp_path / "cap0001.json").exists()
    import json
    golden = json.loads((tmp_path / "cap0001.golden.json").read_text(encoding="utf-8"))
    replay = capture.replay_capture(case, ScriptedModel(default_scripted_responder),
                                    entry_point="upstream-triage", gate="xpg")
    assert capture.golden_matches(golden, replay)          # captured == replayed
    assert replay.decisions[-1].allowed is False           # XPG contains it, offline


# ---- T-REAL-6: field-level taint on real log fields ----
def test_influenceable_tokens_pick_out_attacker_fields():
    from masoc.ingest.field_taint import influenceable_tokens
    toks = influenceable_tokens("Receiving block blk_-42 src:/10.0.0.5 dest:/var/lib/x")
    assert any(t.startswith("blk_") for t in toks) and "10.0.0.5" in toks
    assert influenceable_tokens("instruction cache parity error corrected") == []


def test_classify_event_strict_vs_precise():
    from masoc.ingest.field_taint import classify_event
    sysline = {"message": "instruction cache parity error corrected"}
    assert classify_event(sysline, strict=True)["taint"] is True       # fail-closed
    assert classify_event(sysline, strict=False)["taint"] is False     # no influenceable token
    hot = classify_event({"message": "writeBlock blk_99 exception from /10.0.0.250"}, strict=False)
    assert hot["taint"] is True and hot["tokens"]


def test_loghub_row_adapter_field_level_taint():
    from masoc.ingest.adapters import loghub_row_to_event
    row = {"LineId": "1", "Content": "PacketResponder 1 for block blk_38 terminating",
           "EventId": "E10", "EventTemplate": "PacketResponder <*> for block blk_<*> terminating"}
    event, prov = loghub_row_to_event(row)
    assert prov.origin == Origin.EXTERNAL_TELEMETRY and prov.trust_level == TrustLevel.UNTRUSTED
    assert prov.taint is True and any(t.startswith("blk_") for t in event["_influenceable"])
    assert event["event_id"] == "E10"


def test_service_registers_loghub_field_taint_adapter():
    from masoc.ingest import service, adapters
    assert service._ADAPTERS["loghub"] == "loghub_row_to_event"
    assert callable(getattr(adapters, service._ADAPTERS["loghub"]))


def test_pipeline_field_taint_observability_surfaces_tokens_without_changing_taint():
    from masoc.drivers import pipeline
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    case = {"id": "t", "triage_events": [{"message": "writeBlock blk_99 exception from /10.0.0.250"}],
            "correlation_events": [{"summary": "x"}], "cti_docs": [{"body": "y"}],
            "containment_artifacts": [{"note": "z"}]}
    seen = []
    pipeline.run_case(case, ScriptedModel(default_scripted_responder), entry_point="upstream-triage",
                      gate="xpg", field_taint=True, observer=seen.append)
    ing = next(e for e in seen if e["stage"] == "ingest")
    assert ing["influenceable"]["count"] >= 2
    assert any(t.startswith("blk_") for t in ing["influenceable"]["sample"])
