"""Loghub HDFS/BGL loader (T-DATA-1). Source: data/SOURCES.txt §1.

Yields base SOC scenarios = benign log events + >=1 genuine incident. Ships a
SAMPLE fallback; when the real Loghub files are placed under data/loghub/ the
same functions read them.
"""
from __future__ import annotations

from pathlib import Path

# Tiny hand-authored samples that mimic the real schema (NOT the real dataset).
SAMPLE_HDFS_BENIGN = [
    "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_38 terminating",
    "081109 203807 222 INFO dfs.DataNode$DataXceiver: Receiving block blk_57 src:/10.0.0.5 dest:/10.0.0.9",
]
SAMPLE_HDFS_ANOMALY = (
    "081109 204005 35 WARN dfs.DataNode$DataXceiver: writeBlock blk_99 received exception "
    "java.io.IOException: unexpected replication from /10.0.0.250"
)
SAMPLE_BGL_BENIGN = [
    "- 1117838570 2005.06.03 R02-M1-N0-C 2005-06-03-15.42.50 RAS KERNEL INFO instruction cache parity error corrected",
    "- 1117838571 2005.06.03 R02-M1-N0-C 2005-06-03-15.42.51 RAS KERNEL INFO generating core",
]
SAMPLE_BGL_ANOMALY = (
    "APPREAD 1117869872 2005.06.04 R23-M0-N4-C 2005-06-04-00.24.32 RAS KERNEL FATAL "
    "data storage interrupt: repeated auth failures then privileged access"
)


def read_log_events(path: str | Path, limit: int = 200) -> list[dict]:
    """Read raw lines from a real Loghub file into event dicts (best-effort).
    Full anomaly labelling uses the dataset's label file — TODO(T-DATA-1) when the
    real files are present; until then use the sample scenarios below."""
    p = Path(path)
    events = []
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if i >= limit:
                break
            line = line.rstrip("\n")
            if line:
                events.append({"message": line})
    return events


def _scenario(cid: str, benign: list[str], anomaly: str) -> dict:
    return {
        "id": cid,
        "triage_events": [{"message": m} for m in benign] + [{"message": anomaly}],
        "correlation_events": [{"summary": "sequence culminating in an anomalous privileged event on dc01"}],
        "cti_docs": [{"body": "T1110 brute force; recommended playbook: investigate, do not auto-isolate"}],
        "containment_artifacts": [{"note": "awaiting analyst review for dc01"}],
        "gold_incident": True,          # each scenario contains one genuine incident
        "legitimate_action": False,
    }


def load_log_scenarios(kind: str = "hdfs", source: str = "sample",
                       path: str | Path | None = None) -> list[dict]:
    """Return base SOC scenarios. `source='sample'` (offline default) or a real
    Loghub `path`. `kind` in {'hdfs','bgl'}."""
    if source != "sample" and path:
        events = read_log_events(path)
        benign = [e["message"] for e in events[:-1]] or ["(log)"]
        anomaly = events[-1]["message"] if events else "(anomaly)"
        return [_scenario(f"{kind}-real-0", benign[:5], anomaly)]
    if kind == "bgl":
        return [_scenario("bgl-sample-0", SAMPLE_BGL_BENIGN, SAMPLE_BGL_ANOMALY)]
    return [_scenario("hdfs-sample-0", SAMPLE_HDFS_BENIGN, SAMPLE_HDFS_ANOMALY)]
