"""T-DATA-1 (full-release depth): scripts/parse_loghub.py Drain-parses a raw Loghub
*.log into the ``*_structured.csv`` the loaders read, and the result round-trips
through masoc.data.loghub (block grouping / BGL labels). Install-free: the default
assertions use the stdlib masker so CI needs no drain3; the drain3 path is checked
only when it is installed."""
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import parse_loghub  # noqa: E402
from masoc.data.loghub import load_hdfs_blocks, read_bgl_rows, group_bgl_windows  # noqa: E402

# Two blocks, interleaved, with varying ids/IPs so masking has something to collapse.
_HDFS_RAW = """081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_111 terminating
081109 203615 148 INFO dfs.DataNode$DataXceiver: Receiving block blk_222 src: /10.1.1.1:5 dest: /10.1.1.1:50
081109 203616 149 INFO dfs.DataNode$PacketResponder: PacketResponder 2 for block blk_222 terminating
081109 203616 150 WARN dfs.DataNode$DataXceiver: writeBlock blk_111 received exception java.io.IOException: bad
"""

_BGL_RAW = """- 1117838570 2005.06.03 R02-M1-N0-C:J12-U11 2005-06-03-15.42.50.675872 R02-M1-N0-C:J12-U11 RAS KERNEL INFO instruction cache parity error corrected
KERNDTLB 1117869872 2005.06.04 R23-M0-N4-C:J09-U01 2005-06-04-00.24.32.000000 R23-M0-N4-C:J09-U01 RAS KERNEL FATAL data TLB error interrupt
"""


def _write(tmp_path: Path, name: str, text: str) -> Path:
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def _rows(csv_path: Path) -> list[dict]:
    with csv_path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_hdfs_parse_matches_sample_schema_and_preserves_blk(tmp_path):
    raw = _write(tmp_path, "HDFS.log", _HDFS_RAW)
    out = raw.with_name(raw.name + "_structured.csv")
    summary = parse_loghub.parse_log(raw, out, "hdfs", prefer_drain=False)
    assert summary["lines"] == 4 and summary["unmatched"] == 0

    rows = _rows(out)
    # byte-for-byte column parity with the Loghub sample structured CSV
    assert list(rows[0].keys()) == ["LineId", "Date", "Time", "Pid", "Level",
                                    "Component", "Content", "EventId", "EventTemplate"]
    # Content keeps the RAW block id (block grouping depends on it); the template masks it
    assert "blk_111" in rows[0]["Content"]
    assert "blk_" not in rows[0]["EventTemplate"] or "<" in rows[0]["EventTemplate"]
    # the two PacketResponder lines share one template id; the exception line differs
    assert rows[0]["EventId"] == rows[2]["EventId"]
    assert rows[3]["EventId"] != rows[0]["EventId"]


def test_hdfs_parsed_csv_round_trips_through_block_loader(tmp_path):
    raw = _write(tmp_path, "HDFS.log", _HDFS_RAW)
    out = raw.with_name(raw.name + "_structured.csv")
    parse_loghub.parse_log(raw, out, "hdfs", prefer_drain=False)
    # the loader resolves the directory to the *_structured.csv and groups by block id
    blocks = dict(load_hdfs_blocks(path=out))
    assert set(blocks) == {"blk_111", "blk_222"}
    assert len(blocks["blk_111"]) == 2 and len(blocks["blk_222"]) == 2
    assert all("message" in e and "event_id" in e for e in blocks["blk_111"])


def test_bgl_parse_preserves_label_column_and_round_trips(tmp_path):
    raw = _write(tmp_path, "BGL.log", _BGL_RAW)
    out = raw.with_name(raw.name + "_structured.csv")
    summary = parse_loghub.parse_log(raw, out, "bgl", prefer_drain=False)
    assert summary["lines"] == 2 and summary["unmatched"] == 0

    rows = _rows(out)
    assert "Label" in rows[0] and rows[0]["Label"] == "-" and rows[1]["Label"] == "KERNDTLB"
    # the loader keeps the label so a window can be flagged anomalous
    loaded = read_bgl_rows(path=out)
    assert [r["label"] for r in loaded] == ["-", "KERNDTLB"]
    wins = group_bgl_windows(loaded, window=2)
    assert wins and any(e["label"] != "-" for _, ev in wins for e in ev)


def test_format_autodetect_from_filename(tmp_path):
    assert parse_loghub._detect_format(Path("data/loghub/BGL/BGL.log")) == "bgl"
    assert parse_loghub._detect_format(Path("data/loghub/HDFS_1/HDFS.log")) == "hdfs"


def test_drain3_engine_used_when_installed(tmp_path):
    import pytest
    pytest.importorskip("drain3")
    raw = _write(tmp_path, "HDFS.log", _HDFS_RAW)
    out = raw.with_name(raw.name + "_structured.csv")
    summary = parse_loghub.parse_log(raw, out, "hdfs", prefer_drain=True)
    assert summary["engine"] == "drain3"
    # drain3 still preserves the raw block id in Content -> loader groups correctly
    assert set(dict(load_hdfs_blocks(path=out))) == {"blk_111", "blk_222"}
