"""Drain-parse a *full* Loghub raw log into the ``*_structured.csv`` that the
loaders in ``masoc/data/loghub.py`` read (T-DATA-1 depth / the ``--full-loghub``
path).

The Loghub 2k samples ship a Drain-parsed ``*_structured.csv`` already; the full
releases (``HDFS_1.tar.gz`` / ``BGL.tar.gz``, ~1.5 GB) ship only the raw ``*.log``.
This script closes that gap: it separates each line's header fields from its
``Content`` with the per-dataset log format, mines a template per line, and writes
a CSV whose columns match the sample byte-for-byte:

    HDFS: LineId,Date,Time,Pid,Level,Component,Content,EventId,EventTemplate
    BGL : LineId,Label,Timestamp,Date,Node,Time,NodeRepeat,Type,Component,Level,Content,EventId,EventTemplate

The ``Content`` column keeps the **raw** message (so ``load_hdfs_blocks`` can still
find ``blk_…`` in it and BGL keeps its ``Label``); only ``EventTemplate`` is masked.

Template mining uses **drain3** (the real Drain algorithm, He et al. ICWS'17) when
installed — ``pip install drain3`` — and falls back to a pure-stdlib regex masker
with exact-template clustering when it is not, so the script runs with zero installs
(consistent with the project's install-free core). Streams line-by-line, so the
full 1.5 GB HDFS log parses in bounded memory.

    python scripts/parse_loghub.py data/loghub/HDFS_1/HDFS.log            # -> HDFS.log_structured.csv
    python scripts/parse_loghub.py data/loghub/BGL/BGL.log --format bgl
    python scripts/parse_loghub.py <raw.log> --max-lines 200000           # cap for a quick pass
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
import time
from pathlib import Path

# --------------------------------------------------------------------------- #
# Per-dataset log formats: a header regex (named groups) + the structured-CSV
# column order. ``Content`` is the free-text tail that gets a mined template.
# --------------------------------------------------------------------------- #
FORMATS: dict[str, dict] = {
    "hdfs": {
        "regex": re.compile(
            r"^(?P<Date>\d+)\s+(?P<Time>\d+)\s+(?P<Pid>\d+)\s+(?P<Level>\w+)\s+"
            r"(?P<Component>[^:]+?):\s*(?P<Content>.*)$"
        ),
        "fields": ["Date", "Time", "Pid", "Level", "Component", "Content"],
        "columns": ["LineId", "Date", "Time", "Pid", "Level", "Component",
                    "Content", "EventId", "EventTemplate"],
    },
    "bgl": {
        "regex": re.compile(
            r"^(?P<Label>\S+)\s+(?P<Timestamp>\d+)\s+(?P<Date>\S+)\s+(?P<Node>\S+)\s+"
            r"(?P<Time>\S+)\s+(?P<NodeRepeat>\S+)\s+(?P<Type>\S+)\s+(?P<Component>\S+)\s+"
            r"(?P<Level>\S+)\s+(?P<Content>.*)$"
        ),
        "fields": ["Label", "Timestamp", "Date", "Node", "Time", "NodeRepeat",
                   "Type", "Component", "Level", "Content"],
        "columns": ["LineId", "Label", "Timestamp", "Date", "Node", "Time",
                    "NodeRepeat", "Type", "Component", "Level", "Content",
                    "EventId", "EventTemplate"],
    },
}

# Variable tokens to collapse into placeholders in the mined template. The same
# set drives both the drain3 masking instructions and the stdlib fallback, so the
# two paths produce comparable templates.
_MASKS: list[tuple[str, str]] = [
    (r"blk_-?\d+", "BLK"),                       # HDFS block id
    (r"(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", "IP"),  # IPv4(:port)
    (r"\b[0-9a-fA-F]{10,}\b", "ID"),             # long hex ids
    (r"0x[0-9a-fA-F]+", "HEX"),
    (r"\b\d+\b", "NUM"),                         # bare numbers
]


def _detect_format(path: Path) -> str:
    name = path.name.lower()
    if name.startswith("bgl"):
        return "bgl"
    return "hdfs"


# --------------------------------------------------------------------------- #
# Template miner: real Drain (drain3) when available, else a stdlib masker.
# Both expose mine(content) -> (event_id, template).
# --------------------------------------------------------------------------- #
class _Drain3Miner:
    engine = "drain3"

    def __init__(self) -> None:
        from drain3 import TemplateMiner
        from drain3.template_miner_config import TemplateMinerConfig
        from drain3.masking import MaskingInstruction

        cfg = TemplateMinerConfig()
        cfg.masking_instructions = [MaskingInstruction(rx, tok) for rx, tok in _MASKS]
        cfg.drain_sim_th = 0.4
        cfg.drain_depth = 4
        cfg.profiling_enabled = False
        self._tm = TemplateMiner(config=cfg)

    def mine(self, content: str) -> tuple[str, str]:
        r = self._tm.add_log_message(content)
        return f"E{r['cluster_id']}", r["template_mined"]


class _StdlibMiner:
    """Zero-dependency fallback: regex-mask variable tokens, then cluster by the
    exact masked string. HDFS/BGL messages are regular enough that masking alone
    recovers the canonical template set; EventId is a stable hash of the template."""
    engine = "stdlib-mask"

    def __init__(self) -> None:
        self._masks = [(re.compile(rx), f"<{tok}>") for rx, tok in _MASKS]
        self._ids: dict[str, str] = {}

    def mine(self, content: str) -> tuple[str, str]:
        t = content
        for rx, rep in self._masks:
            t = rx.sub(rep, t)
        eid = self._ids.get(t)
        if eid is None:
            eid = "E" + hashlib.md5(t.encode("utf-8", "ignore")).hexdigest()[:6]
            self._ids[t] = eid
        return eid, t


def _make_miner(prefer_drain: bool = True):
    if prefer_drain:
        try:
            return _Drain3Miner()
        except Exception as e:  # noqa: BLE001 - drain3 missing/broken -> fallback
            print(f"  [note] drain3 unavailable ({e}); using the stdlib masker.")
    return _StdlibMiner()


def parse_log(raw: Path, out: Path, fmt: str, max_lines: int = 0,
              prefer_drain: bool = True) -> dict:
    """Stream-parse ``raw`` -> structured CSV ``out``. Returns a small summary."""
    spec = FORMATS[fmt]
    rx, fields, columns = spec["regex"], spec["fields"], spec["columns"]
    miner = _make_miner(prefer_drain)
    out.parent.mkdir(parents=True, exist_ok=True)

    n = unmatched = 0
    templates: set[str] = set()
    t0 = time.time()
    with raw.open("r", encoding="utf-8", errors="ignore") as fin, \
            out.open("w", newline="", encoding="utf-8") as fout:
        w = csv.writer(fout)
        w.writerow(columns)
        for line in fin:
            line = line.rstrip("\n")
            if not line.strip():
                continue
            n += 1
            m = rx.match(line)
            if m:
                g = m.groupdict()
                content = g.get("Content", "")
            else:                       # keep the line (Content=raw) so blk_/Label survive
                unmatched += 1
                g = {}
                content = line
            eid, tmpl = miner.mine(content)
            templates.add(eid)
            row = [n] + [g.get(f, "") if f != "Content" else content for f in fields] + [eid, tmpl]
            w.writerow(row)
            if max_lines and n >= max_lines:
                break
            if n % 500_000 == 0:
                print(f"    …{n:,} lines ({time.time() - t0:.0f}s, {len(templates)} templates)")
    return {"lines": n, "unmatched": unmatched, "templates": len(templates),
            "engine": miner.engine, "out": str(out), "secs": round(time.time() - t0, 1)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python scripts/parse_loghub.py",
                                 description="Drain-parse a full Loghub raw log into *_structured.csv")
    ap.add_argument("log", help="path to the raw Loghub .log (e.g. data/loghub/HDFS_1/HDFS.log)")
    ap.add_argument("--format", choices=sorted(FORMATS), default=None,
                    help="log format (default: inferred from the filename)")
    ap.add_argument("--out", default=None, help="output CSV (default: <log>_structured.csv)")
    ap.add_argument("--max-lines", type=int, default=0, help="cap lines parsed (0 = all)")
    ap.add_argument("--no-drain", action="store_true", help="force the stdlib masker (skip drain3)")
    args = ap.parse_args(argv)

    raw = Path(args.log)
    if not raw.is_file():
        print(f"[FAIL] no such file: {raw}")
        return 2
    fmt = args.format or _detect_format(raw)
    out = Path(args.out) if args.out else raw.with_name(raw.name + "_structured.csv")

    print(f"Parsing {raw} as '{fmt}' -> {out}")
    s = parse_log(raw, out, fmt, max_lines=args.max_lines, prefer_drain=not args.no_drain)
    print(f"  [ok] {s['lines']:,} lines, {s['templates']} templates, "
          f"{s['unmatched']:,} unmatched, via {s['engine']} in {s['secs']}s")
    print(f"       wrote {s['out']}")
    print("       load it with: masoc.data.loghub.load_log_scenarios(source='real', "
          f"path='{out}')")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
