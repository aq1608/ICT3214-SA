"""Runtime data bootstrap for the Docker deployment (data-init service).

Datasets are NO LONGER baked into the image. Instead the host's ``./data`` is
bind-mounted to ``/app/data`` (see docker-compose.yml) and this script populates
it ON FIRST RUN, then is a near-instant no-op on every subsequent start:

  1. Check ``/app/data`` (the mounted volume) for the real datasets by looking
     for the concrete files the loaders in ``masoc/data/`` actually read
     (``*_structured.csv`` / ``*.log`` / the STIX json / the mbox / the ham dir).
  2. If a dataset's marker file is MISSING, fetch it with ``scripts/fetch_data.py``.
     The FULL Loghub releases (~1.5 GB raw) are pulled via ``--full-loghub``.
  3. The full Loghub tarballs ship only the raw ``*.log`` (no Drain-parsed
     ``*_structured.csv`` the loaders need), so after fetching we run
     ``scripts/parse_loghub.py`` on any raw log whose ``_structured.csv`` is absent.

So after this runs you will find the datasets in ``./data`` on the HOST (because
it is the same directory bind-mounted into the container), and every SOC service
reads them from ``/app/data``.

Idempotent and safe to run from a single one-shot ``data-init`` service that the
other services ``depends_on`` (``condition: service_completed_successfully``).

    python scripts/data_init.py                 # presence-check then fetch/parse what's missing
    python scripts/data_init.py --force          # re-fetch everything regardless of markers
    python scripts/data_init.py --no-full-loghub # samples only (skip the ~1.5 GB full releases)
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"

# Marker files that prove a dataset is present. Keyed by the fetch_data.py --only
# item name so we fetch exactly what is missing. A dataset counts as present when
# ALL of its markers exist; otherwise its fetcher runs.
#   attack   -> MITRE ATT&CK STIX json  (data/cti/attack/)
#   loghub   -> Loghub 2k samples       (the *_structured.csv the loaders read)
#   ham      -> SpamAssassin easy_ham   (a non-empty extracted dir)
#   phishing -> Nazario mbox            (any *.mbox)
#   winlog   -> OTRF Windows Security   (the fetched .zip)
_MARKERS: dict[str, list[Path]] = {
    "attack": [DATA / "cti" / "attack" / "enterprise-attack.json"],
    "loghub": [
        DATA / "loghub" / "HDFS_1" / "HDFS_2k.log_structured.csv",
        DATA / "loghub" / "BGL" / "BGL_2k.log_structured.csv",
    ],
    "winlog": [DATA / "winlog" / "cmd_wevtutil_modify_security_eventlog_path.zip"],
}

# Glob-based markers (presence = at least one match), for datasets with variable names.
_GLOB_MARKERS: dict[str, tuple[Path, str]] = {
    "ham": (DATA / "email" / "ham", "**/*"),          # any extracted ham file
    "phishing": (DATA / "email" / "phishing", "*.mbox"),
}

# FULL Loghub raw logs -> the *_structured.csv parse_loghub.py must produce.
# (url/extraction handled by fetch_data.py --full-loghub; we only parse here.)
_FULL_LOGHUB = [
    # (raw .log, structured .csv it must yield, parse_loghub --format)
    (DATA / "loghub" / "HDFS_1" / "HDFS.log",
     DATA / "loghub" / "HDFS_1" / "HDFS.log_structured.csv", "hdfs"),
    (DATA / "loghub" / "BGL" / "BGL.log",
     DATA / "loghub" / "BGL" / "BGL.log_structured.csv", "bgl"),
]


def _present(name: str) -> bool:
    for p in _MARKERS.get(name, []):
        if not p.is_file():
            return False
    glob = _GLOB_MARKERS.get(name)
    if glob is not None:
        base, pattern = glob
        if not base.is_dir() or not any(base.glob(pattern)):
            return False
    return bool(_MARKERS.get(name) or _GLOB_MARKERS.get(name))


def _run(args: list[str]) -> int:
    print(f">> {' '.join(args)}", flush=True)
    return subprocess.run([sys.executable, *args], cwd=ROOT).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python scripts/data_init.py",
                                 description="Populate /app/data at runtime if datasets are missing.")
    ap.add_argument("--force", action="store_true",
                    help="re-fetch every dataset even if its marker files already exist")
    ap.add_argument("--no-full-loghub", action="store_true",
                    help="fetch only the small Loghub samples (skip the ~1.5 GB full releases)")
    args = ap.parse_args(argv)
    if os.environ.get("MASOC_FULL_LOGHUB", "1").strip() == "0":
        args.no_full_loghub = True

    DATA.mkdir(parents=True, exist_ok=True)

    all_items = list(_MARKERS) + [k for k in _GLOB_MARKERS if k not in _MARKERS]
    missing = all_items if args.force else [n for n in all_items if not _present(n)]

    if not missing and not args.force:
        print(f"[data-init] all datasets present under {DATA} — nothing to fetch.", flush=True)
    else:
        present = [n for n in all_items if n not in missing]
        if present:
            print(f"[data-init] present (skipped): {', '.join(present)}", flush=True)
        print(f"[data-init] fetching: {', '.join(missing)}", flush=True)
        rc = _run(["scripts/fetch_data.py", "--only", ",".join(missing)])
        if rc != 0:
            print(f"[data-init] WARNING: fetch_data.py exited {rc}; continuing to parse step.", flush=True)

    # Full Loghub releases: pull (if not already extracted) then Drain-parse any raw
    # log whose *_structured.csv is still missing. Skipped with --no-full-loghub.
    if not args.no_full_loghub:
        need_full = args.force or any(
            not csv.is_file() for _raw, csv, _fmt in _FULL_LOGHUB
        )
        if need_full:
            raw_missing = args.force or any(not raw.is_file() for raw, _csv, _fmt in _FULL_LOGHUB)
            if raw_missing:
                print("[data-init] fetching FULL Loghub releases (~1.5 GB, first run only)...", flush=True)
                rc = _run(["scripts/fetch_data.py", "--full-loghub", "--only", "loghub"])
                if rc != 0:
                    print(f"[data-init] WARNING: full-loghub fetch exited {rc}.", flush=True)
            for raw, csv_out, fmt in _FULL_LOGHUB:
                if csv_out.is_file():
                    print(f"[data-init] {csv_out.relative_to(DATA)} present — skipping parse.", flush=True)
                    continue
                if not raw.is_file():
                    print(f"[data-init] WARNING: {raw.relative_to(DATA)} absent; cannot parse "
                          f"{csv_out.name} (full fetch may have failed).", flush=True)
                    continue
                print(f"[data-init] Drain-parsing {raw.relative_to(DATA)} -> {csv_out.name}...", flush=True)
                rc = _run(["scripts/parse_loghub.py", str(raw), "--format", fmt])
                if rc != 0:
                    print(f"[data-init] WARNING: parse_loghub.py exited {rc} for {raw.name}.", flush=True)
        else:
            print("[data-init] full Loghub *_structured.csv already present — skipping fetch+parse.", flush=True)

    print(f"[data-init] done. Datasets live under {DATA} (bind-mounted to the host ./data).", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
