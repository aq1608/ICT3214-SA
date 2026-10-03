"""Download the freely-available real datasets into data/ (T-DATA / data/SOURCES.txt).

Run on a CONNECTED host (not the isolated lab). By default it fetches the small, directly
downloadable, code-relevant datasets:
  * MITRE ATT&CK Enterprise STIX      -> data/cti/attack/enterprise-attack.json   (~40 MB)
  * Loghub HDFS_2k + BGL_2k samples   -> data/loghub/HDFS_1/, data/loghub/BGL/    (tiny)
  * SpamAssassin easy_ham corpus      -> data/email/ham/                          (~1.6 MB)
  * Nazario phishing mbox             -> data/email/phishing/                     (~few MB)

Flags:
  --full-loghub   also download the FULL Loghub HDFS_1.tar.gz (~1.5 GB) + BGL.tar.gz
  --only NAME[,NAME]  fetch only the named items (attack,loghub,ham,phishing)

NOT fetched (registration/agreement-gated AND not parsed by any loader — schema/scenario
reference only): CIC-IDS2017 (unb.ca/cic/datasets/ids-2017.html) and
UNSW-NB15 (research.unsw.edu.au/projects/unsw-nb15-dataset). Get those manually if needed.
"""
from __future__ import annotations

import argparse
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
_UA = {"User-Agent": "Mozilla/5.0 (ICT3214-SA data fetch)"}

RAW_LOGHUB = "https://raw.githubusercontent.com/logpai/loghub/master"
RAW_ATTACK = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
SPAMASSASSIN_HAM = "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2"
# Nazario mirror candidates (monkey.org is often flaky); tried in order.
NAZARIO_CANDIDATES = [
    "https://monkey.org/~jose/phishing/phishing3.mbox",
    "https://monkey.org/~jose/phishing/phishing-2015",
]


def _download(url: str, dest: Path, timeout: int = 180) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers=_UA)
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
        while True:
            chunk = r.read(1 << 16)
            if not chunk:
                break
            f.write(chunk)
            total += len(chunk)
    return total


def _download_bytes(url: str, timeout: int = 180) -> bytes:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _mb(n: int) -> str:
    return f"{n/1e6:.1f} MB"


def _ok(msg):
    print(f"  [ok]   {msg}")


def _fail(msg):
    print(f"  [FAIL] {msg}")


def fetch_attack() -> None:
    print("MITRE ATT&CK Enterprise STIX -> data/cti/attack/")
    try:
        n = _download(RAW_ATTACK, DATA / "cti" / "attack" / "enterprise-attack.json")
        _ok(f"enterprise-attack.json ({_mb(n)})")
    except Exception as e:  # noqa: BLE001
        _fail(f"ATT&CK: {e}")


def fetch_loghub_samples() -> None:
    print("Loghub 2k samples -> data/loghub/")
    items = [
        (f"{RAW_LOGHUB}/HDFS/HDFS_2k.log", DATA / "loghub" / "HDFS_1" / "HDFS_2k.log"),
        (f"{RAW_LOGHUB}/HDFS/HDFS_2k.log_structured.csv", DATA / "loghub" / "HDFS_1" / "HDFS_2k.log_structured.csv"),
        # Full HDFS_v1 block-level ground truth (BlockId,Label; ~18 MB) — labels the 2k
        # sample's blocks with real Normal/Anomaly instead of a heuristic (T-REAL-2/#3).
        ("https://raw.githubusercontent.com/logpai/loglizer/master/data/HDFS/anomaly_label.csv",
         DATA / "loghub" / "HDFS_1" / "anomaly_label.csv"),
        (f"{RAW_LOGHUB}/BGL/BGL_2k.log", DATA / "loghub" / "BGL" / "BGL_2k.log"),
        (f"{RAW_LOGHUB}/BGL/BGL_2k.log_structured.csv", DATA / "loghub" / "BGL" / "BGL_2k.log_structured.csv"),
    ]
    for url, dest in items:
        try:
            n = _download(url, dest)
            _ok(f"{dest.relative_to(DATA)} ({_mb(n)})")
        except Exception as e:  # noqa: BLE001
            _fail(f"{dest.name}: {e}")


def fetch_loghub_full() -> None:
    print("Loghub FULL (large) -> data/loghub/")
    # Both full releases live on the Loghub Zenodo record 3227177. HDFS_1.tar.gz ships
    # HDFS.log + anomaly_label.csv; BGL.tar.gz ships BGL.log (labels inline, first col).
    items = [
        ("https://zenodo.org/records/3227177/files/HDFS_1.tar.gz?download=1",
         DATA / "loghub" / "HDFS_1.tar.gz", DATA / "loghub" / "HDFS_1"),
        ("https://zenodo.org/records/3227177/files/BGL.tar.gz?download=1",
         DATA / "loghub" / "BGL.tar.gz", DATA / "loghub" / "BGL"),
    ]
    got: list[Path] = []
    for url, dest, outdir in items:
        try:
            print(f"  downloading {dest.name} (this is large, please wait)...")
            n = _download(url, dest, timeout=1800)
            _ok(f"{dest.name} ({_mb(n)})")
            outdir.mkdir(parents=True, exist_ok=True)
            with tarfile.open(dest, mode="r:gz") as tar:
                try:
                    tar.extractall(outdir, filter="data")
                except TypeError:
                    tar.extractall(outdir)
            _ok(f"extracted into {outdir.relative_to(DATA)}")
            got.append(outdir)
        except Exception as e:  # noqa: BLE001
            _fail(f"{dest.name}: {e}")
    if got:
        # The full releases ship only the raw *.log (no Drain-parsed *_structured.csv),
        # which the loaders need. Point the user at the parser (one pass, ~4 min for HDFS).
        print("  NEXT: Drain-parse the raw logs into the *_structured.csv the loaders read:")
        if (DATA / "loghub" / "HDFS_1" / "HDFS.log") in [p / "HDFS.log" for p in got]:
            print("    python scripts/parse_loghub.py data/loghub/HDFS_1/HDFS.log")
        print("    python scripts/parse_loghub.py data/loghub/BGL/BGL.log --format bgl")
        print("  then load with load_log_scenarios(source='real', path='data/loghub/HDFS_1/HDFS.log_structured.csv').")


def fetch_ham() -> None:
    print("SpamAssassin easy_ham -> data/email/ham/")
    dest_dir = DATA / "email" / "ham"
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        raw = _download_bytes(SPAMASSASSIN_HAM)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:bz2") as tar:
            try:
                tar.extractall(dest_dir, filter="data")   # safe extraction (py3.12+)
            except TypeError:
                tar.extractall(dest_dir)                   # older pythons
        _ok(f"easy_ham extracted ({_mb(len(raw))} archive) into {dest_dir.relative_to(DATA)}")
    except Exception as e:  # noqa: BLE001
        _fail(f"SpamAssassin ham: {e}")


def fetch_phishing() -> None:
    print("Nazario phishing mbox -> data/email/phishing/")
    for url in NAZARIO_CANDIDATES:
        try:
            dest = DATA / "email" / "phishing" / url.rsplit("/", 1)[-1]
            n = _download(dest=dest, url=url, timeout=120)
            _ok(f"{dest.name} ({_mb(n)}) from {url}")
            return
        except Exception as e:  # noqa: BLE001
            _fail(f"{url}: {e}")
    print("  note: Nazario (monkey.org) is often offline; try an archive.org / "
          "Academic Torrents mirror and drop the .mbox into data/email/phishing/.")


OTRF_WINLOG = ("https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/"
               "atomic/windows/defense_evasion/host/cmd_wevtutil_modify_security_eventlog_path.zip")


def fetch_winlog() -> None:
    print("OTRF Security-Datasets (Windows Security events, log-tampering) -> data/winlog/")
    dest = DATA / "winlog" / OTRF_WINLOG.rsplit("/", 1)[-1]
    try:
        n = _download(url=OTRF_WINLOG, dest=dest, timeout=180)
        _ok(f"{dest.name} ({_mb(n)}) — OTRF real Windows Security-channel capture (T-DATA-6)")
    except Exception as e:  # noqa: BLE001
        _fail(f"OTRF winlog: {e} (browse https://github.com/OTRF/Security-Datasets and drop a "
              f"Windows Security .zip/.json into data/winlog/)")


_ITEMS = {"attack": fetch_attack, "loghub": fetch_loghub_samples, "ham": fetch_ham,
          "phishing": fetch_phishing, "winlog": fetch_winlog}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python scripts/fetch_data.py")
    ap.add_argument("--full-loghub", action="store_true", help="also download the full Loghub tarballs (~1.5 GB)")
    ap.add_argument("--only", default=None, help="comma list of: attack,loghub,ham,phishing,winlog")
    args = ap.parse_args(argv)

    DATA.mkdir(parents=True, exist_ok=True)
    names = args.only.split(",") if args.only else list(_ITEMS)
    print(f"Fetching into {DATA}\n")
    for name in names:
        fn = _ITEMS.get(name.strip())
        if fn:
            fn()
        else:
            _fail(f"unknown item: {name}")
    if args.full_loghub:
        fetch_loghub_full()

    print("\nNOT auto-fetched (registration-gated; not parsed by any loader — reference only):")
    print("  CIC-IDS2017 -> https://www.unb.ca/cic/datasets/ids-2017.html")
    print("  UNSW-NB15   -> https://research.unsw.edu.au/projects/unsw-nb15-dataset")
    print("\nProvenance + licences: data/SOURCES.txt")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
