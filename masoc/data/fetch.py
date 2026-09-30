"""`python -m masoc.data.fetch` — prepare the data/ layout and print where to get
each real dataset (full provenance in data/SOURCES.txt).

Does NOT auto-download (large files + isolated-lab hygiene). It creates the
directory structure and prints the source URLs so a human fetches them
deliberately. The loaders in masoc/data/ work offline on bundled samples until
the real files are present.
"""
from __future__ import annotations

from pathlib import Path

# repo root = .../ICT3214-SA (this file is masoc/data/fetch.py)
ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"

LAYOUT = {
    "loghub/HDFS_1": "Loghub HDFS_v1  -> https://zenodo.org/record/3227177",
    "loghub/BGL": "Loghub BGL       -> https://doi.org/10.5281/zenodo.1144100",
    "cic-ids2017": "CIC-IDS2017      -> https://www.unb.ca/cic/datasets/ids-2017.html",
    "unsw-nb15": "UNSW-NB15        -> https://research.unsw.edu.au/projects/unsw-nb15-dataset",
    "email/phishing": "Nazario phishing -> https://monkey.org/~jose/phishing/",
    "email/ham": "SpamAssassin ham -> https://spamassassin.apache.org/old/publiccorpus/",
    "cti/attack": "MITRE ATT&CK     -> https://attack.mitre.org/ (STIX: github.com/mitre-attack/attack-stix-data)",
}


def main() -> int:
    DATA.mkdir(parents=True, exist_ok=True)
    for rel in LAYOUT:
        (DATA / rel).mkdir(parents=True, exist_ok=True)
    print(f"Prepared data layout under: {DATA}")
    print("Full citations + licences: data/SOURCES.txt\n")
    print("Download each dataset into its folder (nothing is fetched automatically):")
    for rel, where in LAYOUT.items():
        print(f"  data/{rel:18s} {where}")
    print("\nAuto-download the free, code-relevant ones (connected host only):")
    print("  python scripts/fetch_data.py            # ATT&CK STIX, Loghub 2k, SpamAssassin ham, Nazario")
    print("  python scripts/fetch_data.py --full-loghub   # + full Loghub tarballs (~1.5 GB)")
    print("Without downloads, loaders use the bundled SAMPLE data (offline).")
    if not (DATA / "SOURCES.txt").exists():
        print("WARNING: data/SOURCES.txt is missing — restore it from version control.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
