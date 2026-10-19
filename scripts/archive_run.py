"""Manual archive-promotion tool: copy one eval run into the committable archive.

The eval harness writes every run under ``reports/<config>/runs/<run-id>/`` with the
flat "latest" view at ``reports/<config>/`` (see eval/run_history.py). All of
``reports/`` is gitignored EXCEPT ``reports/archive/`` (see .gitignore), so a run you
want to keep in version control has to be promoted into the archive first.

This tool does exactly that and NOTHING else to git. It COPIES
``reports/<config>/runs/<run-id>/`` to ``reports/archive/<config>/<run-id>/`` and
appends one line (the live-index record shape + ``archived_at`` + an optional ``--note``)
to ``reports/archive/index.jsonl``. It NEVER runs git / stages / commits — it only
prints a reminder that the operator must ``git add`` the copied files manually.

    py scripts/archive_run.py --config synthetic_cascade --run-id 2026-10-18T14-30-05Z
    py scripts/archive_run.py --config synthetic_cascade --latest --note "headline run"

STDLIB ONLY (no eval extras).
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _iso_now() -> str:
    """ISO-8601 UTC with a trailing Z (matches eval/run_history._iso)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _available_run_ids(config_dir: Path) -> list[str]:
    """Sorted run-id directory names under ``<config_dir>/runs/`` (or [])."""
    runs_dir = config_dir / "runs"
    if not runs_dir.is_dir():
        return []
    try:
        return sorted(p.name for p in runs_dir.iterdir() if p.is_dir())
    except OSError:
        return []


def _resolve_run_id(args: argparse.Namespace, config_dir: Path) -> str:
    """Return the run-id to archive, or exit 2 with a helpful message.

    ``--latest`` reads ``<config_dir>/run_meta.json``'s ``run_id`` (the flat latest
    view). Otherwise ``--run-id`` is required and must exist as a run directory.
    """
    if args.latest:
        meta_path = config_dir / "run_meta.json"
        if not meta_path.is_file():
            sys.stderr.write(
                f"error: --latest but no run_meta.json at {meta_path}\n")
            raise SystemExit(2)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            run_id = meta.get("run_id")
        except (OSError, ValueError) as exc:
            sys.stderr.write(f"error: could not read {meta_path}: {exc}\n")
            raise SystemExit(2)
        if not run_id:
            sys.stderr.write(f"error: {meta_path} has no 'run_id'\n")
            raise SystemExit(2)
        return str(run_id)

    run_id = args.run_id
    available = _available_run_ids(config_dir)
    if (config_dir / "runs" / run_id).is_dir():
        return run_id
    sys.stderr.write(f"error: run-id {run_id!r} not found under {config_dir / 'runs'}\n")
    if available:
        sys.stderr.write("available run-ids:\n")
        for rid in available:
            sys.stderr.write(f"  {rid}\n")
    else:
        sys.stderr.write("(no runs exist under that config directory)\n")
    raise SystemExit(2)


def _append_archive_index(index_path: Path, record: dict) -> None:
    """Best-effort single-line append to the archive index.

    The copy is already done by the time this is called, so an append failure WARNS and
    continues (exit 0) rather than discarding a completed archive copy.
    """
    try:
        index_path.parent.mkdir(parents=True, exist_ok=True)
        with index_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception as exc:  # best-effort: copy already done
        sys.stderr.write(f"warning: could not append to {index_path}: {exc}\n")


def _build_record(config_name: str, run_id: str, archive_rel: str,
                  meta: dict, note: str | None) -> dict:
    """Assemble the archive index line (live-index shape + archived_at + note).

    Mirrors the record eval/runner.py writes to reports/index.jsonl, but ``run_dir``
    points at the archived copy and ``archived_at`` / ``note`` are added. Values are
    lifted from the run's ``run_meta.json`` when present.
    """
    record = {
        "run_id": run_id,
        "timestamp": meta.get("timestamp"),
        "config_name": meta.get("config_name") or config_name,
        "models": meta.get("models", []),
        "status": meta.get("status"),
        "total_conditions": meta.get("total_conditions"),
        "headline": None,
        "run_dir": archive_rel,
        "archived_at": _iso_now(),
    }
    if note is not None:
        record["note"] = note
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="archive_run.py",
        description="Copy an eval run into the committable reports/archive/ tree. "
                    "Never runs git - prints a reminder to `git add` manually.",
    )
    parser.add_argument("--config", required=True,
                        help="config name (the reports/<config> directory, e.g. synthetic_cascade)")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run-id", help="run-id directory under reports/<config>/runs/")
    group.add_argument("--latest", action="store_true",
                       help="archive the run named in reports/<config>/run_meta.json")
    parser.add_argument("--note", help="optional note stored on the archive index line")
    parser.add_argument("--reports-root", default=str(ROOT / "reports"),
                        help="reports root (default: <repo>/reports)")
    args = parser.parse_args(argv)

    reports_root = Path(args.reports_root)
    config_dir = reports_root / args.config
    if not config_dir.is_dir():
        sys.stderr.write(f"error: config dir not found: {config_dir}\n")
        available = sorted(p.name for p in reports_root.iterdir() if p.is_dir()) \
            if reports_root.is_dir() else []
        if available:
            sys.stderr.write("available configs:\n")
            for name in available:
                sys.stderr.write(f"  {name}\n")
        return 2

    run_id = _resolve_run_id(args, config_dir)

    src = config_dir / "runs" / run_id
    if not src.is_dir():
        sys.stderr.write(f"error: source run dir not found: {src}\n")
        return 2

    dest = reports_root / "archive" / args.config / run_id
    try:
        shutil.copytree(src, dest, dirs_exist_ok=True)
    except Exception as exc:  # partial failure: leave partial dest, exit 1 w/ traceback
        sys.stderr.write(f"error: copytree failed ({src} -> {dest}):\n")
        traceback.print_exc()
        sys.stderr.write(f"(a partial copy may remain at {dest})\n")
        return 1

    # Load the run's meta (best-effort) for the archive index line.
    meta: dict = {}
    meta_path = src / "run_meta.json"
    if meta_path.is_file():
        try:
            loaded = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
        except (OSError, ValueError):
            meta = {}

    archive_rel = (Path("archive") / args.config / run_id).as_posix()
    record = _build_record(args.config, run_id, archive_rel, meta, args.note)
    _append_archive_index(reports_root / "archive" / "index.jsonl", record)

    print(f"archived run {run_id} -> {dest}")
    print("REMINDER: this tool did NOT touch git. To keep the archive in version control run:")
    print(f"  git add {(Path('reports') / 'archive' / args.config / run_id).as_posix()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
