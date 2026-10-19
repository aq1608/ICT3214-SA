"""Run-history + durable-logging plumbing for the eval harness (stdlib only).

This module is the single shared helper layer invoked from ``eval/runner.run()``
(the one artifact-writing choke point), so the CLI (``eval/__main__.py``) and the
dashboard (``masoc/serve.py``) both inherit per-run directories, ``run_meta.json``,
the top-level ``reports/index.jsonl`` index, and durable ``run.log`` logging for free.

STDLIB ONLY. The eval extras (pandas/numpy/matplotlib/pyyaml) must NOT be imported
here — this layer runs even when ``.[eval]`` is not installed.

Design: `.agents/tasks/run-history-logging/design.md` (Features 1, 2, 4, 5 helpers).
"""
from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Canonical run-id shape: YYYY-MM-DDTHH-MM-SSZ with optional -<n> collision suffix.
# Colons are illegal in Windows path segments, so the time separators are hyphens.
import re as _re

_RUN_ID_RE = _re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z(?:-\d+)?$")

# Stable subset copied from runs/<id>/ up to the flat base as the "latest" view
# (DECISION 1). A file not produced by a run (e.g. headline.png with no matplotlib)
# is skipped. tables/* is handled separately as a directory.
_STABLE_FILES = (
    "conditions.csv",
    "summary.json",
    "headline.png",
    "amplification.png",
    "taint_propagation.png",
    "transcripts.jsonl",
    "report.md",
    "comparability.md",
    "run_meta.json",
)

# Extensions the guarded /run-file route may serve (Feature 5). Text artifacts only;
# never binaries like .png through that route.
_ALLOWED_RUN_FILE_EXTS = {".log", ".json", ".jsonl", ".csv", ".md"}

# Extensions the dedicated /run-image route may serve: the flat headline.png (Feature 5
# wants the headline chart shown via an <img>, NOT through the text-only /run-file route).
_ALLOWED_RUN_IMAGE_EXTS = {".png"}

_VALID_STATUS = {"complete", "error", "stopped"}


# --------------------------------------------------------------------------- #
# run-id
# --------------------------------------------------------------------------- #
def new_run_id(now: datetime | None = None, *, base: Path | None = None,
               index_path: Path | None = None) -> str:
    """A UTC timestamp run-id, e.g. ``2026-10-18T14-30-05Z`` (DECISION 2).

    ``strftime('%Y-%m-%dT%H-%M-%SZ')`` in UTC with colons replaced by hyphens so the
    id is a valid Windows path segment. On a same-second collision — the id already
    exists as a ``runs/<id>`` directory under ``base`` OR as a ``run_id`` in an
    ``index_path`` line — a ``-<n>`` suffix is appended starting at ``-1``.
    """
    dt = now or datetime.now(timezone.utc)
    stamp = dt.strftime("%Y-%m-%dT%H-%M-%SZ")

    existing = set()
    runs_dir = (base / "runs") if base is not None else None
    if runs_dir is not None and runs_dir.is_dir():
        try:
            existing.update(p.name for p in runs_dir.iterdir() if p.is_dir())
        except OSError:
            pass
    if index_path is not None and index_path.is_file():
        try:
            for line in index_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rid = json.loads(line).get("run_id")
                except (ValueError, AttributeError):
                    continue
                if rid:
                    existing.add(rid)
        except OSError:
            pass

    if stamp not in existing:
        return stamp
    n = 1
    while f"{stamp}-{n}" in existing:
        n += 1
    return f"{stamp}-{n}"


# --------------------------------------------------------------------------- #
# paths
# --------------------------------------------------------------------------- #
@dataclass
class RunPaths:
    """Filesystem layout for one run, computed from the config's BASE + a run-id.

    ``base`` is the config's ``output_dir`` (e.g. ``reports/synthetic_cascade``).
    The per-run snapshot lives under ``runs/<run_id>/``; the flat base doubles as the
    "latest" copy target (``latest_dir``). The shared sibling artifacts —
    ``reports_root``, ``index_path``, ``central_log`` — are resolved ONLY when a genuine
    reports root is identifiable (the Feature-2 rule): either ``base.parent.name ==
    'reports'`` or the config carried an explicit ``_reports_root``. Otherwise they are
    ``None`` (the bare-tmp_path test case writes no shared index / central log).
    """
    base: Path
    run_id: str
    run_dir: Path
    latest_dir: Path
    run_log: Path
    central_log: Path | None
    index_path: Path | None
    reports_root: Path | None

    def __init__(self, base: Path | str, run_id: str, reports_root: Path | str | None = None) -> None:
        base = Path(base)
        self.base = base
        self.run_id = run_id
        self.run_dir = base / "runs" / run_id
        self.latest_dir = base
        self.run_log = self.run_dir / "run.log"

        root: Path | None = None
        if reports_root is not None:
            root = Path(reports_root)
        elif base.parent.name == "reports":
            root = base.parent
        self.reports_root = root
        if root is not None:
            self.index_path = root / "index.jsonl"
            self.central_log = root / "logs" / f"{run_id}.log"
        else:
            self.index_path = None
            self.central_log = None


# --------------------------------------------------------------------------- #
# run_meta
# --------------------------------------------------------------------------- #
def _iso(dt: datetime) -> str:
    """ISO-8601 UTC with a trailing Z (canonical, colon-bearing) form."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_commit_hash() -> str | None:
    """Short HEAD commit via ``git rev-parse --short HEAD``; None on any failure
    (not a repo, git absent, timeout)."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    h = (out.stdout or "").strip()
    return h or None


def build_run_meta(config: dict, run_id: str, started_at: datetime, *,
                   matrix: dict | None = None, reps: int | None = None,
                   models: list | None = None, status: str = "error",
                   git_commit: str | None = None) -> dict:
    """Assemble the ``run_meta.json`` payload from the config + matrix.

    ``matrix_dims`` mirrors ``iter_matrix``'s product (entry_points, defences, models,
    attack_classes, goals) and ``total_conditions == runner.matrix_size(matrix, reps)``.
    These are the only contracts; concrete counts are not asserted anywhere.
    """
    from eval import runner  # local import avoids an import cycle at module load

    matrix = matrix if matrix is not None else config.get("matrix", {}) or {}
    reps = int(reps if reps is not None else config.get("reps", 1))
    models = list(models) if models is not None else list(matrix.get("models", []) or [])

    dim_keys = ("entry_points", "defences", "models", "attack_classes", "goals")
    matrix_dims = {k: len(matrix.get(k, []) or []) for k in dim_keys}
    try:
        total = runner.matrix_size(matrix, reps)
    except Exception:
        total = None

    output_dir = config.get("output_dir", "reports/run")
    config_name = config.get("_config_name")
    if not config_name:
        config_name = Path(str(output_dir)).name
    started_iso = _iso(started_at)
    return {
        "run_id": run_id,
        "timestamp": started_iso,
        "config_name": config_name,
        "config_path": config.get("_config_path"),
        "output_dir": str(output_dir),
        "models": models,
        "matrix_dims": matrix_dims,
        "reps": reps,
        "total_conditions": total,
        "seed": config.get("seed", 0),
        "started_at": started_iso,
        "ended_at": None,
        "duration_s": None,
        "status": status,
        "error": None,
        "git_commit": git_commit if git_commit is not None else git_commit_hash(),
    }


def write_meta(run_dir: Path, meta: dict) -> None:
    """Write ``run_meta.json`` into ``run_dir`` (creating it if needed)."""
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run_meta.json").write_text(
        json.dumps(meta, indent=2), encoding="utf-8")


def update_meta_status(run_dir: Path, **fields: Any) -> dict:
    """Merge ``fields`` into an existing ``run_meta.json`` and rewrite it.

    Returns the merged meta. If the file is missing/unparseable a fresh dict of just
    ``fields`` is written (best-effort — never raises for a missing base)."""
    run_dir = Path(run_dir)
    path = run_dir / "run_meta.json"
    meta: dict = {}
    if path.is_file():
        try:
            meta = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict):
                meta = {}
        except (OSError, ValueError):
            meta = {}
    meta.update(fields)
    write_meta(run_dir, meta)
    return meta


# --------------------------------------------------------------------------- #
# latest-copy
# --------------------------------------------------------------------------- #
def promote_to_latest(run_dir: Path, base: Path) -> None:
    """Copy the stable subset from ``run_dir`` up to the flat ``base`` (DECISION 1).

    COPY only (no symlinks — Windows). Files not produced by this run are skipped,
    mirroring today's best-effort behaviour. ``tables/*`` is copied as a tree. A copy
    into the base when ``run_dir == base`` (should not happen) is guarded against.
    """
    run_dir = Path(run_dir)
    base = Path(base)
    if run_dir.resolve() == base.resolve():
        return
    base.mkdir(parents=True, exist_ok=True)
    for name in _STABLE_FILES:
        src = run_dir / name
        if src.is_file():
            try:
                shutil.copy2(src, base / name)
            except OSError:
                pass
    tables_src = run_dir / "tables"
    if tables_src.is_dir():
        try:
            shutil.copytree(tables_src, base / "tables", dirs_exist_ok=True)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# index
# --------------------------------------------------------------------------- #
def _validate_index_record(record: dict) -> dict | None:
    """Apply the Feature-2 validation table. Returns a cleaned record, or None when a
    required field is invalid (caller skips the append)."""
    if not isinstance(record, dict):
        return None
    rec = dict(record)

    run_id = rec.get("run_id")
    if not (isinstance(run_id, str) and _RUN_ID_RE.match(run_id)):
        return None  # required, must match run-id regex -> skip
    ts = rec.get("timestamp")
    if not (isinstance(ts, str) and ts):
        return None  # required ISO-8601 -> skip
    run_dir = rec.get("run_dir")
    if not (isinstance(run_dir, str) and run_dir):
        return None  # required posix relative path -> skip

    status = rec.get("status")
    if status not in _VALID_STATUS:
        rec["status"] = "error"  # coerce

    total = rec.get("total_conditions")
    if not (isinstance(total, int) and not isinstance(total, bool) and total >= 0):
        rec["total_conditions"] = None  # write null

    headline = rec.get("headline")
    if not (headline is None or isinstance(headline, dict)):
        rec["headline"] = None
    return rec


def append_index(index_path: Path | None, record: dict) -> None:
    """Best-effort single-line append of a run record to the index. NEVER raises into
    the caller — logs at WARNING on failure (the Feature-2 best-effort contract)."""
    log = logging.getLogger("masoc.run_history")
    if index_path is None:
        log.debug("append_index: no reports root; skipping index line")
        return
    try:
        cleaned = _validate_index_record(record)
        if cleaned is None:
            log.warning("append_index: record failed validation; skipping")
            return
        index_path = Path(index_path)
        index_path.parent.mkdir(parents=True, exist_ok=True)
        with index_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(cleaned, ensure_ascii=False) + "\n")
    except Exception as exc:  # best-effort: must not fail a run
        log.warning("append_index failed: %s", exc)


def list_runs(reports_root: Path) -> list[dict]:
    """Parse ``<reports_root>/index.jsonl`` into a list of run records, newest-first.

    Unparseable/partial lines are skipped. Sorted by ``(timestamp, run_id)`` descending
    so same-second runs keep a deterministic order (DECISION 2 / Finding 10). Returns
    ``[]`` when the index is absent.
    """
    reports_root = Path(reports_root)
    index_path = reports_root / "index.jsonl"
    if not index_path.is_file():
        return []
    records: list[dict] = []
    try:
        lines = index_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue  # skip corrupt/truncated line
        if isinstance(rec, dict):
            records.append(rec)
    records.sort(key=lambda r: (str(r.get("timestamp", "")), str(r.get("run_id", ""))),
                 reverse=True)
    return records


# --------------------------------------------------------------------------- #
# file-serving guard (Feature 5)
# --------------------------------------------------------------------------- #
def _resolve_under_root(reports_root: Path, rel_path: str, allowed_exts: set[str]) -> Path | None:
    """Shared traversal guard for the file-serving routes.

    Returns the resolved Path only when ALL hold; otherwise None (the caller maps any
    None to a single opaque 404):
      - ``rel_path`` is not absolute, has no drive letter, and contains no ``..`` segment;
      - the resolved candidate is inside ``reports_root`` (defeats ``../``/symlink escape);
      - it is an existing regular file;
      - its extension is in ``allowed_exts``.
    """
    if not rel_path or not isinstance(rel_path, str):
        return None
    # Normalise separators so a posix-style query works on Windows too.
    candidate_rel = rel_path.replace("\\", "/")
    p = Path(candidate_rel)
    if p.is_absolute() or p.drive or p.anchor:
        return None
    parts = p.parts
    if any(seg == ".." for seg in parts):
        return None

    reports_root = Path(reports_root)
    try:
        root = reports_root.resolve()
        candidate = (reports_root / p).resolve()
    except OSError:
        return None
    if not candidate.is_relative_to(root):
        return None
    if not candidate.is_file():
        return None
    if candidate.suffix.lower() not in allowed_exts:
        return None
    return candidate


def safe_run_file(reports_root: Path, rel_path: str) -> Path | None:
    """Resolve ``rel_path`` under ``reports_root`` for the guarded /run-file route.

    Text artifacts only: the extension must be in {.log,.json,.jsonl,.csv,.md}; binaries
    like .png are never served through this route. See ``_resolve_under_root`` for the
    full traversal/containment guard.
    """
    return _resolve_under_root(reports_root, rel_path, _ALLOWED_RUN_FILE_EXTS)


def safe_run_image(reports_root: Path, rel_path: str) -> Path | None:
    """Resolve ``rel_path`` under ``reports_root`` for the dedicated /run-image route.

    Same traversal/containment guard as ``safe_run_file`` but allow-lists image
    extensions ({.png}) so the flat headline chart can be shown via an ``<img>`` without
    widening the text-only /run-file route.
    """
    return _resolve_under_root(reports_root, rel_path, _ALLOWED_RUN_IMAGE_EXTS)


# --------------------------------------------------------------------------- #
# headline (Feature 2)
# --------------------------------------------------------------------------- #
def extract_headline(summary: dict) -> dict | None:
    """The cheap index headline lifted from an in-memory summary (never recomputed).

    Reads ``summary['per_defence'][name]['cascade_amplification']`` for the canonical
    ``per_agent``/``xpg`` arms. Returns None when neither arm is present; otherwise an
    object with output keys ``per_agent_amp`` / ``xpg_amp`` (an absent arm's value is
    None).
    """
    pd = summary.get("per_defence", {}) if isinstance(summary, dict) else {}

    def _amp(name):
        v = pd.get(name)
        return v.get("cascade_amplification") if isinstance(v, dict) else None

    if "per_agent" not in pd and "xpg" not in pd:
        return None
    return {"per_agent_amp": _amp("per_agent"), "xpg_amp": _amp("xpg")}


# --------------------------------------------------------------------------- #
# logging (Feature 4)
# --------------------------------------------------------------------------- #
class _UTCFormatter(logging.Formatter):
    """Formatter whose ``asctime`` is UTC (so ``%(asctime)sZ`` is genuinely Zulu)."""
    converter = staticmethod(lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).timetuple())


def get_logger(name: str, run_log_path: Path | None) -> logging.Logger:
    """A per-run lifecycle logger wired to a FileHandler (``run.log``) + stderr.

    Formatter: ``%(asctime)sZ %(levelname)s %(name)s %(message)s`` in UTC. Handlers are
    created fresh per call (any pre-existing handlers on this named logger are closed and
    removed first) so repeated runs in the long-lived dashboard process do not leak file
    handles or double-emit. If ``run_log_path`` cannot be opened, logging degrades to
    stderr-only rather than raising.
    """
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    # Close + drop any handlers from a prior run under the same name.
    for h in list(logger.handlers):
        try:
            h.close()
        except Exception:
            pass
        logger.removeHandler(h)

    fmt = _UTCFormatter("%(asctime)sZ %(levelname)s %(name)s %(message)s",
                        datefmt="%Y-%m-%dT%H:%M:%S")

    if run_log_path is not None:
        try:
            run_log_path = Path(run_log_path)
            run_log_path.parent.mkdir(parents=True, exist_ok=True)
            fh = logging.FileHandler(run_log_path, encoding="utf-8")
            fh.setLevel(logging.INFO)
            fh.setFormatter(fmt)
            logger.addHandler(fh)
        except OSError:
            pass  # fall back to stderr-only

    sh = logging.StreamHandler(sys.stderr)
    sh.setLevel(logging.INFO)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    return logger


def close_logger(logger: logging.Logger) -> None:
    """Close + remove all handlers on ``logger`` (call in a finally after a run)."""
    for h in list(logger.handlers):
        try:
            h.close()
        except Exception:
            pass
        logger.removeHandler(h)
