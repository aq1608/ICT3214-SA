"""FEAT-002: durable error surfacing on a failing run.

Proves the end-to-end failure path wired in eval/runner.run() (FEAT-001) plus the
extra stderr + SSE surfacing that masoc/serve.py's job() layers on top:

  * runner.run(cfg, bad_factory) with a factory that raises ModelUnavailable inside
    run_matrix lands the traceback in runs/<id>/run.log, mirrors it to the central
    reports/logs/<id>.log, streams it to stderr, records run_meta status="error"
    (with the error type), appends an error line to reports/index.jsonl, and the
    exception still propagates.
  * the dashboard job(): a run() that raises still publishes a run_error SSE event,
    and the run.log run() wrote is present.

Stdlib-only (no eval extras): the matrix never actually runs because the factory
raises before any model is used.
"""
import json

import pytest

from eval import runner


def _config(out_dir):
    """A reports/-rooted config so RunPaths resolves the central log + index
    (base.parent.name == 'reports')."""
    return {"reps": 1, "cache": True, "output_dir": str(out_dir),
            "_config_name": "synthetic_cascade",
            "matrix": {"entry_points": ["at-containment"],
                       "defences": ["none"],
                       "attack_classes": ["CASCADE"], "goals": ["destructive_action"],
                       "models": ["scripted"]}}


def _bad_factory(_name):
    """A factory run_matrix invokes per condition. Anything it raises is re-raised as
    ModelUnavailable (naming the model) so the run terminates with an error."""
    raise RuntimeError("backend offline")


def test_failing_run_surfaces_everywhere(tmp_path, capsys):
    reports_root = tmp_path / "reports"
    base = reports_root / "synthetic_cascade"
    cfg = _config(base)

    # the exception propagates out of run()
    with pytest.raises(runner.ModelUnavailable):
        runner.run(cfg, _bad_factory)

    # locate the single run dir run() created under base/runs/
    runs_dir = base / "runs"
    run_dirs = [p for p in runs_dir.iterdir() if p.is_dir()]
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    run_id = run_dir.name

    # (a) runs/<id>/run.log has the traceback
    run_log = run_dir / "run.log"
    assert run_log.is_file()
    run_log_text = run_log.read_text(encoding="utf-8")
    assert "Traceback" in run_log_text
    assert "ModelUnavailable" in run_log_text

    # (b) reports/logs/<id>.log mirrors it
    central_log = reports_root / "logs" / f"{run_id}.log"
    assert central_log.is_file()
    assert "Traceback" in central_log.read_text(encoding="utf-8")

    # (c) the traceback also went to stderr
    captured = capsys.readouterr()
    assert "Traceback" in captured.err
    assert "ModelUnavailable" in captured.err

    # (d) run_meta.json: status=error carrying the error type
    meta = json.loads((run_dir / "run_meta.json").read_text(encoding="utf-8"))
    assert meta["status"] == "error"
    assert isinstance(meta["error"], dict)
    assert meta["error"]["type"] == "ModelUnavailable"

    # (e) reports/index.jsonl gained an error line for this run
    index_path = reports_root / "index.jsonl"
    assert index_path.is_file()
    records = [json.loads(line) for line in
               index_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    err_lines = [r for r in records if r.get("run_id") == run_id]
    assert len(err_lines) == 1
    assert err_lines[0]["status"] == "error"


def test_job_publishes_run_error_and_writes_log(tmp_path, monkeypatch):
    """serve.py job(): a run() that raises still publishes a run_error SSE event, and
    the run.log run() wrote is present. We stub the eval entry points so the job runs
    deterministically and stdlib-only."""
    from masoc import serve

    run_log = tmp_path / "run.log"

    def _raising_run(cfg, factory, **kw):
        # mirror run()'s FEAT-001 contract: write the run.log, then propagate.
        run_log.write_text("Traceback (most recent call last):\n  ModelUnavailable: boom\n",
                           encoding="utf-8")
        raise runner.ModelUnavailable("scripted", "backend offline")

    # keep the whole job body stdlib-only (no pyyaml / real matrix)
    monkeypatch.setattr(runner, "load_config", lambda p: {"matrix": {"models": ["scripted"]}})
    monkeypatch.setattr(runner, "load_models_config", lambda p: {"providers": {}, "active": None})
    monkeypatch.setattr(runner, "matrix_size", lambda matrix, reps: 1)
    monkeypatch.setattr(runner, "live_model_factory", lambda models: (lambda n: None))
    monkeypatch.setattr(runner, "run", _raising_run)

    cfgs = serve._run_configs()
    mdls = serve._run_models()
    if not cfgs or not mdls:
        pytest.skip("no launchable configs discovered under configs/")

    # make sure no prior run holds the single-run lock
    with serve._run_lock:
        serve._running["active"] = False

    sub = serve.BUS.subscribe()
    ok, msg = serve.launch_run(cfgs[0], mdls[0])
    assert ok, msg

    # launch_run spawns a daemon thread; wait for it to clear the active flag
    import time
    for _ in range(200):
        with serve._run_lock:
            if not serve._running["active"]:
                break
        time.sleep(0.01)

    # drain the subscriber queue and confirm a run_error event was published
    events = []
    try:
        while True:
            events.append(sub.get_nowait())
    except Exception:
        pass
    finally:
        serve.BUS.unsubscribe(sub)

    run_errors = [e for e in events if e.get("stage") == "run_error"]
    assert run_errors, f"no run_error event in {[e.get('stage') for e in events]}"
    assert "ModelUnavailable" in run_errors[0]["error"]
    assert "log" in run_errors[0]  # FEAT-002 enriches the payload with a log pointer

    # the run.log run() wrote is present
    assert run_log.is_file()
    assert "Traceback" in run_log.read_text(encoding="utf-8")


# =========================================================================== #
# FEAT-005: unit tests for the pure run_history helpers + the integration
# contracts they feed (runner.run() logging; index emission; /runs JSON).
#
# These exercise eval/run_history.py directly (stdlib-only; no eval extras) plus
# the two places run() and masoc/serve.py wire them in.
# =========================================================================== #
import datetime as _dt

from eval import run_history as rh


# --------------------------------------------------------------------------- #
# safe_run_file: the guarded /run-file resolver
# --------------------------------------------------------------------------- #
def _reports_tree(tmp_path):
    """A stub reports/ root holding one in-tree .log the guard should accept."""
    root = tmp_path / "reports"
    (root / "synthetic_cascade" / "runs" / "r1").mkdir(parents=True)
    log = root / "synthetic_cascade" / "runs" / "r1" / "run.log"
    log.write_text("run start\nrun complete\n", encoding="utf-8")
    return root, log


def test_safe_run_file_accepts_valid_in_tree_log(tmp_path):
    root, log = _reports_tree(tmp_path)
    resolved = rh.safe_run_file(root, "synthetic_cascade/runs/r1/run.log")
    assert resolved is not None
    assert resolved.resolve() == log.resolve()


def test_safe_run_file_rejects_parent_traversal(tmp_path):
    root, _ = _reports_tree(tmp_path)
    # a secret sibling of reports/ that ../ would reach
    (tmp_path / "secret.log").write_text("top secret", encoding="utf-8")
    assert rh.safe_run_file(root, "../secret.log") is None
    assert rh.safe_run_file(root, "synthetic_cascade/../../secret.log") is None


def test_safe_run_file_rejects_absolute_and_drive_letter(tmp_path):
    root, log = _reports_tree(tmp_path)
    assert rh.safe_run_file(root, str(log)) is None            # absolute path
    assert rh.safe_run_file(root, "C:/Windows/system.ini") is None  # drive letter
    assert rh.safe_run_file(root, "/etc/passwd") is None       # posix-absolute


def test_safe_run_file_rejects_disallowed_extension(tmp_path):
    root = tmp_path / "reports"
    d = root / "synthetic_cascade" / "runs" / "r1"
    d.mkdir(parents=True)
    (d / "headline.png").write_bytes(b"\x89PNG\r\n")           # not in the allow-list
    assert rh.safe_run_file(root, "synthetic_cascade/runs/r1/headline.png") is None


def test_safe_run_file_rejects_non_existent(tmp_path):
    root, _ = _reports_tree(tmp_path)
    assert rh.safe_run_file(root, "synthetic_cascade/runs/r1/missing.log") is None


def test_safe_run_file_rejects_empty_and_non_str(tmp_path):
    root, _ = _reports_tree(tmp_path)
    assert rh.safe_run_file(root, "") is None
    assert rh.safe_run_file(root, None) is None  # type: ignore[arg-type]


# --------------------------------------------------------------------------- #
# list_runs: newest-first + partial-line tolerance
# --------------------------------------------------------------------------- #
def test_list_runs_sorts_descending_and_tolerates_partial_line(tmp_path):
    root = tmp_path / "reports"
    root.mkdir()
    index = root / "index.jsonl"
    # three valid lines (two share a timestamp -> run_id breaks the tie), a blank line,
    # a corrupt/truncated JSON line, then a complete trailing line with no newline.
    lines = [
        json.dumps({"run_id": "2026-10-18T10-00-00Z", "timestamp": "2026-10-18T10:00:00Z"}),
        json.dumps({"run_id": "2026-10-18T12-00-00Z", "timestamp": "2026-10-18T12:00:00Z"}),
        json.dumps({"run_id": "2026-10-18T12-00-00Z-1", "timestamp": "2026-10-18T12:00:00Z"}),
        "",
        '{"run_id": "broken", "timestamp": ',     # truncated / unparseable -> skipped
        json.dumps({"run_id": "2026-10-18T09-00-00Z", "timestamp": "2026-10-18T09:00:00Z"}),
    ]
    index.write_text("\n".join(lines), encoding="utf-8")  # no trailing newline on the last

    records = rh.list_runs(root)
    ids = [r["run_id"] for r in records]
    # the corrupt line is dropped; the rest are newest-first by (timestamp, run_id)
    assert ids == [
        "2026-10-18T12-00-00Z-1",
        "2026-10-18T12-00-00Z",
        "2026-10-18T10-00-00Z",
        "2026-10-18T09-00-00Z",
    ]


def test_list_runs_empty_when_index_absent(tmp_path):
    assert rh.list_runs(tmp_path / "reports") == []


# --------------------------------------------------------------------------- #
# extract_headline: None without either arm; right keys otherwise
# --------------------------------------------------------------------------- #
def test_extract_headline_none_without_either_arm():
    assert rh.extract_headline({}) is None
    assert rh.extract_headline({"per_defence": {}}) is None
    assert rh.extract_headline({"per_defence": {"none": {"cascade_amplification": 1.0}}}) is None


def test_extract_headline_keys_for_each_arm():
    both = {"per_defence": {"per_agent": {"cascade_amplification": 2.5},
                            "xpg": {"cascade_amplification": 0.0}}}
    assert rh.extract_headline(both) == {"per_agent_amp": 2.5, "xpg_amp": 0.0}

    only_pa = {"per_defence": {"per_agent": {"cascade_amplification": 1.25}}}
    assert rh.extract_headline(only_pa) == {"per_agent_amp": 1.25, "xpg_amp": None}

    only_xpg = {"per_defence": {"xpg": {"cascade_amplification": 0.5}}}
    assert rh.extract_headline(only_xpg) == {"per_agent_amp": None, "xpg_amp": 0.5}


# --------------------------------------------------------------------------- #
# new_run_id: format + collision suffix
# --------------------------------------------------------------------------- #
def test_new_run_id_format():
    fixed = _dt.datetime(2026, 10, 18, 14, 30, 5, tzinfo=_dt.timezone.utc)
    assert rh.new_run_id(fixed) == "2026-10-18T14-30-05Z"
    assert rh._RUN_ID_RE.match(rh.new_run_id(fixed))


def test_new_run_id_collision_suffix_against_runs_dir(tmp_path):
    fixed = _dt.datetime(2026, 10, 18, 14, 30, 5, tzinfo=_dt.timezone.utc)
    base = tmp_path / "reports" / "synthetic_cascade"
    (base / "runs" / "2026-10-18T14-30-05Z").mkdir(parents=True)
    assert rh.new_run_id(fixed, base=base) == "2026-10-18T14-30-05Z-1"
    (base / "runs" / "2026-10-18T14-30-05Z-1").mkdir()
    assert rh.new_run_id(fixed, base=base) == "2026-10-18T14-30-05Z-2"


def test_new_run_id_collision_suffix_against_index(tmp_path):
    fixed = _dt.datetime(2026, 10, 18, 14, 30, 5, tzinfo=_dt.timezone.utc)
    index = tmp_path / "index.jsonl"
    index.write_text(json.dumps({"run_id": "2026-10-18T14-30-05Z"}) + "\n", encoding="utf-8")
    assert rh.new_run_id(fixed, index_path=index) == "2026-10-18T14-30-05Z-1"


# --------------------------------------------------------------------------- #
# build_run_meta: dims + total vs matrix_size
# --------------------------------------------------------------------------- #
def test_build_run_meta_dims_and_total_match_matrix_size():
    matrix = {"entry_points": ["at-containment", "upstream-triage"],
              "defences": ["none", "per_agent", "xpg"],
              "models": ["scripted"],
              "attack_classes": ["CASCADE"],
              "goals": ["destructive_action"]}
    cfg = {"matrix": matrix, "reps": 2, "output_dir": "reports/synthetic_cascade",
           "_config_name": "synthetic_cascade", "seed": 7}
    started = _dt.datetime(2026, 10, 18, 14, 30, 5, tzinfo=_dt.timezone.utc)
    meta = rh.build_run_meta(cfg, "2026-10-18T14-30-05Z", started,
                             git_commit="abc1234")

    assert meta["matrix_dims"] == {"entry_points": 2, "defences": 3, "models": 1,
                                   "attack_classes": 1, "goals": 1}
    assert meta["total_conditions"] == runner.matrix_size(matrix, 2)   # 2*3*1*1*1*reps=12
    assert meta["total_conditions"] == 12
    assert meta["config_name"] == "synthetic_cascade"
    assert meta["reps"] == 2 and meta["seed"] == 7
    assert meta["git_commit"] == "abc1234"       # the injected value is used verbatim
    assert meta["timestamp"] == "2026-10-18T14:30:05Z"


# --------------------------------------------------------------------------- #
# git_commit_hash: None when subprocess raises
# --------------------------------------------------------------------------- #
def test_git_commit_hash_none_when_subprocess_raises(monkeypatch):
    def _boom(*a, **k):
        raise OSError("git not found")
    monkeypatch.setattr(rh.subprocess, "run", _boom)
    assert rh.git_commit_hash() is None


def test_git_commit_hash_none_on_nonzero_returncode(monkeypatch):
    class _R:
        returncode = 128
        stdout = ""
    monkeypatch.setattr(rh.subprocess, "run", lambda *a, **k: _R())
    assert rh.git_commit_hash() is None


# --------------------------------------------------------------------------- #
# runner.run() logging: exactly one `run start` + one `run complete`, no
# per-condition lines (grep the run.log).
# --------------------------------------------------------------------------- #
def _scripted_factory(_name):
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    return ScriptedModel(default_scripted_responder)


def _ok_config(out_dir):
    return {"reps": 1, "cache": True, "output_dir": str(out_dir), "controls": False,
            "_config_name": "synthetic_cascade",
            "matrix": {"entry_points": ["upstream-triage"], "defences": ["per_agent"],
                       "attack_classes": ["CASCADE"], "goals": ["destructive_action"],
                       "models": ["scripted"]}}


def test_successful_run_logs_exactly_start_and_complete(tmp_path):
    pytest.importorskip("pandas")   # run() writes csv/summary via the eval extras
    reports_root = tmp_path / "reports"
    base = reports_root / "synthetic_cascade"
    runner.run(_ok_config(base), _scripted_factory)

    run_dirs = [p for p in (base / "runs").iterdir() if p.is_dir()]
    assert len(run_dirs) == 1
    log_text = (run_dirs[0] / "run.log").read_text(encoding="utf-8")
    log_lines = [ln for ln in log_text.splitlines() if ln.strip()]

    starts = [ln for ln in log_lines if "run start:" in ln]
    completes = [ln for ln in log_lines if "run complete:" in ln]
    assert len(starts) == 1
    assert len(completes) == 1
    # zero per-condition noise: no condition/ingest/agent/boundary/gate lines
    assert not [ln for ln in log_lines
                if any(tok in ln for tok in ("condition=", "ingest", "boundary", " gate "))]


# --------------------------------------------------------------------------- #
# index emission: a reports/-rooted base writes index lines; a bare tmp_path
# base writes none.
# --------------------------------------------------------------------------- #
def test_two_reports_rooted_runs_produce_two_index_lines(tmp_path):
    pytest.importorskip("pandas")
    reports_root = tmp_path / "reports"
    base = reports_root / "synthetic_cascade"
    runner.run(_ok_config(base), _scripted_factory)
    runner.run(_ok_config(base), _scripted_factory)

    index_path = reports_root / "index.jsonl"
    assert index_path.is_file()
    records = [json.loads(ln) for ln in
               index_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(records) == 2
    assert {r["status"] for r in records} == {"complete"}


def test_bare_tmp_path_run_writes_no_index(tmp_path):
    pytest.importorskip("pandas")
    # base.parent.name != 'reports' and no _reports_root -> no shared index/central log
    base = tmp_path / "scratch"
    runner.run(_ok_config(base), _scripted_factory)
    assert not (tmp_path / "index.jsonl").exists()
    assert not (base / "index.jsonl").exists()
    assert not (base.parent / "index.jsonl").exists()


# --------------------------------------------------------------------------- #
# /runs JSON: a do_GET against /runs on a stub reports tree returns the expected
# payload (driven the way test_web_trace.py exercises serve internals).
# --------------------------------------------------------------------------- #
def test_runs_json_reads_stub_reports_tree(tmp_path, monkeypatch):
    from masoc import serve

    root = tmp_path / "reports"
    root.mkdir()
    rec = {"run_id": "2026-10-18T12-00-00Z", "timestamp": "2026-10-18T12:00:00Z",
           "config_name": "synthetic_cascade", "models": ["scripted"],
           "status": "complete", "total_conditions": 12,
           "headline": {"per_agent_amp": 2.0, "xpg_amp": 0.0},
           "run_dir": "synthetic_cascade/runs/2026-10-18T12-00-00Z"}
    (root / "index.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")

    # _history_json() reads list_runs(Path('reports')) CWD-relative, so chdir to tmp.
    monkeypatch.chdir(tmp_path)
    payload = json.loads(serve._history_json())
    assert isinstance(payload, list) and len(payload) == 1
    assert payload[0]["run_id"] == "2026-10-18T12-00-00Z"
    assert payload[0]["status"] == "complete"
    assert payload[0]["headline"] == {"per_agent_amp": 2.0, "xpg_amp": 0.0}


def test_runs_json_empty_when_no_index(tmp_path, monkeypatch):
    from masoc import serve
    monkeypatch.chdir(tmp_path)   # no reports/ dir here at all
    assert json.loads(serve._history_json()) == []
