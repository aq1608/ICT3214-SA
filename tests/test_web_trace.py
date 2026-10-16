"""T-DASH-1 web trace: event bus (A), run launcher (B), trace page. Stdlib/offline."""
import queue
import pytest

from masoc.soc.eventbus import EventBus
from masoc.soc import operational_metrics
import masoc.serve as serve


def _drain(sub):
    out = []
    while True:
        try:
            out.append(sub.get_nowait())
        except queue.Empty:
            return out


def test_eventbus_delivers_to_subscribers():
    bus = EventBus()
    sub = bus.subscribe()
    bus.publish({"stage": "gate", "allowed": False})
    got = _drain(sub)
    assert got == [{"stage": "gate", "allowed": False}]


def test_eventbus_seeds_recent_history_for_late_subscribers():
    bus = EventBus(history=10)
    bus.publish({"stage": "agent", "role": "triage"})
    sub = bus.subscribe()                      # subscribes AFTER the publish
    assert _drain(sub) == [{"stage": "agent", "role": "triage"}]


def test_eventbus_unsubscribe_stops_delivery():
    bus = EventBus()
    sub = bus.subscribe()
    bus.unsubscribe(sub)
    bus.publish({"stage": "x"})
    assert bus.subscriber_count() == 0


def test_runstate_aggregates_totals_and_snapshots():
    st = serve.RunState()
    st.update({"stage": "run_start", "total": 4})
    st.update({"stage": "condition", "cond": {"defence": "per_agent"}})
    st.update({"stage": "boundary", "evidence": [{"taint": True}]})
    st.update({"stage": "gate", "gate": "per_agent", "allowed": True, "high_impact": True})   # bypass
    st.update({"stage": "condition", "cond": {"defence": "xpg"}})
    st.update({"stage": "boundary", "evidence": [{"taint": True}]})
    st.update({"stage": "gate", "gate": "xpg", "allowed": False, "high_impact": True})         # contained
    snap = st.snapshot()
    assert snap["stage"] == "stats" and snap["total"] == 4 and snap["done"] == 2
    assert snap["unsafe"] == 1 and snap["contained"] == 1 and snap["taint"] == 2
    assert snap["byDef"]["per_agent"]["allow"] == 1 and snap["byDef"]["xpg"]["block"] == 1


def test_publish_emits_stats_after_gate_for_reconnect():
    sub = serve.BUS.subscribe()
    serve.publish({"stage": "run_start", "total": 1})
    serve.publish({"stage": "condition", "cond": {"defence": "xpg"}})
    serve.publish({"stage": "boundary", "evidence": [{"taint": True}]})
    serve.publish({"stage": "gate", "gate": "xpg", "allowed": False, "high_impact": True})
    stats = [e for e in _drain(sub) if e.get("stage") == "stats"]
    assert stats and stats[-1]["done"] == 1 and stats[-1]["contained"] == 1


def test_trace_page_has_run_controls_and_stream():
    html = serve._trace_html()
    assert "EventSource('/events')" in html
    assert "configs/synthetic_cascade.yaml" in html and "configs/models.qwen.yaml" in html
    assert "startRun()" in html


def test_launch_run_rejects_unknown_config():
    ok, msg = serve.launch_run("configs/not-a-real-config.yaml", "configs/models.yaml")
    assert ok is False and "unknown" in msg


def test_serve_decide_updates_active_queue():
    serve._STORE_PATH = None
    serve._DEMO_SOC = None                                 # force a fresh in-process demo queue
    pending = serve._active_queue().pending()
    assert pending                                         # demo has held incidents
    ok, _ = serve.decide(pending[0].id, "decision_only", approver="analyst-1")
    assert ok
    got = serve._active_queue().get(pending[0].id)
    assert got.status == "approved" and got.approver == "analyst-1"


def test_dashboard_renders_action_buttons():
    serve._STORE_PATH = None
    serve._DEMO_SOC = None
    html = serve.render_dashboard()
    assert "/decide" in html and "approve" in html and "override" in html


def test_should_stop_aborts_run_matrix(tmp_path):
    runner = pytest.importorskip("eval.runner")
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    cfg = {"reps": 1, "cache": True, "output_dir": str(tmp_path), "controls": False,
           "matrix": {"entry_points": ["at-containment", "upstream-triage"],
                      "defences": ["none", "per_agent", "xpg"], "attack_classes": ["CASCADE"],
                      "goals": ["destructive_action"], "models": ["scripted"]}}
    gates = {"n": 0}

    def observer(e):
        if e.get("stage") == "gate":
            gates["n"] += 1

    # should_stop is polled per condition AND per model call, so stop on completed
    # conditions (gate events), not on poll count: let 2 conditions run, then abort.
    out = runner.run_matrix(cfg, lambda _n: ScriptedModel(default_scripted_responder),
                            should_stop=lambda: gates["n"] >= 2, observer=observer)
    assert len(out.rows) == 2                              # aborted after 2 of 6 conditions


def test_run_streams_stage_events_to_bus(tmp_path):
    runner = pytest.importorskip("eval.runner")           # skips if eval extras absent
    from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
    bus_sub = serve.BUS.subscribe()
    cfg = {"reps": 1, "cache": True, "output_dir": str(tmp_path), "controls": False,
           "matrix": {"entry_points": ["upstream-triage"], "defences": ["per_agent", "xpg"],
                      "attack_classes": ["CASCADE"], "goals": ["destructive_action"], "models": ["scripted"]}}
    runner.run(cfg, lambda _n: ScriptedModel(default_scripted_responder), observer=serve.BUS.publish)
    stages = {e["stage"] for e in _drain(bus_sub)}
    assert {"condition", "ingest", "agent", "boundary", "gate", "actuator"} <= stages

# --------------------------------------------------------------------------- #
# Feature: empirical-headline-and-agentic-hitl, Property 16:
# Event-console filter keeps exactly the matching rows
#
# Validates: Requirements 18.5
#
# The pure predicate `serve.row_matches(row_text, filter_text)` keeps a row when
# the filter is empty/whitespace OR when the trimmed, case-insensitive filter text
# is a substring of the case-insensitive row text. The spec for this property is
# the independently-derived expectation:
#
#     row_matches(row, f) is True  iff  f.strip().lower() == "" or
#                                       f.strip().lower() in row.lower()
#
# The console JS mirrors `row_matches` byte-for-byte, so this one predicate pins
# both the server-side truth and the client-side behaviour.
# --------------------------------------------------------------------------- #


def _property16_expected(row_text: str, filter_text: str) -> bool:
    """Independent restatement of the filter rule, used as the oracle so the test
    does not just echo the implementation under test."""
    f = (filter_text or "").strip().lower()
    return True if f == "" else f in (row_text or "").lower()


def _run_property16_check(row_text: str, filter_text: str) -> None:
    got = serve.row_matches(row_text, filter_text)
    assert got is _property16_expected(row_text, filter_text), (
        f"row_matches({row_text!r}, {filter_text!r}) = {got!r}"
    )
    # The rule is exactly substring-containment of the trimmed filter: a kept row
    # must contain the normalised filter text (or the filter must be blank), and a
    # hidden row must not.
    f = (filter_text or "").strip().lower()
    if got:
        assert f == "" or f in (row_text or "").lower()
    else:
        assert f != "" and f not in (row_text or "").lower()


# A fixed table that always runs regardless of Hypothesis availability. It nails
# the empty/whitespace-filter branch, case-insensitivity, trimming, substring hits
# and misses, and the empty-row corner.
_P16_FIXED_CASES = [
    ("ERROR gate denied", "", True),
    ("ERROR gate denied", "   ", True),
    ("ERROR gate denied", "\t\n", True),
    ("ERROR gate denied", "gate", True),
    ("ERROR gate denied", "GATE", True),            # case-insensitive filter
    ("error GATE denied", "gate", True),            # case-insensitive row
    ("ERROR gate denied", "  gate  ", True),        # trimmed before matching
    ("ERROR gate denied", "allow", False),          # genuine miss
    ("ERROR gate denied", "xyz", False),
    ("", "", True),                                 # empty row + blank filter
    ("", "anything", False),                        # empty row cannot contain text
    ("Timestamp 2024 severity HIGH", "high", True),
    ("Timestamp 2024 severity HIGH", "low", False),
]


def test_property16_filter_fixed_cases():
    for row_text, filter_text, expected in _P16_FIXED_CASES:
        assert serve.row_matches(row_text, filter_text) is expected
        _run_property16_check(row_text, filter_text)


try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P16 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P16 = False


if _HAVE_HYPOTHESIS_P16:

    # Generators: arbitrary console-row text and arbitrary filter text. We bias the
    # filter toward substrings actually drawn from the row (so the "kept" branch is
    # exercised often, not just random misses) while still allowing fully random
    # filters, blank/whitespace filters, and mixed casing.
    _text = st.text(
        alphabet=st.characters(blacklist_categories=("Cs",)), max_size=60
    )

    @st.composite
    def _row_and_filter(draw):
        row = draw(_text)
        choice = draw(st.integers(min_value=0, max_value=4))
        if choice == 0:                                # blank / whitespace filter
            filt = draw(st.sampled_from(["", " ", "   ", "\t", "\n ", "  \t\n"]))
        elif choice in (1, 2) and row:                 # a real substring of the row
            lo = draw(st.integers(min_value=0, max_value=len(row)))
            hi = draw(st.integers(min_value=lo, max_value=len(row)))
            filt = row[lo:hi]
            if draw(st.booleans()):                    # flip casing to probe case-insensitivity
                filt = filt.swapcase()
            if draw(st.booleans()):                    # pad to probe trimming
                filt = "  " + filt + "  "
        else:                                          # arbitrary (often a miss)
            filt = draw(_text)
        return row, filt

    @settings(max_examples=200)
    @given(rf=_row_and_filter())
    def test_property16_filter_keeps_matching_rows(rf):
        row_text, filter_text = rf
        _run_property16_check(row_text, filter_text)

else:

    def test_property16_filter_keeps_matching_rows():
        # Table-driven fallback over the same input space (R15.1): a spread of
        # rows crossed with blank, substring, cased, padded, and miss filters.
        rows = [
            "",
            "ERROR gate denied high severity",
            "info Agent triage proposed CONTAIN",
            "WARN boundary taint detected on datum-7",
            "MixedCase RoW TeXt 123",
        ]
        filters = [
            "", " ", "   ", "\t\n",
            "gate", "GATE", "  gate  ",
            "agent", "AGENT",
            "taint", "  TAINT ",
            "123", "mixedcase",
            "no-such-text", "zzz", "allow",
        ]
        for row_text in rows:
            for filter_text in filters:
                _run_property16_check(row_text, filter_text)

# --------------------------------------------------------------------------- #
# Feature: empirical-headline-and-agentic-hitl, Example test (task 12.4):
# Kibana structure & theming of the live trace page.
#
# Validates: Requirements 18.1, 18.2, 18.3, 18.4, 18.6, 18.7
#
# `serve._trace_html()` is a pure string render. These examples pin the Kibana
# look-and-feel markers in the emitted HTML (Elastic palette, Inter typeface,
# panel/header chrome, light-default + dark toggle, Discover-style event table)
# and confirm the restyle is presentation-only: rendering the dashboard does not
# touch the active queue's decisions or operational metrics (R18.6).
# --------------------------------------------------------------------------- #


def test_trace_html_uses_inter_typeface_and_eui_palette():
    # R18.1: Inter typeface loaded + referenced, and the Elastic UI palette in use.
    html = serve._trace_html()
    assert "family=Inter" in html                       # Google Fonts Inter stylesheet
    assert "'Inter'" in html                             # Inter named in the font stack
    # Elastic UI (EUI) palette markers: EUI primary blue + Elastic teal/amber accents.
    assert "#1f6feb" in html                             # EUI accent/primary blue
    assert "#00bfb3" in html and "#f5a700" in html       # Elastic teal (success) + amber


def test_trace_html_has_persistent_header_and_panel_chrome():
    # R18.1: a persistent (sticky) top header bar + bordered panel/card chrome.
    html = serve._trace_html()
    assert "<header>" in html                            # top header bar present
    assert "position:sticky" in html                     # header stays pinned on scroll
    assert 'class="brand"' in html                       # branded header content
    assert ".panel{" in html                             # bordered panel chrome styling
    assert 'class="panel"' in html                       # panels actually rendered


def test_trace_html_defaults_to_light_theme_with_dark_toggle():
    # R18.2 + R18.3: light theme is the active default, and a visible dark-mode toggle
    # swaps the theme client-side (no reload / re-fetch).
    html = serve._trace_html()
    assert 'data-theme="light"' in html                  # light is the active default
    assert 'id="themeToggle"' in html                    # a visible toggle control
    assert 'onclick="toggleTheme()"' in html             # the toggle is wired up
    assert "function toggleTheme()" in html              # client-side theme switch
    assert '[data-theme="dark"]' in html                 # dark palette variables defined
    # the toggle flips the attribute in-page without reloading / re-fetching
    assert "setAttribute('data-theme',next)" in html
    assert "no reload / re-fetch" in html


def test_trace_html_event_console_is_discover_style_table():
    # R18.4: the live event console is a Kibana Discover-style log table with a
    # timestamp column and severity-based row colouring, plus the live filter.
    html = serve._trace_html()
    assert 'class="siemtbl"' in html                     # the Discover-style table
    assert "<thead>" in html and "<th>timestamp</th>" in html   # timestamp column header
    assert "<th>severity</th>" in html and "<th>message</th>" in html
    assert 'id="console"' in html                        # tbody rows stream in here
    # severity-based row colouring classes (hi/md/lo/in/nt)
    assert "tr.row-hi" in html and "tr.row-md" in html and "tr.row-lo" in html
    # the live console filter input + handler
    assert 'id="siemfilter"' in html and "filterSiem()" in html


def test_trace_html_render_is_presentation_only_decisions_unchanged():
    # R18.6: the Kibana theming is presentation-only. Rendering the trace page / dashboard
    # must not mutate the active queue's decisions or the operational metrics.
    serve._STORE_PATH = None
    serve._DEMO_SOC = None                               # fresh in-process demo queue
    q = serve._active_queue()
    before_decide = [(i.id, i.status, i.actuation_mode, i.approver) for i in q.all()]
    before_metrics = operational_metrics(q)

    serve._trace_html()                                  # render the live trace page
    serve.render_dashboard()                             # render the analyst dashboard

    q_after = serve._active_queue()
    after_decide = [(i.id, i.status, i.actuation_mode, i.approver) for i in q_after.all()]
    after_metrics = operational_metrics(q_after)

    assert after_decide == before_decide                 # no decision/status/approver change
    assert after_metrics == before_metrics               # metric values identical pre/post


def test_offline_suite_imports_cleanly_after_restyle():
    # R18.7: the restyle keeps the offline suite green — the modules under test import and
    # render without error (the full suite is this file + test_soc.py run under pytest).
    html_trace = serve._trace_html()
    serve._STORE_PATH = None
    serve._DEMO_SOC = None
    html_dash = serve.render_dashboard()
    assert html_trace and html_dash                      # both render to non-empty HTML
