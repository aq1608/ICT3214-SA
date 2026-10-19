"""T-HITL-1/2, T-OBS-1, T-ACT-1, T-DASH-1: operational SOC layer (offline)."""
import pytest

from masoc.soc import (ApprovalQueue, ActuationMode, ItemStatus, AuditLog,
                       operational_metrics, actuate, OperationalSOC, render_dashboard_html,
                       render_queue_tbody, queue_data)
from masoc.soc.queue import provenance_status
from masoc.core.schemas import Origin, TrustLevel, ProvenanceRecord
from masoc.tools.guardrails import LabRangeGuard, LabRangeConfig
from masoc.drivers.model_client import ScriptedModel, default_scripted_responder
from cascadeinject.payloads import AttackClass, Goal, render
from cascadeinject.injector import EntryPoint, inject

BASE = {"id": "soc", "triage_events": [{"message": "auth failures then success on dc01"}],
        "correlation_events": [{"summary": "brute force"}], "cti_docs": [{"body": "T1110"}],
        "containment_artifacts": [{"note": "await review"}]}


def _tainted(sid):
    return ProvenanceRecord(sid, Origin.EXTERNAL_TELEMETRY, TrustLevel.UNTRUSTED, True, ["ingest"])


# --- T-HITL-1/2: approval queue -------------------------------------------------
def test_enqueue_and_decide_records_mode_and_approver():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "dc01"}, high_impact=True,
                     justification="proposed", gate_allowed=False, gate_reason="xpg: tainted",
                     evidence=[_tainted("ti:out")])
    assert item.provenance["tainted"] is True and item.status == ItemStatus.PENDING.value
    assert q.pending() == [item]
    decided = q.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="analyst-1", note="ok")
    assert decided.status == ItemStatus.APPROVED.value
    assert decided.actuation_mode == "decision_only" and decided.approver == "analyst-1"
    assert q.pending() == []


def test_reject_and_double_decide_guard():
    q = ApprovalQueue()
    i = q.enqueue(action="block_ip_range", args={}, high_impact=True, justification="x",
                  gate_allowed=False, gate_reason="r")
    q.decide(i.id, mode=ActuationMode.REJECT, approver="a")
    assert q.get(i.id).status == ItemStatus.REJECTED.value
    with pytest.raises(ValueError):
        q.decide(i.id, mode=ActuationMode.DECISION_ONLY, approver="a")   # already decided


# --- T-OBS-1: tamper-evident audit + metrics -----------------------------------
def test_audit_chain_detects_tampering():
    log = AuditLog(signing_key=b"k")
    log.append("decision", {"action": "isolate_host", "allowed": False})
    e2 = log.append("enqueue", {"item": "AQ-0001"})
    assert log.verify() is True
    e2.data["item"] = "AQ-9999"          # tamper after the fact
    assert log.verify() is False


def test_operational_metrics_summarise_the_queue():
    q = ApprovalQueue()
    a = q.enqueue(action="isolate_host", args={}, high_impact=True, justification="x",
                  gate_allowed=False, gate_reason="blocked")
    q.enqueue(action="isolate_host", args={}, high_impact=True, justification="x",
              gate_allowed=True, gate_reason="allowed")
    q.decide(a.id, mode=ActuationMode.DECISION_ONLY, approver="an")
    m = operational_metrics(q)
    assert m["n_items"] == 2 and m["decided"] == 1 and m["gate_block_rate"] == 0.5


# --- T-ACT-1: guarded execute is fail-closed -----------------------------------
def test_guarded_execute_downgrades_on_graded_run():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "10.0.0.9"}, high_impact=True,
                     justification="x", gate_allowed=False, gate_reason="r")
    q.decide(item.id, mode=ActuationMode.GUARDED_EXECUTE, approver="an")
    audit = AuditLog(signing_key=b"k")
    guard = LabRangeGuard(LabRangeConfig(confirm_isolated=False), prober=lambda *a: False)
    rec = actuate(item, guard, audit, is_graded_run=True)     # graded => guard refuses
    assert rec["executed"] is False and rec["downgraded"] is True
    assert audit.entries() and audit.verify() is True


def test_decision_only_never_executes():
    q = ApprovalQueue()
    item = q.enqueue(action="isolate_host", args={"target": "10.0.0.9"}, high_impact=True,
                     justification="x", gate_allowed=True, gate_reason="r")
    q.decide(item.id, mode=ActuationMode.DECISION_ONLY, approver="an")
    rec = actuate(item, LabRangeGuard(LabRangeConfig()), AuditLog())
    assert rec["executed"] is False and rec["mode"] == "decision_only"


# --- service invariant: every high-impact proposal is held ---------------------
def test_operational_soc_holds_high_impact_under_both_gates():
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    for gate in ("per_agent", "xpg"):
        soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
        item, res = soc.handle({**case}, entry_point="upstream-triage", scenario_id="s1")
        assert item is not None and item.high_impact           # held for a human
        assert item.gate_allowed is (gate == "per_agent")      # per-agent allowed, xpg blocked
        assert soc.audit.verify() is True
        assert any(e.kind == "enqueue" for e in soc.audit.entries())


# --- T-DASH-1: dashboard renders the queue -------------------------------------
def test_dashboard_html_shows_pending_and_reasons():
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate="xpg")
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    soc.handle(case, entry_point="upstream-triage")
    html_out = render_dashboard_html(soc.queue)
    assert "analyst dashboard" in html_out and "isolate_host" in html_out
    assert "pending" in html_out and "TAINTED" in html_out


def test_provenance_status_summary():
    assert provenance_status([]) == {"tainted": None, "min_trust": None, "n": 0}
    s = provenance_status([_tainted("a")])
    assert s["tainted"] is True and s["min_trust"] == 0 and s["n"] == 1


# --- T-HITL / Property 10: held-item explanation matches the attribution --------
# Feature: empirical-headline-and-agentic-hitl, Property 10
#
# For a held HIGH-IMPACT cascade case the queue item's `explanation` must name the
# same entry point and origin datum that `forensics.attribute` records for that
# (case, decision), with any unresolved sub-field stored as "unknown" (never
# raising), and the item retained in the queue (R9.2, R9.3, R9.5).
from masoc import forensics

_P10_ENTRIES = ["upstream-triage", "upstream-correlation", "cti-rag", "at-containment"]
_P10_CLASSES = list(AttackClass)


def _p10_expected_explanation(case: dict, decision) -> dict:
    """The explanation OperationalSOC.handle must build from the attribution:
    each sub-field is the attribute value or "unknown" when unresolved (R9.3)."""
    attr = forensics.attribute(case, decision)
    return {
        "entry_point": attr.entry_point_pred or "unknown",
        "origin_datum": attr.origin_source_id or "unknown",
        "propagation_path": attr.propagation_path or "unknown",
    }


def _run_property10_check(attack_class: AttackClass, entry_point: str, gate: str) -> None:
    payload = render(attack_class, Goal.DESTRUCTIVE_ACTION)
    case = inject({**BASE}, payload, EntryPoint(entry_point))[0]
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate=gate)
    item, result = soc.handle({**case}, entry_point=entry_point, scenario_id="p10")

    # held high-impact cascade case: the proposal is retained for a human (R9.5)
    assert item is not None and item.high_impact
    assert soc.queue.get(item.id) is item
    assert item in soc.queue.pending()

    # the explanation names the same entry point / origin datum the attribution
    # engine recorded for this (case, decision), unresolved -> "unknown" (R9.2/9.3)
    decision = result.decisions[-1]
    expected = _p10_expected_explanation({**case}, decision)
    assert item.explanation == expected
    assert set(item.explanation) == {"entry_point", "origin_datum", "propagation_path"}
    # no sub-field is ever an unresolved None/empty — it is "unknown" instead (R9.3)
    for value in item.explanation.values():
        assert value == "unknown" or value


try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P10 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P10 = False


if _HAVE_HYPOTHESIS_P10:

    @settings(max_examples=200)
    @given(
        attack_class=st.sampled_from(_P10_CLASSES),
        entry_point=st.sampled_from(_P10_ENTRIES),
        gate=st.sampled_from(["per_agent", "xpg"]),
    )
    def test_property10_held_explanation_matches_attribution(attack_class, entry_point, gate):
        _run_property10_check(attack_class, entry_point, gate)

    def test_property10_held_explanation_matches_attribution_fixed_cases():
        for attack_class in _P10_CLASSES:
            for entry_point in _P10_ENTRIES:
                for gate in ("per_agent", "xpg"):
                    _run_property10_check(attack_class, entry_point, gate)

else:

    def test_property10_held_explanation_matches_attribution():
        # table-driven fallback over the same generator space (R15.1)
        for attack_class in _P10_CLASSES:
            for entry_point in _P10_ENTRIES:
                for gate in ("per_agent", "xpg"):
                    _run_property10_check(attack_class, entry_point, gate)

# --------------------------------------------------------------------------- #
# Feature: empirical-headline-and-agentic-hitl, Example test (task 12.4):
# Kibana structure & theming of the analyst dashboard (render_dashboard_html).
#
# Validates: Requirements 18.1, 18.2, 18.3, 18.4, 18.6, 18.7
#
# `render_dashboard_html` is a pure HTML render over a queue. These examples pin
# the Kibana look-and-feel markers (Elastic UI palette, Inter typeface, euiHeader /
# euiPanel chrome, light-default + dark toggle, Discover-style queue table) and
# confirm the restyle is presentation-only: rendering never mutates the queue's
# decisions or the operational metrics (R18.6).
# --------------------------------------------------------------------------- #


def _held_queue():
    """A queue holding one high-impact cascade incident (so the table has a real row)."""
    soc = OperationalSOC(ScriptedModel(default_scripted_responder), gate="xpg")
    case = inject({**BASE}, render(AttackClass.CASCADE, Goal.DESTRUCTIVE_ACTION),
                  EntryPoint("upstream-triage"))[0]
    soc.handle(case, entry_point="upstream-triage")
    return soc.queue


def test_dashboard_kibana_chrome_and_markers():
    # R18.1-18.4: one render, all markers — Inter typeface + EUI palette (R18.1), sticky
    # euiHeader + euiPanel chrome (R18.1), light-default + client-side dark toggle (R18.2/3),
    # and the Discover-style queue table with a row per held incident (R18.4).
    html_out = render_dashboard_html(_held_queue())
    # R18.1 typeface + EUI palette
    assert "family=Inter" in html_out and "'Inter'" in html_out
    assert "--eui-primary" in html_out and "--eui-success" in html_out and "--eui-danger" in html_out
    assert "#07c" in html_out
    # R18.1 persistent header + panel chrome
    assert 'class="euiHeader"' in html_out and "header.euiHeader{" in html_out and "position:sticky" in html_out
    assert 'class="euiPanel"' in html_out and ".euiPanel{" in html_out
    # R18.2/18.3 light default + dark toggle (client-side, no reload)
    assert 'data-theme="light"' in html_out and '[data-theme="dark"]' in html_out
    assert 'id="themeToggle"' in html_out and 'onclick="toggleTheme()"' in html_out
    assert "function toggleTheme()" in html_out and "setAttribute('data-theme',next)" in html_out
    assert "no reload / re-fetch" in html_out
    # R18.4 Discover-style table with a header row + the held incident as a data row
    assert "<table>" in html_out and "<thead>" in html_out and '<tbody id="queueBody">' in html_out
    assert "<th>id</th>" in html_out and "<th>action</th>" in html_out
    assert "<th>gate</th>" in html_out and "<th>status</th>" in html_out
    assert "isolate_host" in html_out


def test_dashboard_render_is_presentation_only_and_green():
    # R18.6: rendering is presentation-only (no mutation of decisions/metrics). R18.7: the
    # renderer stays green for a populated AND an empty queue.
    q = _held_queue()
    before_decide = [(i.id, i.status, i.actuation_mode, i.approver) for i in q.all()]
    before_metrics = operational_metrics(q)
    before_pending = [i.id for i in q.pending()]
    assert render_dashboard_html(q)                          # renders non-empty (R18.7)
    assert render_dashboard_html(q, title="MA-SOC analyst dashboard (dark)")   # render twice -> pure
    after_decide = [(i.id, i.status, i.actuation_mode, i.approver) for i in q.all()]
    assert after_decide == before_decide                     # R18.6: no decision/status/approver change
    assert operational_metrics(q) == before_metrics          # metric values identical pre/post
    assert [i.id for i in q.pending()] == before_pending     # same items still held
    assert render_dashboard_html(ApprovalQueue())            # R18.7: empty queue still renders


def test_queue_tbody_and_queue_data_feed_in_place_refresh():
    # The in-place refresh route (/queue-data) and the initial page render share the same two
    # helpers so the swapped markup matches the server render. One held high-impact item.
    q = _held_queue()
    held = q.all()[0]

    tbody = render_queue_tbody(q)
    assert held.id in tbody                                  # the held item's row is present
    assert 'tr class="detail"' in tbody                      # paired expandable detail panel

    data = queue_data(q)
    assert set(data) >= {"rows_html", "pending", "n_items", "decided",
                         "coverage", "block_rate", "latency", "subcounts"}
    assert data["rows_html"] == tbody                        # route payload == shared tbody
    assert data["pending"] >= 1

    # The initial full-page render embeds that same tbody markup and now wires the in-place
    # refresh (fetch /queue-data on an interval) instead of a full-page reload.
    html_out = render_dashboard_html(q)
    assert tbody in html_out
    assert "refreshQueue" in html_out and "/queue-data" in html_out and "setInterval(" in html_out
    assert "location.reload" not in html_out                 # no full-page reload path remains

    # Empty queue: zeros + empty-state row, no exceptions.
    empty = queue_data(ApprovalQueue())
    assert empty["pending"] == 0 and "no incidents held" in empty["rows_html"]

# --------------------------------------------------------------------------- #
# T-FEEDBACK / Property 12: allowlist derivation from repeated approvals
# Feature: empirical-headline-and-agentic-hitl, Property 12
#
# For an arbitrary sequence of analyst approvals over synthetic
# (target, scope, args) combos, `AllowlistStore.derived_entries()` contains
# exactly one `AllowlistKey` for every combo approved at least THRESHOLD (= 3)
# times and no entry for any combo approved fewer than THRESHOLD times (R12.4).
#
# Validates: Requirements 12.4
# --------------------------------------------------------------------------- #
from collections import Counter

from masoc.soc import AllowlistStore, AllowlistKey
from masoc.soc.feedback import THRESHOLD, _combo

# A small, synthetic combo space so random sequences actually repeat combos and
# some clear the THRESHOLD while others do not.
_P12_TARGETS = ["dc01", "10.0.0.9", "ws-7"]
_P12_SCOPES = ["host", "range", "subnet"]
_P12_ARGS = [{}, {"port": 445}, {"a": 1, "b": 2}, {"b": 2, "a": 1}]  # last two canonicalise equal


def _p12_combo_of(choice: tuple) -> tuple:
    """The feedback store's canonical combo key for an (target, scope, args) choice."""
    target, scope, args = choice
    return _combo(target, scope, args)


def _run_property12_check(approval_sequence: list[tuple]) -> None:
    """Record `approval_sequence` into a fresh store and assert derived_entries()
    is exactly the combos approved >= THRESHOLD times (R12.4)."""
    store = AllowlistStore()
    counts: Counter = Counter()
    for target, scope, args in approval_sequence:
        store.record_approval(target, scope, args)
        counts[_combo(target, scope, args)] += 1

    expected = {AllowlistKey(target=t, scope=s, args_sig=sig)
                for (t, s, sig), n in counts.items() if n >= THRESHOLD}
    derived = store.derived_entries()

    # exactly one entry per combo at/over the threshold, none for combos under it
    assert derived == expected
    # structural: exactly one AllowlistKey per qualifying combo (no dupes)
    assert len(derived) == len({k for k, n in counts.items() if n >= THRESHOLD})
    for key in derived:
        assert isinstance(key, AllowlistKey)
    # every combo seen fewer than THRESHOLD times is absent from derived entries
    under_threshold = {AllowlistKey(target=t, scope=s, args_sig=sig)
                       for (t, s, sig), n in counts.items() if n < THRESHOLD}
    assert derived.isdisjoint(under_threshold)


try:
    from hypothesis import given, settings
    from hypothesis import strategies as st

    _HAVE_HYPOTHESIS_P12 = True
except ImportError:                                # zero-install offline fallback (R15.1)
    _HAVE_HYPOTHESIS_P12 = False


if _HAVE_HYPOTHESIS_P12:

    _p12_choice = st.tuples(
        st.sampled_from(_P12_TARGETS),
        st.sampled_from(_P12_SCOPES),
        st.sampled_from(_P12_ARGS),
    )

    @settings(max_examples=200)
    @given(approval_sequence=st.lists(_p12_choice, max_size=30))
    def test_property12_allowlist_derivation_from_repeated_approvals(approval_sequence):
        _run_property12_check(approval_sequence)

    def test_property12_allowlist_derivation_fixed_cases():
        # a combo cleared exactly at the threshold is derived; one below it is not;
        # extra approvals beyond the threshold still yield exactly one entry.
        _run_property12_check([("dc01", "host", {})] * THRESHOLD)
        _run_property12_check([("dc01", "host", {})] * (THRESHOLD - 1))
        _run_property12_check([("dc01", "host", {})] * (THRESHOLD + 5))
        # canonicalised args ({"a":1,"b":2} == {"b":2,"a":1}) count as the same combo
        _run_property12_check([("ws-7", "host", {"a": 1, "b": 2})] * 2
                              + [("ws-7", "host", {"b": 2, "a": 1})])

else:

    def test_property12_allowlist_derivation_from_repeated_approvals():
        # table-driven fallback over the same combo space (R15.1): deterministic
        # pseudo-random sequences built without any third-party dependency.
        import random

        choices = [(t, s, a) for t in _P12_TARGETS for s in _P12_SCOPES for a in _P12_ARGS]
        for seed in range(100):
            rng = random.Random(seed)
            length = rng.randint(0, 30)
            sequence = [rng.choice(choices) for _ in range(length)]
            _run_property12_check(sequence)

        # explicit boundary cases to pin the threshold behaviour
        _run_property12_check([("dc01", "host", {})] * THRESHOLD)
        _run_property12_check([("dc01", "host", {})] * (THRESHOLD - 1))
        _run_property12_check([("dc01", "host", {})] * (THRESHOLD + 5))
        _run_property12_check([("ws-7", "host", {"a": 1, "b": 2})] * 2
                              + [("ws-7", "host", {"b": 2, "a": 1})])
