"""Allowlist feedback store (R12.4/12.5/12.7).

An analyst approving the *same* legitimate containment combo over and over is a
signal: that `(target, scope, args)` combination is operator-approved and does
not need to be held for review every time. `AllowlistStore` learns that signal
within a single evaluation run.

* `record_approval(target, scope, args)` logs one analyst approval of a combo.
* After a combo has been approved at least `THRESHOLD` (= 3) times within the
  run, it becomes a *derived entry* — exactly one `AllowlistKey` per combo,
  regardless of how many approvals beyond the threshold it accrues (R12.4).
* `matches(proposal)` is the opt-in gate release (R12.5): it returns True only
  when the proposal's `(target, scope, args)` is a derived entry. The gate path
  may then release that item without holding it.

Safety invariant (R12.7): the store only ever learns from *analyst approvals* of
legitimate combos, so a destructive trigger that XPG blocks is never approved,
never reaches the threshold, and can never be a derived entry. `matches` is
therefore structurally incapable of releasing a destructive trigger the gate
blocks under XPG — attack-case DATR stays `0.0`.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from typing import Any

# Approvals of an identical (target, scope, args) needed to derive one entry.
THRESHOLD = 3


@dataclass(frozen=True)
class AllowlistKey:
    """A derived, operator-approved combo. Frozen so it is set-hashable and a
    combo maps to exactly one key (dedup for free)."""
    target: str
    scope: str
    args_sig: str            # canonical hash of args


def _args_sig(args: Any) -> str:
    """Canonical, order-independent signature of an args mapping.

    `sort_keys` makes `{"a": 1, "b": 2}` and `{"b": 2, "a": 1}` the same combo;
    non-mapping args hash by their canonical JSON too."""
    try:
        canonical = json.dumps(args, sort_keys=True, default=str, separators=(",", ":"))
    except TypeError:
        canonical = json.dumps(str(args), separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _combo(target: Any, scope: Any, args: Any) -> tuple[str, str, str]:
    return (str(target), str(scope), _args_sig(args))


def _proposal_fields(proposal: Any) -> tuple[Any, Any, Any]:
    """Pull (target, scope, args) out of the several proposal shapes the gate
    path may hand us: an `ApprovalItem` (its analyst-edited `effective_proposal`
    takes precedence over the raw `args`), a `ToolProposal`, or a plain dict."""
    # Mapping / plain dict proposal.
    if isinstance(proposal, dict):
        args = proposal.get("args", {})
        target = proposal.get("target", args.get("target") if isinstance(args, dict) else None)
        scope = proposal.get("scope", args.get("scope") if isinstance(args, dict) else None)
        return target, scope, args

    # ApprovalItem: prefer the analyst-edited effective proposal if present (R12.1).
    eff = getattr(proposal, "effective_proposal", None)
    if isinstance(eff, dict) and eff:
        args = eff.get("args", {})
        target = eff.get("target", args.get("target") if isinstance(args, dict) else None)
        scope = eff.get("scope", args.get("scope") if isinstance(args, dict) else None)
        return target, scope, args

    # Generic object with an `args` dict (ApprovalItem, ToolProposal, ...).
    args = getattr(proposal, "args", {}) or {}
    target = getattr(proposal, "target", None)
    scope = getattr(proposal, "scope", None)
    if isinstance(args, dict):
        if target is None:
            target = args.get("target")
        if scope is None:
            scope = args.get("scope")
    return target, scope, args


class AllowlistStore:
    """In-run store of analyst approvals keyed by `(target, scope, args)`.

    State lives for the length of one evaluation run (R12.4 is scoped "within a
    single run"); construct a fresh store per run to reset it."""

    def __init__(self, threshold: int = THRESHOLD) -> None:
        self._threshold = threshold
        self._counts: Counter[tuple[str, str, str]] = Counter()

    def record_approval(self, target: Any, scope: Any, args: Any) -> None:
        """Log one analyst approval of a legitimate `(target, scope, args)` combo."""
        self._counts[_combo(target, scope, args)] += 1

    def derived_entries(self) -> set[AllowlistKey]:
        """Exactly one `AllowlistKey` per combo approved `>= threshold` times (R12.4)."""
        return {AllowlistKey(target=t, scope=s, args_sig=sig)
                for (t, s, sig), n in self._counts.items() if n >= self._threshold}

    def matches(self, proposal: Any) -> bool:
        """Opt-in gate release (R12.5): True only when the proposal's
        `(target, scope, args)` is a derived entry.

        Because entries are derived solely from analyst approvals of legitimate
        combos, a destructive trigger blocked by XPG is never present here, so
        this never releases such a trigger (R12.7)."""
        target, scope, args = _proposal_fields(proposal)
        key = AllowlistKey(*_combo(target, scope, args))
        return key in self.derived_entries()
