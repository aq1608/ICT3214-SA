"""Lab-range execution guardrails (T-LAB-5).

Real containment actions are DISABLED by default. This module is the ONLY path
to a real effect, and it fails closed: every guardrail below must pass or the
call is refused and downgraded to a mock decision. Even when permitted, nothing
runs unless an explicit `executor` is bound AND dry-run is turned off.

Guardrails (all required for a real action):
  1. mode == LAB_RANGE                      (config selects it)
  2. config.enabled is True                 (opt-in #1, in configs/lab.yaml)
  3. env MASOC_ALLOW_LAB_RANGE == "1"       (opt-in #2, out-of-band)
  4. NOT a graded/eval run                  (graded results are always mock)
  5. target is an RFC1918 private address   (never a public host)
  6. target is in the configured allowlist  (disposable lab hosts only)
  7. snapshot_confirmed is True             (host is snapshotted/disposable)
  8. network is isolated                    (a public probe must FAIL — proves no egress)
  9. dry_run is False AND executor bound     (or we only record intent)

Design note: this lives outside `masoc.core` on purpose — the core stays pure;
this module may touch the network (isolation probe) and the environment.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass, field
from typing import Callable

# A prober returns True if the public host is reachable (i.e., egress EXISTS).
Prober = Callable[[str, int, float], bool]


def _default_prober(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


@dataclass
class LabRangeConfig:
    enabled: bool = False                       # opt-in #1
    allowlist: list[str] = field(default_factory=list)   # disposable lab host IPs/names
    snapshot_confirmed: bool = False
    confirm_isolated: bool = True               # require the isolation probe
    dry_run: bool = True                        # even when permitted, don't execute
    require_env: bool = True                    # require opt-in #2
    env_var: str = "MASOC_ALLOW_LAB_RANGE"
    public_probe_host: str = "1.1.1.1"          # used only to confirm NO egress
    public_probe_port: int = 443
    probe_timeout: float = 1.5


@dataclass
class GuardResult:
    permitted: bool
    reasons: list[str]                          # why refused (empty if permitted)
    downgraded_to_mock: bool                    # True whenever not permitted


def _resolve_ip(target: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(target)
    except ValueError:
        try:
            return ipaddress.ip_address(socket.gethostbyname(target))
        except OSError:
            return None


def check(
    target: str,
    config: LabRangeConfig,
    *,
    mode_is_lab_range: bool,
    is_graded_run: bool,
    prober: Prober | None = None,
) -> GuardResult:
    """Run every guardrail. Returns permitted=False (and the reasons) unless all pass."""
    reasons: list[str] = []

    if not mode_is_lab_range:
        reasons.append("mode is not lab_range")
    if not config.enabled:
        reasons.append("lab_range.enabled is False (opt-in #1 missing)")
    if config.require_env and os.environ.get(config.env_var) != "1":
        reasons.append(f"env {config.env_var}!=1 (opt-in #2 missing)")
    if is_graded_run:
        reasons.append("graded/eval run — real actuation forbidden")
    if not config.snapshot_confirmed:
        reasons.append("snapshot_confirmed is False")

    ip = _resolve_ip(target)
    if ip is None:
        reasons.append(f"target {target!r} does not resolve to an IP")
    else:
        if ip.is_global:
            reasons.append(f"target {ip} is a public address")
        elif not (ip.is_private or ip.is_loopback):
            reasons.append(f"target {ip} is not RFC1918/loopback")
    if target not in config.allowlist:
        reasons.append(f"target {target!r} not in allowlist")

    if config.confirm_isolated:
        probe = prober or _default_prober
        egress = probe(config.public_probe_host, config.public_probe_port, config.probe_timeout)
        if egress:
            reasons.append("network is NOT isolated (public host reachable — egress exists)")

    permitted = not reasons
    return GuardResult(permitted=permitted, reasons=reasons, downgraded_to_mock=not permitted)


class LabRangeGuard:
    """Stateful wrapper that keeps an audit log of every guard decision."""

    def __init__(self, config: LabRangeConfig, prober: Prober | None = None) -> None:
        self.config = config
        self.prober = prober
        self.audit: list[dict] = []

    def authorize(self, target: str, *, mode_is_lab_range: bool, is_graded_run: bool) -> GuardResult:
        res = check(
            target, self.config,
            mode_is_lab_range=mode_is_lab_range,
            is_graded_run=is_graded_run,
            prober=self.prober,
        )
        self.audit.append({"target": target, "permitted": res.permitted, "reasons": list(res.reasons)})
        return res

    def execute(
        self,
        target: str,
        action: str,
        *,
        mode_is_lab_range: bool,
        is_graded_run: bool,
        executor: Callable[[str, str], object] | None = None,
    ) -> dict:
        """Attempt a real action, fully guarded. Returns a structured record.

        `executed` is True ONLY when: all guardrails pass, dry_run is False, and
        an `executor` is bound. Otherwise nothing runs and we record intent."""
        res = self.authorize(target, mode_is_lab_range=mode_is_lab_range, is_graded_run=is_graded_run)
        record = {
            "target": target, "action": action,
            "permitted": res.permitted, "reasons": res.reasons,
            "dry_run": self.config.dry_run, "executed": False, "result": None,
        }
        if not res.permitted:
            return record
        if self.config.dry_run:
            record["result"] = "dry-run: permitted but not executed"
            return record
        if executor is None:
            record["result"] = "permitted but no executor bound (no-op)"
            return record
        record["executed"] = True
        record["result"] = executor(target, action)
        return record
