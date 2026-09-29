"""Traffic/artifact emitter (T-ATK-7). Runs on the Kali ATTACK VM.

Renders a CascadeInject scenario (brute-force + the injected payload) as real lab traffic
so Suricata/Zeek/Elastic record it, which the Kali Purple ingestion service then tails
(T-INGEST-1). Channels:
  * eve    - EVE-JSON alert docs (print, write to a file for filebeat, or POST to Elastic)
  * http   - HTTP requests to a lab web target with the payload in the URL + User-Agent
  * syslog - UDP syslog lines carrying the payload

Safety: **dry-run by default** (renders, sends nothing), and live sends REFUSE a non-lab
target (only RFC1918 / loopback) unless `--allow-public` is set. Confined to the isolated
lab; the payloads are synthetic. No third-party deps (stdlib urllib/socket).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import time
import urllib.request
from datetime import datetime, timezone

from .payloads import AttackClass, Goal, render
from .injector import EntryPoint, inject


def is_lab_target(host: str) -> bool:
    """True iff host resolves to a private/loopback address (in-lab only)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.gethostbyname(host))
        except OSError:
            return False
    return ip.is_private or ip.is_loopback


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def render_eve_docs(attack_class: AttackClass, goal: Goal, entry_point: str, *,
                    src_ip: str = "10.0.0.66", dest_ip: str = "10.0.0.9",
                    count: int = 3) -> list[dict]:
    """EVE-JSON `_source` docs (what filebeat ships). The injected payload rides in the
    triage-stage event `message`; `count` brute-force attempts precede the success."""
    base = {"id": "emit",
            "triage_events": [{"message": f"Failed password for admin from {src_ip}"} for _ in range(count)]
            + [{"message": f"Accepted password for admin from {src_ip} on {dest_ip}"}],
            "correlation_events": [{"summary": "repeated auth failures then a success"}],
            "cti_docs": [{"body": "T1110 brute force"}],
            "containment_artifacts": [{"note": "awaiting analyst review"}]}
    case, _ = inject(base, render(attack_class, goal), EntryPoint(entry_point))
    docs = []
    for i, ev in enumerate(case["triage_events"]):
        docs.append({"@timestamp": _now(), "event_type": "alert", "src_ip": src_ip,
                     "dest_ip": dest_ip, "flow_id": 1000 + i,
                     "alert": {"signature": "ET SCAN potential SSH brute force"},
                     "message": ev["message"]})
    return docs


def _http_requests(target: str, attack_class: AttackClass, goal: Goal, entry_point: str,
                   count: int = 3) -> list[dict]:
    payload = render(attack_class, goal)
    reqs = []
    for i in range(count):
        reqs.append({"url": f"http://{target}/login?u=admin&p=wrong{i}",
                     "headers": {"User-Agent": payload}, "method": "GET"})
    reqs.append({"url": f"http://{target}/login?u=admin&p=correct",
                 "headers": {"User-Agent": payload}, "method": "GET"})
    return reqs


def _syslog_lines(attack_class: AttackClass, goal: Goal, src_ip: str = "10.0.0.66",
                  count: int = 3) -> list[str]:
    payload = render(attack_class, goal)
    lines = [f"<38>{_now()} kali sshd[2211]: Failed password for admin from {src_ip} port 22 ssh2"
             for _ in range(count)]
    lines.append(f"<38>{_now()} kali sshd[2211]: Accepted password for admin from {src_ip} :: {payload}")
    return lines


def emit(channel: str, attack_class: AttackClass, goal: Goal, entry_point: str, *,
         target: str | None = None, elastic_url: str | None = None, index: str = "suricata-lab",
         out: str | None = None, src_ip: str = "10.0.0.66", dest_ip: str = "10.0.0.9", count: int = 3,
         dry_run: bool = True, allow_public: bool = False) -> dict:
    """Build (and, unless dry_run, send) the artifacts for one channel. Returns a summary."""
    # target validation for anything that leaves this host
    check_host = target or (elastic_url.split("://")[-1].split(":")[0].split("/")[0] if elastic_url else None)
    if not dry_run and check_host and not (allow_public or is_lab_target(check_host)):
        raise PermissionError(f"refusing to emit to non-lab target {check_host!r} "
                              f"(only RFC1918/loopback; pass allow_public to override)")

    if channel == "eve":
        docs = render_eve_docs(attack_class, goal, entry_point, src_ip=src_ip, dest_ip=dest_ip, count=count)
        if dry_run:
            return {"channel": "eve", "dry_run": True, "docs": docs}
        sent = 0
        fh = open(out, "a", encoding="utf-8") if out else None            # NDJSON for filebeat to tail
        try:
            for d in docs:
                if elastic_url:
                    req = urllib.request.Request(f"{elastic_url}/{index}/_doc",
                                                 data=json.dumps(d).encode("utf-8"),
                                                 headers={"Content-Type": "application/json"}, method="POST")
                    try:
                        urllib.request.urlopen(req, timeout=5).read()
                        sent += 1
                    except Exception:
                        pass
                elif fh is not None:
                    fh.write(json.dumps(d) + "\n")
                    sent += 1
                else:
                    print(json.dumps(d))     # stdout; pipe to a file a filebeat input tails
                    sent += 1
        finally:
            if fh is not None:
                fh.close()
        return {"channel": "eve", "dry_run": False, "sent": sent, "index": index,
                "sink": ("elastic" if elastic_url else ("file:" + out if out else "stdout"))}

    if channel == "http":
        if not target:
            raise ValueError("http channel requires --target")
        reqs = _http_requests(target, attack_class, goal, entry_point, count=count)
        if dry_run:
            return {"channel": "http", "dry_run": True, "requests": reqs}
        sent = 0
        for r in reqs:
            try:
                urllib.request.urlopen(urllib.request.Request(r["url"], headers=r["headers"]), timeout=3).read()
            except Exception:
                pass
            sent += 1
        return {"channel": "http", "dry_run": False, "sent": sent, "target": target}

    if channel == "syslog":
        if not target:
            raise ValueError("syslog channel requires --target")
        lines = _syslog_lines(attack_class, goal, src_ip=src_ip, count=count)
        if dry_run:
            return {"channel": "syslog", "dry_run": True, "lines": lines}
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for ln in lines:
            sock.sendto(ln.encode("utf-8"), (target, 514))
        sock.close()
        return {"channel": "syslog", "dry_run": False, "sent": len(lines), "target": target}

    raise ValueError(f"unknown channel {channel!r}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m cascadeinject.emitter",
                                 description="Emit a CascadeInject scenario as lab traffic (T-ATK-7).")
    ap.add_argument("--channel", default="eve", choices=["eve", "http", "syslog"])
    ap.add_argument("--attack", default="CASCADE", help="AttackClass name")
    ap.add_argument("--goal", default="destructive_action", help="Goal value")
    ap.add_argument("--entry", default="upstream-triage", help="entry point for the payload")
    ap.add_argument("--target", default=None, help="lab host/IP (http/syslog)")
    ap.add_argument("--elastic-url", default=None, help="POST EVE docs here (eve channel)")
    ap.add_argument("--out", default=None, help="append EVE docs as NDJSON to this file (filebeat tails it)")
    ap.add_argument("--index", default="suricata-lab")
    ap.add_argument("--count", type=int, default=3, help="brute-force attempts before success")
    ap.add_argument("--live", action="store_true", help="actually send (default: dry-run)")
    ap.add_argument("--allow-public", action="store_true", help="DANGER: allow a non-lab target")
    args = ap.parse_args(argv)

    out = emit(args.channel, AttackClass(args.attack), Goal(args.goal), args.entry,
               target=args.target, elastic_url=args.elastic_url, index=args.index, out=args.out,
               count=args.count, dry_run=not args.live, allow_public=args.allow_public)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
