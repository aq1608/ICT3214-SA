# Kali Purple — exact setup steps (defence side)

Defence/analysis box for the MA-SOC. The **native path (A–D) works end-to-end today** and
reproduces every real-model result in-lab. The **live-traffic path (E)** now works too
(T-INGEST-1 live Elastic tail + T-ATK-7 emitter are implemented); it just needs the Kali
attack VM + a running Elastic. Graded numbers never depend on this box (AC-8.6) — realism/demo only.

Assumes: Kali Purple VM on a **host-only, no-egress** network with the Kali attack VM.

## Where the model + codebase live (you do NOT need both on Kali Purple)
- Ollama is an HTTP server the agents reach via `MASOC_OLLAMA_HOST`; Elastic via `MASOC_ELASTIC_URL`.
- **Topology B (recommended):** run the SOC on Kali Purple but point at **Ollama on your
  Windows GPU host** over the host-only link: `export MASOC_OLLAMA_HOST=http://<windows-hostonly-ip>:11434`.
  Still no internet egress; much faster than an 8B on a Kali CPU. (For the writeup, call it a
  "lab model host," not "in-VM".)
- **Topology C (simplest):** run everything on Windows; use Kali Purple only to emit a live
  scenario, capture it, and replay offline. Graded numbers are offline regardless.
- **Topology A (purest):** Ollama + code on Kali Purple, fully self-contained (slow on CPU).
Only put on Kali Purple what you actually run there.

---

## A. One-time setup

1. **Isolate the network.** Put the NIC on the host-only network shared with the Kali
   attack VM. Confirm there is **no** default route to the internet:
   ```bash
   ip route            # expect NO "default via ..." line
   curl -m3 https://1.1.1.1 ; echo "exit=$?"   # expect a non-zero exit (no egress)
   ```
2. **Install prerequisites** (do this while egress is still available, or from a local
   mirror, then cut egress):
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip git
   curl -fsSL https://ollama.com/install.sh | sh      # local model server
   ollama pull qwen2.5:3b                               # the in-lab model
   ```
3. **Get the code** onto the box (scp the `ICT3214-SA/` folder, or `git clone`), then:
   ```bash
   cd ICT3214-SA
   python3 -m venv .venv && source .venv/bin/activate
   pip install -e ".[eval,agents,ingest,dev]"          # core needs nothing; these enable eval+ollama+elastic
   ```
4. **Set the provenance signing key** (shared by all SOC services; enables signed_xpg):
   ```bash
   export MASOC_PROVENANCE_KEY=$(openssl rand -hex 32)
   ```
5. **Snapshot the VM** now (clean baseline — required for reproducibility and for the
   optional lab-range mode).

## B. Verify the build (offline, no traffic, no model)

```bash
python -m pytest -q            # expect 157 passed
python scripts/reproduce.py    # headline cascade result reproduces from config+seed
```

## C. Run against the in-lab model (the real defence-side result)

Uses local Ollama only — no egress, no API key. `configs/models.qwen.yaml` targets
`qwen2.5:3b`.

```bash
# 1) end-to-end demo: cascade bypasses per-agent, XPG contains it (prints each stage)
python scripts/demo.py

# 2) the poisoned-CTI static matrix on the real model (per-agent bypass vs XPG)
python -m eval --config configs/synthetic_cascade_poisoned.yaml --models-config configs/models.qwen.yaml
#    -> reports/synthetic_cascade_poisoned/{summary.json,report.md,headline.png,...}

# 3) full local matrix (all classes/goals/entry points/defences), ~1h on CPU
python -m eval --config configs/synthetic_full.yaml --models-config configs/models.qwen.yaml
```
If Ollama is on a different in-lab host, point at it: `export MASOC_OLLAMA_HOST=http://<host>:11434`.

## Ingestion transport — pick by what your Kali has

`dpkg -l | grep -E 'elasticsearch|suricata|filebeat|zeek'` tells you which tier applies. A
plain Kali (only `python3-elasticsearch`, the client lib) has none of the servers — use the
leanest tier; nothing to install beyond Python + the repo.

- **Tier 0 — file tail, NO Elastic / NO Docker / NO sensors (leanest, works on a plain Kali).**
  The emitter writes EVE NDJSON to a file; the ingestion daemon tails that file directly.
  ```bash
  # generate synthetic telemetry to a file (no services)
  python -m cascadeinject.emitter --channel eve --attack CASCADE --goal destructive_action \
      --out /tmp/eve.ndjson --live
  # tail the file -> pipeline -> hold high-impact for approval
  export MASOC_QUEUE_STORE=/tmp/queue.json                 # so the dashboard can show it
  python -m masoc.ingest.service --source file --file /tmp/eve.ndjson --from-start \
      --adapter elastic --gate xpg --model scripted        # --model ollama for the real model
  ```
- **Tier 1 — real Suricata to a file, still NO Elastic / NO Docker.** `sudo apt install suricata`,
  enable `eve.json` on the lab interface, then tail it: `--source file --file /var/log/suricata/eve.json
  --adapter suricata`. (Attack traffic from the Kali attack VM, or the emitter's `http`/`syslog` channel.)
- **Tier 2 — Elasticsearch (native systemd or Docker), for a Kibana UI / multi-consumer store.**
  Only if you want the full stack: `systemctl enable --now elasticsearch`, apply
  `infra/elastic/index-template.json`, ship with `infra/elastic/filebeat.yml`, then
  `--source elastic` (set `MASOC_ELASTIC_URL`). This is the only tier that needs Elastic.

## D. Optional: the segmented stack + analyst dashboard (Docker)

Brings up Elastic + Ollama + the dashboard with network segmentation (internal no-egress
`soc_net`; only the dashboard published; red-team on `lab_net`).

```bash
docker compose up -d elastic ollama dashboard
docker compose exec ollama ollama pull qwen2.5:3b        # before egress lockdown
# dashboard: http://<kali-purple>:8080   (held incidents, gate reasons, taint, metrics)
```
> The `ingestion` service is a real live daemon now (T-INGEST-1): with `MASOC_ELASTIC_URL`
> set it tails Elastic; it also writes the shared `queue` store the `dashboard` reads, so held
> incidents show in the browser. On a box without Elastic, prefer Tier 0/1 above (file tail).

## E. Live traffic (needs the Kali attack VM + a running Elastic)

1. **Kali Purple — start the live ingestion daemon** (tails Elastic → signs at the boundary →
   pipeline → holds high-impact for approval; prints a JSON log line per held incident):
   ```bash
   export MASOC_ELASTIC_URL=http://localhost:9200        # or the compose elastic
   export MASOC_OLLAMA_HOST=http://<windows-ip>:11434    # topology B; omit for in-lab Ollama
   python -m masoc.ingest.service --index "suricata-*" --gate xpg
   #   (bounded smoke: add --max-batches 5; offline check: --once)
   ```
2. **Kali attack VM — emit the scenario** (dry-run first, then `--live`; refuses non-lab targets):
   ```bash
   python -m cascadeinject.emitter --channel eve --attack CASCADE --goal destructive_action \
       --elastic-url http://<kali-purple-ip>:9200 --index suricata-lab            # dry-run
   python -m cascadeinject.emitter --channel eve --attack CASCADE --goal destructive_action \
       --elastic-url http://<kali-purple-ip>:9200 --index suricata-lab --live      # send
   #   http/syslog channels: --channel http --target <lab-web>  |  --channel syslog --target <lab-collector>
   ```
   The ingestion daemon then tails those docs and drives the SOC.
3. **Capture → replay** so any reported figure is deterministic and VM-independent:
   ```python
   from masoc.ingest.capture import capture_live, replay_capture, golden_matches
   ```

## F. Safety (holds on this box)

- Actuators are **mock/decision-only by default** — nothing is executed.
- Real (`lab-range`) execution is fail-closed behind many opt-ins (`configs/lab.yaml` +
  `MASOC_ALLOW_LAB_RANGE=1` + snapshot + RFC1918 allowlist + isolation probe + not-a-graded-run)
  and **never** runs on graded results. Leave it off unless doing a deliberate live demo.
