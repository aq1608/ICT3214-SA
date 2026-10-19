# Suricata pcap replay → approval queue (Docker)

This wires **real Suricata network telemetry** into the MA-SOC stack via **offline pcap
replay** — no live sensor, no Kali VMs. On `docker compose up`, the one-shot `suricata`
service replays each capture through Suricata and drops one EVE JSON file per pcap on the
shared volume (`/app/state/eve/<stem>.eve.json`). The `ingestion` service idles by default;
the analyst picks captures from the dashboard's **Approval queue** (`/queue`), which runs
them through the 4-agent pipeline and holds any high-impact proposal for review,
attributed to that pcap.

## Flow

```
./infra/suricata/pcap/<your>.pcap
        │  (docker compose up → suricata service runs infra/suricata/replay.sh)
        ▼
  suricata -r <pcap> -l … -k none           # offline replay, ET/Open rules
        │
        ▼
  /app/state/eve/<stem>.eve.json   (shared `queue` volume, one per pcap)
        │  (dashboard /queue picker → POST /ingest, or MASOC_INGEST_ON_START=1)
        ▼
  4-agent pipeline → gate → HIGH-IMPACT proposals held in /app/state/queue.json
        │  (attributed to the source pcap via source_label)
        ▼
  dashboard  http://localhost:8080/queue     (approve / reject / request-more-evidence)
```

## Setup

1. **Get an attack pcap.** Real captures: <https://www.malware-traffic-analysis.net/>
   (zips are password `infected`; extract the **.pcap** only — you do NOT need the malware
   binary). Alternatives: the CIC-IDS2017 pcaps (see `data/SOURCES.txt`), or any capture
   containing attack traffic that fires signature alerts.
2. **Drop it in** `./infra/suricata/pcap/`. The service replays the first `*.pcap` /
   `*.pcapng` it finds (sorted).
3. **Bring up the stack:**
   ```bash
   docker compose up -d           # or: powershell -File scripts\compose_up.ps1
   ```
   `suricata` runs first (one-shot), writes one `eve.json` per pcap under
   `/app/state/eve/`, exits; `ingestion` waits for it then IDLES by default; `dashboard`
   shows the empty queue.
4. **Open** <http://localhost:8080/queue>.

To replay a different pcap later: replace the file in `./infra/suricata/pcap/` and
`docker compose up -d suricata ingestion` (or restart the stack).

## Choosing captures from the dashboard (on-demand ingestion)

By default the queue starts **empty** on `docker compose up`: the per-pcap EVE files are
**ready** under `/app/state/eve/<stem>.eve.json`, but nothing is ingested until you ask.

- Open <http://localhost:8080/queue>. The **capture picker** at the top of the incidents
  panel lists the available captures (one checkbox per EVE file, e.g. `WarmCookie`,
  `Natureforce`). Check the one(s) you want and click **Ingest selected**; a background
  job runs the SOC pipeline over that capture and any high-impact proposal is held in the
  queue, **attributed to that pcap** in the `source` column.
- The queue page auto-refreshes every 5s, so new items appear shortly after the job
  completes.
- To restore the former "ingest everything at startup" behaviour, set
  `MASOC_INGEST_ON_START=1` in the `ingestion` service environment; `ingest_all.sh` then
  loops every EVE file on `up` (each attributed via `--source-label <stem>`) instead of
  idling.

## Important caveats

- **The queue only fills on a HIGH-IMPACT proposal.** Suricata producing alerts is
  necessary but not sufficient — the containment agent must propose a high-impact action
  (isolate/block) for an item to be held. A benign capture may process without holding
  anything, leaving `/queue` empty. Prefer a capture with real C2 / exploit / brute-force
  traffic, or overlay a CascadeInject scenario.
- **Meaningful agent input comes from alert signatures.** The `suricata` adapter feeds the
  pipeline the EVE `alert.signature` (+ src/dest/http). A pcap that triggers named ET/Open
  rules gives the agents substantive text; flow-only records are thin. `replay.sh` runs
  `suricata-update` (best-effort) so signatures fire — it needs egress the first time.
- **No pcap present = graceful no-op.** The `suricata` service exits 0 and the rest of the
  stack still comes up; `ingestion` then has an empty/absent `eve.json` to tail.
- **Descoped path.** Per `GAPS.md`, the live-sensor lab never feeds graded numbers; the
  graded path is offline eval replay. This is for a realistic queue/demo, not grading.
- **`--model`:** `ingestion` uses `ollama` (qwen2.5:3b) by default. For an instant,
  offline, deterministic run, change its command to `--model scripted` in `docker-compose.yml`.
