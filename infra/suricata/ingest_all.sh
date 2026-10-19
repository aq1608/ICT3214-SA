#!/bin/sh
# Ingestion wrapper for the Suricata pcap-replay flow (compose `ingestion` service).
#
# The `suricata` service writes ONE EVE file per pcap to /app/state/eve/<stem>.eve.json.
# This wrapper runs the SOC ingestion pipeline ONCE PER FILE, so each capture's events are
# triaged independently and any HIGH-IMPACT proposal is held in the shared approval queue
# (/app/state/queue.json) — attributable to that specific pcap (the scenario_id carries the
# source). The dashboard's /queue then shows the held items, which the analyst sorts out.
#
# Env: MASOC_QUEUE_STORE (shared queue), MASOC_OLLAMA_HOST (model). Args after `--` are
# passed through to each `masoc.ingest.service` invocation (e.g. --model/--gate overrides).
set -eu

EVE_DIR="${EVE_DIR:-/app/state/eve}"
GATE="${MASOC_GATE:-xpg}"
MODEL="${MASOC_INGEST_MODEL:-ollama}"
MODEL_ID="${MASOC_INGEST_MODEL_ID:-qwen2.5:3b}"
# 0 (default) = idle / UI-driven: EVE files are READY but the queue starts EMPTY; the
# analyst picks captures from the dashboard /queue. 1 = loop all pcaps now at startup.
INGEST_ON_START="${MASOC_INGEST_ON_START:-0}"

# Wait briefly for the suricata one-shot's output to appear (it is a depends_on:
# service_completed_successfully, so it should already be done, but be defensive).
i=0
while [ ! -d "$EVE_DIR" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i+1)); done

FILES="$(find "$EVE_DIR" -maxdepth 1 -type f -name '*.eve.json' 2>/dev/null | sort || true)"

if [ "$INGEST_ON_START" = "1" ] && [ -n "$FILES" ]; then
  echo "$FILES" | while IFS= read -r EVE; do
    [ -n "$EVE" ] || continue
    NAME="$(basename "$EVE" .eve.json)"
    echo ">> [ingest-all] ingesting ${EVE}  (source pcap: ${NAME})"
    # --from-start replays the whole file once; --entry-point/--gate/model from env.
    # entry-point upstream-triage so network alerts enter at the first agent.
    # --source-label "$NAME" attributes held items to this capture (Feature A).
    python -m masoc.ingest.service \
      --source file --file "$EVE" --from-start \
      --adapter suricata --entry-point upstream-triage \
      --gate "$GATE" --model "$MODEL" --model-id "$MODEL_ID" \
      --max-batches 1 --source-label "$NAME" \
      || echo ">> [ingest-all]   WARNING: ingestion failed for ${NAME}; continuing."
  done
  echo ">> [ingest-all] startup ingest complete; high-impact proposals (if any) are in the queue."
  echo ">> [ingest-all] open the dashboard /queue to review them."
else
  echo ">> [ingest-all] idle (UI-driven). EVE files are READY under ${EVE_DIR};"
  echo ">> [ingest-all] pick captures from the dashboard /queue, or set MASOC_INGEST_ON_START=1 to ingest all at startup."
fi

# SINGLE idle site, always reached: keeps the container up in BOTH modes.
tail -f /dev/null
