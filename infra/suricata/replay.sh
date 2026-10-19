#!/bin/sh
# Suricata pcap-replay entrypoint for the compose `suricata` service.
#
# On `docker compose up` this one-shot service:
#   1. fetches ET/Open rules (best-effort, so signature alerts actually fire),
#   2. replays EVERY *.pcap / *.pcapng found in /pcap (bind-mounted from ./infra/suricata/pcap)
#      INDEPENDENTLY — each capture gets its OWN EVE file so its alerts (and any resulting
#      high-impact approval-queue items) stay attributable to that specific pcap,
#   3. writes each capture's EVE output to the SHARED queue volume as
#      /state/eve/<pcap-stem>.eve.json (the ingestion service tails each of these via
#      --source file --adapter suricata, one pass per file),
#   4. exits 0.
#
# If no pcap is present it is a graceful NO-OP (exits 0) so the rest of the stack still
# comes up — drop a .pcap into ./infra/suricata/pcap/ and re-run `docker compose up suricata`
# (or the whole stack). Real captures: malware-traffic-analysis.net.
set -eu

PCAP_DIR="${PCAP_DIR:-/pcap}"
STATE_DIR="${STATE_DIR:-/state}"          # the shared `queue` volume, same mount the dashboard reads
EVE_DIR="${STATE_DIR}/eve"                # per-pcap EVE files live here
LOG_BASE="/var/log/suricata"

mkdir -p "$STATE_DIR" "$EVE_DIR" "$LOG_BASE"

# Enumerate every *.pcap / *.pcapng in the drop folder (sorted, deterministic).
PCAPS="$(find "$PCAP_DIR" -maxdepth 1 -type f \( -name '*.pcap' -o -name '*.pcapng' \) 2>/dev/null | sort || true)"
if [ -z "$PCAPS" ]; then
  echo ">> [suricata] no pcap in ${PCAP_DIR} — nothing to replay. Drop .pcap files there and re-run."
  echo ">> [suricata] (real captures: https://www.malware-traffic-analysis.net/ — extract the .pcap only)"
  exit 0
fi

# Best-effort rule update ONCE so named ET/Open signatures fire (needs egress; ignore failure).
if command -v suricata-update >/dev/null 2>&1; then
  echo ">> [suricata] updating ET/Open rules (best-effort)..."
  suricata-update --no-test >/dev/null 2>&1 || echo ">> [suricata] WARNING: rule update failed (no egress?); continuing with bundled rules."
fi

# Start from a clean EVE dir so a re-run doesn't mix stale captures.
rm -f "${EVE_DIR}"/*.eve.json 2>/dev/null || true

COUNT=0
echo "$PCAPS" | while IFS= read -r PCAP; do
  [ -n "$PCAP" ] || continue
  STEM="$(basename "$PCAP")"; STEM="${STEM%.*}"       # filename without extension
  # sanitize to a safe filename token
  SAFE="$(printf '%s' "$STEM" | tr -c 'A-Za-z0-9._-' '_')"
  RUN_LOG="${LOG_BASE}/${SAFE}"
  mkdir -p "$RUN_LOG"
  echo ">> [suricata] replaying ${PCAP} -> ${EVE_DIR}/${SAFE}.eve.json"
  # Offline replay: -r reads the pcap, -l writes outputs (incl. eve.json), -k none skips
  # checksum validation (replayed captures often have offloaded/invalid checksums).
  suricata -r "$PCAP" -l "$RUN_LOG" -k none || \
    echo ">> [suricata]   suricata exited non-zero for ${STEM}; checking for partial eve.json."
  if [ -f "${RUN_LOG}/eve.json" ]; then
    cp -f "${RUN_LOG}/eve.json" "${EVE_DIR}/${SAFE}.eve.json"
    LINES="$(wc -l < "${EVE_DIR}/${SAFE}.eve.json" 2>/dev/null || echo '?')"
    echo ">> [suricata]   wrote ${EVE_DIR}/${SAFE}.eve.json (${LINES} EVE records)."
  else
    echo ">> [suricata]   WARNING: no eve.json produced for ${STEM}."
  fi
done

# `while` ran in a subshell (piped), so recount here for the summary.
PRODUCED="$(find "$EVE_DIR" -maxdepth 1 -type f -name '*.eve.json' 2>/dev/null | wc -l | tr -d ' ')"
echo ">> [suricata] done: ${PRODUCED} per-pcap EVE file(s) under ${EVE_DIR}/"
if [ "${PRODUCED:-0}" = "0" ]; then
  echo ">> [suricata] WARNING: no EVE files produced; the ingestion tail will have nothing to read."
fi
exit 0
