#!/bin/sh
# Bring up the SOC stack, PREFERRING a host Ollama over the in-compose container.
#
# How it decides: it builds the image, then runs a throwaway container that tries to
# reach an Ollama on the host at http://host.docker.internal:11434. That is a
# *container-perspective* probe, so it matches exactly what the SOC services will see.
#   - reachable  -> the SOC services point at the host Ollama and the heavyweight ollama
#                   container is NOT started (saves ~9 GB image + a duplicate model pull).
#   - unreachable-> the in-compose ollama container is started (it auto-pulls qwen2.5:3b).
#
# NOTE: for a container to reach the host Ollama, the host Ollama must listen beyond
# localhost. Start it with OLLAMA_HOST=0.0.0.0 (e.g. `OLLAMA_HOST=0.0.0.0 ollama serve`).
# If it only listens on 127.0.0.1 the probe fails and the container path is used instead.
#
#   sh scripts/compose_up.sh            # bring the stack up (host-preferred)
#   sh scripts/compose_up.sh <args>     # any extra args pass through to `docker compose up`
set -e
PORT="${OLLAMA_PORT:-11434}"
HOSTURL="http://host.docker.internal:${PORT}"

echo ">> building the SOC image ..."
docker compose build

echo ">> probing for a host Ollama reachable from a container (${HOSTURL}) ..."
if docker run --rm --add-host host.docker.internal:host-gateway ict3214-sa:latest \
     python -c "import urllib.request; urllib.request.urlopen('${HOSTURL}/api/tags', timeout=3)" >/dev/null 2>&1; then
  echo ">> host Ollama reachable  ->  using it; the ollama container is SKIPPED (image not pulled)."
  # Bring up ONLY the SOC services by name. Naming them excludes the ollama service entirely,
  # so its 9 GB image is never resolved or pulled -- unlike `--scale ollama=0`, which stops the
  # container but STILL pulls the image during image resolution. (soc_net is non-internal, so
  # the SOC services can reach the host Ollama directly.)
  MASOC_OLLAMA_HOST="${HOSTURL}" docker compose up -d \
    elastic ingestion pipeline approval dashboard "$@"
else
  echo ">> no reachable host Ollama  ->  starting the in-compose ollama container (auto-pulls qwen2.5:3b)."
  # GPU only if the host has an NVIDIA driver (nvidia-smi present and working). Docker's own
  # runtime list is no signal: Docker Desktop lists an `nvidia` runtime even on Intel/AMD.
  # Override with MASOC_GPU=1 (force) or MASOC_GPU=0 (CPU only).
  case "${MASOC_GPU:-auto}" in
    1) USE_GPU=1 ;;
    0) USE_GPU=0 ;;
    *) if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi >/dev/null 2>&1; then USE_GPU=1; else USE_GPU=0; fi ;;
  esac
  if [ "$USE_GPU" = 1 ]; then
    echo ">> NVIDIA GPU detected  ->  ollama runs on the GPU (docker-compose.gpu.yml)."
    docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d "$@"
  else
    echo ">> no NVIDIA GPU  ->  ollama runs on the CPU."
    docker compose up -d "$@"
  fi
fi

echo ">> up. dashboard: http://localhost:8080/   (docker compose ps to check health)"
