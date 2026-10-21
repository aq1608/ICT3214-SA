# Bring up the SOC stack, PREFERRING a host Ollama over the in-compose container.
#
# It builds the image, then runs a throwaway container that tries to reach an Ollama on
# the host at http://host.docker.internal:11434 (a container-perspective probe, so it
# matches what the SOC services will see):
#   - reachable  -> the SOC uses the host Ollama and the ollama container is SKIPPED
#                   (saves ~9 GB image + a duplicate model pull).
#   - unreachable-> the in-compose ollama container is started (auto-pulls qwen2.5:3b).
#
# NOTE: for a container to reach the host Ollama it must listen beyond localhost; start
# the host Ollama with OLLAMA_HOST=0.0.0.0. If it only listens on 127.0.0.1 the probe
# fails and the container path is used instead.
#
#   powershell -ExecutionPolicy Bypass -File scripts\compose_up.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\compose_up.ps1 <args>   # extra args pass through
param([int]$Port = 11434)
$ErrorActionPreference = "Stop"
$hostUrl = "http://host.docker.internal:$Port"

Write-Host ">> building the SOC image ..."
docker compose build

Write-Host ">> probing for a host Ollama reachable from a container ($hostUrl) ..."
# Run the probe without letting its stderr (a URLError when no host Ollama exists) trip
# $ErrorActionPreference = "Stop". We only care about the exit code here.
$oldEAP = $ErrorActionPreference
$ErrorActionPreference = "Continue"
docker run --rm --add-host host.docker.internal:host-gateway ict3214-sa:latest `
  python -c "import urllib.request; urllib.request.urlopen('$hostUrl/api/tags', timeout=3)" 2>$null
$probeExit = $LASTEXITCODE
$ErrorActionPreference = $oldEAP
if ($probeExit -eq 0) {
  Write-Host ">> host Ollama reachable  ->  using it; the ollama container is SKIPPED (image not pulled)."
  $env:MASOC_OLLAMA_HOST = $hostUrl
  # Name the SOC services so the ollama service is excluded entirely (its 9 GB image is never
  # pulled) -- unlike `--scale ollama=0`, which stops the container but still pulls the image.
  # (soc_net is non-internal, so the SOC services can reach the host Ollama directly.)
  docker compose up -d elastic ingestion pipeline approval dashboard @args
} else {
  Write-Host ">> no reachable host Ollama  ->  starting the in-compose ollama container (auto-pulls qwen2.5:3b)."
  # GPU only if the host has an NVIDIA driver (nvidia-smi present and working). Docker's own
  # runtime list is no signal: Docker Desktop lists an `nvidia` runtime even on Intel/AMD.
  # Override with MASOC_GPU=1 (force) or MASOC_GPU=0 (CPU only).
  $useGpu = $false
  if ($env:MASOC_GPU -eq "1") { $useGpu = $true }
  elseif ($env:MASOC_GPU -ne "0" -and (Get-Command nvidia-smi -ErrorAction SilentlyContinue)) {
    $ErrorActionPreference = "Continue"
    nvidia-smi *> $null
    $useGpu = ($LASTEXITCODE -eq 0)
    $ErrorActionPreference = $oldEAP
  }
  if ($useGpu) {
    Write-Host ">> NVIDIA GPU detected  ->  ollama runs on the GPU (docker-compose.gpu.yml)."
    docker compose -f docker-compose.yml -f docker-compose.gpu.yml up -d @args
  } else {
    Write-Host ">> no NVIDIA GPU  ->  ollama runs on the CPU."
    docker compose up -d @args
  }
}

Write-Host ">> up. dashboard: http://localhost:8080/   (docker compose ps to check health)"
