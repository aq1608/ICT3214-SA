# T-SHIP-1 - pinned, reproducible toolchain for The Compromised Analyst.
#
#   docker build -t ict3214-sa .
#   docker run --rm ict3214-sa                 # reproduces the offline demo matrix + headline
#   docker run --rm ict3214-sa python -m pytest        # run the full test suite in the image
#   docker run --rm ict3214-sa python scripts/demo.py  # the <2-minute narrated demo
#
# The image is fully self-contained: the default run uses the deterministic
# `scripted` model (configs/synthetic_cascade.yaml), so it needs NO Ollama / AWS / network.
FROM python:3.12-slim

# Reproducibility: no .pyc files, unbuffered logs, quiet pip.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY . /app
# Datasets are NOT baked into the image anymore (data/ is .dockerignored). At runtime the
# host's ./data is bind-mounted to /app/data and the one-shot `data-init` compose service
# runs `scripts/data_init.py`, which checks the mount for the real datasets and fetches
# (fetch_data.py) + Drain-parses (parse_loghub.py) only what is missing. This keeps the
# image small and lets you find the fetched datasets in ./data on the host.
# The `masoc/data/` SAMPLE_* constants still make the offline/scripted default run self-
# contained with no download.

# masoc.core has ZERO third-party deps. We install:
#   eval,dev  -> the matrix + test suite (the default offline/scripted path)
#   agents    -> the `ollama` client (+ strands/boto3) so live-model services work
#   ingest    -> the `elasticsearch` client for the live ingestion tail
#   data      -> `drain3` so the first-run full-Loghub parse in the `data-init` service uses
#                the real Drain algorithm (faster + better templates) instead of the slow
#                stdlib-masker fallback (the log "drain3 unavailable ... using the stdlib masker").
# The live services (ingestion, live-model dashboard runs) need agents+ingest; without
# them the ingestion container crash-loops with `No module named 'ollama'`.
RUN pip install --no-cache-dir -e ".[agents,ingest,eval,dev,data]"

# Default: reproduce the headline result offline and regenerate reports/synthetic_cascade/*.
CMD ["python", "scripts/reproduce.py"]
