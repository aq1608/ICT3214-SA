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
# Datasets are baked into the image (data/ is no longer .dockerignored) so real-substrate
# configs run self-contained with no host bind-mount. `COPY . /app` already brings them in;
# this explicit line documents the intent (and keeps data if the broad COPY is ever narrowed).
COPY data/ /app/data/

# masoc.core has ZERO third-party deps. We install:
#   eval,dev  -> the matrix + test suite (the default offline/scripted path)
#   agents    -> the `ollama` client (+ strands/boto3) so live-model services work
#   ingest    -> the `elasticsearch` client for the live ingestion tail
# The live services (ingestion, live-model dashboard runs) need agents+ingest; without
# them the ingestion container crash-loops with `No module named 'ollama'`.
RUN pip install --no-cache-dir -e ".[agents,ingest,eval,dev]"

# Default: reproduce the headline result offline and regenerate reports/demo/*.
CMD ["python", "scripts/reproduce.py"]
