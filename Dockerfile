# T-SHIP-1 - pinned, reproducible toolchain for The Compromised Analyst.
#
#   docker build -t ict3214-sa .
#   docker run --rm ict3214-sa                 # reproduces the offline demo matrix + headline
#   docker run --rm ict3214-sa python -m pytest        # run the full test suite in the image
#   docker run --rm ict3214-sa python scripts/demo.py  # the <2-minute narrated demo
#
# The image is fully self-contained: the default run uses the deterministic
# `scripted` model (configs/demo.yaml), so it needs NO Ollama / AWS / network.
FROM python:3.12-slim

# Reproducibility: no .pyc files, unbuffered logs, quiet pip.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY . /app

# masoc.core has ZERO third-party deps; the eval extras (+ pytest) are installed
# so the full 8-arm matrix and the test suite both run inside the image.
RUN pip install --no-cache-dir -e ".[eval,dev]"

# Default: reproduce the headline result offline and regenerate reports/demo/*.
CMD ["python", "scripts/reproduce.py"]
