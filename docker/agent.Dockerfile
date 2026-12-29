FROM python:3.12.12-slim-bookworm@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c
COPY debian.sources /etc/apt/sources.list.d/debian.sources
RUN apt-get update && apt-get install -y --no-install-recommends \
    bash git curl ca-certificates nodejs npm procps iproute2 ripgrep \
    && rm -rf /var/lib/apt/lists/*
COPY npm/package.json npm/package-lock.json /opt/aibb/harnesses/
COPY install_harnesses.py downloads.py /opt/aibb/
COPY .downloads/ /opt/aibb/downloads/
RUN python3 /opt/aibb/install_harnesses.py \
    && ln -s /opt/aibb/harnesses/node_modules/@openai/codex/bin/codex.js /usr/local/bin/codex
COPY requirements.txt /opt/aibb/requirements.txt
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
RUN pip install --no-cache-dir --require-hashes -r /opt/aibb/requirements.txt \
    && playwright install --with-deps chromium
COPY supervisor.py /opt/aibb/supervisor.py
RUN mkdir -p /opt/aibb/workspace/app /opt/aibb/workspace/env /workspace/state \
    && ln -s /opt/aibb/workspace/app /workspace/app \
    && ln -s /opt/aibb/workspace/env /workspace/env
ENV PYTHONPATH=/workspace/env/python PIP_TARGET=/workspace/env/python \
    PIP_CACHE_DIR=/workspace/cache/pip NPM_CONFIG_CACHE=/workspace/cache/npm
WORKDIR /workspace
CMD ["sleep", "infinity"]
