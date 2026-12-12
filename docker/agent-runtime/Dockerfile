# syntax=docker/dockerfile:1.7
FROM python:3.14-slim
USER root
WORKDIR /app

RUN     apt-get -o Acquire::Retries=3 update && \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
      tini \
      git \
      curl \
      ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    /usr/bin/tini --version && \
    git config --global user.name "Hermes SecOps Bridge" && \
    git config --global user.email "secops-bridge@local"

COPY backend/requirements.txt ./requirements.txt
COPY bridge/requirements.txt ./runtime.txt
RUN python -m venv /opt/bridge-venv && /opt/bridge-venv/bin/pip install --no-cache-dir -r requirements.txt -r runtime.txt

# 3. Copy bridge code + shared error definitions
COPY backend/__init__.py ./backend/__init__.py
COPY backend/errors.py ./backend/errors.py
COPY bridge ./bridge
COPY profiles_catalog ./profiles_catalog
COPY docker/agent-runtime/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh && mkdir -p /data/bridge

ENV BRIDGE_HOST="0.0.0.0" \
    BRIDGE_PORT="19000" \
    BRIDGE_DATA_DIR="/data/bridge" \
    OPENVIKING_LOCKED_VERSION="0.5.6.2" \
    OPENVIKING_URL="http://openviking:1933" \
    OPENVIKING_STRICT_REMOTE="true" \
    AGNO_TELEMETRY="false" \
    ENABLE_FAKE_LLM="false" \
    PYTHONUNBUFFERED="1"

EXPOSE 19000
VOLUME ["/data/bridge"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
  CMD curl -sf http://127.0.0.1:19000/bridge/health >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/app/entrypoint.sh"]
