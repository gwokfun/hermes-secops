# syntax=docker/dockerfile:1.7
# Container: secops (Platform Frontend Vue 3.5 + Express Proxy + FastAPI Platform Backend)
# Multi-arch compatible: linux/amd64 & linux/arm64

# ==================== Stage 1: Build Frontend & Server Bundle ====================
FROM oven/bun:1-slim AS frontend-builder

WORKDIR /build

COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

COPY index.html tsconfig.json vite.config.ts server.ts firebase-applet-config.json ./
COPY docs/agno-runtime-plan-v1.md ./docs/agno-runtime-plan-v1.md
COPY src ./src

RUN bun run build && \
    bunx esbuild server.ts \
      --bundle \
      --platform=node \
      --format=esm \
      --external:express \
      --external:vite \
      --outfile=dist-server/server.mjs

# ==================== Stage 2: Unified Runtime (Node 24 + Python 3.14 FastAPI) ====================
FROM node:24-slim AS runtime

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      tini && \
    rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

# Install minimal runtime Node dependency matching bun.lock (express@4.22.3 only; Vite excluded in production)
RUN npm install --no-audit --no-fund --no-save express@4.22.3 && \
    rm -rf /root/.npm

# Install Python 3.14 & pinned FastAPI Platform Backend dependencies into isolated /opt/venv
ENV UV_PYTHON_INSTALL_DIR="/opt/uv-python"
COPY backend/requirements.txt ./backend/requirements.txt
RUN uv venv /opt/venv --python 3.14 && \
    uv pip install --no-cache --python /opt/venv/bin/python -r backend/requirements.txt

# Copy built frontend, bundled Express server, and Platform Backend source
COPY --from=frontend-builder /build/dist ./dist
COPY --from=frontend-builder /build/dist-server/server.mjs ./dist-server/server.mjs
COPY backend ./backend
COPY shared ./shared
COPY scripts/migrate_business.py ./scripts/migrate_business.py

ENV PATH="/opt/venv/bin:${PATH}" \
    NODE_ENV="production" \
    FASTAPI_PORT="18080" \
    BRIDGE_MODE="remote" \
    BRIDGE_BASE_URL="http://agent-runtime:19000" \
    AUTH_MODE="platform" \
    MAX_UPLOAD_MB="50" \
    OPENVIKING_LOCKED_VERSION="0.5.6.2" \
    PYTHONUNBUFFERED="1"

EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD curl -sf http://127.0.0.1:3000/api/health >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "dist-server/server.mjs"]
