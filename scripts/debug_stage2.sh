#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -z "${PYTHON_BIN:-}" ]; then
  if [ -x "$ROOT_DIR/.venv/bin/python" ]; then
    PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
  else
    PYTHON_BIN="python3"
  fi
fi
FAKE_LLM_PORT="${FAKE_LLM_PORT:-18999}"
BRIDGE_PORT="${BRIDGE_PORT:-19000}"
BACKEND_PORT="${BACKEND_PORT:-18080}"
DATA_DIR="${BRIDGE_DATA_DIR:-$ROOT_DIR/.runtime_data/stage2}"

"$PYTHON_BIN" -c 'import agno; print(agno.__version__)'

echo "=== [Stage 2] 2/4 Starting local Fake OpenAI LLM server on 127.0.0.1:${FAKE_LLM_PORT} ==="
"$PYTHON_BIN" -m uvicorn bridge.fake_openai_server:app --host 127.0.0.1 --port "$FAKE_LLM_PORT" &
PIDS=($!)

cleanup() {
  echo "Shutting down Stage 2 processes..."
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

sleep 1

echo "=== [Stage 2] 3/4 Starting standalone Agent-Bridge with Agno ==="
export BRIDGE_PORT="$BRIDGE_PORT"
export BRIDGE_DATA_DIR="$DATA_DIR"
export BRIDGE_SERVICE_TOKEN="${BRIDGE_SERVICE_TOKEN:-dev-bridge-token}"
export OPENAI_BASE_URL="http://127.0.0.1:${FAKE_LLM_PORT}/v1"
export OPENAI_API_KEY="sk-stage2-local-dummy"

"$PYTHON_BIN" -m uvicorn bridge.main:app --host 127.0.0.1 --port "$BRIDGE_PORT" &
PIDS+=($!)

sleep 2
curl -sf "http://127.0.0.1:${BRIDGE_PORT}/bridge/health" && echo ""

echo "=== [Stage 2] 4/4 Starting Platform Backend (BRIDGE_MODE=remote) on 127.0.0.1:${BACKEND_PORT} ==="
export BRIDGE_MODE="remote"
export BRIDGE_BASE_URL="http://127.0.0.1:${BRIDGE_PORT}"
export AUTH_MODE="dev"

"$PYTHON_BIN" -m uvicorn backend.main:app --host 127.0.0.1 --port "$BACKEND_PORT" &
PIDS+=($!)

echo ""
echo "Stage 2 stack is running:"
echo "  Fake OpenAI LLM : http://127.0.0.1:${FAKE_LLM_PORT}/v1"
echo "  Agent-Bridge    : http://127.0.0.1:${BRIDGE_PORT}/bridge/health"
echo "  Platform Backend: http://127.0.0.1:${BACKEND_PORT}/api/health (BRIDGE_MODE=remote)"
echo "Press Ctrl+C to stop all services."
wait
