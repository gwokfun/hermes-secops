import { spawn, spawnSync, type ChildProcess } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import net from 'net';
import path from 'path';
import express from 'express';

const PORT = 3000;
const FASTAPI_HOST = '127.0.0.1';
const FASTAPI_PORT = Number(process.env.FASTAPI_PORT || 18080);
const BRIDGE_HOST = '127.0.0.1';
const BRIDGE_PORT = Number(process.env.BRIDGE_PORT || 19000);
const FAKE_LLM_PORT = Number(process.env.FAKE_LLM_PORT || 18999);
const LOCAL_MCP_GATEWAY_PORT = Number(process.env.LOCAL_MCP_GATEWAY_PORT || 19100);
const IS_PLATFORM_AUTH =
  (process.env.AUTH_MODE || (process.env.NODE_ENV === 'production' ? 'platform' : 'dev'))
    .trim()
    .toLowerCase() === 'platform';
const GATEWAY_SHARED_SECRET = (process.env.PLATFORM_GATEWAY_SECRET || '').trim();

const SHOULD_SPAWN_LOCAL_BRIDGE =
  process.env.BRIDGE_MODE !== 'mock' && !process.env.BRIDGE_BASE_URL;
const SHOULD_SPAWN_FAKE_LLM = SHOULD_SPAWN_LOCAL_BRIDGE && !process.env.OPENAI_BASE_URL;
const SHOULD_SPAWN_LOCAL_MCP_GATEWAY =
  SHOULD_SPAWN_LOCAL_BRIDGE && !process.env.MCP_GATEWAY_URL;

let fakeLlmProcess: ChildProcess | null = null;
let localMcpGatewayProcess: ChildProcess | null = null;
let bridgeProcess: ChildProcess | null = null;
let pyProcess: ChildProcess | null = null;
let pythonBootstrapping = false;

function resolvePythonBin(): string {
  const venvPython = path.resolve(process.cwd(), '.venv', 'bin', 'python');
  if (fs.existsSync(venvPython)) {
    return venvPython;
  }
  return 'python3';
}

function hasPythonRuntime(): boolean {
  try {
    const check = spawnSync(
      resolvePythonBin(),
      ['-c', SHOULD_SPAWN_LOCAL_BRIDGE ? "import fastapi, uvicorn, pydantic, httpx, agno" : "import fastapi, uvicorn, pydantic, httpx"],
      {
        cwd: process.cwd(),
        env: {
          ...process.env,
          PYTHONPATH: buildPythonPath(),
        },
        stdio: 'ignore',
        timeout: 5000,
      }
    );
    return check.status === 0;
  } catch {
    return false;
  }
}

function bootstrapPythonRuntimeInBackground(onReady: () => Promise<void>): void {
  if (pythonBootstrapping) return;
  pythonBootstrapping = true;
  console.log('[server] Python FastAPI runtime missing; auto-bootstrapping .venv in background...');
  const cmd = [
    'mkdir -p /tmp/uv-bin',
    '[ -x /tmp/uv-bin/uv ] || curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/tmp/uv-bin INSTALLER_NO_MODIFY_PATH=1 sh',
    'UV_PYTHON_INSTALL_DIR=/tmp/uv-python UV_CACHE_DIR=/tmp/uv-cache /tmp/uv-bin/uv venv --allow-existing .venv --python 3.14',
    'UV_CACHE_DIR=/tmp/uv-cache /tmp/uv-bin/uv pip install --python .venv/bin/python -r backend/requirements.txt -r bridge/requirements.txt',
  ].join(' && ');
  const proc = spawn('bash', ['-lc', cmd], {
    cwd: process.cwd(),
    env: process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  pipeChildLogs(proc, 'py-bootstrap');
  proc.on('exit', async (code) => {
    pythonBootstrapping = false;
    if (code === 0 && hasPythonRuntime()) {
      console.log('[server] Python .venv ready; launching backend services...');
      await onReady();
    } else {
      console.error(`[server] Python .venv bootstrap failed with exit code ${code}`);
    }
  });
}

function buildPythonPath(): string {
  const hasVenv = fs.existsSync(path.resolve(process.cwd(), '.venv', 'bin', 'python'));
  const pyDepsDir = hasVenv ? '' : path.resolve(process.cwd(), '.pydeps');
  return [pyDepsDir, process.cwd(), process.env.PYTHONPATH]
    .filter(Boolean)
    .join(path.delimiter);
}

async function waitForHttpReady(
  url: string,
  label: string,
  retries = 60,
  isExited?: () => boolean
): Promise<void> {
  for (let i = 0; i < retries; i++) {
    if (isExited?.()) {
      console.warn(`[server] ${label} exited early; skipping readiness wait.`);
      return;
    }
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry until uvicorn is listening
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  console.warn(`[server] ${label} health check timed out; continuing anyway.`);
}

function pipeChildLogs(proc: ChildProcess, tag: string): void {
  proc.stdout?.on('data', (chunk: Buffer) => {
    process.stdout.write(`[${tag}] ${chunk.toString()}`);
  });
  proc.stderr?.on('data', (chunk: Buffer) => {
    const text = chunk.toString();
    // Route benign INFO/WARNING uvicorn lifecycle lines to stdout; keep real errors on stderr
    if (/\b(ERROR|CRITICAL|Traceback|Exception)\b/.test(text) && !/\[INFO\]/.test(text)) {
      process.stderr.write(`[${tag}] ${text}`);
    } else {
      process.stdout.write(`[${tag}] ${text}`);
    }
  });
}

function startFakeOpenAiServer(): void {
  fakeLlmProcess = spawn(
    resolvePythonBin(),
    [
      '-m',
      'uvicorn',
      'bridge.fake_openai_server:app',
      '--host',
      BRIDGE_HOST,
      '--port',
      String(FAKE_LLM_PORT),
      '--log-level',
      'warning',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PYTHONPATH: buildPythonPath(),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  pipeChildLogs(fakeLlmProcess, 'fake-llm');
  fakeLlmProcess.on('error', (err) => {
    console.error(`[fake-llm] failed to spawn: ${err.message}`);
  });
}

function startLocalMcpGateway(): void {
  localMcpGatewayProcess = spawn(
    resolvePythonBin(),
    [
      '-m',
      'uvicorn',
      'backend.secops.local_mcp_gateway:app',
      '--host',
      BRIDGE_HOST,
      '--port',
      String(LOCAL_MCP_GATEWAY_PORT),
      '--log-level',
      'warning',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PYTHONPATH: buildPythonPath(),
        MCP_GATEWAY_TOKEN: process.env.MCP_GATEWAY_TOKEN || 'dev-mcp-gateway-token',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  pipeChildLogs(localMcpGatewayProcess, 'mcp-gateway');
  localMcpGatewayProcess.on('error', (err) => {
    console.error(`[mcp-gateway] failed to spawn: ${err.message}`);
  });
}

const effectiveMcpGatewayUrl =
  process.env.MCP_GATEWAY_URL ||
  (SHOULD_SPAWN_LOCAL_MCP_GATEWAY
    ? `http://${BRIDGE_HOST}:${LOCAL_MCP_GATEWAY_PORT}/mcp`
    : '');
const effectiveMcpGatewayToken =
  process.env.MCP_GATEWAY_TOKEN ||
  (SHOULD_SPAWN_LOCAL_MCP_GATEWAY ? 'dev-mcp-gateway-token' : '');

function startLocalAgentBridge(): void {
  bridgeProcess = spawn(
    resolvePythonBin(),
    [
      '-m',
      'uvicorn',
      'bridge.main:app',
      '--host',
      BRIDGE_HOST,
      '--port',
      String(BRIDGE_PORT),
      '--log-level',
      'warning',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PYTHONPATH: buildPythonPath(),
        BRIDGE_HOST,
        BRIDGE_PORT: String(BRIDGE_PORT),
        BRIDGE_SERVICE_TOKEN: process.env.BRIDGE_SERVICE_TOKEN || 'dev-bridge-token',
        AGNO_TELEMETRY: "false",
        OPENAI_BASE_URL:
          process.env.OPENAI_BASE_URL || `http://${BRIDGE_HOST}:${FAKE_LLM_PORT}/v1`,
        OPENAI_API_KEY: process.env.OPENAI_API_KEY || 'sk-stage2-local-dummy',
        MCP_GATEWAY_URL: '',
        MCP_GATEWAY_TOKEN: '',
        BACKEND_INTERNAL_URL: `http://127.0.0.1:${FASTAPI_PORT}`,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  pipeChildLogs(bridgeProcess, 'agent-bridge');

  bridgeProcess.on('error', (err) => {
    console.error(`[agent-bridge] failed to spawn: ${err.message}`);
  });
  bridgeProcess.on('exit', (code) => {
    if (code !== null && code !== 0) {
      console.error(`[agent-bridge] exited with code ${code}`);
    }
  });
}

function startFastApiBackend(): void {
  const effectiveBridgeMode =
    process.env.BRIDGE_MODE || (SHOULD_SPAWN_LOCAL_BRIDGE ? 'remote' : 'mock');
  const effectiveBridgeUrl =
    process.env.BRIDGE_BASE_URL || `http://${BRIDGE_HOST}:${BRIDGE_PORT}`;

  pyProcess = spawn(
    resolvePythonBin(),
    [
      '-m',
      'uvicorn',
      'backend.main:app',
      '--host',
      process.env.FASTAPI_BIND_HOST || FASTAPI_HOST,
      '--port',
      String(FASTAPI_PORT),
      '--log-level',
      'warning',
    ],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PYTHONPATH: buildPythonPath(),
        BRIDGE_MODE: effectiveBridgeMode,
        BRIDGE_BASE_URL: effectiveBridgeUrl,
        MCP_GATEWAY_URL: effectiveMcpGatewayUrl,
        MCP_GATEWAY_TOKEN: effectiveMcpGatewayToken,
        BRIDGE_SERVICE_TOKEN: process.env.BRIDGE_SERVICE_TOKEN || 'dev-bridge-token',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    }
  );
  pipeChildLogs(pyProcess, 'fastapi');

  pyProcess.on('error', (err) => {
    console.error(`[fastapi] failed to spawn: ${err.message}`);
  });
  pyProcess.on('exit', (code) => {
    if (code !== null && code !== 0) {
      console.error(`[fastapi] exited with code ${code}`);
    }
  });
}

function cleanup(): void {
  if (pyProcess && !pyProcess.killed) {
    pyProcess.kill('SIGTERM');
  }
  if (bridgeProcess && !bridgeProcess.killed) {
    bridgeProcess.kill('SIGTERM');
  }
  if (localMcpGatewayProcess && !localMcpGatewayProcess.killed) {
    localMcpGatewayProcess.kill('SIGTERM');
  }
  if (fakeLlmProcess && !fakeLlmProcess.killed) {
    fakeLlmProcess.kill('SIGTERM');
  }
}

process.on('exit', cleanup);
process.on('SIGINT', () => {
  cleanup();
  process.exit(0);
});
process.on('SIGTERM', () => {
  cleanup();
  process.exit(0);
});

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailers',
  'upgrade',
  'expect',
]);

function verifyGatewaySecret(headers: http.IncomingHttpHeaders): boolean {
  if (!IS_PLATFORM_AUTH || !GATEWAY_SHARED_SECRET) {
    return true;
  }
  const raw = headers['x-platform-gateway-secret'];
  const provided = Array.isArray(raw) ? raw[0] : raw;
  if (!provided) return false;
  const expectedBuf = Buffer.from(GATEWAY_SHARED_SECRET, 'utf8');
  const providedBuf = Buffer.from(provided.trim(), 'utf8');
  if (expectedBuf.length !== providedBuf.length) return false;
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

function proxyHttpToFastApi(req: express.Request, res: express.Response): void {
  const isHealthCheck = req.originalUrl === '/api/health' || req.originalUrl.startsWith('/api/health?');
  if (!isHealthCheck && !verifyGatewaySecret(req.headers)) {
    res.status(401).json({
      code: 'UNAUTHORIZED',
      message: '请求未通过受信平台网关鉴权边界',
    });
    return;
  }

  const isBodyless = req.method === 'GET' || req.method === 'HEAD';
  const forwardHeaders: http.OutgoingHttpHeaders = {};
  for (const [rawKey, val] of Object.entries(req.headers)) {
    const key = rawKey.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(key)) continue;
    if (IS_PLATFORM_AUTH && key.startsWith('x-dev-')) continue;
    if (isBodyless && (key === 'content-length' || key === 'transfer-encoding')) {
      continue;
    }
    if (val !== undefined) {
      forwardHeaders[rawKey] = val;
    }
  }
  forwardHeaders.host = `${FASTAPI_HOST}:${FASTAPI_PORT}`;

  const proxyReq = http.request(
    {
      hostname: FASTAPI_HOST,
      port: FASTAPI_PORT,
      path: req.originalUrl,
      method: req.method,
      headers: forwardHeaders,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
      proxyRes.pipe(res);
    }
  );
  proxyReq.setTimeout(0);

  proxyReq.on('error', (err) => {
    if (!res.headersSent) {
      if (pythonBootstrapping) {
        res.status(503).json({
          code: 'SERVICE_STARTING',
          message: '平台后端运行时正在自动初始化，请稍候 10~20 秒后刷新',
          detail: { error: err.message },
        });
        return;
      }
      res.status(502).json({
        code: 'BRIDGE_UNREACHABLE',
        message: '平台后端（FastAPI）暂时不可达',
        detail: { error: err.message },
      });
    }
  });

  if (isBodyless) {
    proxyReq.end();
  } else {
    req.pipe(proxyReq);
  }
}

async function launchPythonServices(): Promise<void> {
  if (SHOULD_SPAWN_FAKE_LLM) {
    startFakeOpenAiServer();
    await waitForHttpReady(
      `http://${BRIDGE_HOST}:${FAKE_LLM_PORT}/v1/models`,
      'Fake OpenAI LLM',
      60,
      () => fakeLlmProcess?.exitCode !== null
    );
  }
  if (SHOULD_SPAWN_LOCAL_MCP_GATEWAY) {
    startLocalMcpGateway();
    await waitForHttpReady(
      `http://${BRIDGE_HOST}:${LOCAL_MCP_GATEWAY_PORT}/health`,
      'Local MCP Gateway',
      60,
      () => localMcpGatewayProcess?.exitCode !== null
    );
  }
  if (SHOULD_SPAWN_LOCAL_BRIDGE) {
    startLocalAgentBridge();
    await waitForHttpReady(
      `http://${BRIDGE_HOST}:${BRIDGE_PORT}/bridge/health`,
      'Agent-Bridge',
      60,
      () => bridgeProcess?.exitCode !== null
    );
  }
  startFastApiBackend();
  await waitForHttpReady(
    `http://${FASTAPI_HOST}:${FASTAPI_PORT}/api/health`,
    'Platform Backend',
    60,
    () => pyProcess?.exitCode !== null
  );
}

async function startServer(): Promise<void> {
  if (hasPythonRuntime()) {
    await launchPythonServices();
  } else {
    bootstrapPythonRuntimeInBackground(launchPythonServices);
  }

  const app = express();
  app.set('trust proxy', true);

  // Stream /api/* directly to FastAPI so multipart/form-data uploads and JSON both pass cleanly
  app.use('/api', (req, res) => {
    proxyHttpToFastApi(req, res);
  });

  const server = http.createServer(app);
  // Allow long-running synchronous single-shot (600s+) and swarm (1800s+) API executions
  server.requestTimeout = 0;
  server.timeout = 0;

  // Transparently pipe /ws/* WebSocket upgrade requests to FastAPI (1:1 WS passthrough)
  server.on('upgrade', (req, socket, head) => {
    const reqUrl = req.url || '';
    if (!reqUrl.startsWith('/ws/')) {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
    if (!verifyGatewaySecret(req.headers)) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const upstream = net.connect(FASTAPI_PORT, FASTAPI_HOST, () => {
      const headerLines = [`${req.method} ${reqUrl} HTTP/${req.httpVersion}`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        const key = req.rawHeaders[i];
        const val = req.rawHeaders[i + 1];
        const lowerKey = key.toLowerCase();
        if (IS_PLATFORM_AUTH && lowerKey.startsWith('x-dev-')) {
          continue;
        }
        if (lowerKey === 'host') {
          headerLines.push(`Host: ${FASTAPI_HOST}:${FASTAPI_PORT}`);
        } else {
          headerLines.push(`${key}: ${val}`);
        }
      }
      upstream.write(`${headerLines.join('\r\n')}\r\n\r\n`);
      if (head && head.length > 0) {
        upstream.write(head);
      }
      upstream.pipe(socket);
      socket.pipe(upstream);
    });

    upstream.on('error', () => {
      socket.destroy();
    });
    socket.on('error', () => {
      upstream.destroy();
    });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        ws: false,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(
      `SecOps v1.2 (Vue 3.5 + TinyRobot + FastAPI Platform Backend) on http://localhost:${PORT}`
    );
  });
}

startServer();
