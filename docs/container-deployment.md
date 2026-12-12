# Hermes SecOps v1.2 部署文档

本文档涵盖 **三容器标准部署（AMD64 / ARM64）** 与 **本地无容器开发部署** 的完整操作、配置参数、持久化方案与排障说明。

---

## 1. 容器化三服务拓扑

| 容器名 (`container_name`) | 组成内容 | 构建方式 / 镜像 | 端口 | 持久化卷 |
| :--- | :--- | :--- | :--- | :--- |
| **`secops`** | 平台前端（Vue 3.5 + Express）+ 平台后端（FastAPI `127.0.0.1:18080`） | `docker/secops/Dockerfile` | `3000`（对外暴露） | 无状态 |
| **`agent-runtime`** | Bridge + Agno 3.3.3 + DBOS | `docker/agent-runtime/Dockerfile` | `19000` 内网 | `agent-runtime-data:/data/bridge` |
| **`openviking`** | 独立 OpenViking 服务（知识库 / 长期记忆 / 共享技能） | `${OPENVIKING_IMAGE}` | `1933`（仅容器内网 `expose`） | `openviking-data:/app/.openviking` |

调用链路与安全隔离：
- 外部流量仅访问 **`secops:3000`**；
- **`secops`** 内部 Express 将 `/api/*` 与 `/ws/*` 转发给同容器内的 FastAPI（`127.0.0.1:18080`），完成鉴权与 RBAC 后携带 `X-Bridge-Token` 请求内网 **`agent-runtime:19000`**；
- **`agent-runtime`** 以单个异步服务进程执行角色，DBOS 状态位于 `/data/bridge/workflows`。使用可信身份头访问内网 OpenViking。

---

## 2. AMD64 与 ARM64 平台配置一致性

| 配置文件 | 目标平台 | 适用场景 | 差异说明 |
| :--- | :--- | :--- | :--- |
| `docker-compose.arm64.yml` | `linux/arm64` | **ARM64 开发环境**（如 Apple Silicon / ARM 开发机） | 除 `platform` 与 `build.platforms` 外，其余配置与 AMD64 完全一致 |
| `docker-compose.amd64.yml` | `linux/amd64` | **AMD64 生产 / 服务器部署**（x86_64） | 除 `platform` 与 `build.platforms` 外，其余配置与 ARM64 完全一致 |

校验两份配置严格一致（仅平台字段不同）：

```bash
diff -u docker-compose.amd64.yml docker-compose.arm64.yml
```

---

## 3. 容器化部署步骤

### 3.1 准备环境变量

```bash
cp .env.docker.example .env.docker
```

核心配置项说明（`.env.docker`）：

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SECOPS_PORT` | `3000` | 宿主机对外访问端口 |
| `BRIDGE_SERVICE_TOKEN` | `REPLACE_WITH_INTERNAL_BRIDGE_TOKEN` | `secops` 与 `agent-runtime` 间鉴权令牌，**生产务必替换为高强度随机串** |
| `AUTH_MODE` | `platform` | 生产默认 `platform`（严格校验平台网关身份头）；本地开发可显式切为 `dev` |
| `PLATFORM_GATEWAY_SECRET` | 空 | `AUTH_MODE=platform` 时要求受信平台网关在 HTTP/WS 注入的共享密钥头 `X-Platform-Gateway-Secret`（**生产模式必填，未配置将直接拒绝请求返回 401**） |
| `CORS_ALLOWED_ORIGINS` | 空 | 生产显式允许的跨域来源（逗号分隔），不再使用通配符 `*` |
| `ALERT_API_URL` | 空 | 平台真实告警查询接口模板（如 `http://soc-api.internal/api/alerts/{source_id}`），`platform` 模式未配置或上游无权/不存在将返回明确错误 |
| `ALERT_API_TOKEN` | 空 | 访问 `ALERT_API_URL` 的可选服务端 Bearer 凭据 |
| `MAX_UPLOAD_MB` | `50` | 知识库文档流式上传上限（MB） |
| `AGNO_CONCURRENCY` | `3` | 所有角色共享的执行槽位上限，另受角色并发配额约束 |
| `OPENAI_BASE_URL` | 空 | 上游 OpenAI 兼容模型网关地址；启动时自动同步到默认 Provider 与 Profile 配置 |
| `OPENAI_API_KEY` | 空 | 上游模型网关凭据（只写写入 `0600` `.env`，严禁回显或入日志） |
| `OPENAI_MODEL` | `qwen3-72b-secops` | 部署默认推理模型名 |
| `ENABLE_FAKE_LLM` | `false` | 生产默认 `false`；仅离线开发联调可设为 `true` |
| `OPENVIKING_IMAGE` | `ghcr.io/volcengine/openviking:v0.5.6.2` | 锁定的 OpenViking 容器镜像版本（国内可替换对应镜像源同版本 tag） |
| `OPENVIKING_LOCKED_VERSION` | `0.5.6.2` | 平台健康探测与配置对齐锁定的 OpenViking 版本号 |
| `OPENVIKING_STRICT_REMOTE` | `true` | 生产默认 `true`，远端 OpenViking 失败时直接报错而不静默降级为本地缓存 |
| `OPENVIKING_AUTH_MODE` | `trusted` | OpenViking 鉴权模式，默认 `trusted`（仅内网 `secops-net` 可达；每次请求携带网关 `X-API-Key` 并按 `X-OpenViking-User=<profile>` 与 `X-OpenViking-Role=user` 严格隔离） |
| `OPENVIKING_ACCOUNT` | `default` | OpenViking 租户/账户头（`X-OpenViking-Account`） |
| `OPENVIKING_API_KEY` | 空 | 对应 OpenViking 服务端 `server.root_api_key`；在 `trusted` 模式下作为内部网关凭据由 Bridge 及内存/临时 `0600` key 文件（`OPENVIKING_KEY_FILE`）提供给 MCP，严禁写入各 Profile `.env` |
| `OPENVIKING_CONFIG_FILE` | `/app/.openviking/ov.conf` | OpenViking 配置文件路径；首次启动若未在卷内预设配置，可执行 `make setup-env` 生成 `docker/openviking/ov.conf`（已只读挂载至容器 `/app/ov-config/ov.conf`），并将该变量设为 `/app/ov-config/ov.conf` |



### 3.2 构建与启动

```bash
# 推荐：使用 Makefile 自动识别当前架构（可通过 ARCH=amd64|arm64 显式指定）
make up

# 或显式执行 docker compose：
# ARM64 开发环境
docker compose --env-file .env.docker -f docker-compose.arm64.yml up -d --build

# AMD64 环境
docker compose --env-file .env.docker -f docker-compose.amd64.yml up -d --build
```

### 3.3 启动后验证与健康检查

```bash
# 一键全链路容器健康探测（3000 + openviking 内网 1933 + agent-runtime 内网 19000）
make ps
make docker-health

# 或手动分步检查：
curl -sf http://127.0.0.1:3000/api/health
docker exec openviking python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:1933/health', timeout=3).read().decode())"
docker exec agent-runtime curl -sf http://127.0.0.1:19000/bridge/health
```

### 3.4 常用运维命令

```bash
# 查看容器日志（默认全部；指定单个容器可传 SERVICE）
make logs SERVICE=agent-runtime

# 仅重建并平滑更新应用容器（保留 OpenViking 与 Bridge 数据卷）
make restart

# 进入容器排障终端
make shell SHELL_SERVICE=agent-runtime

# 停止服务（保留数据卷）
make down
```

---

## 4. 数据持久化与备份

- **`agent-runtime-data` (`/data/bridge`)**：包含 SQLite 数据库 `bridge.db`、各 Agent Profile 目录及内部 Git 快照仓库 `/data/bridge/profiles/`（其中 `.env` 凭据文件权限为 `0600` 且已排除在 Git 跟踪外）。
- **`openviking-data` (`/app/.openviking`)**：包含 OpenViking 知识库索引、共享技能与每智能体长期记忆。
- 生产环境建议对上述两个命名卷做定时快照/冷备；误改 Profile 配置时可直接在界面「运行时运维中心」通过 Git 快照一键回滚。

---

## 5. 本地无容器部署（开发 / AI Studio 预览环境）

版本锁定基线：
- **Node.js**：`24.*`（见 `.nvmrc` 与 `package.json#engines.node`）
- **Python**：`3.14`（本地建议使用 `.venv/bin/python`；`server.ts` / `Makefile` / `scripts/verify.py` 自动优先探测 `.venv`）
- **Agno** 使用 `bridge/requirements.txt` 中的 3.3.3，模型网关需支持流式 Chat Completions 与工具调用。
- **OpenViking**：`0.5.6.2`（`OPENVIKING_IMAGE=...:v0.5.6.2`、`OPENVIKING_LOCKED_VERSION=0.5.6.2`）

```bash



# 2. 准备本地 Python 3.14 虚拟环境（如使用 uv）
uv venv .venv --python 3.14
uv pip install --python .venv/bin/python -r backend/requirements.txt -r bridge/requirements.txt

# 3. 安装前端依赖并启动（server.ts 自动拉起 18999 Fake LLM、19000 Bridge、18080 FastAPI 与 3000 前端）
bun install --frozen-lockfile
npm run dev

# 4. 运行全链路健康与回归验证
.venv/bin/python scripts/verify.py doctor
.venv/bin/python scripts/verify.py run --layer all
.venv/bin/python scripts/verify.py cleanup
```

---

## 6. 常见排障

| 现象 | 原因 | 处理方式 |
| :--- | :--- | :--- |
| `openviking` 拉取镜像超时 | GHCR 网络受限 | 在 `.env.docker` 中设置 `OPENVIKING_IMAGE=openviking-cn-beijing.cr.volces.com/volcengine/openviking:v0.5.6.2` |
| `secops` 调用返回 `401` | `BRIDGE_SERVICE_TOKEN` 不一致 | 确认 `.env.docker` 中仅配置一份 token 并通过 `--env-file .env.docker` 启动 |

| 无真实模型 Key 无法验证对话 | 未配置 `OPENAI_BASE_URL` 且关闭了 Fake LLM | ARM 开发环境保持 `OPENAI_BASE_URL=` 与 `ENABLE_FAKE_LLM=true` 即可零成本跑通真实 ACP 链路 |

## 从 Hermes 版本切换

暂停定时触发并排空进行中的任务，备份整个 Bridge 卷、OpenViking 和旧镜像。确认工具授权、模型与技能映射后再启动新镜像。旧看板保留原目录只读查询。Agno 协作在 SQLite 的 `agno_board:<id>` 保存计划和执行快照，DBOS 使用独立系统库。只允许一个调度实例写入。回退时先停写并对账新增业务记录，恢复匹配的旧镜像与卷。
