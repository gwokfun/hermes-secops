# SecOps v1.2 部署文档

本文档涵盖 **三容器标准部署（AMD64 / ARM64）** 与 **本地无容器开发部署** 的完整操作、配置参数、持久化方案与排障说明。

---

**旧版本升级请先执行文末的业务库迁移，首次启动会初始化业务库。**

## 1. 容器化三服务拓扑

| 容器名 (`container_name`) | 组成内容 | 构建方式 / 镜像 | 端口 | 持久化卷 |
| :--- | :--- | :--- | :--- | :--- |
| **`secops`** | 平台前端（Vue 3.5 + Express）+ 平台后端（FastAPI `127.0.0.1:18080`） | `docker/secops/Dockerfile` | `3000`（对外暴露） | `secops-data:/data/backend` |
| **`agent-runtime`** | Bridge + Agno 3.3.3 + DBOS | `docker/agent-runtime/Dockerfile` | `19000` 内网 | `agent-runtime-data:/data/bridge` |
| **`openviking`** | 独立 OpenViking 服务（知识库 / 长期记忆 / 共享技能） | `${OPENVIKING_IMAGE}` | `1933`（仅容器内网 `expose`） | `openviking-data:/app/.openviking` |

调用链路与安全隔离：
- 外部流量仅访问 **`secops:3000`**；
- **`secops`** 内部 Express 将 `/api/*` 与 `/ws/*` 转发给同容器内的 FastAPI（`127.0.0.1:18080`），本地处理事件、剧本和定时调度。智能体请求携带 `X-Bridge-Token` 请求内网 **`agent-runtime:19000`**；
- **`agent-runtime`** 以单个异步服务进程执行角色，多智能体协作 DBOS 状态位于 `/data/bridge/workflows`。使用可信身份头访问内网 OpenViking。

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
make setup-env
```

首次部署时，编辑 `docker/openviking/ov.conf` 中的根密钥、嵌入模型与视觉模型配置。使用该文件时在 `.env.docker` 中指定 `OPENVIKING_CONFIG_FILE=/app/ov-config/ov.conf`。已有卷中配置有效时可沿用默认路径。

部署前设置 `BRIDGE_SERVICE_TOKEN` 和 `OPENVIKING_API_KEY`，后者须与服务端根密钥一致。平台鉴权模式还需 `PLATFORM_GATEWAY_SECRET`。仅在隔离开发环境可显式使用 `AUTH_MODE=dev`。配置实际模型网关，或在本地演示时使用模拟模型。

以下变量在 `.env.docker` 中配置，模板未列出的项可按需添加。

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `SECOPS_PORT` | `3000` | 宿主机对外访问端口 |
| `BRIDGE_SERVICE_TOKEN` | 仅开发回退值 | `secops` 与 `agent-runtime` 间鉴权令牌，**生产务必替换为高强度随机串** |
| `AUTH_MODE` | `platform` | 生产默认 `platform`（严格校验平台网关身份头）；本地开发可显式切为 `dev` |
| `PLATFORM_GATEWAY_SECRET` | 空 | `AUTH_MODE=platform` 时要求受信平台网关在 HTTP/WS 注入的共享密钥头 `X-Platform-Gateway-Secret`（**生产模式必填，未配置将直接拒绝请求返回 401**） |
| `CORS_ALLOWED_ORIGINS` | 空 | 生产显式允许的跨域来源（逗号分隔），不再使用通配符 `*` |
| `ALERT_API_URL` | 空 | 平台真实告警查询接口模板（如 `http://soc-api.internal/api/alerts/{source_id}`），`platform` 模式未配置或上游无权/不存在将返回明确错误 |
| `ALERT_API_TOKEN` | 空 | 访问 `ALERT_API_URL` 的可选服务端 Bearer 凭据 |
| `MAX_UPLOAD_MB` | `50` | 知识库文档流式上传上限（MB） |
| `AGNO_CONCURRENCY` | `3` | 所有角色共享的执行槽位上限，另受角色并发配额约束 |
| `OPENAI_BASE_URL` | 空 | 上游 OpenAI 兼容模型网关地址；启动时自动同步到默认 Provider 与 Profile 配置 |
| `OPENAI_API_KEY` | 空 | 上游模型网关凭据（写入 `0600` `.env`，严禁回显或入日志） |
| `OPENAI_MODEL` | 空 | 未指定时使用角色的模型配置 |
| `BACKEND_INTERNAL_URL` | Compose 使用 `http://secops:18080` | 仅供 Bridge 访问 Backend 内网授权代理 |
| `MCP_GATEWAY_URL` | 空 | 仅 Backend 配置的上游 Streamable HTTP 网关地址。容器内不会自动运行本地演示网关 |
| `MCP_GATEWAY_TOKEN` | 空 | 网关调用凭据，仅在服务端配置 |
| `MCP_GATEWAY_TIMEOUT_SEC` | 20 | 网关请求超时秒数 |
| `ENABLE_FAKE_LLM` | `false` | 生产默认 `false`；仅离线开发联调可设为 `true` |
| `OPENVIKING_IMAGE` | `ghcr.io/volcengine/openviking:v0.5.6.2` | 锁定的 OpenViking 容器镜像版本（国内可替换对应镜像源同版本 tag） |
| `OPENVIKING_LOCKED_VERSION` | `0.5.6.2` | 平台健康探测与配置对齐锁定的 OpenViking 版本号 |
| `OPENVIKING_STRICT_REMOTE` | `true` | 生产默认 `true`，远端 OpenViking 失败时直接报错而不静默降级为本地缓存 |
| `OPENVIKING_AUTH_MODE` | `trusted` | OpenViking 鉴权模式，默认 `trusted`（仅内网 `secops-net` 可达；每次请求携带网关 `X-API-Key` 并按 `X-OpenViking-User=<profile>` 与 `X-OpenViking-Role=user` 严格隔离） |
| `OPENVIKING_ACCOUNT` | `default` | OpenViking 租户/账户头（`X-OpenViking-Account`） |
| `OPENVIKING_API_KEY` | 空 | 对应服务端 `server.root_api_key`。Bridge 在进程内按角色请求，服务凭据不写入角色目录 |
| `BACKEND_DATA_DIR` | 本地 `.runtime_data/backend` | 业务库与剧本 DBOS 目录。Compose 固定为 `/data/backend` |
| `WORKFLOW_DATA_DIR` | 本地沿用 `BRIDGE_DATA_DIR` | 仅控制多智能体协作 DBOS 系统库目录。Compose 固定为 `/data/bridge/workflows`，需随 Bridge 卷备份 |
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

# 仅重建并平滑更新应用容器（保留三个服务的数据卷）
make restart

# 进入容器排障终端
make shell SHELL_SERVICE=agent-runtime

# 停止服务（保留数据卷）
make down
```

---

## 4. 数据持久化与备份

- **`secops-data` (`/data/backend`)** 保存 `business.db` 与 `workflows/dbos_playbooks.sqlite`，需要一起备份。
- **`agent-runtime-data` (`/data/bridge`)**：包含 SQLite 数据库 `bridge.db`、各 Agent Profile 目录及内部 Git 快照仓库 `/data/bridge/profiles/`（其中 `.env` 凭据文件权限为 `0600` 且已排除在 Git 跟踪外）。
- **`openviking-data` (`/app/.openviking`)**：包含 OpenViking 知识库索引、共享技能与每智能体长期记忆。
- 生产环境建议对上述三个命名卷做定时快照/冷备；误改 Profile 配置时可直接在界面「运行时运维中心」通过 Git 快照一键回滚。

---

## 5. 本地无容器部署（开发 / AI Studio 预览环境）

版本锁定基线：
- **Node.js**：`24.*`（见 `.nvmrc` 与 `package.json#engines.node`）
- **Python**：`3.14`（本地建议使用 `.venv/bin/python`；`server.ts` / `Makefile` / `scripts/verify.py` 自动优先探测 `.venv`）
- **Agno** 使用 `bridge/requirements.txt` 中的 3.3.3，模型网关需支持流式 Chat Completions 与工具调用。
- **OpenViking**：`0.5.6.2`（`OPENVIKING_IMAGE=...:v0.5.6.2`、`OPENVIKING_LOCKED_VERSION=0.5.6.2`）

安装 Node.js 24、Git 和 uv 后，执行以下命令。

```bash
make setup
make dev
```

服务就绪后访问 `http://127.0.0.1:3000`。默认本地启动模拟模型和演示网关。需要使用真实服务时，在启动环境中设置模型和网关地址与凭据。回归验证使用隔离数据和模拟服务，另开终端执行以下命令。

```bash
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

| 无真实模型 Key 无法验证对话 | 未配置 `OPENAI_BASE_URL` 且关闭了 Fake LLM | ARM 开发环境保持 `OPENAI_BASE_URL=` 与 `ENABLE_FAKE_LLM=true` 即可零成本跑通Agno 执行链路 |

## 从旧版升级

1. 暂停定时触发，排空运行中的任务，备份后端、Bridge 和 OpenViking 卷、外部角色文件及旧镜像。保留现有数据卷名。
2. 使用分发目录或平台角色重建仅存在于宿主机的角色。检查指令、SKILL.md、知识库绑定、模型和网关授权，重新设置凭据。启动时不会扫描或删除用户主目录。旧角色目录中的 `config.yaml` 不再参与执行。
3. 在部署环境中停用旧跨网节点并撤销其凭据。检查模板、剧本和定时任务中是否仍有跨网任务委派。普通 WAF、威胁情报等网关工具仍可单独授权。原有知识文档需保留备份，可按[知识库说明](../knowledge-base/README.md)导入平台。
4. 用当前环境模板核对配置，自定义协作 DBOS 路径使用 `WORKFLOW_DATA_DIR`。只启动一个调度实例。检查 `/bridge/health` 返回 `engine=agno` 和 `agno_version`，运行时面板读取 `runtime_version`。测试角色对话、知识检索、单次任务和自动规划。
5. 平台历史消息继续可查。旧看板保留原目录只读查询。新协作在 SQLite 的 `agno_board:<id>` 保存计划和执行快照。回退时先停写并对账新增业务记录，恢复匹配的旧镜像与卷。

## 从合并版 Bridge 迁移业务库

已验证从 `f0ec33b` 的表结构迁移。仅适用于已使用合并版 `bridge.db` 的部署。全新环境直接启动。参见[服务职责](backend-runtime-plan.md)。

1. 暂停定时任务，结束运行中的单次任务、协作、剧本和审批。记录需要恢复的调度。停止旧实例并冷备全部卷、配置和镜像。SQLite 备份应包含未合并的 WAL 数据。
2. 在新版 Backend **首次启动前**执行一次迁移。下例在仓库根目录执行，使用同一 Compose 项目名和环境文件。ARM64 替换文件名。旧卷只读挂载到一次性迁移进程，运行服务之间不共享卷。

```bash
docker compose --env-file .env.docker -f docker-compose.amd64.yml build secops agent-runtime
legacy_volume=$(docker compose --env-file .env.docker -f docker-compose.amd64.yml config --format json |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["volumes"]["agent-runtime-data"]["name"])')
docker volume inspect "$legacy_volume" >/dev/null &&
docker compose --env-file .env.docker -f docker-compose.amd64.yml run --rm --no-deps \
  -v "$legacy_volume:/legacy:ro" secops \
  python scripts/migrate_business.py --source /legacy/bridge.db --target-dir /data/backend
```

本地开发环境使用同一脚本，可按实际数据路径调整参数。

```bash
.venv/bin/python scripts/migrate_business.py --source .runtime_data/bridge/bridge.db --target-dir .runtime_data/backend
```

3. 脚本检查表结构、未结束剧本、行数与完整性，通过后创建 `business.db`，保留源库。已存在目标文件时拒绝覆盖。误启动过新版的环境先保留现有数据并在空目录或新卷迁移，核对差异后切换。
4. 核对脚本输出的 15 张表，启动新版并检查历史告警、事件、剧本版本和调度记录。确认任务触发与审批可用后恢复调度。两套 DBOS 均新建系统库，旧检查点不迁移。
5. 回退时停止新版，保存切换后的新增数据，恢复同一时间点的旧卷和镜像。旧版无法读取独立业务库中的增量，需核对并补录。


## MCP 授权代理升级

原始网关无法区分调用身份。先通过网关 ACL 或网络策略仅允许 Backend 访问，禁止 Bridge 直连。Compose 已移除 agent-runtime 的上游凭据，容器网络本身不限制对外访问。Backend 仅在 Compose 内网监听 18080，宿主机不发布该端口。生产设置强随机 `BRIDGE_SERVICE_TOKEN` 并保持两端一致，平台鉴权模式下默认开发值或模板占位符无法签发令牌。跨主机部署需加密服务间通信。

更新依赖并一起升级两个服务，先启动 Bridge，再启动 Backend。检查工具目录同步状态、角色授权清单、空权限和撤权行为。首次启动会导入旧授权，详情见[方案四](mcp-authorization-proxy.md)。
