# Hermes SecOps Studio (v1.2)

主平台采用 Vue、FastAPI、Agno 3.3.3 与 DBOS。角色共享 Bridge 进程，通过 OpenViking 管理知识和长期记忆。参见[迁移设计](docs/agno-runtime-plan-v1.md)、[需求说明](docs/agno-runtime-prd-v1.md)、[验证记录](docs/agno-runtime-verification-v1.md)和[部署说明](docs/container-deployment.md)。

---

## 核心功能模块

| 模块 | 能力说明 |
| :--- | :--- |
| **对话工作台** | 告警深链建会话、WebSocket 1:1 透传 Agno 流式输出、断线 `after_seq` 游标无损补帧、按需 Profile 自动冷启动、研判方案导出（支持 Google Drive） |
| **智能体管理** | 1 Agent = 1 Profile 生命周期管理、在线编辑 `AGENTS.md` / `SOUL.md` 落盘、`resident` / `on_demand` 启动策略、工具变更审计与配置重载 |
| **共享技能库** | OpenViking 共享技能在线 CRUD、Profile 级一键镜像同步至 `角色 skills/` |
| **工具与 MCP** | 全局内置工具风险等级与默认策略维护、Profile 级 MCP 新增（只写凭据脱敏）、连通测试与跨 Profile 复制 |
| **知识库与记忆** | OpenViking 知识库流式上传（≤50MB）、重索引与召回调试、按智能体隔离的长期记忆查看 |
| **单次任务调试台** | 幂等去重（`202 -> 200`）、结构化 `output_schema` JSON 校验（失败准确返回 `SCHEMA_PARSE_FAILED`）、超时自动取消（`EXECUTION_TIMEOUT`） |
| **运行时运维中心** | 模型提供商只写凭据（`.env` 0600 权限且排除 Git）、Agno 共享内存与角色活动监控、Git 配置快照与一键回滚、工具权限与管理变更审计 |

---

## 架构与目录结构

```text
浏览器 ──► secops (:3000 Express/Vue + 127.0.0.1:18080 FastAPI 平台后端)
              │ HTTP / WS 1:1 透传 (X-Bridge-Token)
              ▼
         agent-runtime (:19000 Agent-Bridge + Agno + DBOS)
              │
              ▼
         openviking (:1933 知识库 / 长期记忆 / 共享技能)
```

[运行时架构图](docs/agno-runtime-plan-v1.md)

![方案 C 渐进式推理与记忆闭环流程图](docs/images/option-c-workflow.jpg)

```text
.
├── src/                      # Vue 3.5 + TinyRobot + Tailwind CSS 前端
├── server.ts                 # Express 代理与 SPA 宿主（开发挂 Vite，生产托管 dist/）
├── backend/                  # 极简 FastAPI 平台后端（鉴权、RBAC、API/WS 透传）
├── bridge/                   # 独立 Runtime Agent-Bridge（Agno 执行器、Git 快照、SQLite）
├── docker/                   # secops 与 agent-runtime 多架构 Dockerfile 及入口脚本
├── docker-compose.arm64.yml  # ARM64 开发环境三容器编排
├── docker-compose.amd64.yml  # AMD64 生产/服务器三容器编排（与 ARM64 仅平台不同）
├── scripts/                  # fetch_slim_hermes.sh、verify.py 统一验证 CLI
├── tests/                    # 34 个端到端契约用例 + 6 个高风险状态机边界测试
├── .verification/            # 风险驱动精简验证地图与使用说明
├── docs/                     # 架构方案、部署文档与测试报告
└── AGENTS.md                 # 项目级工程与协作规范
```

---

## 快速开始

### 方式一：容器化部署（推荐，支持 ARM64 开发 / AMD64 部署）

```bash
# 一键按宿主机架构启动（自动识别 arm64 / amd64，也可显式传 ARCH=amd64）
make setup-env && make up

# 或手动指定 Compose 文件：
cp .env.docker.example .env.docker
docker compose --env-file .env.docker -f docker-compose.arm64.yml up -d --build
docker compose --env-file .env.docker -f docker-compose.amd64.yml up -d --build
```

详见完整部署指南：[docs/container-deployment.md](docs/container-deployment.md)。

### 方式二：本地无容器开发运行

```bash
make setup        # 一键初始化 .env、npm 依赖、Agno 与 .pydeps 校验
make dev          # 启动统一开发服务（3000 前端 + 18080 后端 + 19000 Bridge + 18999 Fake LLM）
# make dev-ov     # 或直连已启动的 OpenViking 容器（1933）
# make dev-stage2 # 或无前端精简后端联调栈
```

访问 `http://127.0.0.1:3000`。运行 `make help` 查看全部开发、构建、调试与运维快捷指令。

---

## 验证工程（风险驱动分层测试）

项目内置统一验证 CLI `scripts/verify.py`（已封装至 `Makefile`），所有脱敏证据落盘至 `artifacts/verify/latest/`：

```bash
make doctor                             # L3 运行时健康检查（含 OpenViking 状态）
make check-diff                         # L5 改动映射受影响域与推荐层（7 大域）
make test-l0                            # L0 类型检查与前端构建
make test-l4                            # L4-lite 高风险状态机与边界单测（11 项）
make test-e2e GROUP=chat                # L1 按域局部回归（不传 GROUP 跑全量 40 用例）
make verify                             # 全层完整验证并自动清理 vrf-* 残留
make cleanup                            # 清理 vrf-* 临时数据并校验 seed 基线
```

---

## 文档索引

- **项目工程规范**：[AGENTS.md](AGENTS.md)
- **容器化与本地部署文档**：[docs/container-deployment.md](docs/container-deployment.md)
- **验证工程地图、技能与指南**：[.verification/features.md](.verification/features.md) / [.verification/SKILL.md](.verification/SKILL.md) / [.verification/README.md](.verification/README.md)
- **架构设计方案 v1.2**：[docs/security-ops-agent-integration-plan-v1.2.md](docs/security-ops-agent-integration-plan-v1.2.md)
- **端到端测试报告**：[docs/test-report-v1.2.md](docs/test-report-v1.2.md)
