# SecOps Studio (v1.2)

主平台采用 Vue、FastAPI、Agno 3.3.3 与 DBOS。角色共享 Bridge 进程，通过 OpenViking 管理知识和长期记忆。参见[迁移设计](docs/agno-runtime-plan-v1.md)、[需求说明](docs/agno-runtime-prd-v1.md)、[验证记录](docs/agno-runtime-verification-v1.md)和[部署说明](docs/container-deployment.md)。

---

## 核心功能模块

| 模块 | 能力说明 |
| :--- | :--- |
| **对话工作台** | 告警深链建会话、WebSocket 1:1 透传 Agno 流式输出、断线 `after_seq` 游标无损补帧、按需 Profile 自动冷启动、研判方案导出（支持 Google Drive） |
| **智能体管理** | 1 Agent = 1 Profile 生命周期管理、在线编辑 `AGENTS.md` / `SOUL.md` 落盘、`resident` / `on_demand` 启动策略、工具变更审计与配置重载 |
| **共享技能库** | OpenViking 共享技能在线 CRUD、Profile 级一键镜像同步至 `角色 skills/` |
| **工具与 MCP** | 按角色授权 Gateway 工具、HTTP/SSE MCP 和 OpenViking 检索。工具策略标签不会启用本地终端或脚本执行 |
| **知识库与记忆** | OpenViking 知识库流式上传（≤50MB）、重索引与召回调试、按智能体隔离的长期记忆查看 |
| **单次任务调试台** | 幂等去重（`202 -> 200`）、结构化 `output_schema` JSON 校验（失败准确返回 `SCHEMA_PARSE_FAILED`）、超时自动取消（`EXECUTION_TIMEOUT`） |
| **协作任务** | 自动规划由一个规划者为多个候选角色分配任务，DBOS 按依赖派发。已有模板可使用固定分工 |
| **运行时运维中心** | 模型提供商只写凭据（`.env` 0600 权限且排除 Git）、Agno 共享内存与角色活动监控、Git 配置快照与一键回滚、工具权限与管理变更审计 |

---

## 架构与目录结构

```text
浏览器 ──► secops (:3000 Express/Vue + 127.0.0.1:18080 FastAPI 平台后端)
              │ 智能体 HTTP / WS 调用 (X-Bridge-Token)
              ▼
         agent-runtime (:19000 Agent-Bridge + Agno + DBOS)
              │
              ▼
         openviking (:1933 知识库 / 长期记忆 / 共享技能)
```

[服务职责与升级](docs/backend-runtime-plan.md) · [Bridge 能力清单](docs/bridge-capabilities.md) · [MCP 授权代理](docs/mcp-authorization-proxy.md) · [运行时架构图](docs/agno-runtime-plan-v1.md)

```text
.
├── src/                      # Vue 3.5 + TinyRobot + Tailwind CSS 前端
├── server.ts                 # Express 代理与 SPA 宿主（开发挂 Vite，生产托管 dist/）
├── backend/                  # FastAPI 业务后端（鉴权、事件、定时调度、DBOS 剧本）
├── shared/                   # 错误响应、任务模板与 MCP 网关客户端
├── bridge/                   # 独立 Runtime Agent-Bridge（Agno 执行器、Git 快照、SQLite）
├── docker/                   # secops 与 agent-runtime 多架构 Dockerfile 及入口脚本
├── docker-compose.arm64.yml  # ARM64 开发环境三容器编排
├── docker-compose.amd64.yml  # AMD64 生产/服务器三容器编排（与 ARM64 仅平台不同）
├── scripts/                  # 统一验证、开发调试及知识库同步
├── tests/                    # 端到端契约用例与高风险状态机边界测试
├── .verification/            # 风险驱动精简验证地图与使用说明
├── docs/                     # 架构方案、部署文档与测试报告
└── AGENTS.md                 # 项目级工程与协作规范
```

---

## 快速开始

### 方式一：容器化部署（支持 ARM64 / AMD64）

首次部署用 `make setup-env` 生成配置模板。按[部署指南](docs/container-deployment.md)填写模型、OpenViking、网关和身份凭据，确认数据卷路径后运行 `make up`。已有部署先阅读[升级步骤](docs/container-deployment.md#从旧版升级)。

### 方式二：本地无容器开发运行

准备 Node.js 24、uv 和 Git。默认开发环境使用模拟模型和本地知识服务。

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
make check-diff                         # L5 改动映射受影响域与推荐层
make test-l0                            # L0 类型检查与前端构建
make test-l4                            # L4-lite 高风险状态机与边界单测
make test-e2e GROUP=chat                # L1 按域局部回归（不传 GROUP 跑全量用例）
make verify                             # 全层完整验证并自动清理 vrf-* 残留
make cleanup                            # 清理 vrf-* 临时数据并校验 seed 基线
```

---

## 文档索引

- **项目工程规范**：[AGENTS.md](AGENTS.md)
- **容器化与本地部署文档**：[docs/container-deployment.md](docs/container-deployment.md)
- **验证工程地图、技能与指南**：[.verification/features.md](.verification/features.md) / [.verification/SKILL.md](.verification/SKILL.md) / [.verification/README.md](.verification/README.md)
- [Agno 运行时与角色授权](docs/agno-runtime-plan-v1.md) · [任务中心](docs/task-center-plan-and-prd-v3.md) · [剧本编排](docs/playbook-orchestration-dbos-prd-v4.md)
- [运行时验证记录](docs/agno-runtime-verification-v1.md) · [知识库同步](knowledge-base/README.md)
