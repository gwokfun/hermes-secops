# SecOps 运行时验证地图

> 风险驱动的可持续验证地图：按代码变更精准定位受影响域与必跑层，并保证功能路径、边界测试与容器基线持续对齐。完整执行规范见 [`.verification/SKILL.md`](SKILL.md)。

## 1. 核心能力域与映射表（11 大域）

| 域 ID (`--group`) | 核心能力 | 关联源码路径 | 风险等级 | 必跑层级 | 清理对象（`vrf-` 前缀） |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `preview` | 前端入口、Vite 代理、Preview Host 放行、全页面零 400 与样式基线 | `server.ts`, `vite.config.ts`, `index.html`, `package.json`, `.nvmrc`, `src/main.ts`, `src/App.vue`, `src/types.ts`, `src/env.d.ts`, `src/index.css`, `src/api/`, `src/components/RichText.vue` | 中高 | `L0, L1, L3` | 无持久化数据 |
| `auth` | 身份信息、RBAC 越权拦截（`platform_admin`/`agent_admin`/`readonly`）与 Bridge 令牌鉴权 | `backend/main.py`, `backend/platform_deps.py`, `backend/errors.py`, `backend/config.py`, `backend/remote_bridge.py`, `backend/mock_bridge.py`, `bridge/main.py` | 高 | `L1, L3` | 无持久化数据 |
| `profile` | 角色、分发目录与本地派生、上游同步、权限与凭据 | `bridge/storage.py`, `bridge/profile_distribution.py`, `profiles_catalog/`, `src/components/AgentsView.vue` | 高 | L0/L1/L3/L4 | 测试角色和快照 |
| `chat` | Agno 流式对话、游标重放、历史裁剪、历史会话升级 | `bridge/main.py`, `bridge/agno_runtime.py`, `src/components/ChatWorkspace.vue` | 高 | L0/L1/L3/L4 | 会话和消息 |
| `incidents` | 原生安全事件与告警管理中心（v5.0 + Tracecat Stage 1-3）：8 张独立 SQLite 表（`alerts`/`incidents`/`incident_artifacts`/`incident_timeline`/`incident_links`/`incident_lookup_tables`/`incident_automation_rules`/`incident_tasks`）、2 个种子事件/4 条种子告警/3 套查找表/3 条自动化规则保护、指纹告警折叠、FIR 风格 IOC 自动正则提取与 defanged 还原、MCP Gateway（`ti/enrich_ioc`、`out-net/ti/whois_lookup`、`cmdb/lookup_asset`）IOC 富化与查找表（精确 + IPv4 CIDR）交叉命中、纯 Python 白名单自动化规则与 Dry-Run 演练、Alert/Incident 严格状态机、批量处置与跨事件 IOC 钻取、人工/智能体跟进说明与行内 `/commands`（`/enrich`/`/whois`/`/asset`/`/waf`/`/lookup`/`/triage`）、事件处置清单（Checklist）、SOC 运营指标看板（MTTD/MTTR/抑制率/误报率）与对话/单次任务/Swarm/DBOS 剧本/OpenViking 知识库端到端联动 | `backend/secops/routes.py`, `backend/secops/ioc_extractor.py`, `backend/secops/incident_service.py`, `bridge/storage.py`, `bridge/main.py`, `shared/mcp_gateway.py`, `backend/secops/local_mcp_gateway.py`, `backend/workflow/playbook_runtime.py`, `backend/main.py`, `backend/mock_bridge.py`, `backend/platform_deps.py`, `src/api/endpoints.ts`, `src/components/incidents/`, `src/components/ChatWorkspace.vue`, `src/App.vue`, `docs/incident-management-prd-v5.md` | 高 | `L0, L1, L3, L4-lite` | `vrf-alt-*` / `vrf-inc-*` / `vrf-tbl-*` / `vrf-rule-*` / `vrf-itask-*` / `vrf-*` 临时告警、事件、查找表、自动化规则、处置清单、IOC、时间线与复盘文档（严禁破坏内置 `seed-*` 基线） |
| `floating-assistant` | TinyRobot 悬浮助手（`TrContainer`/`TrBubble`/`TrPrompts`/`TrSuggestionPills`/`TrSender`）、关联当前「对话」双向同步、自研页面正文/表单/划词上下文抓取与 `/playbook` AI 剧本草稿卡片 | `src/components/FloatingAssistant.vue`, `src/components/MessageContent.vue`, `src/stores/chatSessionStore.ts`, `src/services/pageContext.ts` | 中高 | `L0, L1, L4-lite` | `vrf-*` 临时会话（归档或清理） |
| `swarms` | 自动规划、固定分工、并行执行、取消与恢复 | `bridge/agno_workflow.py`, `bridge/swarm_service.py`, `src/components/swarms/` | 高 | L0/L1/L3/L4 | 协作任务与看板 |
| `task` | 单次运行、结构化输出、幂等、模板、定时任务 | `bridge/agno_runner.py`, `shared/task_templates.py`, `backend/scheduler/routes.py`, `backend/scheduler/scheduler_service.py`, `src/components/tasks/` | 高 | L0/L1/L4 | 任务、模板、计划 |
| `playbooks` | DBOS Transact v4.0 持久化安全剧本编排工作台：14 种节点类型（3 触发器 + 6 逻辑控制 + 3 自定义动作 + 2 智能体节点）、2 套内置 SOC 种子剧本（`tpl-pb-high-risk-triage`、`tpl-pb-batch-ioc-hunt`）、草稿保存与不可变版本发布（`v1`/`v2`）、Vue Flow 可视化 DAG 画布编辑器、两级并发队列（`playbook_runs_q=30` / `playbook_branch_q=10`）与内部智能体信号量（`3`）、`DBOS.recv_async`/`DBOS.send_async` 零资源占用 HITL 审批收件箱、`DBOS.fork_workflow_async` 指定节点断点重放、单调 `seq` + `after_seq` 实时 WS 流、对话 `/playbook` AI 自然语言生成/修改剧本与定时任务 `target_type=playbook` 调度 | `backend/main.py`, `backend/remote_bridge.py`, `backend/mock_bridge.py`, `bridge/main.py`, `bridge/storage.py`, `backend/scheduler/routes.py`, `backend/scheduler/scheduler_service.py`, `backend/workflow/routes.py`, `backend/workflow/playbook_dsl.py`, `backend/workflow/playbook_steps.py`, `backend/workflow/playbook_ai_tools.py`, `backend/workflow/playbook_runtime.py`, `src/api/endpoints.ts`, `src/components/playbooks/`, `src/components/ChatWorkspace.vue`, `src/components/FloatingAssistant.vue`, `src/components/tasks/`, `docs/playbook-orchestration-dbos-prd-v4.md` | 高 | `L0, L1, L3, L4-lite` | `vrf-pb-*` / `vrf-*` 临时剧本、版本、运行实例、步骤日志、审批单与 DBOS 工作流记录（严禁破坏 2 个默认 seed Playbook） |
| `kb-skill` | 角色知识隔离、共享技能、授权工具、知识同步 | `bridge/agno_runtime.py`, `bridge/openviking_client.py`, `shared/mcp_gateway.py`, `scripts/sync_knowledge_base.py`, `knowledge-base/` | 高 | L0/L1/L4 | 技能、知识库与文档 |
| `deploy` | 三容器、双架构、SDK 版本及环境模板 | `docker/`, `docker-compose.*.yml`, `bridge/requirements.txt`, `Makefile` | 高 | L3/L4 | 无 |

---

## 2. 风险分层验证契约

| 层级 | 目标 | 触发条件 | 执行命令 | 证据形式 | 失败归类 | 清理要求 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **L0 静态与构建** | 拦截 TS/Vue 类型错误与打包回归 | 任意前端/代理代码改动 | `.venv/bin/python scripts/verify.py run --layer L0` | `l0_lint.log`, `l0_build.log` | `product_bug` | 无 |
| **L1 集成与契约** | 角色、网关、会话、任务及业务 API | 前后端改动 | `.venv/bin/python scripts/verify.py run --layer L1` | l1_e2e.json | 契约回归 | cleanup |
| **L3 运行时证据** | 四端口、Python 3.14、Agno 3.3.3、OpenViking、角色目录和网关 | 运行时改动 | `.venv/bin/python scripts/verify.py doctor` | doctor.json | 环境异常 | 无 |
| **L4 高风险边界** | 并发、权限、持久化、部署一致性 | 状态机与安全边界改动 | `.venv/bin/python scripts/verify.py run --layer L4` | l4_boundaries.json | 边界回归 | 自动清理临时目录 |
| **L5 维护回归** | 根据 `git diff` 或 `--files` 识别受影响域、推荐重跑层级与地图漂移提醒 | 每次代码提交/修改后 | `.venv/bin/python scripts/verify.py check-diff` | `diff_plan.json` + 终端摘要 | `map_drift` | 无 |

## Agno 主平台运行时

- `bridge/agno_runtime.py`、`bridge/requirements.txt`、`bridge/process_pool.py` 负责共享进程、独立会话、工具和技能。L3 核对 SDK 版本及服务健康，L4-B1 至 B4 核对共享执行、饱和取消、配置重载和停用。
- `bridge/agno_workflow.py`、`bridge/swarm_service.py` 负责 DBOS 编排。TC-AGNO 覆盖自动规划、多个执行者与重复提交，TC-J1 至 J5 覆盖固定图、取消重试和历史。清理时按已命中的测试任务 ID 精确清除 `kv_state` 下的 `agno_board:<id>`。
- L4-B33 验证旧会话库升级后仍可读取并持久化新会话。L4-B34 验证旧委派工具不能通过目录发现、缓存或直接调用重新生效。

- 工作台导出使用 `src/data/agnoRuntimePlan.ts` 引入 `docs/agno-runtime-plan-v1.md`，改动需重跑前端构建与导出契约。已删除的代码路径在 L5 报告中单独列入 `removed_sources`，并触发全域验证。

### Backend 与 Bridge 边界

`backend/lifecycle.py` 管理定时调度与剧本 DBOS，`backend/services.py` 和 `backend/storage.py` 管理业务库，`backend/runtime_client.py` 负责运行时调用。共享错误、模板与 MCP 客户端在 `shared/`。L3 通过 OpenAPI 检查业务路由归属与内部接口隔离。L4-B36 检查内部鉴权、移除 Bridge 业务路由以及 `scripts/migrate_business.py` 的迁移隔离与覆盖保护。

### MCP 授权代理

`backend/tools/` 管理目录、角色授权、全局停用和代理审计。内网 `/internal/mcp/` 由 `bridge/tool_client.py` 使用，Agno 通过原生 MCPTools 挂载。L3 核对管理路由归属。L4-B37 验证授权导入、角色隔离、无效参数、过期和撤权。L1 TC-E3 通过真实 Agno MCP Client 在同一会话成功调用并撤权重试。清理脚本仅删除测试角色的权限与审计记录。
