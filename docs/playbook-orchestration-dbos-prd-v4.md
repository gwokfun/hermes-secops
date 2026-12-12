# SecOps Studio — 安全运营剧本编排方案与产品需求规格说明（DBOS Transact v4.0）

## 1. 背景与定位

安全运营中心（SOC）日常处置既包含**确定性系统控制流**（告警幂等建档、SLA 超时升级、并行富化、批量 IOC 巡检、人工审批门禁、Webhook/MCP 确定性调用），也包含**非确定性智能体认知研判**（单智能体只读分析、多智能体分工与协同复核）。

本方案在不引入外部重型中间件（不引入 Temporal Server、Prefect Server、Redis 或 RabbitMQ）的前提下，基于 **DBOS Transact (`dbos==3.7.0`, MIT 开源)** 嵌入式持久化工作流引擎 + **Agno / Swarm** 智能体运行时 + **Vue Flow** 可视化编排画布，在现有三容器架构（`secops` / `agent-runtime` / `openviking`）内实现轻量、高并发、断点可恢复的 SOC 剧本编排闭环。

---

## 2. 核心架构设计

### 2.1 为什么选择 DBOS Transact + Agno
1. **零额外容器与进程**：DBOS Transact 作为 Python 库直接嵌入 `bridge/main.py`（`19000`），持久化状态落地于 `WORKFLOW_DATA_DIR/dbos_playbooks.sqlite`（启用 `WAL` 模式与 `busy_timeout=5000`），与平台业务库 `bridge.db` 解耦互不阻塞。
2. **原生持久等待与断点恢复**：
   - 使用 `@DBOS.workflow()` 编排剧本主干与并行子分支，使用 `@DBOS.step()` 封装所有非确定性 I/O（HTTP、MCP、受控脚本、智能体调用）。
   - 人工审批（HITL）采用纯开源 MIT 原语 `await DBOS.recv_async(topic, timeout_seconds)` 与 `await DBOS.send_async(run_id, payload, topic)` 实现；等待期间不占用线程或协程池，服务重启后自动从当前步骤恢复。
   - 持久延时等待采用 `await DBOS.sleep_async(seconds)`。
   - 断点分叉重放采用 `await DBOS.fork_workflow_async(run_id, start_step)`。
3. **两级并发隔离**：
   - 外层剧本队列 `playbook_runs_q`（`worker_concurrency=30`）与并行分支队列 `playbook_branch_q`（`worker_concurrency=10`）保障数十个剧本同时在线流转或挂起等待审批。
   - 内层智能体步骤通过 `_AGENT_STEP_SEM = asyncio.Semaphore(3)` 限流，并直接复用 `AgnoRunsService` 与 `SwarmService`，限制突发告警占用的 Agno 执行槽位。

---

## 3. 剧本 DSL 契约与 14 类节点目录

### 3.1 节点分类（4 大类 / 14 种节点）
| 分类 | 节点类型 (`type`) | 名称 | 核心职责与执行方式 |
| :--- | :--- | :--- | :--- |
| **触发器 (`trigger`)** | `trigger_manual` | 手动 / API 触发 | 控制台或 `POST /api/v1/playbooks/{id}/run` 传入结构化参数启动 |
| | `trigger_webhook` | 告警 Webhook 触发 | `POST /api/v1/playbooks/{id}/webhook`，支持 `X-Idempotency-Key` 或 `idempotency_key` 幂等去重 |
| | `trigger_schedule` | 定时触发入口 | 对接统一任务中心定时任务（`target_type="playbook"`），支持时间宏展开 |
| **逻辑控制 (`logic`)** | `logic_condition` | 条件分支 (If/Switch) | 支持结构化字段规则与受控 AST 白名单布尔表达式（禁用 `eval` 与私有属性） |
| | `logic_parallel` | 并行分支 (Fork/Join) | 通过 `playbook_branch_q` 并发执行多条子分支并汇总输出至上下文 |
| | `logic_foreach` | 批量遍历 (ForEach) | 对数组指标按 `max_concurrency`（1~10）与 `max_iterations`（1~500）并发遍历 |
| | `logic_approval` | 人工审批 (HITL+SLA) | 生成持久化审批单并挂起工作流，支持 `approved` / `rejected` / `timeout` 三分支出口 |
| | `logic_delay` | 持久延时等待 | 基于 `DBOS.sleep_async` 跨重启精准等待 |
| | `logic_transform` | 变量映射与提取 | 使用 `{{ path }}` 模板语法提取上游结果写入 `context` |
| **自定义动作 (`custom`)** | `custom_http` | HTTP / Webhook 请求 | 异步 HTTP 请求，支持重试、`secret_ref` 环境变量密钥注入与云元数据 SSRF 拦截 |
| | `custom_mcp` | MCP 工具调用 | 直接调用平台 MCP Gateway 工具（如 `out-net/waf/getlogs`） |
| | `custom_script` | 受控 Python 脚本 | `python -I` 隔离环境与受限 `__builtins__` 子进程执行清洗或 IoC 归一化 |
| **智能体调用 (`agent`)** | `agent_single` | 单智能体研判 | 复用单次任务内核（支持绑定预设模板或指定 Profile + 结构化 JSON Schema） |
| | `agent_swarm` | 多智能体协作团队 | 复用协作任务内核拉起 `Worker → Verifier → Synthesizer` 深度复核 |

### 3.2 内置种子剧本（不可删除）
1. **`tpl-pb-high-risk-triage`（高危告警自动研判与审批阻断）**：Webhook 幂等触发 → 并行执行 WAF 跨网日志 MCP 检索与 `incident-triage` 单智能体研判 → 置信度阈值判断（`>= 0.8`）→ 值班专家封禁审批（支持批准阻断 / 驳回归档 / SLA 超时升级）。
2. **`tpl-pb-batch-ioc-hunt`（批量 IOC 威胁狩猎与协作复核）**：手动或定时传入 IOC 列表 → `ForEach` 并发脚本归一化 → 多智能体协作团队联合复核输出报告。

---

## 4. 页面交互与对话 AI 编排（PRD）

### 4.1 剧本编排工作台（导航栏「剧本编排」）
1. **三合一工作视图**：
   - **画布编排（Visual Studio）**：左侧剧本列表与 14 类节点拖拽面板；中央 Vue Flow 有向图画布（支持节点连线、分支标签、自动排版、实时运行态着色）；右侧节点属性检查器与顶部「AI 辅助编排 / 微调」输入栏；支持草稿保存与不可变版本发布（`v1, v2...`）。
   - **运行监控与重放（Run Monitor）**：左侧运行实例列表；右侧执行时间线（每步输入/输出快照、耗时、分支路由决策），支持 `WS /ws/v1/playbooks/runs/{run_id}?after_seq=0` 单调序号实时推送、运行取消以及从任意已完成步骤 **Fork 分叉重放**。
   - **审批收件箱（Approval Inbox）**：集中展示待办与历史 HITL 审批单（关联剧本、运行 ID、AI 研判摘要、SLA 倒计时），支持一键「批准执行」或「驳回」。
2. **对话工作台与悬浮助手 AI 编排联动**：
   - 在对话工作台（`ChatWorkspace.vue`）与全局悬浮助手（`FloatingAssistant.vue`）支持 `/playbook <需求描述>` 指令、底部快捷入口及顶部「转剧本编排」按钮（自动提取当前会话上下文生成剧本草案）。
   - 对话流内直接渲染 **AI 剧本草案预览卡片**（展示触发器、节点链路与校验状态），支持对话内「AI 微调」、「保存并试运行」及「在剧本工作台打开并调试」。
3. **统一任务中心定时调度集成**：
   - 定时任务新建/编辑抽屉（`ScheduledTaskDrawer.vue`）新增第三类调度目标 **「安全剧本 (DBOS)」**（`target_type="playbook"`），支持选择剧本并按剧本 `inputs_schema` 注入 `{{today}}` 等时间宏变量。

---

## 5. API 与 WebSocket 契约

- `GET /api/v1/playbooks/capabilities`：返回 14 类节点目录、可用 Profile、单次/协作模板、MCP 工具与安全环境变量名列表。
- `POST /api/v1/playbooks/ai-assist`：自然语言生成或修改剧本 DSL（含自动 Schema/DAG 校验与修复闭环）。
- `POST /api/v1/playbooks/validate`：静态校验剧本 DSL（节点完整性、单触发器、主干环路检测、AST 安全性、SSRF 与明文密钥扫描）。
- `GET / POST /api/v1/playbooks`、`GET / PUT / DELETE /api/v1/playbooks/{id}`：剧本 CRUD（内置剧本禁止删除）。
- `POST /api/v1/playbooks/{id}/publish`、`GET /api/v1/playbooks/{id}/versions`：发布不可变版本与查询历史版本。
- `POST /api/v1/playbooks/{id}/run`、`POST /api/v1/playbooks/{id}/webhook`：手动/API 触发与告警 Webhook 幂等触发。
- `GET /api/v1/playbooks/runs`、`GET /api/v1/playbooks/runs/{run_id}`、`POST .../cancel`、`POST .../fork`：运行实例查询、级联取消与任意步骤 Fork 重放。
- `GET /api/v1/playbooks/approvals`、`POST /api/v1/playbooks/approvals/{approval_id}/decide`：审批列表与批准/驳回唤醒。
- `WS /ws/v1/playbooks/runs/{run_id}?after_seq=0`：基于单调递增 `seq` 的剧本节点实时状态流与断线无损补帧。

---

## 6. 生产环境复刻与改造清单

| 模块 | Demo 原型实现 | 生产环境改造建议 |
| :--- | :--- | :--- |
| **DBOS 系统库** | 本地 `dbos_playbooks.sqlite` (WAL) | 切换 `DBOSConfig(system_database_url="postgresql://...")` 至企业高可用 PostgreSQL |
| **Webhook 接入** | 平台网关鉴权 + `X-Idempotency-Key` | 前置企业 API 网关 HMAC 签名校验与租户级速率限制 |
| **受控脚本节点** | `python -I` 隔离环境子进程 | 挂载轻量 gVisor / Firecracker 沙箱或只读容器执行池 |
| **审批通知** | 控制台收件箱 + WebSocket 实时推送 | 对接企微 / 飞书 / 钉钉交互式审批卡片回调 `/approvals/{id}/decide` |
