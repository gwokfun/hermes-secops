# SecOps Studio｜Agno 运行时与升级方案

**2026-12-12 · 主平台仅使用 Agno 3.3.3。** 本文说明当前代码的运行方式。[产品需求](agno-runtime-prd-v1.md)列出产品目标和生产验收项。[验证记录](agno-runtime-verification-v1.md)说明本地覆盖范围。

## 1. 执行架构

```mermaid
flowchart TB
    UI["Vue 工作台 · 任务中心 · 角色管理"] --> API["secops · 平台 API 与身份校验"]
    API --> Ops["Backend · 事件、定时调度与剧本 DBOS"]
    Ops --> Business["business.db 与剧本系统库"]
    Ops --> B
    API --> B["agent-runtime · Bridge 19000"]
    subgraph R["Bridge 内部"]
        C["对话 / 单次运行"] --> E["统一执行入口 · Agno Agent"]
        W["多智能体协作"] --> D["DBOS · 计划保存、派发与恢复"]
        D --> E
        P["角色配置与技能目录"] --> E
        E --> G["按调用身份检查工具权限"]
        E --> M["模型客户端"]
    end
    B --> C
    B --> W
    E --> S["平台会话、结果与审计"]
    D --> H["DBOS 工作流记录"]
    G --> V["OpenViking 1933"]
    G --> T["Backend MCP 授权代理"] --> GW["现有 MCP Gateway"]
    G --> EXT["独立 MCP"]
    M --> L["现有模型网关"]
```

[Bridge](../bridge/main.py) 在一个 Python 进程内执行多个角色。[角色管理器](../bridge/process_pool.py)维护活动计数和重载状态。每个回合按角色构建独立的 [Agno Agent](../bridge/agno_runtime.py)。`resident` 与 `on_demand` 控制角色句柄的初始化时机。角色没有独立 PID，内存应查看 Bridge 的 `shared_rss_mb`，避免按角色重复计算。共享执行槽位由 `AGNO_CONCURRENCY` 控制，默认 3，同时受角色并发限制。

| 用户操作 | 执行和存储 |
|---|---|
| 工作台对话 | WebSocket 流式返回文本和工具事件。平台保存消息，重连按 `after_seq` 补帧 |
| 单次任务 | [AgnoRunsService](../bridge/agno_runner.py) 处理幂等、SSE、超时、取消及结构化结果校验 |
| 自动协作 | [Agno 工作流](../bridge/agno_workflow.py) 规划分工，DBOS 按依赖派发，核验后汇总 |
| 固定协作 | [协作服务](../bridge/swarm_service.py) 读取既有模板的分工，复用同一执行流程 |
| 定时与剧本 | [调度服务](../backend/scheduler/scheduler_service.py) 与 [剧本运行时](../backend/workflow/playbook_runtime.py) 复用平台执行入口 |

## 2. 角色和权限

管理员可以空白创建、从 [分发目录](../profiles_catalog/) 安装模板，或从平台角色派生。角色发现只覆盖分发目录、平台运行目录和已纳管角色。目录配置以 `profile_meta.json`、`AGENTS.md`、`SOUL.md`、`mcp_servers.json` 及 `skills/` 为准。模型与外部 MCP 凭据写入权限为 0600 的角色 `.env`，排除在 Git 快照之外。

- **业务工具**由 Agno MCPTools 连接 [Backend 授权代理](mcp-authorization-proxy.md)。调用时校验本轮及最新授权、工具目录和参数结构。已下线的跨网智能体委派工具在发现、缓存读取和直接调用时均被拒绝。普通跨网安全产品工具继续按角色授权。
- **外部 MCP**支持 HTTP 和 SSE。仅装载有工具清单的连接，配置了密钥但未提供密钥的连接会跳过。连接失败时其他能力可继续工作。更改授权后需重新开始回合并验证。
- **技能**按角色读取本地 SKILL.md 与共享技能。先给出名称与摘要，再由 `get_skill_instructions` 按需读取正文。禁止自动执行技能脚本。策略标签本身不提供终端、代码执行、网页搜索或任意文件访问。
- **知识与记忆**由 [OpenViking 客户端](../bridge/openviking_client.py) 管理。角色启用 `openviking_search` 且绑定知识库后可检索、概览和读取授权文档。知识同步支持[平台接口或直连 OpenViking](../knowledge-base/README.md)。

## 3. 一个规划者与多个执行者

在任务中心选择自动规划，填写目标、边界、验收项、规划者和候选角色。规划时不开放执行工具。计划需包含 2 至 8 个节点，至少两个不同的候选执行者，完整覆盖验收项。拒绝重复节点、未知依赖和循环依赖。计划格式有误时可修复一次。

例如，整理一份告警报告时，可由事件研判角色还原时间线，安全产品角色核对规则命中。两个执行者并行提交证据，核验角色检查缺项，汇总角色给出报告和待确认事项。固定分工模板可省去规划调用。

DBOS 保存工作流步骤，Bridge SQLite 的 `agno_board:<id>` 保存任务看板。已完成节点可在重试中复用。中断时结果不明的调用需先人工核实，外部写操作仍需业务侧幂等保护。仅允许一个调度实例操作相同数据卷。

## 4. 升级与生产验收

参见[部署与升级说明](container-deployment.md)。先在数据副本上验证角色、会话、历史看板和工具授权。宿主机独有的角色及跨网节点的文档不会自动导入。保留旧镜像和卷用于整版回退，禁止新旧调度器同时写入。

上线前需使用目标模型、远程知识库和真实 MCP 服务验证权限与失败恢复，并在相同主机、相同负载下采集整栈内存、峰值并发、延迟与调用成本。当前采样不能作为节省比例承诺。
