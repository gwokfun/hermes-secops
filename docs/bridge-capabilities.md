# SecOps Bridge 能力清单

本文描述当前实现，未联调生产服务。附录覆盖 Bridge 内部路由，平台对外入口可能另有路径映射和权限限制。

## 一、职责与部署

工作台通过 3000 端口访问平台后端。后端在 18080 处理用户身份与权限，再通过内网 19000 端口访问 Bridge。Bridge 接收服务令牌与用户上下文，负责 Agno、角色、工具技能、知识记忆、单次运行与多智能体协作。安全运营、剧本与定时调度由平台后端执行，详见[职责划分](backend-runtime-plan.md)。OpenViking 服务端口为 1933。

| 能力 | 已实现 | 主要源码 |
|---|---|---|
| 对话 | 创建与归档、告警上下文、多轮历史、流式文本与工具事件、停止、按 after_seq 补帧、查看工具输出 | [main.py](../bridge/main.py) |
| 多角色定义 | 空白创建、分发模板、平台本地角色派生、模型与指令、差异比对、选择性同步、快照回滚 | [profile_distribution.py](../bridge/profile_distribution.py)、[storage.py](../bridge/storage.py) |
| 模型执行 | OpenAI 兼容模型，按回合构建 Agno Agent。多个角色共享进程，默认全局并发 3，另有角色额度 | [agno_runtime.py](../bridge/agno_runtime.py)、[process_pool.py](../bridge/process_pool.py) |
| 知识与记忆 | 文档上传删除、重索引、召回、概览、全文，按角色预取与写回对话记忆、查看与删除记忆 | [openviking_client.py](../bridge/openviking_client.py) |
| 业务运营（Backend） | 告警转事件、关联分析、跟进、证据、处置任务、定性、研判、剧本联动、知识归档、查找表、自动化规则与指标 | [incident_service.py](../backend/secops/incident_service.py)、[ioc_extractor.py](../backend/secops/ioc_extractor.py) |
| 运维治理 | 角色状态和重载、共享 RSS、模型提供商、Git 快照与回滚、工具权限及管理操作审计 | [main.py](../bridge/main.py)、[config.py](../bridge/config.py) |

## 二、工具与技能

| 类型 | 模型侧入口 | 执行边界 |
|---|---|---|
| 统一网关 | Agno MCPTools | [Backend 授权代理](mcp-authorization-proxy.md)按角色下发并逐次校验工具，Bridge 只持有运行凭据 |
| 角色外部 MCP | 带服务前缀的工具名 | 支持 Streamable HTTP 和 SSE。按工具清单加载，缺少必要凭据或连接失败时可跳过 |
| 知识库 | kb_find、kb_overview、kb_read | 需要启用 openviking_search 并绑定知识库，调用时检查角色绑定与 URI 范围 |
| 技能 | get_skill_instructions | 先加载摘要，按需读取角色本地 SKILL.md、默认角色分发技能和授权共享技能。不会自动执行技能脚本 |

工具策略标签本身不会启用终端、代码执行或网页搜索。独立跨网智能体服务已移除，普通跨网业务工具仍可通过授权网关访问。

## 三、任务模式选择

| 场景 | 使用入口 | 机制 |
|---|---|---|
| 临时追问 | conversations | WebSocket 交互，单轮调用超时 180 秒 |
| 一个角色完成明确目标 | single-tasks、runs | [单次运行](../bridge/agno_runner.py)支持同步等待、异步提交、幂等、SSE、取消、结构化输出和模板。单次任务默认 600 秒 |
| 需要动态分工 | swarms 自动规划 | [规划工作流](../bridge/agno_workflow.py)限定 2 至 8 个节点、至少两个不同候选执行者，校验依赖无环及验收覆盖。规划角色不调用执行工具 |
| 已有固定分工 | swarms 模板 | 跳过模型规划。DBOS 按依赖派发，核验后汇总。支持[节点日志、评论、取消、重试、归档和恢复](../bridge/swarm_service.py)。协作默认 1800 秒 |
| 周期运行（Backend） | scheduled-tasks | [调度服务](../backend/scheduler/scheduler_service.py)支持 Cron、时区、下次时间预览、重叠策略、手动触发和历史。可关联单次、协作及剧本 |
| 包含条件分支或人工审批（Backend） | playbooks | [剧本运行时](../backend/workflow/playbook_runtime.py)支持 DSL 校验、版本发布、Webhook、审批、分叉重放和 WS 进度。可组合 HTTP、MCP、脚本、单次与协作步骤 |

## 四、上线前应明确的限制

1. [角色 MCP 测试](../bridge/main.py)仅检查配置是否存在，固定返回 28 ms 和已配置工具。真实连通性要通过授权调用验证。统一网关工具测试是另一个接口。
2. [部分事件查询](../backend/secops/routes.py)在网关不可用或结果异常时可使用本地模拟数据，应核对结果来源。
3. [剧本辅助生成](../backend/workflow/playbook_ai_tools.py)按预设逻辑构造草稿，部分步骤支持模拟响应。剧本脚本节点独立于技能正文。
4. 自动记忆预取和写回位于对话路径，不能假定每个任务节点都会写入长期记忆。单次运行 SSE 的实时事件缓冲位于进程内。

## 五、Bridge 路由清单

共 84 个路由。内网调用携带 `X-Bridge-Token`，健康检查除外。

| 方法 | 路径 | 处理函数 |
|---|---|---|
| GET | `/health` | [bridge_health](../bridge/main.py#L254) |
| GET | `/bridge/health` | [bridge_health](../bridge/main.py#L255) |
| GET | `/api/v1/agents` | [list_agents](../bridge/main.py#L276) |
| GET | `/api/v1/conversations` | [list_conversations](../bridge/main.py#L303) |
| POST | `/api/v1/conversations` | [create_conversation](../bridge/main.py#L315) |
| PATCH | `/api/v1/conversations/{conversation_id}/archive` | [archive_conversation](../bridge/main.py#L331) |
| GET | `/api/v1/conversations/{conversation_id}/messages` | [get_messages](../bridge/main.py#L340) |
| GET | `/api/v1/messages/{message_id}/tool-output` | [get_tool_output](../bridge/main.py#L351) |
| WEBSOCKET | `/ws/v1/conversations/{conversation_id}` | [ws_conversation](../bridge/main.py#L376) |
| GET | `/api/v1/profiles` | [list_profiles](../bridge/main.py#L778) |
| GET | `/api/v1/profiles/native` | [list_native_profiles](../bridge/main.py#L787) |
| POST | `/api/v1/profiles` | [create_profile](../bridge/main.py#L794) |
| GET | `/api/v1/profiles/{name}/upstream-diff` | [get_profile_upstream_diff](../bridge/main.py#L1008) |
| POST | `/api/v1/profiles/{name}/upstream-sync` | [sync_profile_upstream](../bridge/main.py#L1025) |
| POST | `/api/v1/profiles/{name}/upstream-action` | [perform_profile_upstream_action](../bridge/main.py#L1066) |
| GET | `/api/v1/profiles/{name}` | [get_profile](../bridge/main.py#L1112) |
| PATCH | `/api/v1/profiles/{name}` | [update_profile](../bridge/main.py#L1119) |
| PUT | `/api/v1/profiles/{name}/prompts` | [update_prompts](../bridge/main.py#L1155) |
| DELETE | `/api/v1/profiles/{name}` | [delete_profile](../bridge/main.py#L1175) |
| POST | `/api/v1/profiles/{name}/restart` | [restart_profile](../bridge/main.py#L1217) |
| GET | `/api/v1/skills/shared` | [list_shared_skills](../bridge/main.py#L1235) |
| POST | `/api/v1/skills/shared/{name}` | [create_shared_skill](../bridge/main.py#L1240) |
| PUT | `/api/v1/skills/shared/{name}` | [update_shared_skill](../bridge/main.py#L1267) |
| DELETE | `/api/v1/skills/shared/{name}` | [delete_shared_skill](../bridge/main.py#L1293) |
| GET | `/api/v1/skills/machine` | [list_machine_skills](../bridge/main.py#L1312) |
| POST | `/api/v1/profiles/{name}/skills/sync` | [sync_profile_skills](../bridge/main.py#L1317) |
| GET | `/api/v1/toolsets/metadata` | [list_toolsets_metadata](../bridge/main.py#L1339) |
| PATCH | `/api/v1/toolsets/metadata` | [update_toolset_metadata](../bridge/main.py#L1344) |
| GET | `/api/v1/profiles/{name}/mcp-servers` | [list_profile_mcp](../bridge/main.py#L1355) |
| POST | `/api/v1/profiles/{name}/mcp-servers` | [add_profile_mcp](../bridge/main.py#L1363) |
| DELETE | `/api/v1/profiles/{name}/mcp-servers/{mcp_id}` | [delete_profile_mcp](../bridge/main.py#L1400) |
| POST | `/api/v1/profiles/{name}/mcp-servers/{mcp_id}/test` | [test_profile_mcp](../bridge/main.py#L1420) |
| POST | `/api/v1/profiles/{name}/mcp-servers/copy` | [copy_profile_mcp](../bridge/main.py#L1431) |
| GET | `/api/v1/knowledge-bases` | [list_kbs](../bridge/main.py#L1468) |
| POST | `/api/v1/knowledge-bases` | [create_kb](../bridge/main.py#L1473) |
| DELETE | `/api/v1/knowledge-bases/{kb_id}` | [delete_kb](../bridge/main.py#L1480) |
| POST | `/api/v1/knowledge-bases/{kb_id}/documents` | [upload_kb_document](../bridge/main.py#L1490) |
| DELETE | `/api/v1/knowledge-bases/{kb_id}/documents/{doc_id}` | [delete_kb_document](../bridge/main.py#L1535) |
| POST | `/api/v1/knowledge-bases/{kb_id}/reindex` | [reindex_kb](../bridge/main.py#L1543) |
| POST | `/api/v1/knowledge-bases/recall` | [recall_kb](../bridge/main.py#L1550) |
| POST | `/api/v1/knowledge-bases/overview` | [overview_kb](../bridge/main.py#L1557) |
| POST | `/api/v1/knowledge-bases/read` | [read_kb](../bridge/main.py#L1564) |
| GET | `/api/v1/profiles/{name}/memories` | [list_profile_memories](../bridge/main.py#L1571) |
| DELETE | `/api/v1/profiles/{name}/memories/{memory_id}` | [delete_profile_memory](../bridge/main.py#L1583) |
| GET | `/api/v1/providers` | [list_providers](../bridge/main.py#L1595) |
| POST | `/api/v1/providers/apply` | [apply_provider](../bridge/main.py#L1600) |
| GET | `/api/v1/runs` | [list_runs](../bridge/main.py#L1620) |
| POST | `/api/v1/runs` | [create_run](../bridge/main.py#L1636) |
| GET | `/api/v1/runs/{run_id}` | [get_run](../bridge/main.py#L1671) |
| GET | `/api/v1/runs/{run_id}/events` | [stream_run_events](../bridge/main.py#L1682) |
| POST | `/api/v1/runs/{run_id}/cancel` | [cancel_run](../bridge/main.py#L1701) |
| GET | `/api/v1/tasks` | [list_tasks](../bridge/main.py#L1710) |
| POST | `/api/v1/tasks` | [submit_task](../bridge/main.py#L1715) |
| GET | `/api/v1/tasks/{task_id}` | [get_task](../bridge/main.py#L1733) |
| POST | `/api/v1/tasks/{task_id}/cancel` | [cancel_task](../bridge/main.py#L1743) |
| GET | `/api/v1/runtime/processes` | [list_runtime_processes](../bridge/main.py#L1754) |
| GET | `/api/v1/snapshots` | [list_snapshots](../bridge/main.py#L1780) |
| POST | `/api/v1/snapshots/{snapshot_id}/rollback` | [rollback_snapshot](../bridge/main.py#L1785) |
| GET | `/api/v1/audit/permissions` | [list_permission_audit](../bridge/main.py#L1798) |
| GET | `/api/v1/audit/management` | [list_mgmt_audit](../bridge/main.py#L1803) |
| GET | `/api/v1/single-tasks/templates` | [list_single_task_templates](../bridge/main.py#L1839) |
| POST | `/api/v1/single-tasks/templates` | [create_single_task_template_auto](../bridge/main.py#L1846) |
| POST | `/api/v1/single-tasks/templates/{template_id}` | [create_single_task_template](../bridge/main.py#L1856) |
| PUT | `/api/v1/single-tasks/templates/{template_id}` | [update_single_task_template](../bridge/main.py#L1866) |
| DELETE | `/api/v1/single-tasks/templates/{template_id}` | [delete_single_task_template](../bridge/main.py#L1878) |
| GET | `/api/v1/single-tasks` | [list_single_tasks](../bridge/main.py#L1887) |
| POST | `/api/v1/single-tasks` | [submit_single_task](../bridge/main.py#L1906) |
| POST | `/api/v1/single-tasks/execute` | [execute_single_task_sync](../bridge/main.py#L1929) |
| GET | `/api/v1/single-tasks/{task_id}` | [get_single_task](../bridge/main.py#L1950) |
| POST | `/api/v1/single-tasks/{task_id}/cancel` | [cancel_single_task](../bridge/main.py#L1961) |
| GET | `/api/v1/swarms/templates` | [list_swarm_templates](../bridge/main.py#L2028) |
| POST | `/api/v1/swarms/templates` | [create_swarm_template_auto](../bridge/main.py#L2035) |
| POST | `/api/v1/swarms/templates/{template_id}` | [create_swarm_template](../bridge/main.py#L2047) |
| PUT | `/api/v1/swarms/templates/{template_id}` | [update_swarm_template](../bridge/main.py#L2057) |
| DELETE | `/api/v1/swarms/templates/{template_id}` | [delete_swarm_template](../bridge/main.py#L2067) |
| GET | `/api/v1/swarms/prefill` | [get_swarm_prefill](../bridge/main.py#L2076) |
| GET | `/api/v1/swarms` | [list_swarms](../bridge/main.py#L2094) |
| POST | `/api/v1/swarms` | [create_swarm](../bridge/main.py#L2112) |
| POST | `/api/v1/swarms/execute` | [execute_swarm_sync](../bridge/main.py#L2173) |
| GET | `/api/v1/swarms/{swarm_id}` | [get_swarm_detail](../bridge/main.py#L2214) |
| GET | `/api/v1/swarms/{swarm_id}/nodes/{task_id}/log` | [get_swarm_node_log](../bridge/main.py#L2223) |
| POST | `/api/v1/swarms/{swarm_id}/comments` | [post_swarm_comment](../bridge/main.py#L2232) |
| POST | `/api/v1/swarms/{swarm_id}/control` | [control_swarm](../bridge/main.py#L2244) |
| POST | `/internal/v1/single` | [submit_internal_task](../bridge/main.py#L2265) |
