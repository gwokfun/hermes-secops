# 方案 A · Backend 与 Bridge 职责划分

平台沿用三个容器。Backend 持有用户可见的业务流程，Bridge 持有智能体运行状态。两个服务可以分别启动、备份和升级。[产品需求](backend-runtime-prd.md)列出入口与验收条件，[部署说明](container-deployment.md)包含旧库切换流程。

| 归属 | 代码 | 持久化 |
|---|---|---|
| Backend 安全运营 | [事件与告警](../backend/secops/routes.py)、IOC、规则、处置清单、指标、知识归档 | `business.db` 的 8 张运营表 |
| Backend 工作流 | [DSL 与剧本执行](../backend/workflow/playbook_runtime.py)、发布、审批、事件回写、WebSocket | 5 张剧本表与 `workflows/dbos_playbooks.sqlite` |
| Backend 调度 | [定时调度](../backend/scheduler/scheduler_service.py)、时区、重叠检查、手动触发 | `scheduled_tasks` 与 `schedule_runs` |
| Bridge 智能体 | [能力清单](bridge-capabilities.md)、角色与技能、对话、工具授权、单次任务、多智能体计划与执行 | `bridge.db`、角色目录、`dbos_collaboration.sqlite` |
| OpenViking | 文档、技能、记忆服务 | 现有 OpenViking 卷 |

## 调用关系

1. 后端完成用户认证，事件可触发本地剧本。剧本等待审批时由后端持久化等待状态，WebSocket 从后端订阅。
2. [运行时客户端](../backend/runtime_client.py)携带服务令牌及调用身份提交任务，随后按 ID 查询。单次任务保留来源、定时任务 ID 与幂等键。多智能体节点以一次协作提交给 Bridge，角色规划、并发派发、核验和汇总都在 Bridge 内完成。
3. 剧本将节点结果保存到业务库。事件研判回写与人工定性保护、审批和知识归档由后端负责。归档文档经 Bridge 写入知识库。
4. Backend 的 [MCP 授权代理](mcp-authorization-proxy.md)统一管理角色工具授权、目录和代理调用审计。Bridge 根据每回合凭据加载工具。原始 Gateway 仅供 Backend 访问。

## 运行边界

两个进程各启动一个 DBOS 实例，使用独立系统库。仅 Backend 启动 Cron 调度器。SQLite 部署每个卷保留单写服务实例。Bridge 暂不可用时，本地事件查询、剧本定义与历史仍可读取。需要远端执行的节点会记录失败，重试前应核对远端任务，避免重复副作用。

旧系统的 DBOS 检查点不跨服务迁移。升级前排空工作流和审批。业务历史可查询，旧运行的断点恢复能力不保证保留。演示型 HTTP、脚本、IOC 和旧工具别名节点仍有模拟行为。接入真实系统前必须核验执行权限、幂等与外部操作回执。
