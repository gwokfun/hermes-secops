# 方案四 · Backend MCP 授权代理

生产 Gateway 仅提供全量工具。任何能访问它的调用者都能使用全部工具。平台沿用现有三个容器，在 Backend 内嵌官方 MCP Python SDK 的无状态 Streamable HTTP 服务。上游无需理解智能体身份。

```mermaid
flowchart LR
    UI[工具库与智能体编辑页] --> P[Backend 目录和授权管理]
    P --> DB[(business.db)]
    A[Bridge / Agno MCPTools] -->|短期 Bearer| M[Backend MCP 授权代理]
    M -->|每次查授权| DB
    M -->|校验参数后转发| G[原始全权限 Gateway]
    P -->|目录同步与管理员测试| G
    W[Backend 剧本与事件服务] -->|独立服务权限| G
```

## 操作流程

1. 在工具库刷新目录。Backend 启动和管理员手动同步时读取上游。同步失败保留上次的目录快照，调用仍需上游在线。
2. 在智能体编辑页勾选 Gateway 工具并保存。授权以原始工具名为准，未勾选不下发。撤销、禁用角色或删除角色使旧授权版本失效。新增权限下一回合可见。
3. 平台管理员可在工具详情点“停用智能体调用”。停用范围覆盖所有角色，保留原有授权关系。恢复后已获授权角色可再次调用。管理员测试、剧本业务节点和事件服务直接调用使用服务身份，不受该开关限制。
4. 对话、单次任务和协作执行者各自使用运行凭据。纯规划阶段不挂载业务工具。角色独立 MCP、知识库和技能沿用各自配置。

## 接口与执行

| 接口 | 行为 |
|---|---|
| `GET /api/v1/mcp-gateway/catalog` | Backend 返回目录、授权反查及 `agent_enabled` 状态 |
| `POST /api/v1/mcp-gateway/sync` | 管理员刷新目录 |
| `POST /api/v1/mcp-gateway/tools/test` | 平台管理员测试，高风险工具要求确认 |
| `PATCH /api/v1/mcp-gateway/tools/agent-access` | 平台管理员提交 `tool_name` 和布尔值 `enabled` |
| `POST /api/v1/profiles`、`PATCH /api/v1/profiles/{name}` | 保持 `gateway_tools` 数组契约。新角色默认空权限。更新时省略保留，空数组清空 |
| `POST /internal/mcp-token` | 受信 Bridge 用服务密钥和角色 ID 申请独立的不透明令牌。无权限返回空令牌 |
| `/internal/mcp/` | 原生 MCP 入口。只接受有效的运行令牌，忽略调用者自报的角色头 |
| `DELETE /internal/mcp-token` | Bridge 在回合结束或异常退出时释放令牌 |

[客户端](../bridge/tool_client.py)为每轮创建 Agno MCPTools。[代理](../backend/tools/proxy.py)在 `tools/list` 和 `tools/call` 使用相同的有效集，即目录与角色授权的交集，排除停用项。使用 `gw_` 前缀、规范化名称与摘要生成模型函数名，避免斜杠等不兼容字符。别名冲突拒绝注册。执行前校验 JSON Schema，并按原始名称调用上游。

## 持久化与升级

[授权存储](../backend/tools/policy.py)在 Backend 业务库维护三张表。角色授权和版本存入 `agent_tool_permissions`，目录、禁用清单与导入标记存入 `gateway_state`，授权变更和代理调用结果写入 `gateway_audit`。代理审计使用独立回合 ID，记录角色、工具、结果和耗时，不保存令牌或参数正文。

升级前备份业务库和角色目录。首次以 remote 模式启动时，通过 Bridge 读取旧角色配置，一次性导入已有 `gateway_tools`。读取失败时保留未导入状态以便重试。缺少旧字段时仅开发环境为内置角色应用示例授权。生产新角色默认无授权。完成后以 Backend 为准，旧文件及 Git 快照不再控制 Gateway 授权。回退时需恢复同期授权或手工对账，防止已撤销权限被重新启用。

## 部署边界

- 仅 Backend 配置原始网关及凭据。生产必须限制原始网关的入站来源，只允许 Backend 等受信服务。Bridge 的独立 MCP 客户端跳过与上游同主机名的目标，此检查无法代替网络 ACL。
- Bridge 是受信角色执行器，持有共享服务密钥，可申请不同角色的运行令牌。仅允许受信内网访问服务间接口。令牌最长有效 15 分钟，轮次结束主动销毁。授权版本变化会使该轮全部网关调用失效，已开始的外部操作不会被自动取消。
- 凭据表位于单个 Backend 进程内，重启使已有令牌失效。多副本需要共享会话和授权存储。长任务如需超过单轮有效期，应补充安全续签。
- 当前高风险二次确认仅覆盖管理员在线测试。自动调用按已授予权限执行。上线前按业务需要增加逐次审批，核对角色授权、独立 MCP 地址和上游访问日志。
