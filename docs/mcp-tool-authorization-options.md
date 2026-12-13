# 智能体工具授权候选方案与开源对照

**已选用[方案四](mcp-authorization-proxy.md)。** 上游无法识别角色，由 Backend 代理执行授权。下文保留早期候选方案和调研记录。配套[产品需求草案](mcp-tool-authorization-prd.md)。

## 方案一 · 单一 Gateway 与按角色创建的 MCP Client

生产前提是 Backend 已提供统一 MCP Gateway，管理员在页面为智能体勾选工具。沿用三个服务，Bridge 通过 Agno 原生 `MCPTools` 连接已有 Gateway。每次任务或对话回合创建带白名单的客户端，结束后关闭，无需为每个角色启动临时 MCP Server。

1. 管理员在工具库查看目录，在智能体编辑页按工具标识保存授权。Backend 保存授权并递增版本。
2. Bridge 启动执行回合时，以可信运行身份取得角色授权和短期凭据。空授权时跳过网关工具注册，授权读取失败时禁止降级为全量工具。
3. 使用 `include_tools` 按 MCP 原始名称过滤。执行角色各自挂载工具，规划阶段不加载业务工具。技能正文、知识库检索继续遵守原有权限。
4. 模型看到每个可用工具的名称、描述和参数定义。调用由客户端发送到同一 Gateway，Backend 根据已验证身份和当前授权逐次判定、执行并审计。
5. 任务结束、出错或取消时关闭客户端。先评估每回合连接的开销，再决定是否复用会话。

**改造前的实现**　原先 [Agno 执行器](../bridge/agno_runtime.py) 通过 `call_gateway` 加载业务工具，检查本轮及最新 Profile 白名单、目录和参数。独立 MCP Server 已使用 `MCPTools`。候选方案将统一网关也接入原生工具机制，授权归属随之迁移到 Backend。独立 MCP 的存量配置是否退出另行决定。

## 三个开源项目如何解决同一问题

以下对照基于固定提交的官方文档和源码。前两项研究智能体客户端，第三项研究现有 Backend Gateway 可借鉴的服务端实现。三者可以组合，无需更换 Agno。

| 项目 | 工具发现与过滤 | 会话与缓存 | 对撤权的意义 |
|---|---|---|---|
| OpenAI Agents SDK | `tool_filter` 支持静态允许、禁止名单或按 Agent 和运行上下文动态过滤 | 可缓存工具清单，取出后仍应用过滤器 | 下次生成清单时可重新裁剪，已交给模型的工具仍需服务端检查 |
| Google ADK | `McpToolset` 支持名称列表和上下文判断函数 | HTTP 会话按合并后的请求头分组。可选目录缓存使用同一分组方式 | 缓存命中后仍执行本地过滤，服务端目录变更可能等到 TTL 到期才可见 |
| FastMCP | HTTP 服务端可以同时过滤 `tools/list` 和检查 `tools/call` | 根据当前请求的凭据及目标工具执行规则 | 如果检查实时读取有效授权，旧会话也能在下一次调用被拒绝 |

### 1. OpenAI Agents SDK · 同一个目录按角色裁剪

[官方文档](https://github.com/openai/openai-agents-python/blob/ce441595dcb4cc814d4e35b9dcb9013870b13246/docs/mcp.md#L442-L496)给出两种过滤方式。[过滤器实现](https://github.com/openai/openai-agents-python/blob/ce441595dcb4cc814d4e35b9dcb9013870b13246/src/agents/mcp/server.py#L1139-L1173)支持先应用允许名单，再排除禁止名单。动态过滤器可以使用本轮上下文和对应智能体。[清单加载逻辑](https://github.com/openai/openai-agents-python/blob/ce441595dcb4cc814d4e35b9dcb9013870b13246/src/agents/mcp/server.py#L1749-L1780)在取得缓存或远端工具后执行过滤，并返回副本。

**适用场景**　同一角色参与不同任务时，可以用“角色授权 ∩ 本轮允许范围”进一步收窄可用工具。比如只读调查任务移除写工具。若不同身份收到的服务端目录不同，不能跨身份复用原始清单。

### 2. Google ADK · 分开控制连接和目录的生命周期

[会话管理器](https://github.com/google/adk-python/blob/1ae8dd33ed91f2d3d3cd4cafbea8f98f16ff357e/src/google/adk/tools/mcp_tool/mcp_session_manager.py#L1439-L1489)按请求头查找可用连接，断开后重建。[工具集配置](https://github.com/google/adk-python/blob/1ae8dd33ed91f2d3d3cd4cafbea8f98f16ff357e/src/google/adk/tools/mcp_tool/mcp_toolset.py#L249-L267)默认不启用清单缓存。启用 TTL 后，[每次取工具仍重新过滤](https://github.com/google/adk-python/blob/1ae8dd33ed91f2d3d3cd4cafbea8f98f16ff357e/src/google/adk/tools/mcp_tool/mcp_toolset.py#L578-L630)。该版本未订阅工具列表变更通知。

**适用场景**　多轮对话频繁重复发现工具，或多个执行者并行连接时，先测初始化与列举耗时。只有确认瓶颈后才考虑按网关、租户、凭据身份、角色及授权版本隔离复用。限制缓存容量、空闲时间与凭据有效期。每次签发不同令牌可能降低命中率，不能为提高命中率而合并不同身份。

### 3. FastMCP · 由网关决定谁能发现和调用工具

[授权文档](https://github.com/PrefectHQ/fastmcp/blob/dbb5f4cfc5ed582a7290acd945b44f776f4900ce/docs/servers/authorization.mdx#L261-L316)支持组件级规则及全局中间件。[AuthMiddleware 源码](https://github.com/PrefectHQ/fastmcp/blob/dbb5f4cfc5ed582a7290acd945b44f776f4900ce/fastmcp_slim/fastmcp/server/middleware/authorization.py#L272-L375)在 HTTP 请求中按访问令牌和目标工具过滤列表，并在执行前再次检查权限。该中间件跳过 stdio，本项目关注 HTTP 场景。

**适用场景**　如果现有 Backend 可以按可信角色身份返回专属目录，Bridge 可直接使用授权后的 `tools/list`。此时单独请求授权列表可以省略，客户端只需进一步限制任务范围。单靠长期令牌中旧的权限声明无法保证立即撤权，网关需查询当前策略或校验授权版本。

## 本项目的选型建议

优先确认生产 Gateway 对相同 URL、不同智能体凭据的 `tools/list` 和 `tools/call` 行为。以此决定是否需要单独的授权查询接口。

| 生产 Gateway 现状 | 建议 |
|---|---|
| 已按身份过滤目录，调用时再鉴权 | 直接使用角色凭据连接，省去额外授权查询。任务限制可继续用本地过滤 |
| 返回统一目录，调用时按身份鉴权 | 采用方案一。Backend 下发允许集，Bridge 取交集，未授权定义不进入模型上下文 |
| 只有通用服务令牌，无法识别真实角色 | 先补齐角色身份绑定和调用鉴权。不能只信任明文角色请求头 |

**本地核对**　项目锁定的 Agno 3.3.3 在模拟 MCP 会话中执行 `build_tools()`，目录含 `ti/enrich_ioc`、`asset/lookup`。传入 `None` 注册两个工具，传入空列表注册零个，分别传入单项名单时只注册所选工具。四次构建各先调用一次 `list_tools()`。因此本地白名单能缩小模型可见范围，无法减少服务端返回的目录内容。该检查未调用真实模型或生产网关。

**兼容性**　Agno 注册时保留了工具名中的 `/`。切换前需验证目标模型的函数名字符集及长度限制。若不兼容，可由网关提供稳定、唯一的模型别名，调用时映射回原始 ID 并按原始 ID 鉴权。别名冲突应拒绝注册。对比现有 `call_gateway` 和原生挂载时记录首轮延迟、工具定义 token 数、参数错误率与撤权效果。
