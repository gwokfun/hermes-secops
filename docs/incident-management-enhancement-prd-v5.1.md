# SecOps Studio — 安全事件中心增强功能产品需求规格说明（PRD v5.1）

> 文档版本：v5.1（基于 v5.0 演进，覆盖列表抽屉交互优化、批量处置与 IOC 钻取、统一跟进说明，以及 Tracecat 对标三阶段增强能力）  
> 适用对象：产品经理、后端架构师、前端工程师、安全运营（SOC）团队  
> 用途定位：**面向真实企业生产环境重新实现的可独立交付需求规格说明书（PRD）**  
> 关联文档：`docs/incident-management-prd-v5.md`、`docs/playbook-orchestration-dbos-prd-v4.md`、`AGENTS.md`

---

## 1. 背景、演进目标与边界原则

### 1.1 演进背景
在 `v5.0` 落地原生告警折叠、事件主生命周期、自动 IOC 提取与剧本/智能体联动之后，实际安全运营排查仍存在以下效率短板：
1. **列表与详情空间割裂**：三栏常驻压缩高密度表格视野，缺乏面向高频值班的「宽表筛选 + 右侧抽屉详情 + 批量处置」交互。
2. **排查过程难以协同沉淀**：缺乏面向人工排查、智能体研判、剧本处置回执与班次交接的统一「跟进说明」入口，且 AI 异步回写易覆盖专家人工定性。
3. **IOC 停留在静态字符串**：缺乏一键聚合威胁情报（TI）、WHOIS/RDAP、被动 DNS 与内网 CMDB 资产归属的富化闭环，也缺乏可复用的内网白名单/VIP 资产查找表。
4. **告警降噪与初判高度依赖人工**：缺少面向告警接入与事件创建阶段的确定性自动化规则（自动抑制扫描器误报、VIP 资产提级、自动触发 AI 分诊/剧本）及上线前沙箱演练能力。
5. **事件处置缺乏清单追踪与效率量化**：缺少事件内步骤化处置清单（Checklist）、跟进区免切屏快捷指令（`/commands`）以及衡量 SOC 运营效能的 MTTD/MTTR/抑制率指标看板。

### 1.2 核心架构与生产复刻原则
- **富化能力统一经由 MCP Gateway 解耦**：IOC 威胁情报富化、WHOIS 查询、CMDB 资产反查、边界 WAF 日志检索统一抽象为标准 **MCP Gateway 工具契约**（Demo 阶段由内置模拟器实现，**真实生产环境只需将网关指向企业级 MCP Gateway 服务并对接真实商业 TI/CMDB/WAF，平台业务代码零改动**）。
- **确定性规则与 AI 研判分层协同**：低延迟、强确定性的降噪/提级/路由逻辑由纯白名单规则引擎毫秒级完成；复杂关联分析与处置建议交由智能体与持久化剧本执行，避免全量告警直接调用 LLM 导致成本失控。
- **零代码执行风险**：规则引擎与行内斜杠指令严格基于后端允许白名单（字段、操作符、动作、指令），严禁 `eval`/动态脚本注入。
- **生产重实现指引**：Demo 采用单机 SQLite 与进程内异步任务验证交互与闭环；真实生产环境应参考本文档的数据契约、状态约束、API 规范与第 8 章生产改造清单，基于 PostgreSQL、消息队列、Redis 与企业 IAM 重新实现。

---

## 2. 端到端业务流程全景

```text
[SIEM / EDR / WAF / IDS 告警接入 或 人工录入]
         │
         ▼  1. 指纹计算 + 自动预提取 IOC (Defang 还原)
         ▼  2. 命中 alert_ingest 自动化规则 (按 priority 升序 + 查找表 CIDR/精确匹配)
         │     ├─ 命中 suppress_alert     → 置为 suppressed 降噪（不折叠进活跃队列）
         │     ├─ 命中 escalate_severity  → 自动提级告警严重度（如 VIP 资产 → critical）
         │     └─ 命中 auto_promote       → 自动升级创建安全事件
         ▼
   告警队列（Alerts）── 支持单条/批量：抑制、恢复、合并升级新事件、归并至已有事件
         │
         ▼  3. 命中 incident_created 自动化规则（打标 / 提级 / 异步触发 AI 分诊或剧本）
   安全事件中心（Incidents — 宽表列表 + 右侧详情抽屉）
    ├─ [概览与研判] Agent Verdict（含人工定性锁）+ 一键对话深挖 / AI 研判 / Swarm / 剧本 / 复盘归档
    ├─ [跟进说明]   4 类跟进记录 + 全文无截断存储 + 行内 /commands (/enrich /whois /asset /waf /lookup /triage)
    ├─ [处置清单]   Case Checklist 任务跟踪（P0-P3、状态勾选、关联处置剧本一键拉起）
    ├─ [IOC 证据库] 单条/批量 MCP Gateway 富化 + 查找表交叉命中标注 + 跨事件 IOC 钻取
    └─ [告警与时间线] 关联原始告警明细 + 单调递增不可变审计时间线
         │
         ▼
   [查找表与规则管理]（在线维护白名单/VIP表、可视化规则构建、Dry-Run 沙箱演练）
   [SOC 运营指标看板]（MTTD / MTTR / 抑制率 / 误报率 / 清单完成率 / 规则与来源成效）
```

---

## 3. 功能需求详细规格

### 3.1 宽表列表 + 右侧抽屉工作流与批量处置（P0/P1）

#### 3.1.1 主视图与抽屉交互
- **默认宽表视图**：进入安全事件中心默认展示全宽事件表格（支持按关键字、状态、严重度、研判结论筛选），顶部展示精简 KPI 统计条（未闭环事件、高危/严重数、待人工审批数、待处理新告警数）。
- **右侧滑出详情抽屉**：点击任一事件行或告警行，右侧滑出抽屉展示完整上下文，保留左侧主列表滚动位置；支持抽屉内直接完成定性、状态流转、富化、任务勾选、跟进记录与审批决策，无需跳页。
- **跨事件 IOC 钻取**：当某项 IOC 在多个事件中出现（`related_incident_count > 0`），点击关联计数打开「跨事件 IOC 关联弹窗」，展示所有命中该指标的历史/活跃事件，点击可直接切换抽屉至目标事件。

#### 3.1.2 告警与事件批量处置规则
- **单次上限**：所有批量操作限制 `1 <= ids.length <= 100`，空数组或超过 100 条返回 `400 BAD_REQUEST`，自动去重输入 ID。
- **容错回执（Partial Success）**：逐条校验状态机约束，合法条目执行变更，不合法或不存在条目记入 `skipped: [{ id, reason }]`，避免单条脏数据阻断整批处置。
- **告警批量动作（`POST /api/v1/alerts/batch`）**：
  - `suppress`：将未升级告警置为 `suppressed`；已升级至事件或已抑制的告警跳过。
  - `activate`：将已抑制告警恢复为 `new`。
  - `promote_new`：筛选未归属事件的告警，**自动按严重度降序（`critical > high > medium > low`）选取最高危告警创建新事件**，其余告警自动归并至该事件并合并资产、MITRE 与 IOC。
  - `merge`：必须传入 `target_incident_id`，将未归属事件的告警批量归并至指定目标事件。
- **事件批量动作（`POST /api/v1/incidents/batch`）**：
  - `close`（流转至 `closed`，可附带统一 `resolution_summary`）、`false_positive`（流转至 `false_positive`）、`reopen`（流转至 `triaging`）、`set_status`（需指定合法目标状态）。均严格遵守既有事件状态机。

---

### 3.2 统一跟进说明与人工定性锁

#### 3.2.1 跟进说明分类与存储规范
统一复用 `incident_timeline` 单调序号流沉淀跟进记录，同时在 `detail_json` 中无截断持久化完整正文（上限 `12,000` 字符），列表预览摘要截取前 600 字符：

| `note_type` | 时间线 `event_type` | 业务含义与适用场景 | 典型写入方 (`actor_type`) |
| :--- | :--- | :--- | :--- |
| `manual_note` | `followup_note` | 安全值班人员人工核查记录、业务沟通说明 | `user` |
| `triage_result` | `triage_note` | 智能体研判结果、Swarm 联合会诊报告、行内 `/command` 查证回执、对话研判摘录 | `agent` / `user` |
| `remediation_result` | `remediation_note` | 处置动作结果回执（含 DBOS 剧本成功/失败自动回写、人工封禁确认） | `playbook` / `user` |
| `handoff` | `handoff_note` | 交接班说明、升级二线/业务团队协作交接记录 | `user` |

- **自动 IOC 提取**：写入任意跟进说明时，自动对全文执行 Defang 还原与 IOC 提取并入库至 `incident_artifacts`，返回新增 IOC 数量 `extracted_iocs_added`。
- **来源自动关联**：若携带 `source_type`（`manual` / `task` / `swarm` / `playbook_run` / `conversation`）与 `source_id`，自动写入 `incident_links` 实现双向溯源。
- **对话工作台一键摘录**：在对话工作台针对单条智能体回复，支持选择目标事件一键写入为 `triage_result` 或 `remediation_result` 跟进说明，并自动关联该会话 ID。

#### 3.2.2 人工定性锁（Human Verdict Lock）
- **问题背景**：异步 AI 研判任务或 Swarm 联合会诊完成后会自动回写事件结论，若值班专家此前已人工定性，直接覆盖会引发数据漂移。
- **锁定规则**：
  - 当事件最新一次 `verdict_updated` 记录的 `actor_type == 'user'`（或 `verdict_json.source_type == 'user'`）时，视为**人工已定性锁定**（`is_verdict_human_locked == true`）。
  - 锁定状态下，后台异步 AI 研判/Swarm 完成后**禁止自动覆盖事件顶部 `verdict` 主结论**，但仍完整追加一条带 `verdict_candidate` 的 `triage_result` 跟进说明，供值班人员审阅后按需点击「采纳为最终定性」。
  - 人工随时可主动修改或覆盖最终定性。

---

### 3.3 Stage 1：MCP Gateway IOC 富化与上下文查找表（Lookup Tables）

#### 3.3.1 MCP Gateway 标准工具契约（生产无缝切换协议）
平台通过 `MCP_GATEWAY_URL` 调用以下统一工具名。生产环境对接真实企业网关时，**只需保持工具名称与核心返回字段一致即可零改造切换**：

| MCP 工具名 | 网络域 | 用途 | 必填入参 | 生产对接目标建议 |
| :--- | :--- | :--- | :--- | :--- |
| `ti/enrich_ioc` | `intranet` | 多源威胁情报与资产上下文聚合富化 | `ioc`（必填），`ioc_type`（可选） | 企业威胁情报平台 / 微步 / VirusTotal / NVD / 内部 CMDB 聚合接口 |
| `out-net/ti/whois_lookup` | `out-net` | 外网 WHOIS / RDAP / ASN 归属查询 | `target`（公网 IP 或域名） | RDAP / ARIN / RIPE / 商业 Whois API |
| `out-net/ti/query_passive_dns` | `out-net` | 外网被动 DNS 历史解析查询 | `indicator`，`limit`（默认 15） | PassiveDNS 商业情报源（如 SecurityTrails / Farsight / 微步） |
| `cmdb/lookup_asset` | `intranet` | 内网 CMDB 资产归属、业务分级与责任人反查 | `target`（主机名或 IP） | 企业 CMDB / 资产台账系统 API |
| `out-net/waf/getlogs` | `out-net` | 外网边界 WAF 拦截日志检索 | `domain` 或 `src_ip`，`time_range` | 企业云 WAF / 边界 WAF 日志检索 API |

**`ti/enrich_ioc` 标准返回 JSON 契约**：
```json
{
  "tool": "ti/enrich_ioc",
  "ioc": "185.220.101.42",
  "ioc_type": "ipv4",
  "is_internal": false,
  "reputation": "malicious",
  "confidence": 0.96,
  "threat_score": 94,
  "asn": "AS205100",
  "org": "F3 Netze e.V.",
  "country": "DE",
  "tags": ["Tor-Exit", "C2", "CobaltStrike"],
  "threat_families": ["CobaltStrike"],
  "passive_dns": [
    { "domain": "cdn-update-sync.example", "ip": "185.220.101.42", "first_seen": "2026-10-18", "last_seen": "2026-12-05" }
  ],
  "cmdb_asset": null,
  "cvss": null,
  "sources": [
    { "provider": "MCP-TI-Feed", "verdict": "malicious", "score": 94 }
  ],
  "summary": "外网情报源确认高危活跃 C2/Tor 出口节点。",
  "enriched_at": "2026-12-06T14:00:00Z"
}
```
- **合法 `reputation` 枚举**：`unknown` / `benign` / `suspicious` / `malicious`（仅当返回非 `unknown` 时升级更新 `incident_artifacts.reputation`）。
- **内网指标分支**：当 `is_internal == true` 时，`ti/enrich_ioc` 自动补充 `cmdb_asset` 对象（`asset_id`, `hostname`, `owner`, `tier`, `zone`, `edr_status`）；当 `ioc_type == "cve"` 时补充 `cvss` 及 KEV 活跃利用标签。

#### 3.3.2 事件 IOC 富化执行逻辑
- 支持三种触发模式（单次最多处理 `25` 项）：
  1. **全量富化**：不传 `artifact_ids` 与 `value`，自动富化当前事件所有已提取 IOC。
  2. **选中批量富化**：传入 `artifact_ids[]`，仅富化勾选的 IOC。
  3. **按值即时富化**：传入 `value`（及可选 `artifact_type`），若事件内不存在则自动新增 `source="mcp_enrichment"` 的 Artifact 并写入富化详情。
- **查找表自动交叉命中**：每项 IOC 富化落盘前，服务端自动遍历全部内置/自定义查找表，将命中的表记录写入 `enrichment_json.lookup_matches[]`（含 `table_id`, `table_name`, `matched_value`, `entry_value`, `note`, `tag`），并在前端 IOC 行内高亮展示。
- **审计留痕**：富化成功后自动向 `incident_timeline` 追加 `event_type="ioc_enriched"` 审计记录。

#### 3.3.3 内置上下文查找表（Lookup Tables）
- **数据结构**：每张表包含 `id`、`name`（上限 120 字）、`description`（上限 500 字）、`key_type`（`ip` / `domain` / `host` / `cidr` / `mixed`）、`entries[]`（最多 500 条，每条含 `value`、可选 `note`、可选 `tag`，按 `value` 大小写无关自动去重）。
- **匹配语义**：
  - 精确匹配：去除首尾空白后大小写无关全等（`candidate.lower() == entry.lower()`）。
  - 网段匹配：当条目包含 `/` 时，解析为 IPv4/IPv6 网络对象（`ipaddress.ip_network(entry, strict=False)`），判断候选 IP 是否落入该 CIDR 网段内。
- **基线保护**：内置 3 套种子查找表（`seed-tbl-known-scanners`、`seed-tbl-vip-assets`、`seed-tbl-trusted-egress`）允许运维人员按需增删条目，但**严禁删除表本身**（返回 `403 FORBIDDEN`）。

---

### 3.4 Stage 2：自动化编排规则（Automation Rules）与沙箱试跑（Dry-Run）

#### 3.4.1 规则模型与安全白名单
每条规则定义：触发事件 `event_type`、启停状态 `enabled`、执行优先级 `priority`（`1 ~ 999`，数值越小越先执行）、条件列表 `conditions[]`（`1 ~ 12` 条，逻辑 **AND** 全满足触发）、动作列表 `actions[]`（`1 ~ 8` 个，按序执行）。

**严格安全白名单（非白名单字段/操作符/动作一律返回 `400 BAD_REQUEST`，严禁任意表达式或 `eval`）**：

| 维度 | 允许白名单 |
| :--- | :--- |
| **`event_type`** | `alert_ingest`（告警接入时）、`incident_created`（事件创建或告警升级生成新事件时） |
| **`alert_ingest` 允许字段** | `source`, `severity`, `asset`, `src_ip`, `dst_ip`, `rule_id`, `title`, `description`, `mitre_technique`, `hit_count` |
| **`incident_created` 允许字段** | `category`, `severity`, `priority`, `source_type`, `title`, `summary`, `affected_assets`, `tags` |
| **操作符 `op`** | `eq`（等于，大小写无关）、`neq`（不等于）、`contains`（子串包含）、`in`（多值集合命中，支持数组或逗号分隔）、`in_lookup_table`（命中指定 `table_id` 查找表，支持精确与 CIDR） |
| **执行动作 `type`** | `suppress_alert`（告警置为 `suppressed`）、`escalate_severity`（仅向上提级至目标 `severity` 并同步更新事件 `priority`，不降级）、`add_tags`（为事件去重追加标签）、`auto_promote`（告警自动升级建事件）、`trigger_triage`（异步发起指定 Agent 单次 AI 研判并回写）、`trigger_playbook`（异步拉起指定 DBOS 剧本并绑定事件） |

- **多值字段兼容**：对于 `affected_assets`、`tags` 等数组字段，条件求值自动按任意元素命中（`eq`/`contains`/`in`/`in_lookup_table`）或全部不等于（`neq`）处理。
- **告警抑制优先级**：当 `alert_ingest` 命中 `suppress_alert` 时，新告警直接以 `status="suppressed"` 入库，且**不折叠进既有活跃告警、不触发 `auto_promote`**；原始 `raw_payload` 记录 `_matched_rule_ids` 以便溯源。
- **命中统计**：每次真实命中自动累加 `hit_count += 1` 并更新 `last_hit_at`；事件创建命中规则时自动写入 `event_type="automation_rule_matched"` 时间线。

#### 3.4.2 规则沙箱试跑（Dry-Run）
- 接口：`POST /api/v1/incidents/automation-rules/{rule_id}/test`，传入模拟 JSON 对象 `sample_payload`。
- **零副作用保证**：仅读取当前规则与查找表做条件评估，**不写数据库、不累加 `hit_count`、不触发任何真实抑制/提级/AI/剧本动作**。
- 返回逐条条件比对结果 `condition_results[]`（`field`, `op`, `target`, `actual`, `matched`）、最终命中布尔值 `matched` 与预计执行动作 `planned_actions[]`。

---

### 3.5 Stage 3：处置清单（Case Checklist）、行内 `/commands` 与 SOC 运营指标看板

#### 3.5.1 事件处置清单（Case Checklist Tasks）
- 面向事件内标准响应步骤（如取证、隔离、封禁、业务复核、通知），支持新增、编辑、状态流转（`pending` / `in_progress` / `done`）、优先级（`P0`–`P3`）、负责人、备注及可选绑定处置剧本 `playbook_id`。
- **交互与联动**：
  - 抽屉内「处置清单」标签显示完成进度（如 `1/2 已完成`）并支持一键勾选切换完成状态；
  - 若任务绑定了 `playbook_id`，列表项直接提供「执行关联剧本」快捷按钮，一键带入当前事件上下文拉起剧本；
  - 新增任务写入 `task_created` 时间线，首次标记 `done` 自动记录 `completed_at` 并写入 `task_completed` 时间线；
  - 事件复盘归档至知识库时，自动生成「`## 6. 处置清单`」Markdown 复选框章节。

#### 3.5.2 跟进区行内斜杠指令（Inline `/commands`）
在事件抽屉「跟进说明」输入框中，输入 `/` 触发自动补全与快捷插入条，回车或提交后路由至 `POST /api/v1/incidents/{incident_id}/commands` 执行，结果自动沉淀为一条 `note_type="triage_result"` 跟进说明。

**严格 6 指令白名单（其余一律返回 `400 BAD_REQUEST`）**：

| 指令语法 | 目标参数校验 | 底层路由工具 / 服务 | 副作用与结果呈现 |
| :--- | :--- | :--- | :--- |
| `/enrich <IOC>` | 必填 | MCP Gateway `ti/enrich_ioc` | 富化并更新/新增 `incident_artifacts`，写入信誉、威胁分、ASN、标签摘要 |
| `/whois <IP/域名>` | 必填 | MCP Gateway `out-net/ti/whois_lookup` | 返回 ASN、注册组织、国家、CIDR 网段、滥用联系邮箱 |
| `/asset <主机/IP>` | 必填 | MCP Gateway `cmdb/lookup_asset` | 返回 CMDB 资产编号、主机名、业务等级、责任人、网络域与 EDR 状态 |
| `/waf <IP/域名>` | 必填 | MCP Gateway `out-net/waf/getlogs` | 检索近阶段边界 WAF 拦截命中数与前 5 条请求规则明细 |
| `/lookup <值>` | 必填 | 本地查找表引擎 (`match_lookup_tables`) | 跨所有查找表执行精确 + CIDR 检索并列示命中表名与备注 |
| `/triage [补充要求]` | 可选 | 单次任务引擎 (`incident-triage`) | 发起带结构化 Verdict Schema 的单次 AI 研判任务，关联事件并推进至 `triaging` |

#### 3.5.3 SOC 运营指标与 SLA 看板（Metrics）
接口 `GET /api/v1/incidents/metrics` 返回以下标准化运营指标，供管理层与值班负责人评估响应效率与降噪成效：

| 指标项 | 计算口径 |
| :--- | :--- |
| **MTTD（平均发现/升级耗时，分钟）** | 对所有存在关联告警的事件，计算 `event.created_at - MIN(linked_alerts.first_seen_at)` 的均值（仅统计非负有效样本），保留 1 位小数 |
| **MTTR（平均处置/结案耗时，分钟）** | 对所有已解决或已关闭的事件，计算 `(resolved_at 或 closed_at) - created_at` 的均值（仅统计非负有效样本），保留 1 位小数 |
| **告警自动抑制率（`suppression_rate`）** | `suppressed_alerts / total_alerts * 100%`（保留 1 位小数） |
| **事件误报率（`false_positive_rate`）** | `(status == 'false_positive' OR verdict == 'false_positive') / total_incidents * 100%` |
| **处置清单完成率（`task_completion_rate`）** | `done_tasks / total_tasks * 100%` |
| **高危剧本审批通过率（`approval_rate`）** | `approved / (approved + rejected) * 100%`（统计已决策审批单） |
| **多维明细表** | 1）按告警来源分布（总数/已升级/已抑制/待处理/抑制率）；2）自动化规则命中排行（规则名/触发阶段/启停/命中次数/最近命中时间）；3）事件研判结论分布；4）事件严重度分布 |

---

## 4. 数据模型与字段约束（新增 3 张核心表）

在 v5.0 原有 5 张表（`alerts`、`incidents`、`incident_artifacts`、`incident_timeline`、`incident_links`）基础上，新增 3 张独立业务表（生产环境建议使用 **PostgreSQL** 并以 `JSONB` 替代 `TEXT` JSON 字段、使用 `TIMESTAMPTZ` 替代字符串时间）：

### 4.1 `incident_lookup_tables`（上下文查找表）
| 字段 | SQLite 类型 / 生产 PG 建议 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` / `VARCHAR(64)` | `PK` | 表 ID（`tbl-...`，种子 `seed-tbl-*`） |
| `name` | `TEXT` / `VARCHAR(120)` | `NOT NULL` | 查找表名称 |
| `description` | `TEXT` / `VARCHAR(500)` | `DEFAULT ''` | 用途描述 |
| `key_type` | `TEXT` / `VARCHAR(20)` | `DEFAULT 'mixed'` | `ip` / `domain` / `host` / `cidr` / `mixed` |
| `entries_json` | `TEXT` / `JSONB` | `DEFAULT '[]'` | `[{ "value": string, "note": string, "tag": string }]`（单表上限 500 条） |
| `is_seed` | `INTEGER` / `BOOLEAN` | `DEFAULT 0` | 内置基线保护标识（`1` 不可删） |
| `updated_by` | `TEXT` / `VARCHAR(64)` | `DEFAULT 'admin'` | 最近更新人 |
| `created_at` / `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | 创建与更新时间 |

### 4.2 `incident_automation_rules`（自动化编排规则表）
| 字段 | SQLite 类型 / 生产 PG 建议 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` / `VARCHAR(64)` | `PK` | 规则 ID（`rule-...`，种子 `seed-rule-*`） |
| `name` | `TEXT` / `VARCHAR(120)` | `NOT NULL` | 规则名称 |
| `description` | `TEXT` / `VARCHAR(500)` | `DEFAULT ''` | 规则说明 |
| `event_type` | `TEXT` / `VARCHAR(32)` | `NOT NULL` | `alert_ingest` / `incident_created` |
| `enabled` | `INTEGER` / `BOOLEAN` | `DEFAULT 1` | 启用状态 |
| `priority` | `INTEGER` / `SMALLINT` | `DEFAULT 100` | `1 ~ 999`，升序执行 |
| `conditions_json` | `TEXT` / `JSONB` | `DEFAULT '[]'` | `[{ "field", "op", "value" }]`（`1 ~ 12` 条） |
| `actions_json` | `TEXT` / `JSONB` | `DEFAULT '[]'` | `[{ "type", "value"? }]`（`1 ~ 8` 个） |
| `hit_count` | `INTEGER` / `BIGINT` | `DEFAULT 0` | 累计命中次数 |
| `last_hit_at` | `TEXT` / `TIMESTAMPTZ` | 可空 | 最近命中时间 |
| `is_seed` | `INTEGER` / `BOOLEAN` | `DEFAULT 0` | 内置基线保护标识（`1` 不可删） |
| `created_by` / `created_at` / `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | 审计字段 |
| **索引** | `idx_rules_event_enabled (event_type, enabled, priority ASC)` | — | 加速事件接入期规则拉取 |

### 4.3 `incident_tasks`（事件处置清单表）
| 字段 | SQLite 类型 / 生产 PG 建议 | 约束 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` / `VARCHAR(64)` | `PK` | 任务 ID（`itask-...`，种子 `seed-itask-*`） |
| `incident_id` | `TEXT` / `VARCHAR(64)` | `NOT NULL` | 所属安全事件 ID（生产可建外键 `ON DELETE CASCADE`） |
| `title` | `TEXT` / `VARCHAR(240)` | `NOT NULL` | 处置步骤标题 |
| `status` | `TEXT` / `VARCHAR(20)` | `DEFAULT 'pending'` | `pending` / `in_progress` / `done` |
| `priority` | `TEXT` / `VARCHAR(8)` | `DEFAULT 'P1'` | `P0` / `P1` / `P2` / `P3` |
| `assignee` | `TEXT` / `VARCHAR(120)` | `DEFAULT 'admin'` | 责任人 |
| `playbook_id` | `TEXT` / `VARCHAR(120)` | 可空 | 关联剧本 ID（用于清单行内一键拉起剧本） |
| `notes` | `TEXT` / `VARCHAR(1000)` | `DEFAULT ''` | 执行备注 |
| `due_at` / `completed_at` | `TEXT` / `TIMESTAMPTZ` | 可空 | 截止时间与完成时间 |
| `created_by` / `created_at` / `updated_at` | `TEXT` / `TIMESTAMPTZ` | `NOT NULL` | 审计字段 |
| **索引** | `idx_incident_tasks_inc (incident_id, status)` | — | 加速抽屉任务列表查询 |

### 4.4 存量表扩展字段语义（零表结构变更）
- **`incident_artifacts.enrichment_json`**：合并写入 `ti/enrich_ioc` 完整结果 + `lookup_matches[]` + `gateway_mode`（`mcp_gateway` / `local_simulator`）+ `enriched_at`。
- **`incident_timeline.detail_json`**：跟进说明写入 `is_followup: true`、`note_type`、`title`、`full_content`（最长 12,000 字无截断）、`source_type`、`source_id`、`verdict_candidate`、`metadata`（如行内命令的 `command`、`arg`、`tool_used`、`gateway_used`）。

---

## 5. REST API 完整契约清单（v5.1 新增端点）

> **路由注册红线**：所有静态路径（`/by-artifact`、`/batch`、`/lookup-tables`、`/automation-rules`、`/metrics`）在服务端路由注册时**必须严格置于动态路由 `/api/v1/incidents/{incident_id}` 之前**，避免路径参数捕获冲突。

### 5.1 批量处置与跨事件 IOC 钻取
| 方法与路径 | 请求参数 / Body | 成功响应 | 核心错误码 |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/incidents/by-artifact` | Query: `value` (必填, `1..512`), `artifact_type?`, `exclude_incident_id?`, `limit=20` (`1..100`) | `200 { value, normalized_value, total, items[] }` | `400 BAD_REQUEST` |
| `POST /api/v1/alerts/batch` | `{ alert_ids[1..100], action: suppress\|activate\|promote_new\|merge, target_incident_id?, title?, category? }` | `200 { action, succeeded_ids[], skipped[], incident, updated_count }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `POST /api/v1/incidents/batch` | `{ incident_ids[1..100], action: close\|false_positive\|reopen\|set_status, status?, resolution_summary? }` | `200 { action, target_status, succeeded_ids[], skipped[], updated_count }` | `400 BAD_REQUEST` |

### 5.2 跟进说明与行内 `/commands`
| 方法与路径 | 请求 Body | 成功响应 | 核心错误码 |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/incidents/{incident_id}/notes` | `{ content (1..12000), note_type?, title?, actor_type?, actor_id?, source_type?, source_id?, verdict_candidate?, metadata? }` | `201 { timeline_entry, extracted_iocs_added }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `POST /api/v1/incidents/{incident_id}/commands` | `{ command_text }`（如 `/enrich 185.220.101.42`） | `201 { command, arg, tool_used, gateway_used, result, timeline_entry, extracted_iocs_added, task }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |

### 5.3 IOC 富化与处置清单
| 方法与路径 | 请求 Body | 成功响应 | 核心错误码 |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/incidents/{incident_id}/artifacts/enrich` | `{ artifact_ids?: string[], value?: string, artifact_type?: string }` | `200 { incident_id, enriched_count, gateway_used, items[] }` | `400 BAD_REQUEST`（无 IOC）, `404 NOT_FOUND` |
| `POST /api/v1/incidents/{incident_id}/tasks` | `{ title, status?, priority?, assignee?, playbook_id?, notes?, due_at? }` | `201 { task }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `PATCH /api/v1/incidents/{incident_id}/tasks/{task_id}` | `{ title?, status?, priority?, assignee?, playbook_id?, notes? }` | `200 { task }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `DELETE /api/v1/incidents/{incident_id}/tasks/{task_id}` | — | `200 { deleted: true, id, incident_id }` | `404 NOT_FOUND` |

### 5.4 查找表、自动化规则与 SOC 运营指标
| 方法与路径 | 请求 Body | 成功响应 | 核心错误码 |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/incidents/lookup-tables` | — | `200 { items[], total }` | — |
| `POST /api/v1/incidents/lookup-tables` | `{ id?, name, description?, key_type?, entries[] }` | `201 { table }` | `400 BAD_REQUEST` |
| `PATCH /api/v1/incidents/lookup-tables/{table_id}` | `{ name?, description?, key_type?, entries? }` | `200 { table }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `DELETE /api/v1/incidents/lookup-tables/{table_id}` | — | `200 { deleted: true, id }` | `403 FORBIDDEN`（内置种子）, `404 NOT_FOUND` |
| `GET /api/v1/incidents/automation-rules` | — | `200 { items[], total }` | — |
| `POST /api/v1/incidents/automation-rules` | `{ id?, name, description?, event_type, enabled?, priority?, conditions[], actions[] }` | `201 { rule }` | `400 BAD_REQUEST`（白名单拦截） |
| `PATCH /api/v1/incidents/automation-rules/{rule_id}` | `{ name?, description?, event_type?, enabled?, priority?, conditions?, actions? }` | `200 { rule }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `DELETE /api/v1/incidents/automation-rules/{rule_id}` | — | `200 { deleted: true, id }` | `403 FORBIDDEN`（内置种子）, `404 NOT_FOUND` |
| `POST /api/v1/incidents/automation-rules/{rule_id}/test` | `{ sample_payload: Record<string, any> }` | `200 { rule_id, rule_name, event_type, matched, condition_results[], planned_actions[] }` | `400 BAD_REQUEST`, `404 NOT_FOUND` |
| `GET /api/v1/incidents/metrics` | — | `200 { summary, verdict_breakdown, severity_breakdown, source_stats[], rule_stats[], task_stats, approval_stats }` | — |

> 注：`GET /api/v1/incidents/{incident_id}` 详情响应新增返回 `tasks: IncidentTaskItem[]` 字段，与既有字段完全向后兼容。

---

## 6. 页面信息架构与关键交互规范

### 6.1 安全事件中心主工作台（4 个一级分段视图）
1. **安全事件（`cases`）**：全宽事件表 + 多选复选框 + 悬浮批量处置工具条（批量关闭 / 标为误报 / 重开）+ 新建事件入口；点击行滑出右侧事件详情抽屉。
2. **告警队列（`alerts`）**：全宽告警表 + 多选复选框 + 悬浮批量处置工具条（批量抑制 / 恢复 / 合并升级新事件 / 归并入已有事件）+ 模拟接入告警入口；点击行滑出右侧告警详情抽屉。
3. **查找表与规则（`automation`）**：
   - 上半区：内置/自定义**上下文查找表**列表（名称、类型、条目数、条目预览、内置标识、编辑/删除）；
   - 下半区：**自动化编排规则**列表（优先级、规则名、触发阶段、条件与动作摘要、命中次数、行内启停开关、沙箱试跑、编辑/删除）。
4. **运营指标（`metrics`）**：
   - 顶部 6 项核心 KPI 卡片（MTTD、MTTR、告警抑制率、事件误报率、处置清单完成率、审批通过率，统一 `tabular-nums` 等宽数字排版）；
   - 下方多维明细表（告警来源降噪统计、自动化规则命中成效、研判结论分布与严重度分布）。

### 6.2 事件详情抽屉（5 个子标签页）
1. **概览与研判（`overview`）**：核心元数据编辑（状态/级别/负责人）、Agent Verdict 卡片（含人工锁定提示与人工定性修订）、挂起中的高危剧本审批就地批准/驳回、一键联动操作栏（对话深挖 / AI 研判 / Swarm 会诊 / 运行剧本 / 复盘归档）。
2. **跟进说明（`notes`）**：
   - 顶部跟进输入框：支持选择 4 种跟进类型，输入 `/` 时自动浮现 6 项斜杠指令补全列表与快捷插入条（点击可自动带入当前事件首个公网 IP/主机名占位提示）；
   - 下方跟进流：区分人工、智能体、剧本回执与交接标签，超长全文支持展开阅读，带 `verdict_candidate` 的智能体记录支持一键「采纳为最终定性」。
3. **处置清单（`tasks`）**：显示完成进度计数、顶部快速新增任务栏（标题 + 优先级 + 可选关联剧本）、清单行内勾选切换完成状态、一键执行关联剧本与删除。
4. **IOC 证据库（`iocs`）**：
   - 顶部操作栏：手动补录 IOC、勾选批量富化（「富化已选」）与「MCP 全部富化」；
   - 列表行内展示：类型、指标值、内外网标记、信誉等级、跨事件关联数（可点击钻取）、单行「富化」按钮；
   - 富化展开信息带：展示威胁分（`threat_score`）、国家/ASN 组织、情报摘要及命中的查找表标签（`lookup_matches`）。
5. **告警与时间线（`timeline`）**：关联原始告警卡片 + 完整单调递增审计时间线。

### 6.3 配套弹窗清单
- 新建告警弹窗 / 新建事件弹窗 / 告警升级归并弹窗 / 批量归并弹窗 / 跨事件 IOC 关联钻取弹窗；
- **查找表编辑器弹窗**：基本信息 + 逐行可增删条目表（值 / 备注 / 标签）；
- **自动化规则构建器弹窗**：基本信息 + 结构化条件行（当 `op == in_lookup_table` 时值输入自动切换为查找表下拉选择）+ 结构化动作行；
- **规则沙箱试跑弹窗**：预填 JSON 样例编辑器 + 试跑按钮 + 逐条条件命中详情与预计动作预览。

---

## 7. 安全约束、基线保护与验收标准

### 7.1 安全红线
1. **SQL 注入防护**：所有数据库读写 100% 参数化查询，禁止任何 SQL 字符串拼接。
2. **规则与指令防注入**：规则条件字段、操作符、动作类型与行内斜杠指令全部实施后端静态集合白名单校验，严禁 `eval`、`exec`、动态正则回溯炸弹或任意命令拼接。
3. **前端防 XSS**：所有告警内容、跟进正文、富化摘要与查找表条目严格通过框架文本插值渲染，禁止原始 HTML 注入（无 `v-html`）。
4. **只写凭据隔离**：连接企业外部 MCP Gateway 或商业威胁情报 API 的密钥仅通过服务端环境变量 / 密钥管理服务（KMS）注入，严禁出现在前端或 API 响应中。

### 7.2 内置基线种子与保护
系统初始化自动写入以下基线数据（`is_seed = 1`），API 层禁止删除内置表/规则（返回 `403 FORBIDDEN`）：
- **3 套查找表**：`seed-tbl-known-scanners`（授权扫描器白名单）、`seed-tbl-vip-assets`（核心 VIP 资产清单）、`seed-tbl-trusted-egress`（可信外联域名清单）。
- **3 条自动化规则**：`seed-rule-suppress-scanner`（默认启用）、`seed-rule-vip-escalate`（默认启用）、`seed-rule-auto-triage-c2`（默认关闭，防冷启动误触发 LLM 费用）。
- **3 条示例处置清单**：`seed-itask-001`、`seed-itask-002`（关联 `seed-inc-powershell-c2`）、`seed-itask-003`（关联 `seed-inc-waf-sqli`）。

### 7.3 验收测试矩阵（对应自动化门禁）
| 验收编号 | 层级 | 核心验收点 |
| :--- | :---: | :--- |
| `L4-B29` / `TC-M3` | 边界 + E2E | 跨事件 IOC 钻取（含 Defang 还原与 `exclude_incident_id`）、告警/事件 100 条上限批量处置与状态机部分跳过回执 |
| `L4-B30` / `TC-M4` | 边界 + E2E | 4 类跟进说明、>700 字符全文无截断落盘、自动 IOC 提取、对话关联、人工定性锁防覆盖、剧本成功/失败自动回写与复盘归档 |
| `L4-B31` / `TC-M5` | 边界 + E2E | 查找表精确 + IPv4 CIDR 匹配、种子防删 `403`、规则白名单防注入 `400`、Dry-Run 零副作用演练、扫描器自动抑制、VIP 自动提级与 MCP IOC 富化闭环 |
| `L4-B32` / `TC-M6` | 边界 + E2E | MCP Gateway 富化与查找表交叉标注、处置清单 CRUD 与复盘 Markdown 导出、行内 `/commands` 白名单与执行沉淀、SOC 指标全字段口径与前端模块加载 |

---

## 8. 真实生产环境重新实现改造清单

在企业真实生产环境重构或落地时，**复用本文档的业务流程、数据模型、API 契约与前端交互**，并按以下清单替换基础设施实现：

| 能力域 | Demo 原型现状 | 生产环境改造方案（必选 / 推荐） |
| :--- | :--- | :--- |
| **关系型主库与索引** | 单机 SQLite（`business.db`） | 迁移至 **PostgreSQL 16+**（高可用主从），JSON 字段改用 `JSONB` + GIN 索引；海量原始告警按月分区或冷热分离至 **OpenSearch / ClickHouse** |
| **查找表高性能匹配** | 每次全表遍历内存匹配（单表上限 500 条） | 生产支持万级条目：精确值加载至 **Redis Set/Hash**，CIDR 网段在服务端维护内存 **Radix Tree / Pytricia** 并通过 Redis Pub/Sub 秒级热刷新 |
| **高吞吐告警接入与规则引擎** | HTTP 同步写入 + 进程内规则串行评估 | 前端接入 **Kafka / Pulsar** 削峰，消费者池异步执行规则匹配与指纹折叠；为 `trigger_triage` / `trigger_playbook` 增加**冷却时间窗（Cooldown）与防循环触发熔断器**，避免告警风暴打爆 LLM 配额 |
| **MCP Gateway 真实富化对接** | 内置 `local_mcp_gateway.py` 确定性模拟 | 配置生产 `MCP_GATEWAY_URL` + mTLS/Bearer 鉴权；在 Gateway 内接入真实商业 TI（微步/VirusTotal/AlienVault）、企业 CMDB、RDAP 与边界 WAF；**必须增加 Redis TTL 缓存（如 IP 1h / Hash 24h / CMDB 15m）、单源超时（3–5s）与限流熔断**，避免商业 API 配额耗尽 |
| **行内 `/commands` 与异步任务** | 进程内 `asyncio.create_task` 监听回写 | 改为基于持久化队列（Celery / Temporal / DBOS）的任务回调，确保服务重启不丢失 AI 研判或剧本结果回写；针对 `/waf` 等外部查询增加结果脱敏与审计日志 |
| **SOC 指标看板查询性能** | `GET /api/v1/incidents/metrics` 实时全表聚合 | 生产事件/告警量超过 10 万级时，改用 **PostgreSQL 物化视图 / 定时预聚合指标表**，并补充时间范围筛选参数（近 7 天 / 近 30 天 / 自定义区间）与按业务线/租户维度切片 |
| **企业鉴权、多租户与 RBAC** | 单管理员 Demo 模式 | 接入企业 OIDC/SSO；按安全域/业务线隔离事件可见性；细分规则/查找表编辑权限（`secops_admin`）、一线处置权限（`analyst`）与高危动作双人审批复核机制 |
| **双向通知与工单集成** | 站内事件中心闭环 | 对接企业 IM（飞书/企微/钉钉/Slack）高危事件与审批卡片推送，支持审批通过后回调唤醒剧本，并按需与 ITSM（Jira/ServiceNow）双向同步事件与处置清单状态 |
