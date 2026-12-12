# SecOps Studio — 安全运营告警与事件管理中心方案与产品需求规格说明（PRD v5.0）

> 文档版本：v5.0（基础版；后续增强演进与生产重实现规范请一并参阅 **[`docs/incident-management-enhancement-prd-v5.1.md`](./incident-management-enhancement-prd-v5.1.md)**）  
> 适用范围：SecOps Studio（Demo 原型验证与生产复刻蓝图）
> 关联规范：`AGENTS.md`、`docs/incident-management-enhancement-prd-v5.1.md`、`docs/playbook-orchestration-dbos-prd-v4.md`、`docs/task-center-plan-and-prd-v3.md`

---

## 1. 背景与产品定位

### 1.1 业务痛点
平台已具备「对话工作台 / 统一任务中心（单次任务、协作任务 Swarm、定时任务）/ DBOS 持久化剧本编排 / 内部 MCP Gateway / OpenViking 知识库与长期记忆」五大执行引擎，但这些能力均以“单次执行实例”为单位分散运行，缺乏一个**顶层安全运营业务实体（Alert & Incident Case）**作为线索收敛、证据沉淀、研判结论与闭环处置的统一锚点。

### 1.2 架构决策
- **原生内嵌优先**：在现有平台中构建原生「告警与事件管理中心（Alert & Incident Hub）」，参考 **Tracecat** 的 `Case + Agent Verdict + Approval Gate` 模型与 **FIR** 的自动 IOC/Artifact 提取机制，不引入 6 容器外部 DFIR-IRIS，避免跨系统切屏与高资源开销。
- **容器拓扑务实原则**：三容器拓扑（`secops` / `agent-runtime` / `openviking`）并非不可突破的红线，但现阶段各模块共享同一 `bridge.db` SQLite 与进程内 DBOS 调度，**非必要不拆容器**；代码层保持高内聚（`bridge/ioc_extractor.py`、`bridge/incident_service.py`），在生产或高并发 SIEM 接入阶段可按模块边界平滑拆分为独立服务容器。
- **单管理员简化原则**：面向内部单管理员原型验证，**不堆砌多角色 RBAC 权限矩阵**；仅保留系统级最小安全边界（`X-Bridge-Token` 内部鉴权、参数化 SQL、输入格式校验、操作人审计留痕）。
- **零重复造轮子**：复用已有 DBOS `playbook_runtime` 与 `playbook_approvals` 作为统一的 HITL 审批门禁；复用现有内部 MCP Gateway（`bridge/mcp_gateway.py` + `bridge/local_mcp_gateway.py`）暴露 `incident/*` 原生工具。

---

## 2. 端到端业务流程

```text
[SIEM/EDR/WAF Webhook 或人工录入]
         │
         ▼  (fingerprint 同源指纹折叠计数 + 自动预提取 IOC)
   告警队列 (Alerts)
         │  一键升级 / 归并入已有事件 / 自动升级 (auto_promote)
         ▼
   安全事件中心 (Incidents / Cases) ◄──── 对话 / 单次任务 / Swarm 一键升级
    ├─ 自动 IOC 提取 & Defang 还原 & 内外网识别 & 跨事件关联
    ├─ 一键发起「对话深挖」 (deeplink: source_type=incident)
    ├─ 一键发起「AI 研判 (单次任务) / 多智能体 Swarm 会诊」 → 自动回写 Agent Verdict
    ├─ 一键触发「DBOS 处置剧本」 → 挂起 HITL 审批 → 事件页就地批准/驳回 → 自动推进时间线
    └─ 结案复盘 → 一键沉淀至 OpenViking 知识库
```

---

## 3. 核心数据模型规范（SQLite `bridge.db` 新增 5 张独立表）

严格零侵入存量表（不修改 `conversations`、`tasks`、`swarm_index`、`playbooks`、`playbook_runs`、`playbook_approvals`、`kv_state`），所有查询强制参数化。

### 3.1 `alerts`（安全告警表）
| 字段 | 类型 | 约束/默认 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PK` | 告警 ID（`alt-...`，种子 `seed-alt-*`，测试 `vrf-alt-*`） |
| `external_id` | `TEXT` | 可空 | 上游 SIEM/EDR/WAF 原始告警编号 |
| `fingerprint` | `TEXT` | `NOT NULL` | 去重指纹（默认 `sha1(source|rule_id|asset|src_ip|dst_ip)`），同未关闭告警命中自动折叠 `hit_count += 1` |
| `source` | `TEXT` | `NOT NULL DEFAULT 'manual'` | `siem` / `edr` / `waf` / `ids` / `webhook` / `manual` |
| `rule_id` | `TEXT` | `DEFAULT ''` | 检测规则编号 |
| `rule_name` | `TEXT` | `DEFAULT ''` | 检测规则名称 |
| `title` | `TEXT` | `NOT NULL` | 告警标题 |
| `description` | `TEXT` | `DEFAULT ''` | 告警摘要 |
| `severity` | `TEXT` | `NOT NULL DEFAULT 'medium'` | `critical` / `high` / `medium` / `low` |
| `status` | `TEXT` | `NOT NULL DEFAULT 'new'` | `new` / `acknowledged` / `promoted` / `suppressed` |
| `asset` | `TEXT` | `DEFAULT ''` | 受影响资产主机名或内网 IP |
| `src_ip` | `TEXT` | `DEFAULT ''` | 源 IP |
| `dst_ip` | `TEXT` | `DEFAULT ''` | 目的 IP / 外联目标 |
| `mitre_tactic` | `TEXT` | `DEFAULT ''` | ATT&CK 战术 |
| `mitre_technique` | `TEXT` | `DEFAULT ''` | ATT&CK 技术编号 |
| `hit_count` | `INTEGER` | `NOT NULL DEFAULT 1` | 指纹折叠次数 |
| `incident_id` | `TEXT` | 可空 | 已绑定事件 ID |
| `raw_payload_json` | `TEXT` | `NOT NULL DEFAULT '{}'` | 原始告警 JSON |
| `extracted_iocs_json` | `TEXT` | `NOT NULL DEFAULT '[]'` | 预提取 IOC 预览列表 |
| `first_seen_at` / `last_seen_at` / `created_at` / `updated_at` | `TEXT` | `NOT NULL` | 时间戳 |

### 3.2 `incidents`（安全事件主表 / Case）
| 字段 | 类型 | 约束/默认 | 说明 |
| :--- | :--- | :--- | :--- |
| `id` | `TEXT` | `PK` | 事件 ID（`inc-...`，种子 `seed-inc-*`，测试 `vrf-inc-*`） |
| `title` | `TEXT` | `NOT NULL` | 事件标题 |
| `summary` | `TEXT` | `DEFAULT ''` | 事件摘要/背景 |
| `category` | `TEXT` | `NOT NULL DEFAULT 'intrusion'` | `intrusion` / `malware` / `c2` / `web_attack` / `data_exfil` / `policy_violation` / `other` |
| `severity` | `TEXT` | `NOT NULL DEFAULT 'high'` | `critical` / `high` / `medium` / `low` |
| `status` | `TEXT` | `NOT NULL DEFAULT 'open'` | `open` / `triaging` / `containing` / `resolved` / `closed` / `false_positive` |
| `priority` | `TEXT` | `NOT NULL DEFAULT 'P2'` | `P0` / `P1` / `P2` / `P3` |
| `source_type` / `source_id` | `TEXT` | 默认 `'manual'` / 可空 | 来源类型（`alert`/`webhook`/`manual`/`conversation`/`task`/`swarm`）及源 ID |
| `dedup_key` | `TEXT` | 可空 | 事件级归并键（按资产+攻击类型自动归并同类告警） |
| `affected_assets_json` | `TEXT` | `DEFAULT '[]'` | 受影响资产清单 |
| `mitre_techniques_json` | `TEXT` | `DEFAULT '[]'` | ATT&CK 技战术聚合列表 |
| `tags_json` | `TEXT` | `DEFAULT '[]'` | 标签列表 |
| `assignee` | `TEXT` | `DEFAULT 'admin'` | 负责人 |
| `verdict` | `TEXT` | `DEFAULT 'pending'` | `pending` / `true_positive` / `false_positive` / `benign_positive` / `suspicious` |
| `verdict_confidence` | `REAL` | 可空 | 研判置信度 `0.0 ~ 1.0` |
| `verdict_json` | `TEXT` | `DEFAULT '{}'` | 结构化 Agent Verdict JSON |
| `resolution_summary` | `TEXT` | `DEFAULT ''` | 结案总结 / 根因分析 |
| `alert_count` / `ioc_count` / `last_timeline_seq` | `INTEGER` | `DEFAULT 0` | 计数与单调时间线序号游标 |
| `creator_id` / `created_at` / `updated_at` / `resolved_at` / `closed_at` | `TEXT` | — | 审计与生命周期时间戳 |

### 3.3 `incident_artifacts`（IOC / 实体取证表）
- 唯一约束：`UNIQUE(incident_id, artifact_type, normalized_value)`
- 索引：`idx_artifacts_norm_val (normalized_value)`（支持跨事件历史关联命中统计）
- 支持类型：`ipv4` / `ipv6` / `domain` / `url` / `md5` / `sha1` / `sha256` / `cve` / `email` / `hostname`
- 信誉值：`unknown` / `benign` / `suspicious` / `malicious`；`is_internal` 标识内外网。

### 3.4 `incident_timeline`（单调递增不可变时间线）
- 字段：`id`, `incident_id`, `seq`, `event_type`, `actor_type` (`user`/`agent`/`playbook`/`system`), `actor_id`, `summary`, `detail_json`, `created_at`
- 索引：`idx_timeline_inc_seq (incident_id, seq ASC)`

### 3.5 `incident_links`（跨模块多态关联表）
- 字段：`id`, `incident_id`, `link_type` (`conversation`/`task`/`swarm`/`playbook_run`/`approval`/`kb_doc`), `target_id`, `title`, `meta_json`, `created_at`
- 唯一约束：`UNIQUE(incident_id, link_type, target_id)`

---

## 4. 状态机与 IOC 提取规则

### 4.1 状态流转约束
- **Alert**：`new -> acknowledged|promoted|suppressed`，`acknowledged -> promoted|suppressed`，`suppressed -> new`，`promoted` 为绑定终态（禁止重复升级）。
- **Incident**：
  - `open -> triaging|containing|false_positive|closed`
  - `triaging -> containing|resolved|false_positive|closed`
  - `containing -> resolved|triaging|closed`
  - `resolved -> closed|triaging`
  - `closed|false_positive -> triaging`（允许 Reopen 并记录审计时间线）

### 4.2 自动 IOC 提取规则（`bridge/ioc_extractor.py`）
- Defang 还原：`hxxp://`/`hxxps://` → `http://`/`https://`，`[.]` → `.`，`[:]` → `:`，`[@]` → `@`。
- IPv4/IPv6 使用 `ipaddress.ip_address()` 校验，过滤版本号（如 `v1.2.3.4`）与 `0.0.0.0`，自动标注 `is_internal`。
- 域名过滤常见代码/文档/可执行文件扩展名（`.py`, `.js`, `.ts`, `.vue`, `.json`, `.yaml`, `.log`, `.md`, `.exe`, `.dll`, `.sh`, `.txt`, `.csv` 等）。
- 哈希严格按边界长度区分 SHA256 (64) / SHA1 (40) / MD5 (32)，避免长串子串误提取。

---

## 5. REST API 与 MCP Gateway 契约

### 5.1 REST API（`BRIDGE_MODE=mock|remote` 1:1 契约对称）
- **Alerts**：
  - `GET /api/v1/alerts`
  - `POST /api/v1/alerts`（指纹折叠 + 预提取 IOC + 可选 `auto_promote`）
  - `PATCH /api/v1/alerts/{alert_id}`
  - `POST /api/v1/alerts/{alert_id}/promote`
- **Incidents**：
  - `GET /api/v1/incidents`
  - `POST /api/v1/incidents`
  - `GET /api/v1/incidents/{incident_id}`（聚合详情、告警、Artifacts+跨事件计数、Timeline、Links、关联 `playbook_approvals`）
  - `PATCH /api/v1/incidents/{incident_id}`
  - `POST /api/v1/incidents/{incident_id}/comments`
  - `POST /api/v1/incidents/{incident_id}/artifacts`
  - `POST /api/v1/incidents/{incident_id}/verdict`
- **联动动作**：
  - `POST /api/v1/incidents/{incident_id}/actions/triage`（发起单次任务或 Swarm 会诊并绑定自动回写）
  - `POST /api/v1/incidents/{incident_id}/actions/run-playbook`（启动 DBOS 剧本并注入 `incident_id`/`ioc_list`/`severity`/`src_ip`/`host`）
  - `POST /api/v1/incidents/{incident_id}/actions/archive-kb`（生成复盘 Markdown 写入 OpenViking KB）

### 5.2 内部 MCP Gateway 工具族（`incident/*`）
在 `bridge/mcp_gateway.py` 注册 `incident` 服务分类，并在 `bridge/local_mcp_gateway.py` 提供 6 个工具（默认授权给 `incident-triage`）：
- `incident/list_open`（只读，`low`）
- `incident/get_detail`（只读，`low`）
- `incident/list_alerts`（只读，`low`）
- `incident/add_finding`（写，`medium`）
- `incident/append_iocs`（写，`medium`）
- `incident/update_verdict`（写，`medium`）

---

## 6. 内置种子数据与保护策略

系统初始化时自动写入且受 `scripts/verify.py cleanup` 守护：
- **2 条种子事件**：`seed-inc-powershell-c2`、`seed-inc-waf-sqli`
- **4 条种子告警**：`seed-alt-edr-ps-001`、`seed-alt-siem-c2-002`（已归并至 `seed-inc-powershell-c2`）、`seed-alt-waf-sqli-003`（已归并至 `seed-inc-waf-sqli`）、`seed-alt-dns-tunnel-004`（`new` 待升级）

---

## 7. 生产环境复刻改造清单（供企业落地参考）

| 能力域 | Demo 原型实现 | 企业生产改造建议 |
| :--- | :--- | :--- |
| **持久化存储** | 单机 SQLite (`bridge.db`) | PostgreSQL / OpenSearch（告警冷热分层 + 事件事务主库） |
| **告警接入与降噪** | 同步 `POST /api/v1/alerts` + 指纹折叠 | Kafka / Pulsar 削峰 + Flink/规则引擎时间窗聚合 + 上游 SIEM 双向状态同步 |
| **鉴权与多租户** | 单管理员 + `X-Bridge-Token` | 企业 SSO/OIDC + 按安全域/业务线细粒度数据权限 + 审批双人复核 |
| **IOC 富化与处置** | 本地正则提取 + 内置 MCP 网关 | 对接商业威胁情报（VT/微步/AlienVault）定时回刷 + 企业 SOAR/工单系统双向回调 |
| **服务拆分** | 内聚于 `agent-runtime` 模块 | 当日告警量 > 10 万条时，将 `incident-service` 与 `mcp-gateway` 拆分为独立容器并水平扩容 |
