---
id: ops-siem-log-schema-and-detection-governance
title: SIEM 核心日志字段字典、常用检索范式与检测规则治理
direction: 02-security-products
kb_id: kb-sec-products
version: "1.0"
tags:
  - siem
  - logging
  - detection-engineering
  - ecs
  - product-ops
---

# SIEM 核心日志字段字典、常用检索范式与检测规则治理

## 1. 标准化日志核心字段映射
为保证分析师与智能体跨日志源关联一致，统一遵循以下核心语义字段（兼容 ECS/通用 SOC 模型）：

| 类别 | 标准字段名 | 说明与示例 |
| --- | --- | --- |
| 时间与来源 | `@timestamp`, `log_source`, `event_id` | 事件发生 UTC 时间、日志源（`waf`/`edr`/`fw`/`idp`/`k8s`） |
| 网络五元组 | `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol` | 源/目的地址与端口；WAF 日志需同时区分 `client_ip`（真实客户端）与 `proxy_ip` |
| 主机与资产 | `host_name`, `host_zone`, `asset_criticality` | 主机名、安全分区（`prod-core`/`dmz`/`out-net`/`office`）、重要度（`tier0`–`tier3`） |
| 身份主体 | `user_name`, `user_role`, `auth_result`, `mfa_used` | 用户名、角色标签（`vip`/`svc`/`admin`）、认证结果（`success`/`failure`） |
| HTTP/Web | `http_host`, `http_method`, `http_uri`, `http_status`, `user_agent` | 域名、方法、路径、响应码、客户端标识 |
| 进程与文件 | `process_name`, `parent_process`, `cmdline`, `file_path`, `file_sha256` | 终端进程执行与文件变更取证字段 |
| 安全动作 | `rule_id`, `rule_name`, `severity`, `action` | 命中规则 ID、告警级别、处置动作（`alert`/`block`/`allow`） |

## 2. 六大高频 SOC 日志关联检索范式
智能体或分析师在调查事件时，按以下固定范式展开检索，避免无边界全表扫描：

1. **爆破后成功登录检测**：先聚合近 1 小时 `auth_result="failure"` 次数 ≥ 20 的 `(src_ip, user_name)`，再反查同一 `src_ip` 或 `user_name` 后续 `auth_result="success"` 记录。
2. **WAF 穿透与主机联动**：取 WAF `severity IN ("high","critical")` 且 `http_status IN (200, 302, 500)` 的 `dst_ip` 与 `@timestamp`，联动查询该主机前后 15 分钟的 EDR 进程创建与外连日志。
3. **DNS 隧道 / C2 心跳筛查**：按 `(src_ip, root_domain)` 统计每小时唯一子域名数（> 50 警惕 DNS 隧道）及外连时间间隔方差（固定周期低抖动警惕 C2 Beacon）。
4. **东西向横向扫描**：过滤内网源 `src_ip` 在 5 分钟内访问目的端口 `22, 135, 139, 445, 3389, 5985, 6379` 且唯一 `dst_ip` ≥ 10，并剔除已备案扫描器与堡垒机。
5. **特权变更审计**：检索 `user_role="admin"` 变更、云 IAM 策略修改、SSH 公钥新增、审计服务停止类事件，关联变更单号核验。
6. **大流量外泄基线偏离**：对比同一内网主机近 7 天出向流量分位数，排查非备份窗口向未知公网 IP 传输 > 500MB 的会话。

## 3. 检测规则全生命周期治理
1. **开发与灰度（Shadow / Tuning）**：新检测规则必须先以 `观察/仅日志` 模式在生产流量中试运行 **7 天**，统计日均告警量与误报率。
2. **上线门禁**：单条规则日均有效误报率应低于 **15%**，且必须绑定标准化的「事件分类、ATT&CK 映射、处置 SOP 链接及初始严重度」。
3. **持续调优闭环**：当某条规则连续 7 天误报率 > 30% 或被分析师批量忽略超过 20 次时，触发规则治理工单——补充查找表过滤条件、缩小触发条件或降级为低危关联特征，禁止直接静默丢弃而不记录原因。
4. **日志留存合规**：安全设备、身份认证、核心数据库与 API 网关审计日志在线热存不少于 30 天、归档留存不少于 **180 天**，满足等保 2.0 审计要求。
