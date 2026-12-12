---
id: ti-attack-mapping-and-ioc-enrichment
title: 高频 MITRE ATT&CK 技战术速查与 IOC 富化判定准则
direction: 06-threat-intel-attack
kb_id: kb-soc-runbooks
version: "1.0"
tags:
  - mitre-attack
  - threat-intelligence
  - ioc-enrichment
  - triage-criteria
---

# 高频 MITRE ATT&CK 技战术速查与 IOC 富化判定准则

## 1. 企业高频告警 MITRE ATT&CK 技战术排查速查表

| 战术阶段 | ATT&CK 技术 ID 与名称 | 常见触发告警特征 | 首选关联取证日志源 |
| --- | --- | --- | --- |
| 初始访问 | `T1190` 利用面向公众的应用 | WAF SQLi/RCE/反序列化穿透、组件 0day 利用 | WAF、应用访问日志、EDR Web 进程树 |
| 初始访问 | `T1566` 网络钓鱼 | 可疑附件/恶意链接邮件、用户异地登录后改转发 | 邮件网关、SSO/IdP、终端浏览器/EDR |
| 执行 | `T1059.001/.004` PowerShell / Unix Shell | `-EncodedCommand`、`IEX`、`curl \| bash`、反弹 Shell | EDR 命令行、PowerShell 4104、auditd |
| 持久化 | `T1053` / `T1505.003` 计划任务 / WebShell | 新增 `crontab`/计划任务、Web 目录新增 `.jsp/.php` | EDR 文件监控、系统日志、发布记录 |
| 凭证访问 | `T1003` / `T1110` 凭据转储 / 暴力破解 | 读取 `lsass.exe`/shadow、高频登录失败后成功 | EDR 进程访问、Windows 4625/4624、IdP |
| 横向移动 | `T1021` 远程服务（SMB/RDP/SSH/WinRM） | 非堡垒机内网批量连接 445/3389/22/5985 | 东西向防火墙、NetFlow、主机登录日志 |
| 命令控制 | `T1071` 应用层协议（HTTP/DNS C2） | 周期性低抖动 Beacon 外连、高频随机子域 DNS | DNS 日志、出口代理/防火墙、NDR |
| 影响 | `T1486` / `T1496` 勒索加密 / 资源劫持挖矿 | 删卷影拷贝、批量文件改名、矿池外连与高 CPU | EDR 文件/进程监控、云监控与网络流量 |

## 2. 多源 IOC 富化置信度评估准则
在通过 MCP Gateway 或威胁情报平台对 IP、域名、URL、文件 SHA-256 进行富化研判时，遵循以下裁决口径：

### 置信度分级判定
- **高置信度恶意（High / Confirmed Malicious）**：满足以下任一条件即可作为升级核心证据：
  - 2 个以上独立商业/开源情报源（如微步、VirusTotal、OTX、内部黑库）明确标注为活跃 C2、恶意样本、勒索基础设施或定向攻击源（近 90 天内活跃）；
  - 文件 SHA-256 命中多家主流反病毒引擎确认恶意家族，且无合法厂商有效数字签名。
- **中置信度可疑（Medium / Suspicious）**：
  - 仅单源情报标记为扫描器/代理/Tor 出口，或新注册域名（< 30 天）、低信誉 ASN，需结合内部主机与会话上下文综合判断，**不可单凭情报直接定性主机失陷**。
- **低置信度/过期情报（Low / Stale）**：
  - 情报最后活跃时间超过 180 天且指向动态家宽 IP 或已回收云主机 IP，仅作弱参考，避免依据陈旧情报误封正常用户。

### 四类高频「防误封」特殊基础设施识别规则
在建议防火墙封禁 IP 或域名时，必须显式检查以下四类基础设施：
1. **CDN 与云 WAF 回源节点**（如 Cloudflare、Akamai、阿里云/腾讯云/AWS CDN）：禁止在三层/四层封禁其 IP 段，应改在七层按 `X-Forwarded-For` 真实客户端 IP、JA3 或业务账号维度处置。
2. **大型云厂商共享 NAT / SaaS 出口**：优先按具体 URI、凭证、会话或短 TTL（≤ 6 小时）精准限流，避免误伤同出口正常客户与合作伙伴。
3. **企业自有出口 / 移动运营商 CGNAT**：禁止长期封禁（易影响大批合法外部访问用户），若确属恶意请求优先采取验证码挑战或会话吊销。
4. **安全研究 / 公共 DNS / 内网保留地址**：禁止封禁 `8.8.8.8`、`1.1.1.1`、`114.114.114.114` 等公共解析器或内部私有网段（失陷主机隔离应使用 EDR 主机隔离而非泛化封网段）。

## 3. IOC 提取与流转标准
- 在事件说明与复盘文档中记录高危 URL/域名/IP 时，建议对直接外发文本使用 Defang 格式（如 `hxxps://evil[.]example[.]com`、`198[.]51[.]100[.]42`）防止误点，存入自动化封禁或检索字段时还原标准 Refang 值。
- 注意区分正常版本号（如 `v1.2.3.4`）与真实 IPv4 地址、普通代码文件名（如 `app.py`、`config.json`）与真实恶意域名，避免误报提取。
