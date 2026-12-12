---
id: soc-web-sqli-rce-webshell
title: Web 攻击（SQL 注入 / RCE / WebShell）标准研判与处置 SOP
direction: 01-incident-response
kb_id: kb-soc-runbooks
version: "1.0"
tags:
  - web-security
  - sqli
  - rce
  - webshell
  - soc-sop
---

# Web 攻击（SQL 注入 / RCE / WebShell）标准研判与处置 SOP

## 1. 适用范围
本 SOP 适用于 WAF、IPS、RASP、EDR 及应用日志上报的以下高频 Web 攻击告警：
- SQL 注入（联合查询、布尔/时间盲注、报错注入、堆叠注入）
- 远程代码/命令执行（RCE、反序列化、模板注入 SSTI、表达式注入 SpEL/OGNL）
- WebShell 上传、冰蝎/哥斯拉/蚁剑流量特征及 Web 进程异常派生子进程

## 2. 五步标准研判流程

### 第一步：攻击有效性初判（排除盲扫与拦截态噪音）
1. **核查 WAF 动作与后端状态码**：
   - 若 WAF 动作明确为 `block/deny` 且源 IP 在近 24 小时无其他 `allow/pass` 的高危请求，优先判定为「已拦截探测」，检查是否为常规互联网扫描器。
   - 若 WAF 放行或后端返回 `200 / 302 / 500` 且响应体大小异常（如明显大于常规错误页），必须升级为「疑似穿透」，进入深度取证。
2. **解码还原真实载荷**：对 URL 编码、双层编码、Unicode、Base64 及 JSON/Multipart 字段进行完整解码，区分真实攻击载荷与富文本/业务参数误报。

### 第二步：Web 进程链与落盘文件核查（针对 RCE / WebShell）
1. 在 EDR 中检索告警时间窗（前后 15 分钟）目标主机的进程树，重点排查以下父进程派生 `sh`、`bash`、`cmd.exe`、`powershell.exe`、`whoami`、`id`、`curl`、`wget`、`python`、`certutil`：
   - Java：`java`、`tomcat`
   - Nginx/PHP：`nginx`、`php-fpm`、`httpd`
   - IIS/.NET：`w3wp.exe`
   - Node/Python：`node`、`gunicorn`、`uvicorn`
2. 核查 Web 根目录及 `/tmp`、`/dev/shm`、`C:\Windows\Temp` 下近 24 小时新增或修改的 `.jsp`、`.jspx`、`.php`、`.aspx`、`.ashx`、`.class` 文件，关注文件属主与发布流水线记录是否一致。

### 第三步：数据影响与外连确认（针对 SQLi / 穿透事件）
1. **SQL 注入影响面评估**：结合数据库审计日志或慢查询日志，核对是否执行过 `information_schema`、`UNION SELECT`、`INTO OUTFILE`、`xp_cmdshell`、`COPY TO PROGRAM` 或大批量全表读取。
2. **外联与回连排查**：查询目标主机 DNS 与出向流量，检查是否存在 DNSLog 外带（如异常随机子域）、反弹 Shell（非业务端口 TCP 长连接）或从公网拉取第二阶段载荷。

### 第四步：告警定性判定矩阵

| 研判维度 | 确认真实入侵（True Positive - 失陷） | 真实攻击已拦截（True Positive - 未穿透） | 业务误报（False Positive） |
| --- | --- | --- | --- |
| WAF/网关状态 | 放行/绕过且后端返回有效响应 | 明确拦截且无绕过记录 | 命中词法规则但载荷为业务合法文本 |
| 主机侧证据 | 存在异常子进程/WebShell/异常外连 | 主机无异常进程与文件变更 | 匹配已知业务接口参数契约 |
| 处置动作 | 立即按 P0/P1 升级、隔离主机并留证 | 封禁恶意源 IP，补充复核同网段请求 | 提交精确字段级 WAF 调优建议 |

### 第五步：应急遏制与闭环建议
1. **边界遏制**：在防火墙/WAF 封禁确认恶意的源 IP（需先校验非合法 CDN/代理出口，参见 IOC 富化准则）。
2. **主机与账号遏制**：确认 WebShell 或 RCE 失陷时，先保留内存/进程快照与 WebShell 样本哈希，再申请 EDR 网络隔离；同步轮换该应用使用的数据库凭据、AK/SK 与 Session 密钥。
3. **根因修复**：推动研发修复注入点或反序列化组件，短期无法发版时按《脆弱性与虚拟补丁指南》上线接口级虚拟补丁。

## 3. 操作红线
- **严禁直接删除疑似 WebShell 文件而不留存样本哈希、路径与时间戳**，避免破坏取证链路。
- **严禁整站关闭 WAF SQLi/RCE 规则**以消除误报；必须精确到 `URI + 参数名` 级别调优。
- 生产核心主机隔离前，若非正在发生大规模外泄/勒索，需按《事件分级与审批红线》走人工确认。
