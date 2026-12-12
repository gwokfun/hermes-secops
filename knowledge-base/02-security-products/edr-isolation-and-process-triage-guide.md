---
id: ops-edr-isolation-and-process-triage
title: EDR 告警字段解析、进程链研判与主机隔离操作指南
direction: 02-security-products
kb_id: kb-sec-products
version: "1.0"
tags:
  - edr
  - endpoint-security
  - process-tree
  - host-isolation
  - product-ops
---

# EDR 告警字段解析、进程链研判与主机隔离操作指南

## 1. EDR 核心告警字段字典
研判 EDR 告警时，以下 8 个字段缺一不可：

| 字段 | 含义 | 研判关注重点 |
| --- | --- | --- |
| `host_name` / `host_ip` | 宿主机标识与内网地址 | 核对所属安全域（核心生产/DMZ/办公）与资产重要性 |
| `process_name` / `image_path` | 进程名与二进制完整路径 | 警惕系统进程名出现在异常路径（如 `C:\Users\Public\svchost.exe`、`/tmp/kworker`） |
| `cmdline` | 完整启动命令行 | 重点识别 Base64 编码、管道下载执行（`curl \| bash`）、无文件内存加载与隐藏窗口参数 |
| `parent_process` / `grandparent` | 父进程与祖父进程 | 判断是否为异常跨层派生（如 Office/Web 服务/数据库派生 Shell） |
| `user` / `integrity_level` | 执行账号与权限级别 | 判断是否已提权至 `root` / `NT AUTHORITY\SYSTEM` 或盗用服务账号 |
| `file_sha256` / `signature` | 文件哈希与数字签名状态 | 校验签名是否有效、是否伪造或被吊销、是否命中恶意样本库 |
| `remote_ip` / `remote_port` | 进程关联的外连目标 | 结合目的端口、域名与外连频率识别 C2/矿池/反弹 Shell |
| `action_taken` | EDR 处置状态 | 区分 `detected`（仅告警，需立即排查）与 `blocked/quarantined`（已拦截，需排查残留） |

## 2. 高危进程链速查（Living-off-the-Land / LOLBins）
出现以下父子关系或命令组合时，优先按高危真阳排查：
- **Office / 浏览器落地执行**：`winword.exe / excel.exe / outlook.exe` -> `cmd.exe / powershell.exe / mshta.exe / wscript.exe / rundll32.exe`
- **Web / 中间件命令执行**：`java / nginx / php-fpm / w3wp.exe / redis-server` -> `sh / bash / python / nc / curl / wget`
- **系统工具滥用下载/代理**：`certutil -urlcache`、`bitsadmin /transfer`、`regsvr32 /s /n /u /i:http...`、`msiexec /q /i http...`、`ssh -R/-D` 内网穿透
- **防御绕过**：关闭 Defender/EDR 服务、清空 `bash_history`、`wevtutil cl Security`、修改 `/etc/ld.so.preload`

## 3. 主机网络隔离与解隔离操作规范

### 隔离触发条件
- **允许即时隔离**：办公终端确认勒索/木马外连、测试区主机失陷、非核心无状态节点且业务可自动摘流。
- **需人工审批后隔离**：核心交易/数据库/支付/域控/网关宿主机（隔离前应协调运维先将流量从负载均衡摘除，防止雪崩）。

### 标准操作步骤
1. **隔离前留证**：记录目标主机 `host_id`、告警 ID、当前活跃网络连接与可疑进程 PID；确保 EDR 管理通道在线（离线主机下发隔离将在下次上线自动生效）。
2. **执行隔离**：下发主机网络隔离策略（阻断除 EDR 管理面与指定取证跳板机外的全部出入站流量），并在事件跟进说明中记录隔离时间、审批人与原因。
3. **验证生效**：确认 EDR 返回 `isolated=true`，且 SIEM 中不再出现该主机对业务网段或外网的新增连接。
4. **解隔离前置条件（缺一不可）**：
   - 恶意进程、持久化启动项（计划任务/服务/注册表/SSH 公钥）及落盘样本已彻底清除；
   - 初始入侵漏洞已修补或已重装可信系统镜像；
   - 涉事主机密码及本地敏感密钥已全部轮换；
   - 安全分析师复检无新增告警并经值班主管签字确认后执行解隔离。

## 4. EDR 加白治理约束
- 禁止按单一文件名（如 `python.exe`）或整个 `/tmp` 目录全局加白。
- 加白规则必须绑定 **精确文件 SHA-256 + 有效数字签名 + 限定主机组**，并设置有效期与定期复核机制。
