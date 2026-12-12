---
id: soc-ransomware-phishing-mining-containment
title: 勒索软件、钓鱼邮件与挖矿/容器逃逸应急遏制 SOP
direction: 01-incident-response
kb_id: kb-soc-runbooks
version: "1.0"
tags:
  - ransomware
  - phishing
  - cryptomining
  - container-escape
  - soc-sop
---

# 勒索软件、钓鱼邮件与挖矿/容器逃逸应急遏制 SOP

## 1. 适用范围
本 SOP 覆盖三类时效性极强、易造成业务中断或横向扩散的高危威胁场景：
1. **勒索软件与批量文件加密**：卷影拷贝删除、批量改后缀、勒索信落地、SMB 快速扩散。
2. **钓鱼邮件与恶意附件/链接**：诱导凭证输入、宏文档/LNK/ISO/压缩包投递木马。
3. **挖矿木马与云原生/容器逃逸**：CPU 异常跑满、矿池域名外连、特权容器挂载宿主机根目录或篡改 `docker.sock`。

## 2. 场景 A：勒索软件黄金 15 分钟遏制流程
> 勒索事件默认定级 **P0/P1**，首要目标是 **切断横向扩散与保护备份完整**，严禁盲目关机破坏内存密钥线索。

1. **立即隔离受感染终端/服务器**：通过 EDR 执行主机网络隔离（保留管理通道）；若 EDR 失效，立即在核心交换机/防火墙阻断该主机所在网段的 SMB（445）、RDP（3389）、WinRM（5985/5986）东西向流量。
2. **验证并锁定离线备份**：立即通知基础设施团队核查备份服务器与快照仓库，阻断受感染域控/运维账号对备份系统的访问，防止备份被一并加密或删除。
3. **识别加密特征与勒索家族**：收集勒索信文件名、加密后缀名、异常进程命令行（如 `vssadmin delete shadows`、`wbadmin delete catalog`、`bcdedit /set recoveryenabled no`）及初始入侵入口（常见为暴露 RDP、VPN 弱口令或钓鱼附件）。
4. **严禁动作**：未完成备份完整性核验和入口封堵前，**禁止直接将恢复主机重新接入生产内网**；严禁私自联系攻击者或支付赎金。

## 3. 场景 B：钓鱼邮件研判与全员清剿流程
1. **邮件头与发件链路校验**：检查 `SPF`、`DKIM`、`DMARC` 校验结果、`Return-Path` 与 `From` 是否伪造相似域名（Typosquatting / Homograph）。
2. **载荷与落地页分析**：
   - 提取邮件中的 URL、二维码跳转地址、附件 SHA-256，结合沙箱与威胁情报研判。
   - 严禁在个人办公机直接点击可疑链接或打开宏文档。
3. **全网同源检索与清剿**：
   - 以「发件人地址 + 主题特征 + 附件哈希 + 恶意域名」在邮件网关检索所有收件人列表。
   - 对未读邮件执行全网撤回/隔离；对已点击链接或输入密码的用户，立即强制重置密码、吊销会话并对其终端发起 EDR 全盘扫描。

## 4. 场景 C：挖矿木马与容器逃逸排查流程
1. **挖矿确认指标**：
   - 进程名伪装（如 `kworker`、`systemd-journal`、`[kthreadd]` 但二进制位于 `/tmp`、`/var/tmp`、`/dev/shm` 或已 deleted）。
   - 网络外连已知矿池端口（`3333`、`4444`、`5555`、`14444`）或包含 `stratum+tcp`、`xmrig`、`monero`、`pool.` 域名解析。
   - 持久化排查：全面检查 `crontab -l`、`/etc/cron.*`、`/etc/ld.so.preload`、`systemd` 新增服务、`~/.ssh/authorized_keys` 及 Redis/Docker 未授权入口。
2. **容器逃逸高危特征**：
   - 容器进程读取宿主机 `/etc/shadow`、挂载宿主机 `/`、写入宿主机 `cron` 或 `/proc/sys/kernel/core_pattern`（`release_agent` 利用）。
   - 容器内访问 `/var/run/docker.sock`、宿主机 `kubelet` 未授权端口（10250）或集群 `ServiceAccount` Token 越权调用 API Server 创建特权 Pod。
3. **云原生遏制原则**：
   - **不要直接 `kubectl delete pod` 了事**（Deployment 会立即拉起并丢失现场，且漏洞镜像或宿主机后门仍在）。
   - 正确顺序：先为 Pod 打隔离标签（NetworkPolicy 阻断出入网）或 `cordon` 节点 -> 导出容器文件系统差异、日志与进程信息 -> 排查镜像供应链与 K8s RBAC 变更 -> 彻底清理宿主机持久化项后以可信镜像重建。
