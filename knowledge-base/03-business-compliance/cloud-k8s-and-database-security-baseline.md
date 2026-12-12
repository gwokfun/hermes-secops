---
id: comp-cloud-k8s-and-database-baseline
title: 应用 API、云原生 K8s 与数据库安全架构基线
direction: 03-business-compliance
kb_id: kb-biz-compliance
version: "1.0"
tags:
  - api-security
  - kubernetes
  - database
  - cloud-security
  - baseline
---

# 应用 API、云原生 K8s 与数据库安全架构基线

## 1. 应用与对外 API 安全评审基线
所有新上线或重大变更的对外 Web 与 API 服务须通过以下评审门禁：
1. **认证与会话**：禁止自研弱加密或 URL Query 传递长期 Token；访问令牌须设合理有效期并支持服务端主动吊销；管理后台强制启用 MFA 与来源 IP 限制。
2. **鉴权与防越权（BOLA / BFLA）**：所有涉及资源 ID 的增删改查接口必须在服务端校验「当前登录主体对目标资源的归属与角色权限」，禁止仅依赖前端隐藏按钮或递增整数 ID。
3. **输入校验与防注入**：数据库查询 100% 参数化；模板渲染与富文本输出执行严格转义与安全白名单过滤；外部 Webhook/回调 URL 必须校验协议与目标 IP（禁止解析访问内网段与云元数据 `169.254.169.254`，防 SSRF）。
4. **限流与错误处理**：登录、短信验证码、查询导出接口必须配置基于账号与 IP 的多维限流；统一错误响应格式，严禁向客户端暴露堆栈追踪、SQL 语句、内部路径或版本号。

## 2. 容器与 Kubernetes 安全基线
1. **镜像与供应链**：生产集群仅允许拉取内部受信任镜像仓库（Harbor/私有 Registry）中经过漏洞扫描且无未修复严重漏洞的签名镜像，禁止使用 `:latest` 标签。
2. **Pod 安全上下文（Pod Security Standards - Restricted）**：
   - 强制 `runAsNonRoot: true`、`allowPrivilegeEscalation: false`、`capabilities.drop: ["ALL"]`；
   - 禁止配置 `privileged: true`、`hostNetwork: true`、`hostPID: true`、`hostIPC: true` 及挂载宿主机 `/` 或 `/var/run/docker.sock`。
3. **RBAC 与网络隔离**：
   - 禁止给业务 Pod 绑定 `cluster-admin` 或默认开启不必要的 `automountServiceAccountToken`；
   - 核心命名空间默认配置 `NetworkPolicy` 拒绝跨命名空间随意互访，仅显式放通必需服务端口。
4. **控制面加固**：`kube-apiserver` 禁止无鉴权公网暴露，`etcd` 启用静态加密与双向 TLS，开启 K8s Audit Log 并实时接入 SIEM。

## 3. 数据库、缓存与对象存储安全基线
1. **网络暴露红线**：MySQL（3306）、PostgreSQL（5432）、Redis（6379）、MongoDB（27017）、Elasticsearch（9200）、ClickHouse 等数据组件**严禁直接绑定公网地址或对办公网段直连**，仅限同业务 VPC 内指定应用子网访问。
2. **最小权限账号**：应用账号禁止授予 `SUPER`/`DBA`/`DROP DATABASE`/`FILE` 权限；运维与研发查询统一经堡垒机或只读脱敏库进行，严禁多人共用 `root` 账号。
3. **缓存与中间件认证**：Redis 必须启用强密码认证（ACL）并禁用或重命名 `FLUSHALL`、`CONFIG`、`EVAL`、`SLAVEOF` 等高危指令。
4. **对象存储（OSS/S3）防泄露**：默认关闭 Bucket 公共读/公共写权限；私有文件下载统一使用带短期签名的 Presigned URL（≤ 15 分钟）；开启访问日志审计与服务端加密（SSE）。
