# 安全运营默认知识库语料 (`knowledge-base/`)

本目录维护平台知识库的 12 份默认文档，支持通过平台接口或直接连接 OpenViking 增量同步。

## 目录与映射概览

| 方向目录 | 文档数量 | 默认 OpenViking 知识库 (`kb_id`) |
| --- | :---: | --- |
| `01-incident-response/` | 4 | `kb-soc-runbooks` |
| `02-security-products/` | 3 | `kb-sec-products` |
| `03-business-compliance/` | 2 | `kb-biz-compliance` |
| `04-environment-context/` | 1 | `kb-soc-runbooks` |
| `05-vulnerability-exposure/` | 1 | `kb-sec-products` |
| `06-threat-intel-attack/` | 1 | `kb-soc-runbooks` |

完整元数据清单与映射见 [`manifest.json`](./manifest.json)。

## 一键导入与增量更新

仓库内置同步工具 `scripts/sync_knowledge_base.py`，基于文件 SHA-256 哈希自动识别 **新增 / 变更 / 未变化跳过**，支持 `--dry-run` 预演、`--force` 强制覆盖、`--direction` / `--kb-id` 按需过滤。

### 1. 导入或更新到直连 `OpenViking` 服务（HTTP API）
```bash
.venv/bin/python scripts/sync_knowledge_base.py \
  --target openviking \
  --openviking-url http://127.0.0.1:1933 \
  --openviking-auth-mode trusted \
  --openviking-api-key "${OPENVIKING_API_KEY}"
```
- 自动按 `manifest.json` 建目录（`POST /api/v1/fs/mkdir`），通过两步官方资源接口（`temp_upload` + `POST /api/v1/resources`）导入新增或内容变更的文档，更新前清理旧 URI 避免重复残留，并记录同步状态文件以便后续增量对比。

### 2. 导入或更新到主平台知识库（自动同步平台元数据 + 内嵌/远端 OpenViking）
```bash
.venv/bin/python scripts/sync_knowledge_base.py \
  --target platform \
  --platform-url http://127.0.0.1:3000
```
- 通过主平台 `/api/v1/knowledge-bases/{kb_id}/documents` 接口幂等导入与更新（检测到同名且内容有变更时先删旧文档再上传新版本，未变更自动跳过），保证前端「知识库管理」页面与底层 OpenViking 实时一致。

### Make 快捷命令
```bash
make kb-sync-openviking OV_URL=http://127.0.0.1:1933
make kb-sync-platform BASE_URL=http://127.0.0.1:3000
```

## 日常维护建议
1. 新增或修订文档时，直接修改对应 Markdown 文件并同步维护 `manifest.json`，通过 Git Code Review 留痕。
2. 切勿在知识库文档中写入真实密钥、生产密码、未脱敏用户 PII 等 L4/L3 敏感数据。
3. 建议优先结合企业 CMDB 与运维窗口定制 `04-environment-context/network-zones-assets-and-maintenance-baseline.md`，可显著提升智能体降噪与研判准确率。
