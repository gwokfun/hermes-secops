---
name: secops-verification
description: SecOps v1.2 可持续风险驱动验证工程技能。任何功能新增、缺陷修复、容器配置或代码重构完成后，必须按本规范完成差异映射、分层验证、边界补全、残留清理与证据落盘。
---

# SecOps v1.2 可持续验证工程技能 (`SKILL.md`)

本技能定义平台长期演进过程中保持“功能地图-代码-测试-运行环境”四位一体同步的可执行 SOP。

---

## 1. 触发时机

满足以下任一条件时，必须在交付前执行本技能流程：
- 修改前端（`src/`、`index.html`、`vite.config.ts`）、代理（`server.ts`）、平台后端（`backend/`）、桥接层（`bridge/`）或内置 Distribution 目录（`profiles_catalog/`）代码；
- 新增/调整 REST API、WebSocket 事件、OpenViking 适配逻辑、Distribution 上游同步逻辑、MCP/Skill/Profile 配置项；
- 修改容器拓扑、环境变量模板或 `bridge/requirements.txt`。

---

## 2. 标准执行流程（5 步闭环）

### Step 1：L5 差异映射与防漂移检查
```bash
.venv/bin/python scripts/verify.py check-diff [--files <逗号分隔改动文件路径>]
```
- **若 `potential_map_drift_files` 非空（出现 `[Map Drift Notice]`）**：
  1. 将未映射的源码/配置路径归入 `.verification/features.md` 对应能力域；
  2. 同步更新 `scripts/verify.py` 中的 `DOMAIN_RULES`；
  3. 重新执行 `check-diff` 直至 `potential_map_drift_files` 为 `[]`。

### Step 2：服务重载（后端 / Bridge / 代理改动必做）
- 修改 `backend/`、`bridge/` 或 `server.ts` 后，**必须先重启开发服务**再执行在线验证（`L3` / `L1`），避免测试打到内存中的旧版本代码。

### Step 3：按风险分层执行验证

| 变更范围 | 必跑命令 | 说明 |
| :--- | :--- | :--- |
| 前端 / 代理（`preview`） | `.venv/bin/python scripts/verify.py run --layer L0` + `--layer L1 --group preview` | `vue-tsc`、`vite build`、Preview Host 放行、全模块无 400 |
| 后端 / Bridge / 鉴权（`auth`） | `.venv/bin/python scripts/verify.py doctor` + `--layer L1 --group auth` | 4 端口、Python `3.14` 与锁定版本、`profiles_catalog/` 6 套包完整性、RBAC 越权、`X-Bridge-Token` |
| 并发控制 / 状态机 / 边界 / 容器 | `.venv/bin/python scripts/verify.py run --layer L4` | 高风险边界、Distribution/派生上游同步、前后端契约一致、四版本锁定与双平台一致性单测 |
| 具体业务域变更 | `.venv/bin/python scripts/verify.py run --layer L1 --group <域>` | 定向快速回归对应域 E2E（含 `profile` 原生纳管/派生/分模块上游同步、`swarms` 等） |
| 重大变更 / 发布前 / 多域改动 | `.venv/bin/python scripts/verify.py run --layer all` | 全量串行执行 `L3 -> L0 -> L4 -> L1` |

### Step 4：测试用例可持续增补规则（随功能同步演进）
新增能力或修复线上缺陷时，必须同步补充回归防线，禁止“只改功能不补测试”：
1. **状态机 / 隔离 / 安全红线 / 前后端契约 / 容器一致类**：优先在 `tests/test_high_risk_boundaries.py` 新增 `L4-B*` 用例（纯内存或 `tempfile` 隔离，不干扰线上进程）；
2. **REST / WS / Agno / OpenViking / Distribution 同步 / DBOS 协作 端到端契约类**：在 `tests/test_v12_e2e.py` 新增 `TC-*` 用例并归入对应 `--group`；
3. **测试隔离规范**。测试创建的角色、知识库、会话、技能、任务幂等键、文档和看板标识使用 `vrf-` 前缀。仅在平台数据目录中清理测试数据。
4. **种子保护红线**：严禁修改或删除 3 个默认 Profile（`incident-triage`、`sec-product-ops`、`biz-consult`）、6 套 `profiles_catalog/` 静态包及 3 个默认知识库（`kb-soc-runbooks`、`kb-sec-products`、`kb-biz-compliance`）的既有基准数据，严禁直接 `DELETE` SQLite `kv_state` 整行。

### Step 5：清理与双门禁验收
```bash
.venv/bin/python scripts/verify.py cleanup
```
- 确认 `cleanup.json` 中 `passed: true`、`profiles_ok: true`、`kbs_ok: true`、`catalog_ok: true`；
- 核对 `artifacts/verify/latest/` 下的 summary、doctor、l4_boundaries 和 l1_e2e 报告。服务凭据必须脱敏。
- 若改动涉及前端/构建配置，同步执行 `npm run lint`（`vue-tsc --noEmit`）与 `npm run build` 验证零告警零报错。

---

## 3. 失败归类与处置准则

- `env_issue` 包括端口未就绪、Python 3.14 或 Agno 依赖缺失、.pydeps 软链接。修复后重启相关服务并复测。
- `map_drift`：`DOMAIN_RULES` 与 `.verification/features.md` 存在过期路径或遗漏文件；立即补齐映射；
- `product_bug`：接口契约、权限隔离、WS 补帧或边界单测失败；定位根因修复后，必须重新执行完整回归与 `cleanup`，严禁通过放宽断言掩盖问题。
