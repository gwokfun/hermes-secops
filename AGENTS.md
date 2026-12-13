# SecOps Studio — 项目工程规范 (`AGENTS.md`)

本文件定义本仓库的项目定位、架构边界、运行时红线、安全约束、编码约定及验证门禁。所有开发者与自动化编码 Agent 在修改代码前必须遵守以下规范。

---

## 0. 项目定位与生产复刻说明

- **Demo 验证定位**：本项目是一个用于**验证安全运营智能体产品想法、交互体验与业务需求的 Demo 原型系统**（面向内部单管理员验证使用，无需堆砌复杂多角色 RBAC 权限设置），重点打通「对话工作台 / 统一任务中心（单次任务、协作任务、定时任务）/ 智能体管理 / 技能、工具与知识库治理」的端到端业务闭环。
- **生产环境复刻指引**：真实生产环境下无需照搬本 Demo 的单机 SQLite、单管理员模式或进程内轻量调度实现，只需要**参考本项目的前端设计、核心代码与配套需求说明文档（PRD）**，结合企业生产基础设施（如高可用数据库、分布式调度/队列、企业统一鉴权与网关限流）即可完整复刻实现。
- **方案与需求文档同步要求**：后续所有重要功能演进的方案文档（统一沉淀在 `docs/`），均须额外补充可独立交付的**产品需求规格说明（PRD）**，清晰界定业务流程、页面交互、字段约束、API 契约与生产改造清单。

---

## 1. 架构边界与端口约定

- **单轨运行时**。主平台每个 Agent 对应一个 Profile，Agno 进程内执行，DBOS 统一派发协作节点。长期记忆统一归口 OpenViking。仅维护平台内单次任务和协作任务。
- **实时通道**：WebSocket 保持 **1:1 透传**，通过单调递增 `seq` 与 `after_seq` 游标保证断线重连无损补帧。
- **固定端口布局**：
  - `3000`：`server.ts`（Express 代理 + Vue SPA 宿主，对外入口）
  - `18080`：`backend/main.py`（FastAPI 业务后端，负责安全运营、剧本与定时调度；**严禁占用 8000**）
  - `19000`：`bridge/main.py`（独立 Agent-Bridge；容器部署时仅内网 `expose`，不对宿主机暴露）
  - `1933`：`openviking`（独立 OpenViking 服务容器；容器部署时仅内网 `expose`，启用 `trusted` 模式按 Profile 透传身份头，不对宿主机暴露）
  - `18999`：`bridge/fake_openai_server.py`（仅开发/测试用的零成本本地 Mock OpenAI LLM）
- **三容器拓扑与双平台一致性**：
  - 容器命名固定为 **`secops`**（平台前后端）、**`agent-runtime`**（桥接层 + Agno 3.3.3 + DBOS）、**`openviking`**（OpenViking 独立容器）。
  - `docker-compose.arm64.yml`（ARM64 开发环境）与 `docker-compose.amd64.yml`（AMD64 环境）**必须严格保持同步，仅允许 `platform` 与 `build.platforms` 存在差异**；修改任一文件后必须用 `diff -u` 确认无额外漂移。

---

## 2. 运行时与依赖红线（不可违背）

1. **主平台运行时**。使用 Python 3.14 与 `bridge/requirements.txt` 锁定的 Agno。禁止依赖外置智能体 CLI 或每角色子进程。保留旧看板只读访问。
2. **上下文隔离**。每轮建立独立 Agent。按 Profile 校验技能、工具、知识和模型凭据的作用域，默认不允许技能脚本执行。DBOS 节点重放必须保护外部副作用。
3. **`.pydeps` 零软链接**：
   - 本地 `.pydeps/` 目录必须保持 `0` 软链接，且不进入 Docker 构建上下文（已在 `.dockerignore` 排除）。
4. **SQLite 与默认基线数据保护**：
   - 知识库列表以单个 JSON 数组存储在 `kv_state` 表的 `key='knowledge_bases'` 行中，**严禁直接 `DELETE` 该行**，所有清理必须解析 JSON 数组后按条件过滤写回。
   - 任何测试或脚本均不得破坏 3 个默认 seed Profile（`incident-triage`、`sec-product-ops`、`biz-consult`）与 3 个默认 seed 知识库（`kb-soc-runbooks`、`kb-sec-products`、`kb-biz-compliance`）。
5. **代理与预览稳定性**：
   - 保留 `vite.config.ts` / `server.ts` 的 `allowedHosts: true`、`ws: false, hmr: false` 及 `/@vite/client` 死链屏蔽插件；生产模式按需动态加载 `vite`，避免运行时依赖开发包。
   - `src/api/http.ts` 仅在请求存在非 `FormData` 的 `body` 时附带 `Content-Type: application/json`。
   - `server.ts` 反代必须剥离 hop-by-hop 请求头，非 `/ws/` 的 Upgrade 请求立即返回 `404` 并关闭连接。
   - Python 服务普通 `INFO` / `WARNING` 生命周期日志路由至 `stdout`，仅真实 `ERROR` / `CRITICAL` / `Traceback` 输出至 `stderr`。

---

## 3. 安全与凭据规范

- **零硬编码密钥**：所有服务令牌、API Key 必须通过环境变量注入，模板仅写入 `.env.example` / `.env.docker.example`（占位符，不含真实密钥）。
- **只写凭据与文件权限**：Provider API Key 与 MCP Secret 严禁在 API 响应中回显明文（仅返回掩码）；Profile `.env` 文件必须保持 `0600` 权限且排除在 Git 快照跟踪外。
- **鉴权与输入校验**：
  - `backend/` 强制校验 RBAC（`platform_admin` / `agent_admin` / `readonly`）与跨 Profile 权限边界；
  - `bridge/` 强制校验 `X-Bridge-Token`；
  - 所有 Profile / Skill 标识前后端双端校验 Slug 正则，拒绝路径穿越（`..`、`/`）。
- **数据库安全**：所有 SQLite 操作必须使用参数化查询，禁止拼接 SQL 字符串。
- **Google Drive OAuth 边界**：保留前端客户端 OAuth 导出能力（`https://www.googleapis.com/auth/drive.file`、`src/services/googleDrive.ts`、`PlanExportModal.vue`），禁止改为服务端保存 OAuth client secret。

---

## 4. 代码与文档规范

- **前端**：Vue 3.5 + TypeScript + TinyRobot + Tailwind CSS（全局 `@import "tailwindcss";`，避免散落内联样式与冗余独立 CSS 文件）；禁止在 UI 中暴露内部调试日志或无关遥测状态。
- **后端 / Bridge**：Python 3.14 + FastAPI + Pydantic v2；前端运行时锁定 Node.js `24.*`（`.nvmrc` / `package.json#engines`）；`agno` 锁定 `3.3.3`，`openviking` 锁定 `0.5.6.2`；错误统一使用 `backend.errors.ErrorCode` 与 `raise_api_error`，保证前端收到一致的错误码（如 `BAD_REQUEST`、`FORBIDDEN`、`UNAUTHORIZED`、`SCHEMA_PARSE_FAILED`、`EXECUTION_TIMEOUT`、`POOL_EXHAUSTED`）。
- **变更同步**：修改核心源码路径、端口、容器配置或错误码时，须同步更新 `.verification/features.md`、`scripts/verify.py`（`DOMAIN_RULES`）及 `docs/container-deployment.md`。

---

## 5. 风险驱动验证工程规范（完成门禁）

代码改动完成后，必须同步更新受影响的验证资产、按风险分层实跑验证并留存可审计证据（完整可持续验证 SOP 见 `.verification/SKILL.md`），**禁止未经命令实跑口头宣称通过，严禁通过放宽断言或删用例掩盖失败**：

1. **识别受影响域（L5）**：
   ```bash
   .venv/bin/python scripts/verify.py check-diff [--files <改动文件列表>]
   ```
   若提示 `[Map Drift Notice]`，先同步更新 `.verification/features.md` 与 `scripts/verify.py`（`DOMAIN_RULES`）。
2. **随代码改动同步更新验证工程（严禁“只改功能不补测”）**：
   - 新增能力、接口契约、状态机/安全边界或修复缺陷时，须同步在 L4（`tests/test_high_risk_boundaries.py`）或 L1（`tests/test_v12_e2e.py` 对应 `--group`）补充回归用例；
   - 变更锁定版本、端口、核心依赖或容器拓扑时，须同步更新 `scripts/verify.py` 的 `doctor` 检查项与 L4 一致性校验；
   - 新增持久化表、KV 键或本地存储目录时，须同步更新 `.verification/features.md` 与 `scripts/verify.py` 的 `cleanup`（`vrf-` 清理与种子守卫）；下线旧功能时同步清理过期映射与僵尸用例。
3. **按受影响层执行验证**：
   - 修改 `backend/`、`bridge/` 或 `server.ts` 后，**须先重启对应服务**再执行在线层验证（`L3` / `L1`），避免测到内存旧进程；
   - 前端 / 代理改动：必跑 **L0**（`npm run lint` + `npm run build`）与 **L1 `--group preview`**；
   - 后端 / Bridge / API 改动：必跑 **L3 `doctor`** 与对应域的 **L1 `--group <域>`**；
   - 进程池 / 任务状态机 / 存储游标 / OpenViking / 容器改动：必跑 **L4-lite**（`.venv/bin/python scripts/verify.py run --layer L4`）；
   - 重大变更或发布前：执行全量 `.venv/bin/python scripts/verify.py run --layer all`。
4. **测试隔离与清理**：
   - 所有自动化测试创建的临时资源统一使用 **`vrf-`** 前缀；
   - 验证完成后必须执行 `.venv/bin/python scripts/verify.py cleanup`，确认 `profiles_ok: true`、`kbs_ok: true` 且 `catalog_ok: true`；
   - 脱敏证据统一落盘在 `artifacts/verify/latest/`（已 `.gitignore`，严禁提交或落盘明文 Token）。
