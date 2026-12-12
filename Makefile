# Hermes SecOps Studio (v1.2) — Unified Developer, Build, Deploy & Verification Makefile
# Compatible with GNU Make 3.81+ (macOS / Linux)

.DEFAULT_GOAL := help

SHELL := /usr/bin/env bash
ROOT_DIR := $(CURDIR)
PYTHON ?= $(shell if [ -x .venv/bin/python ]; then echo .venv/bin/python; else echo python3; fi)
NPM ?= npm

# Auto-detect architecture (arm64/amd64) unless explicitly overridden: make up ARCH=amd64
ARCH ?= auto
HOST_UNAME := $(shell uname -m)
ifeq ($(ARCH),auto)
  ifeq ($(HOST_UNAME),arm64)
    EFFECTIVE_ARCH := arm64
  else ifeq ($(HOST_UNAME),aarch64)
    EFFECTIVE_ARCH := arm64
  else
    EFFECTIVE_ARCH := amd64
  endif
else
  EFFECTIVE_ARCH := $(ARCH)
endif

COMPOSE_FILE := docker-compose.$(EFFECTIVE_ARCH).yml
ENV_FILE ?= .env.docker
COMPOSE_BIN := $(shell docker compose version >/dev/null 2>&1 && echo "docker compose" || echo "docker-compose")
COMPOSE_CMD := $(COMPOSE_BIN) --env-file $(ENV_FILE) -f $(COMPOSE_FILE)

# Runtime & Verification Overrides
BASE_URL ?= http://127.0.0.1:3000
OV_URL ?= http://127.0.0.1:1933
HERMES_BIN ?= /tmp/hermes-venv/bin/hermes
GROUP ?=
FILES ?=
SERVICE ?=
SHELL_SERVICE ?= agent-runtime
CONFIRM ?= no
WIKI_DIR ?=
KB_SYNC_FLAGS ?=

.PHONY: help \
	setup setup-env setup-hermes check-pydeps \
	dev dev-ov dev-stage2 dev-mock \
	lint build check-compose docker-build \
	up up-ov restart down down-volumes ps logs \
	doctor check-diff test-l0 test-l4 test-e2e verify cleanup \
	kb-sync-wiki kb-sync-openviking kb-sync-platform \
	status hermes-check docker-health shell snapshot-list \
	clean clean-runtime

help: ## 显示所有可用的 Make 命令及变量说明
	@echo "Hermes SecOps Studio v1.2 — Make 快捷指令 (当前架构: $(EFFECTIVE_ARCH), Compose: $(COMPOSE_FILE))"
	@echo ""
	@echo "常用变量覆盖示例:"
	@echo "  ARCH=amd64|arm64|auto   ENV_FILE=.env.docker   OV_URL=http://127.0.0.1:1933"
	@echo "  GROUP=chat,kb-skill,swarms  FILES=bridge/main.py  SERVICE=agent-runtime"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "}; /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

# ==================== 1. 环境初始化 (Setup) ====================

setup: setup-env ## 一键初始化本地开发环境（模板、冻结前端依赖、精简 Hermes 与 .pydeps 校验）
	@if command -v bun >/dev/null 2>&1 && [ -f bun.lock ]; then \
		echo "[setup] installing frozen dependencies via bun.lock ..."; \
		bun install --frozen-lockfile; \
	else \
		$(NPM) install --legacy-peer-deps --no-save dompurify@3 markdown-it@14; \
	fi
	uv venv --allow-existing --python 3.14 .venv
	uv pip install --python .venv/bin/python -r backend/requirements.txt -r bridge/requirements.txt
	$(MAKE) check-pydeps

setup-env: ## 仅在缺失时初始化 .env、.env.docker 与 docker/openviking/ov.conf（不覆盖现有配置）
	@if [ ! -f .env ] && [ -f .env.example ]; then cp .env.example .env && echo "[setup-env] created .env from .env.example"; fi
	@if [ ! -f $(ENV_FILE) ] && [ -f .env.docker.example ]; then cp .env.docker.example $(ENV_FILE) && echo "[setup-env] created $(ENV_FILE) from .env.docker.example"; fi
	@if [ ! -f docker/openviking/ov.conf ] && [ -f docker/openviking/ov.conf.example ]; then cp docker/openviking/ov.conf.example docker/openviking/ov.conf && echo "[setup-env] created docker/openviking/ov.conf from ov.conf.example"; fi

setup-hermes: ## 在 /tmp 安装精简版 hermes-agent（Python 3.14 + uv，不污染工作区）
	bash scripts/fetch_slim_hermes.sh

check-pydeps: ## 校验 .pydeps 保持 0 软链接（AGENTS.md 红线）
	@if [ -d .pydeps ]; then \
		cnt=$$(find .pydeps -type l | wc -l | tr -d ' '); \
		echo "[check-pydeps] symlink count = $$cnt"; \
		test "$$cnt" = "0"; \
	else \
		echo "[check-pydeps] .pydeps not present (skipped)"; \
	fi

# ==================== 2. 本地开发启动 (Dev) ====================

dev: ## 启动本地全栈开发服务（3000 前端 + 18080 后端 + 19000 Bridge + 18999 Fake LLM）
	$(NPM) run dev

dev-ov: ## 启动本地全栈并直连 OpenViking 容器（可通过 OV_URL=... 覆盖地址）
	OPENVIKING_URL="$(OV_URL)" $(NPM) run dev

dev-stage2: ## 启动无前端精简联调栈（Fake LLM + Bridge 真实 Hermes ACP + Platform Backend）
	bash scripts/debug_stage2.sh

dev-mock: ## 启动纯内存 Mock 模式（仅 3000 + 18080，免 Hermes/Bridge）
	BRIDGE_MODE=mock $(NPM) run dev

# ==================== 3. 构建与静态检查 (Build & Lint) ====================

lint: ## 运行 TypeScript / Vue 静态类型检查 (vue-tsc --noEmit)
	$(NPM) run lint

build: ## 构建前端生产静态包 (dist/)
	$(NPM) run build

check-compose: ## 校验 AMD64 与 ARM64 Compose 严格同步（仅允许平台字段差异）
	@$(PYTHON) -c 'from pathlib import Path; a=Path("docker-compose.amd64.yml").read_text(encoding="utf-8").splitlines(); b=Path("docker-compose.arm64.yml").read_text(encoding="utf-8").splitlines(); assert len(a)==len(b), f"Line count mismatch: amd64={len(a)} arm64={len(b)}"; diffs=[(i+1,x.strip(),y.strip()) for i,(x,y) in enumerate(zip(a,b)) if x!=y]; bad=[d for d in diffs if not (("linux/amd64" in d[1] and "linux/arm64" in d[2]) or d[0]<=3)]; assert not bad, f"Non-platform drift detected: {bad}"; print(f"[check-compose] PASS ({len(diffs)} platform-only diffs)")'

docker-build: check-compose setup-env ## 按 ARCH 构建容器镜像（可传 SERVICE=secops 仅构建单服务）
	$(COMPOSE_CMD) build $(SERVICE)

# ==================== 4. 容器化部署与运维 (Deploy) ====================

up: check-compose setup-env ## 按 ARCH 构建并后台启动三容器拓扑（openviking / agent-runtime / secops）
	$(COMPOSE_CMD) up -d --build $(SERVICE)

up-ov: setup-env ## 仅启动独立 OpenViking 容器（容器内网 1933 端口，trusted 模式）
	$(COMPOSE_CMD) up -d openviking

restart: check-compose setup-env ## 平滑重建并更新应用容器（secops + agent-runtime，保留 openviking 数据卷）
	$(COMPOSE_CMD) up -d --build secops agent-runtime

down: ## 停止并移除容器（保留 openviking-data 与 agent-runtime-data 数据卷）
	$(COMPOSE_CMD) down

down-volumes: ## 停止容器并销毁持久化数据卷（危险：需传 CONFIRM=yes）
	@if [ "$(CONFIRM)" != "yes" ]; then \
		echo "Refusing to wipe Docker volumes without CONFIRM=yes (example: make down-volumes CONFIRM=yes)"; \
		exit 1; \
	fi
	$(COMPOSE_CMD) down -v

ps: ## 查看容器运行状态与健康检查结果
	$(COMPOSE_CMD) ps

logs: ## 实时查看容器日志（可传 SERVICE=agent-runtime 指定单容器）
	$(COMPOSE_CMD) logs -f --tail=200 $(SERVICE)

# ==================== 5. 风险驱动验证工程 (Verify) ====================

doctor: ## L3 运行时健康检查（4 端口 + hermes-venv + .pydeps + ACP 进程池 + OpenViking）
	$(PYTHON) scripts/verify.py doctor

check-diff: ## L5 改动映射受影响域与防漂移检查（无 .git 时传 FILES=a,b）
	@if [ -n "$(FILES)" ]; then \
		$(PYTHON) scripts/verify.py check-diff --files "$(FILES)"; \
	else \
		$(PYTHON) scripts/verify.py check-diff; \
	fi

test-l0: ## L0 静态类型检查与前端构建验证
	$(PYTHON) scripts/verify.py run --layer L0

test-l4: ## L4-lite 高风险状态机、隔离契约与容器一致性单测（18 项）
	$(PYTHON) scripts/verify.py run --layer L4

test-e2e: ## L1 端到端回归测试（44 用例，可传 GROUP=chat,kb-skill,swarms 定向执行）
	@if [ -n "$(GROUP)" ]; then \
		$(PYTHON) scripts/verify.py run --layer L1 --group "$(GROUP)"; \
	else \
		$(PYTHON) scripts/verify.py run --layer L1; \
	fi

verify: ## 执行全量分层验证（L3 + L0 + L4 + L1）并自动清理 vrf-* 测试残留
	$(PYTHON) scripts/verify.py run --layer all && $(PYTHON) scripts/verify.py cleanup

cleanup: ## 清理 vrf-* 临时测试数据并校验默认 3 Profile 与 3 知识库完整
	$(PYTHON) scripts/verify.py cleanup

kb-sync-wiki: ## 将仓库 knowledge-base/ 幂等导入或更新到 llm-wiki（需传 WIKI_DIR=...，可选 KB_SYNC_FLAGS="--dry-run"）
	@if [ -z "$(WIKI_DIR)" ]; then echo "Usage: make kb-sync-wiki WIKI_DIR=/path/to/<profile>/wiki"; exit 1; fi
	$(PYTHON) scripts/sync_knowledge_base.py --target llm-wiki --wiki-dir "$(WIKI_DIR)" $(KB_SYNC_FLAGS)

kb-sync-openviking: ## 将仓库 knowledge-base/ 幂等导入或更新到直连 OpenViking 服务（可用 OV_URL=... 覆盖）
	$(PYTHON) scripts/sync_knowledge_base.py --target openviking --openviking-url "$(OV_URL)" $(KB_SYNC_FLAGS)

kb-sync-platform: ## 将仓库 knowledge-base/ 幂等导入或更新到主平台默认知识库（同步内嵌/远端 OpenViking）
	$(PYTHON) scripts/sync_knowledge_base.py --target platform --platform-url "$(BASE_URL)" $(KB_SYNC_FLAGS)

# ==================== 6. 调试与排障 (Debug) ====================

status: ## 一键探活本地端口（3000/18080/19000/18999/1933）并打印 ACP 进程池与 OpenViking 状态
	@for item in \
		"secops-proxy:3000:$(BASE_URL)/api/health" \
		"platform-backend:18080:http://127.0.0.1:18080/api/health" \
		"agent-bridge:19000:http://127.0.0.1:19000/bridge/health" \
		"fake-openai-llm:18999:http://127.0.0.1:18999/health" \
		"openviking:1933:$(OV_URL)/health"; do \
		name=$${item%%:*}; rest=$${item#*:}; port=$${rest%%:*}; url=$${rest#*:}; \
		code=$$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "$$url" || true); \
		printf "  %-18s :%-5s -> HTTP %s\n" "$$name" "$$port" "$${code:-000}"; \
	done
	@if raw=$$(curl -sf --max-time 3 "$(BASE_URL)/api/v1/runtime/processes"); then \
		printf '%s' "$$raw" | $(PYTHON) -c "import json,sys; d=json.load(sys.stdin); print('  openviking-runtime :', d.get('openviking')); [print(f\"  acp[{p.get('profile')}] : status={p.get('status')} tier={p.get('tier')} pid={p.get('pid')} rss={p.get('memory_rss_mb')}MB\") for p in d.get('items',[])]"; \
	else \
		echo "  runtime/processes unavailable"; \
	fi

hermes-check: ## 直接校验精简版 hermes acp --check 运行时可用性
	@if [ ! -x "$(HERMES_BIN)" ]; then \
		echo "Missing $(HERMES_BIN); run 'make setup-hermes' first."; \
		exit 1; \
	fi
	"$(HERMES_BIN)" acp --check

docker-health: ## 容器模式下全链路健康校验（3000 + openviking 内网 1933 + agent-runtime 内网 19000）
	@echo "[docker-health] secops (3000):" && curl -sf "$(BASE_URL)/api/health" && echo ""
	@echo "[docker-health] openviking (internal 1933):" && docker exec openviking python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:1933/health', timeout=3).read().decode())"
	@echo "[docker-health] agent-runtime (internal 19000):" && docker exec agent-runtime curl -sf http://127.0.0.1:19000/bridge/health && echo ""

shell: ## 进入运行中容器终端（默认 SHELL_SERVICE=agent-runtime，可覆盖）
	docker exec -it $(SHELL_SERVICE) /bin/bash || docker exec -it $(SHELL_SERVICE) /bin/sh

snapshot-list: ## 查看当前运行时 Git 配置快照摘要
	@curl -sf --max-time 5 "$(BASE_URL)/api/v1/snapshots" | $(PYTHON) -c "import json,sys; d=json.load(sys.stdin); [print(f\"{s.get('id')} | {s.get('timestamp') or s.get('created_at')} | {s.get('profile')} | {s.get('summary')}\") for s in d.get('items',[])[:10]]"

# ==================== 7. 清理 (Clean) ====================

clean: ## 清理构建与验证输出缓存（dist/、dist-server/、artifacts/verify/，保留 .runtime_data/）
	rm -rf dist dist-server artifacts/verify

clean-runtime: ## 重置本地 .runtime_data/ 状态库与 Profile 目录（危险：需传 CONFIRM=yes）
	@if [ "$(CONFIRM)" != "yes" ]; then \
		echo "Refusing to wipe .runtime_data without CONFIRM=yes (example: make clean-runtime CONFIRM=yes)"; \
		exit 1; \
	fi
	rm -rf .runtime_data
