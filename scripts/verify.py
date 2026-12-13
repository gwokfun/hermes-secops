#!/usr/bin/env python3
"""
SecOps v1.2 Minimal Verification CLI (`scripts/verify.py`).

Subcommands:
  doctor      L3 runtime health check (4 ports, Agno SDK, .pydeps 0 symlinks, Agno pool).
  run         Run risk-driven layers: --layer L0|L1|L3|L4|all [--group <domains>].
  cleanup     Clean temporary `vrf-` test records and verify default seed profiles & KBs remain intact.
  check-diff  Lightweight L5 maintenance: map git diff files -> affected domains & recommended layers.

All evidence is written to `artifacts/verify/latest/` (gitignored, secrets sanitized).
"""

import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from urllib.error import URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIR = ROOT / "artifacts" / "verify" / "latest"
BRIDGE_DATA_DIR = Path(os.getenv("BRIDGE_DATA_DIR", str(ROOT / ".runtime_data" / "bridge")))
BACKEND_DATA_DIR = Path(os.getenv("BACKEND_DATA_DIR", str(ROOT / ".runtime_data" / "backend")))
DB_PATH = BRIDGE_DATA_DIR / "bridge.db"
BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:3000")

SEED_PROFILES = ["incident-triage", "sec-product-ops", "biz-consult"]
SEED_KBS = ["kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"]
SEED_PLAYBOOKS = ["tpl-pb-high-risk-triage", "tpl-pb-batch-ioc-hunt"]
SEED_INCIDENTS = ["seed-inc-powershell-c2", "seed-inc-waf-sqli"]
SEED_ALERTS = [
    "seed-alt-edr-ps-001",
    "seed-alt-siem-c2-002",
    "seed-alt-waf-sqli-003",
    "seed-alt-dns-tunnel-004",
]
SEED_LOOKUP_TABLES = [
    "seed-tbl-known-scanners",
    "seed-tbl-vip-assets",
    "seed-tbl-trusted-egress",
]
SEED_AUTOMATION_RULES = [
    "seed-rule-suppress-scanner",
    "seed-rule-vip-escalate",
    "seed-rule-auto-triage-c2",
]

# Lightweight source-to-domain mapping aligned with .verification/features.md
DOMAIN_RULES: List[Tuple[str, List[str], List[str]]] = [
    (
        "preview",
        [
            "server.ts",
            "vite.config.ts",
            "index.html",
            "package.json",
            ".nvmrc",
            "src/main.ts",
            "src/App.vue",
            "src/types.ts",
            "src/env.d.ts",
            "src/index.css",
            "src/api/",
            "src/components/RichText.vue",
        ],
        ["L0", "L1", "L3"],
    ),
    (
        "auth",
        [
            "backend/main.py",
            "backend/errors.py",
            "shared/errors.py",
            "backend/runtime_client.py",
            "backend/config.py",
            "backend/platform_deps.py",
            "backend/remote_bridge.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
        ],
        ["L1", "L3"],
    ),
    (
        "profile",
        [
            "profiles_catalog/",
            "backend/main.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/process_pool.py",
            "bridge/agno_runtime.py",
            "bridge/storage.py",
            "bridge/config.py",
            "bridge/profile_distribution.py",
            "shared/mcp_gateway.py",
            "backend/tools/",
            "bridge/tool_client.py",
            "src/components/AgentsView.vue",
            "src/components/GatewayToolsSelector.vue",
            "src/components/ProfileUpstreamSyncDrawer.vue",
            "src/components/ModelsConfig.vue",
        ],
        ["L0", "L1", "L3", "L4"],
    ),
    (
        "chat",
        [
            "backend/main.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/storage.py",
            "bridge/openviking_client.py",
            "bridge/agno_runtime.py",
            "src/components/ChatWorkspace.vue",
            "src/components/PlanExportModal.vue",
            "src/services/googleDrive.ts",
            "src/data/agnoRuntimePlan.ts",
            "docs/agno-runtime-plan-v1.md",
        ],
        ["L0", "L1", "L3", "L4"],
    ),
    (
        "incidents",
        [
            "backend/secops/",
            "backend/lifecycle.py",
            "backend/services.py",
            "backend/storage.py",
            "backend/runtime_client.py",
            "scripts/migrate_business.py",
            "backend/secops/ioc_extractor.py",
            "backend/secops/incident_service.py",
            "bridge/storage.py",
            "bridge/main.py",
            "shared/mcp_gateway.py",
            "backend/tools/",
            "bridge/tool_client.py",
            "backend/secops/local_mcp_gateway.py",
            "backend/workflow/playbook_runtime.py",
            "backend/main.py",
            "backend/mock_bridge.py",
            "backend/platform_deps.py",
            "src/api/endpoints.ts",
            "src/components/incidents/",
            "src/components/ChatWorkspace.vue",
            "src/App.vue",
        ],
        ["L0", "L1", "L3", "L4"],
    ),
    (
        "floating-assistant",
        [
            "src/components/FloatingAssistant.vue",
            "src/components/MessageContent.vue",
            "src/stores/chatSessionStore.ts",
            "src/services/pageContext.ts",
        ],
        ["L0", "L1", "L4"],
    ),
    (
        "swarms",
        [
            "backend/main.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/swarm_service.py",
            "bridge/agno_workflow.py",
            "bridge/agno_runtime.py",
            "shared/task_templates.py",
            "bridge/storage.py",
            "bridge/config.py",
            "bridge/fake_openai_server.py",
            "src/api/endpoints.ts",
            "src/components/swarms/",
            "src/components/tasks/TaskCenterView.vue",
            "src/components/tasks/TaskApiGuideModal.vue",
        ],
        ["L0", "L1", "L3", "L4"],
    ),
    (
        "task",
        [
            "backend/scheduler/",
            "backend/lifecycle.py",
            "backend/services.py",
            "backend/storage.py",
            "backend/runtime_client.py",
            "scripts/migrate_business.py",
            "backend/main.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/agno_runner.py",
            "bridge/agno_runtime.py",
            "shared/task_templates.py",
            "backend/scheduler/scheduler_service.py",
            "bridge/fake_openai_server.py",
            "src/components/tasks/",
        ],
        ["L0", "L1", "L4"],
    ),
    (
        "playbooks",
        [
            "backend/workflow/",
            "backend/lifecycle.py",
            "backend/services.py",
            "backend/storage.py",
            "backend/runtime_client.py",
            "scripts/migrate_business.py",
            "backend/main.py",
            "backend/remote_bridge.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/storage.py",
            "backend/scheduler/scheduler_service.py",
            "backend/workflow/playbook_dsl.py",
            "backend/workflow/playbook_steps.py",
            "backend/workflow/playbook_ai_tools.py",
            "backend/workflow/playbook_runtime.py",
            "src/api/endpoints.ts",
            "src/components/playbooks/",
            "src/components/ChatWorkspace.vue",
            "src/components/FloatingAssistant.vue",
            "src/components/tasks/",
        ],
        ["L0", "L1", "L3", "L4"],
    ),
    (
        "kb-skill",
        [
            "backend/main.py",
            "backend/mock_bridge.py",
            "bridge/main.py",
            "bridge/storage.py",
            "bridge/openviking_client.py",
            "bridge/agno_runtime.py",
            "shared/mcp_gateway.py",
            "backend/tools/",
            "bridge/tool_client.py",
            "backend/secops/local_mcp_gateway.py",
            "knowledge-base/",
            "scripts/sync_knowledge_base.py",
            "src/components/KnowledgeMemory.vue",
            "src/components/SkillsLibrary.vue",
            "src/components/ToolsMcpView.vue",
            "src/components/GatewayToolDetailDrawer.vue",
            "src/components/GatewayToolsSelector.vue",
        ],
        ["L0", "L1", "L4"],
    ),
    (
        "deploy",
        [
            "Makefile",
            "docker-compose.amd64.yml",
            "docker-compose.arm64.yml",
            "docker/",
            "backend/requirements.txt",
            "bridge/requirements.txt",
            "scripts/debug_stage2.sh",
            ".env.example",
            ".env.docker.example",
            ".dockerignore",
        ],
        ["L3", "L4"],
    ),
]

_SECRET_PATTERNS = [
    re.compile(r"(X-Bridge-Token[\"']?\s*[:=]\s*[\"']?)([^\"'\s,}]+)", re.IGNORECASE),
    re.compile(r"(MCP_GATEWAY_TOKEN[\"']?\s*[:=]\s*[\"']?)([^\"'\s,}]+)", re.IGNORECASE),
    re.compile(r"(Bearer\s+)([A-Za-z0-9._\-]+)", re.IGNORECASE),
    re.compile(r"(sk-[A-Za-z0-9_\-]{6,})"),
]


def _sanitize(text: str) -> str:
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: (m.group(1) + "***") if m.lastindex and m.lastindex >= 2 else "sk-***", out)
    return out


def _write_evidence(name: str, content: Any) -> Path:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    path = EVIDENCE_DIR / name
    if isinstance(content, (dict, list)):
        raw = json.dumps(content, ensure_ascii=False, indent=2)
    else:
        raw = str(content)
    path.write_text(_sanitize(raw), encoding="utf-8")
    return path


def _http_json(url: str, timeout: float = 5.0) -> Tuple[int, Any]:
    req = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(body)
            except json.JSONDecodeError:
                return resp.status, body[:200]
    except URLError as exc:
        return 0, str(exc)
    except Exception as exc:
        return 0, str(exc)


def _python_bin() -> str:
    venv_py = ROOT / ".venv" / "bin" / "python"
    if venv_py.exists() and os.access(venv_py, os.X_OK):
        return str(venv_py)
    return sys.executable


def _py_env() -> Dict[str, str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    venv_py = ROOT / ".venv" / "bin" / "python"
    if venv_py.exists() and os.access(venv_py, os.X_OK):
        env["PYTHONPATH"] = f"{ROOT}" + (f":{existing}" if existing else "")
    else:
        pydeps = str(ROOT / ".pydeps")
        env["PYTHONPATH"] = f"{pydeps}:{ROOT}" + (f":{existing}" if existing else "")
    return env


def _run_cmd(cmd: List[str], env: Dict[str, str] | None = None) -> Tuple[int, str, int]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=env or os.environ.copy(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    ms = int((time.perf_counter() - t0) * 1000)
    return proc.returncode, proc.stdout, ms


# ==================== Subcommand: doctor (L3) ====================


def cmd_doctor() -> int:
    checks: Dict[str, Any] = {}
    failures: List[str] = []

    # 1. Check 4 runtime ports
    endpoints = {
        "express_proxy_3000": f"{BASE_URL}/api/health",
        "platform_backend_18080": "http://127.0.0.1:18080/api/health",
        "agent_bridge_19000": "http://127.0.0.1:19000/bridge/health",
        "fake_llm_18999": "http://127.0.0.1:18999/health",
    }
    ports_status: Dict[str, Any] = {}
    for name, url in endpoints.items():
        code, payload = _http_json(url)
        ok = code == 200
        ports_status[name] = {"ok": ok, "status": code, "detail": payload}
        if not ok:
            failures.append(f"port check failed: {name} ({code})")
    checks["ports"] = ports_status

    # Inspect the local service contracts without reading business payloads.
    expected = {f"/api/v1/{name}" for name in ("alerts", "incidents", "scheduled-tasks", "playbooks", "mcp-gateway/catalog", "mcp-gateway/sync", "mcp-gateway/tools/test")}
    paths = {}
    for service, port in (("backend", 18080), ("bridge", 19000)):
        code, schema = _http_json(f"http://127.0.0.1:{port}/openapi.json")
        paths[service] = set(schema.get("paths", {})) if code == 200 and isinstance(schema, dict) else set()
    missing = expected - paths["backend"]
    leaked = expected & paths["bridge"]
    private = "/internal/v1/single"
    split_ok = not missing and not leaked and private in paths["bridge"] and private not in paths["backend"]
    split_ok = split_ok and "/internal/mcp-token" in paths["backend"]
    checks["service_boundaries"] = {
        "ok": split_ok, "backend_missing": sorted(missing), "bridge_business_routes": sorted(leaked)
    }
    if not split_ok:
        failures.append("backend/bridge API ownership mismatch")

    from importlib.metadata import version
    agno_package = "agno"
    agno_ok = version("agno") == "3.3.3"
    checks["agno_sdk"] = {"ok": agno_ok, "version": version("agno")}
    if not agno_ok:
        failures.append("Agno SDK version mismatch")

    # 3. Check .pydeps has 0 symlinks
    pydeps_dir = ROOT / ".pydeps"
    symlinks = 0
    if pydeps_dir.exists():
        for p in pydeps_dir.rglob("*"):
            if p.is_symlink():
                symlinks += 1
    checks["pydeps_symlinks"] = {"ok": symlinks == 0, "count": symlinks}
    if symlinks != 0:
        failures.append(f".pydeps contains {symlinks} symlink(s)")

    # 4. Check Agno profile pool & OpenViking status via Platform Backend
    proc_code, proc_payload = _http_json(f"{BASE_URL}/api/v1/runtime/processes")
    running_procs = []
    ov_health: Dict[str, Any] = {}
    if proc_code == 200 and isinstance(proc_payload, dict):
        running_procs = [
            {
                "profile": p["profile"],
                "status": p["status"],
                "pid": p.get("pid"),
                "rss_mb": p.get("memory_rss_mb"),
            }
            for p in proc_payload.get("items", [])
            if p.get("status") in ("running", "pending_recycle")
        ]
        ov_health = proc_payload.get("openviking") or {}
    pool_ok = proc_code == 200 and len(running_procs) >= 1
    ov_ok = ov_health.get("mode") in ("embedded", "remote") and ov_health.get("status") in (
        "embedded",
        "connected",
        "unreachable",
    )
    checks["agno_pool"] = {"ok": pool_ok, "running": running_procs}
    checks["openviking"] = {"ok": ov_ok, **ov_health}
    if not pool_ok:
        failures.append("no active Agno resident profile detected via /api/v1/runtime/processes")
    if not ov_ok:
        failures.append(f"invalid openviking runtime status in /api/v1/runtime/processes: {ov_health}")

    # 5. Check live service runtime versions (Python 3.14.*, Agno 3.3.3, OpenViking 0.5.6.2)
    be_health = ports_status.get("platform_backend_18080", {}).get("detail")
    br_health = ports_status.get("agent_bridge_19000", {}).get("detail")
    be_py = be_health.get("python_version", "") if isinstance(be_health, dict) else ""
    br_py = br_health.get("python_version", "") if isinstance(br_health, dict) else ""
    be_agno = be_health.get("agno_locked_version", "") if isinstance(be_health, dict) else ""
    br_agno = br_health.get("agno_version", "") if isinstance(br_health, dict) else ""
    be_ov = be_health.get("openviking_locked_version", "") if isinstance(be_health, dict) else ""
    br_ov = br_health.get("openviking_locked_version", "") if isinstance(br_health, dict) else ""

    venv_py = ROOT / ".venv" / "bin" / "python"
    versions_ok = (
        be_py.startswith("3.14.")
        and br_py.startswith("3.14.")
        and be_agno == "3.3.3"
        and br_agno == "3.3.3"
        and be_ov == "0.5.6.2"
        and br_ov == "0.5.6.2"
    )
    checks["runtime_versions"] = {
        "ok": versions_ok,
        "venv_python_present": venv_py.exists() and os.access(venv_py, os.X_OK),
        "backend_python": be_py,
        "bridge_python": br_py,
        "agno_locked": {"backend": be_agno, "bridge": br_agno},
        "openviking_locked": {"backend": be_ov, "bridge": br_ov},
    }
    if not versions_ok:
        failures.append(
            f"runtime version mismatch (expected Python 3.14.*, Agno 3.3.3, OpenViking 0.5.6.2; got backend={be_py}/{be_agno}/{be_ov}, bridge={br_py}/{br_agno}/{br_ov})"
        )

    # 6. Check on-disk Distribution profiles_catalog (6 packages, 0 symlinks) & live /api/v1/profiles/native probe
    expected_catalog = [
        "incident-triage",
        "sec-product-ops",
        "biz-consult",
        "phishing-analyst",
        "vuln-assessor",
        "threat-hunter",
    ]
    catalog_dir = ROOT / "profiles_catalog"
    missing_pkgs: List[str] = []
    catalog_symlinks = 0
    if catalog_dir.is_dir():
        for p in catalog_dir.rglob("*"):
            if p.is_symlink():
                catalog_symlinks += 1
        for slug in expected_catalog:
            pdir = catalog_dir / slug
            req_files = ("distribution.yaml", "AGENTS.md", "SOUL.md", "mcp.json")
            if not pdir.is_dir() or any(not (pdir / fn).is_file() for fn in req_files):
                missing_pkgs.append(slug)
    else:
        missing_pkgs = list(expected_catalog)

    nat_code, nat_payload = _http_json(f"{BASE_URL}/api/v1/profiles/native")
    live_catalog_count = (
        int((nat_payload.get("summary") or {}).get("catalog_count", 0))
        if nat_code == 200 and isinstance(nat_payload, dict)
        else 0
    )
    catalog_ok = (
        len(missing_pkgs) == 0
        and catalog_symlinks == 0
        and nat_code == 200
        and live_catalog_count >= 6
    )
    checks["profiles_catalog"] = {
        "ok": catalog_ok,
        "expected": len(expected_catalog),
        "missing": missing_pkgs,
        "symlinks": catalog_symlinks,
        "live_api_status": nat_code,
        "live_catalog_count": live_catalog_count,
    }
    if not catalog_ok:
        failures.append(
            f"profiles_catalog check failed (missing={missing_pkgs}, symlinks={catalog_symlinks}, live_api={nat_code}/{live_catalog_count})"
        )

    # 7. Check MCP Gateway catalog & cross-network tool presence (out-net/waf/getlogs)
    gw_code, gw_payload = _http_json(f"{BASE_URL}/api/v1/mcp-gateway/catalog")
    gw_status = (
        (gw_payload.get("gateway") or {}).get("status", "unknown")
        if gw_code == 200 and isinstance(gw_payload, dict)
        else "unreachable"
    )
    gw_total = (
        int((gw_payload.get("summary") or {}).get("total_tools", 0))
        if gw_code == 200 and isinstance(gw_payload, dict)
        else 0
    )
    gw_cross = (
        int((gw_payload.get("summary") or {}).get("cross_network_tools", 0))
        if gw_code == 200 and isinstance(gw_payload, dict)
        else 0
    )
    gw_tools = (gw_payload.get("tools") or []) if gw_code == 200 and isinstance(gw_payload, dict) else []
    gw_names = {t.get("name") for t in gw_tools if isinstance(t, dict)}
    gw_has_outnet_waf = any(
        isinstance(t, dict)
        and t.get("name") == "out-net/waf/getlogs"
        and t.get("service_type") == "waf"
        and t.get("is_cross_network") is True
        for t in gw_tools
    )
    gw_has_enrich_ioc = "ti/enrich_ioc" in gw_names
    gw_has_whois = "out-net/ti/whois_lookup" in gw_names
    gw_ok = (
        gw_code == 200
        and gw_status == "connected"
        and gw_total >= 10
        and gw_has_outnet_waf
        and gw_has_enrich_ioc
        and gw_has_whois
    )
    checks["mcp_gateway"] = {
        "ok": gw_ok,
        "status": gw_status,
        "total_tools": gw_total,
        "cross_network_tools": gw_cross,
        "has_out_net_waf_getlogs": gw_has_outnet_waf,
        "has_enrich_ioc": gw_has_enrich_ioc,
        "has_whois_lookup": gw_has_whois,
    }
    if not gw_ok:
        failures.append(
            f"mcp_gateway check failed (http={gw_code}, status={gw_status}, total={gw_total}, out-net/waf/getlogs={gw_has_outnet_waf}, enrich={gw_has_enrich_ioc}, whois={gw_has_whois})"
        )

    ok_all = len(failures) == 0
    report = {
        "layer": "L3",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "passed": ok_all,
        "classification": "pass" if ok_all else "env_issue",
        "failures": failures,
        "checks": checks,
    }
    out_path = _write_evidence("doctor.json", report)
    print(f"[L3 doctor] {'PASS' if ok_all else 'FAIL'} | evidence: {out_path.relative_to(ROOT)}")
    for k, v in ports_status.items():
        print(f"  - {k}: {'OK' if v['ok'] else 'FAIL'} (HTTP {v['status']})")
    print(f"  - service_boundaries: {'OK' if split_ok else 'FAIL'}")
    print(f"  - runtime_versions: {'OK' if versions_ok else 'FAIL'} (backend={be_py}, bridge={br_py}, agno={br_agno}, openviking={br_ov})")
    print(f"  - agno_sdk: {'OK' if agno_ok else 'FAIL'} ({agno_package})")
    print(f"  - pydeps_symlinks: {symlinks}")
    print(f"  - profiles_catalog: {'OK' if catalog_ok else 'FAIL'} (live={live_catalog_count}/6, symlinks={catalog_symlinks})")
    print(f"  - mcp_gateway: {'OK' if gw_ok else 'FAIL'} (status={gw_status}, total={gw_total}, cross={gw_cross})")
    print(f"  - openviking: {ov_health.get('mode', '?')}/{ov_health.get('status', '?')}")
    print(f"  - loaded_agents: {len(running_procs)} {running_procs}")
    if failures:
        for f in failures:
            print(f"  [!] {f}")
    return 0 if ok_all else 1


# ==================== Subcommand: run (L0 / L1 / L3 / L4 / all) ====================


def _run_l0() -> Dict[str, Any]:
    rc_lint, out_lint, ms_lint = _run_cmd(["npm", "run", "lint"])
    _write_evidence("l0_lint.log", out_lint)

    rc_build, out_build, ms_build = _run_cmd(["npm", "run", "build"])
    _write_evidence("l0_build.log", out_build)

    ok = rc_lint == 0 and rc_build == 0
    print(
        f"[L0 static/build] {'PASS' if ok else 'FAIL'} "
        f"(lint={rc_lint} in {ms_lint}ms, build={rc_build} in {ms_build}ms)"
    )
    return {
        "layer": "L0",
        "passed": ok,
        "classification": "pass" if ok else "product_bug",
        "lint_rc": rc_lint,
        "build_rc": rc_build,
        "duration_ms": ms_lint + ms_build,
    }


def _run_l1(group: str) -> Dict[str, Any]:
    json_out = EVIDENCE_DIR / "l1_e2e.json"
    cmd = [_python_bin(), str(ROOT / "tests" / "test_v12_e2e.py"), "--report-json", str(json_out)]
    if group:
        cmd.extend(["--group", group])
    rc, out, ms = _run_cmd(cmd, env=_py_env())
    _write_evidence("l1_e2e.log", out)
    # Print compact tail summary
    for line in out.strip().splitlines():
        if line.startswith(("===", "  [FAIL]")):
            print(line)
    ok = rc == 0
    classification = "pass" if ok else ("env_issue" if "ConnectError" in out else "product_bug")
    print(f"[L1 e2e] {'PASS' if ok else 'FAIL'} ({ms}ms) | evidence: {json_out.relative_to(ROOT)}")
    return {
        "layer": "L1",
        "group": group or "all",
        "passed": ok,
        "classification": classification,
        "duration_ms": ms,
    }


def _run_l4() -> Dict[str, Any]:
    json_out = EVIDENCE_DIR / "l4_boundaries.json"
    cmd = [
        _python_bin(),
        str(ROOT / "tests" / "test_high_risk_boundaries.py"),
        "--report-json",
        str(json_out),
    ]
    rc, out, ms = _run_cmd(cmd, env=_py_env())
    _write_evidence("l4_boundaries.log", out)
    for line in out.strip().splitlines():
        if line.startswith(("===", "  [PASS]", "  [FAIL]")):
            print(line)
    ok = rc == 0
    print(f"[L4-lite boundaries] {'PASS' if ok else 'FAIL'} ({ms}ms) | evidence: {json_out.relative_to(ROOT)}")
    return {
        "layer": "L4",
        "passed": ok,
        "classification": "pass" if ok else "product_bug",
        "duration_ms": ms,
    }


def cmd_run(layer: str, group: str) -> int:
    layer = layer.upper()
    summary: List[Dict[str, Any]] = []
    if layer in ("L3", "ALL"):
        rc = cmd_doctor()
        summary.append({"layer": "L3", "passed": rc == 0})
    if layer in ("L0", "ALL"):
        summary.append(_run_l0())
    if layer in ("L4", "ALL"):
        summary.append(_run_l4())
    if layer in ("L1", "ALL"):
        summary.append(_run_l1(group))

    all_ok = all(item["passed"] for item in summary)
    out_path = _write_evidence(
        "summary.json",
        {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "requested_layer": layer,
            "group": group or "all",
            "passed": all_ok,
            "results": summary,
        },
    )
    print(f"\n=== VERIFY RUN ({layer}): {'PASS' if all_ok else 'FAIL'} | {out_path.relative_to(ROOT)} ===")
    return 0 if all_ok else 1


# ==================== Subcommand: cleanup ====================


def cmd_cleanup() -> int:
    import shutil

    removed: Dict[str, int] = {
        "profiles": 0,
        "conversations": 0,
        "tasks": 0,
        "single_task_templates": 0,
        "scheduled_tasks": 0,
        "schedule_runs": 0,
        "swarms": 0,
        "swarm_templates": 0,
        "playbooks": 0,
        "playbook_runs": 0,
        "playbook_approvals": 0,
        "alerts": 0,
        "incidents": 0,
        "incident_tasks": 0,
        "lookup_tables": 0,
        "automation_rules": 0,
        "shared_skills": 0,
        "kbs": 0,
        "kb_docs": 0,
    }

    # 1. Remove leftover vrf- profiles via disk + API-safe cleanup
    profiles_dir = BRIDGE_DATA_DIR / "profiles"
    if profiles_dir.exists():
        for d in profiles_dir.iterdir():
            if d.is_dir() and d.name.startswith("vrf-"):
                shutil.rmtree(d, ignore_errors=True)
                removed["profiles"] += 1

    # 1b. Remove leftover vrf- Kanban Swarm board directories
    boards_dir = BRIDGE_DATA_DIR / "kanban" / "boards"
    if boards_dir.exists():
        for d in boards_dir.iterdir():
            if d.is_dir() and d.name.startswith("vrf-"):
                shutil.rmtree(d, ignore_errors=True)
                removed["swarms"] += 1

    # 2. Remove leftover vrf- shared skills
    shared_dir = BRIDGE_DATA_DIR / "shared_skills"
    if shared_dir.exists():
        for f in shared_dir.glob("vrf-*"):
            f.unlink(missing_ok=True)
            removed["shared_skills"] += 1

    # 3. Clean vrf- records in SQLite without ever touching default seed KBs/profiles/playbooks/incidents/alerts
    seed_check: Dict[str, Any] = {
        "profiles_ok": False,
        "kbs_ok": False,
        "playbooks_ok": False,
        "incidents_ok": False,
        "alerts_ok": False,
        "lookup_tables_ok": False,
        "automation_rules_ok": False,
    }
    if DB_PATH.exists():
        conn = sqlite3.connect(str(DB_PATH))
        business = sqlite3.connect(str(BACKEND_DATA_DIR / "business.db") if (BACKEND_DATA_DIR / "business.db").exists() else ":memory:")
        try:
            cur = conn.cursor()
            # Clean vrf- conversations & their messages
            cur.execute(
                "SELECT id FROM conversations WHERE title LIKE 'vrf-%' OR source_id LIKE 'vrf-%'"
            )
            conv_ids = [r[0] for r in cur.fetchall()]
            if conv_ids:
                placeholders = ",".join("?" for _ in conv_ids)
                cur.execute(f"DELETE FROM messages WHERE conversation_id IN ({placeholders})", conv_ids)
                cur.execute(f"DELETE FROM conversations WHERE id IN ({placeholders})", conv_ids)
                removed["conversations"] = len(conv_ids)

            # Clean vrf- tasks (PK column in tasks is `task_id`)
            task_cols = {str(r[1]) for r in cur.execute("PRAGMA table_info(tasks)").fetchall()}
            task_conds = ["idempotency_key LIKE 'vrf-%'"]
            if "title" in task_cols:
                task_conds.append("title LIKE 'vrf-%'")
            if "task_id" in task_cols:
                task_conds.append("task_id LIKE 'vrf-%'")
            cur.execute(f"DELETE FROM tasks WHERE {' OR '.join(task_conds)}")
            removed["tasks"] = cur.rowcount

            cur = business.cursor()
            # Clean vrf- scheduled_tasks & schedule_runs if tables exist
            has_sched_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scheduled_tasks'"
            ).fetchone()
            if has_sched_tbl:
                cur.execute(
                    "SELECT id FROM scheduled_tasks WHERE id LIKE 'vrf-%' OR name LIKE 'vrf-%'"
                )
                sched_ids = [r[0] for r in cur.fetchall()]
                if sched_ids:
                    placeholders = ",".join("?" for _ in sched_ids)
                    has_sruns_tbl = cur.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedule_runs'"
                    ).fetchone()
                    if has_sruns_tbl:
                        cur.execute(
                            f"DELETE FROM schedule_runs WHERE schedule_id IN ({placeholders})",
                            sched_ids,
                        )
                        removed["schedule_runs"] += cur.rowcount
                    cur.execute(
                        f"DELETE FROM scheduled_tasks WHERE id IN ({placeholders})",
                        sched_ids,
                    )
                    removed["scheduled_tasks"] += cur.rowcount

            cur = conn.cursor()
            # Clean vrf- swarm_index rows & any matching board directories (table may not exist on older DBs)
            has_swarm_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='swarm_index'"
            ).fetchone()
            if has_swarm_tbl:
                cur.execute(
                    "SELECT id FROM swarm_index WHERE id LIKE 'vrf-%' OR title LIKE 'vrf-%' OR idempotency_key LIKE 'vrf-%'"
                )
                swarm_ids = [r[0] for r in cur.fetchall()]
                if swarm_ids:
                    for sid in swarm_ids:
                        sdir = boards_dir / sid
                        if sdir.exists():
                            shutil.rmtree(sdir, ignore_errors=True)
                    placeholders = ",".join("?" for _ in swarm_ids)
                    cur.executemany("DELETE FROM kv_state WHERE key=?", [("agno_board:"+sid,) for sid in swarm_ids])
                    cur.execute(f"DELETE FROM swarm_index WHERE id IN ({placeholders})", swarm_ids)
                    removed["swarms"] = max(removed["swarms"], len(swarm_ids))

            # Scrub any vrf- custom swarm_templates & single_task_templates from kv_state JSON
            for kv_key, stat_key in (
                ("swarm_templates", "swarm_templates"),
                ("single_task_templates", "single_task_templates"),
            ):
                tpl_row = cur.execute("SELECT value FROM kv_state WHERE key = ?", (kv_key,)).fetchone()
                if tpl_row:
                    try:
                        tpls = json.loads(tpl_row[0])
                        if isinstance(tpls, list):
                            kept_tpls = [
                                t
                                for t in tpls
                                if isinstance(t, dict)
                                and not str(t.get("id", "")).startswith("vrf-")
                                and not str(t.get("name", "")).startswith("vrf-")
                            ]
                            if len(kept_tpls) != len(tpls):
                                removed[stat_key] += len(tpls) - len(kept_tpls)
                                cur.execute(
                                    "UPDATE kv_state SET value = ? WHERE key = ?",
                                    (json.dumps(kept_tpls, ensure_ascii=False), kv_key),
                                )
                    except Exception:
                        pass

            # Scrub any vrf- custom KBs & documents from kv_state knowledge_bases JSON (never delete the row!)
            row = cur.execute("SELECT value FROM kv_state WHERE key = 'knowledge_bases'").fetchone()
            if row:
                kbs = json.loads(row[0])
                changed = False
                kept_kbs = []
                for kb in kbs:
                    kb_id = str(kb.get("id", ""))
                    kb_name = str(kb.get("name", ""))
                    if kb_id not in SEED_KBS and kb_name.startswith("vrf-"):
                        removed["kbs"] += 1
                        changed = True
                        kb_res_dir = BRIDGE_DATA_DIR / "openviking" / "resources" / kb_id
                        if kb_res_dir.exists():
                            shutil.rmtree(kb_res_dir, ignore_errors=True)
                        continue
                    docs = kb.get("documents") or []
                    kept = [
                        d
                        for d in docs
                        if not (
                            str(d.get("filename", "")).startswith("vrf-")
                            or "vrf-" in str(d.get("filename", "")).lower()
                        )
                    ]
                    if len(kept) != len(docs):
                        removed["kb_docs"] += len(docs) - len(kept)
                        kb["documents"] = kept
                        changed = True
                    kept_kbs.append(kb)
                if changed:
                    cur.execute(
                        "UPDATE kv_state SET value = ? WHERE key = 'knowledge_bases'",
                        (json.dumps(kept_kbs, ensure_ascii=False),),
                    )
                kb_ids = {k.get("id") for k in kept_kbs}
                seed_check["kbs_ok"] = set(SEED_KBS).issubset(kb_ids)

            cur = business.cursor()
            # Clean vrf- playbooks, playbook_versions, playbook_runs, playbook_step_logs, playbook_approvals
            has_pb_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='playbooks'"
            ).fetchone()
            if has_pb_tbl:
                cur.execute(
                    "SELECT id FROM playbooks WHERE (id LIKE 'vrf-%' OR name LIKE 'vrf-%') AND id NOT IN (?, ?)",
                    tuple(SEED_PLAYBOOKS),
                )
                vrf_pb_ids = [r[0] for r in cur.fetchall()]
                has_pbr_tbl = cur.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='playbook_runs'"
                ).fetchone()
                vrf_run_ids: List[str] = []
                if has_pbr_tbl:
                    if vrf_pb_ids:
                        ph = ",".join("?" for _ in vrf_pb_ids)
                        cur.execute(
                            f"SELECT id FROM playbook_runs WHERE id LIKE 'vrf-%' OR idempotency_key LIKE 'vrf-%' OR playbook_id LIKE 'vrf-%' OR playbook_id IN ({ph})",
                            vrf_pb_ids,
                        )
                    else:
                        cur.execute(
                            "SELECT id FROM playbook_runs WHERE id LIKE 'vrf-%' OR idempotency_key LIKE 'vrf-%' OR playbook_id LIKE 'vrf-%'"
                        )
                    vrf_run_ids = [r[0] for r in cur.fetchall()]
                if vrf_run_ids:
                    rph = ",".join("?" for _ in vrf_run_ids)
                    cur.execute(f"DELETE FROM playbook_approvals WHERE run_id IN ({rph}) OR id LIKE 'vrf-%'", vrf_run_ids)
                    removed["playbook_approvals"] += max(0, cur.rowcount)
                    cur.execute(f"DELETE FROM playbook_step_logs WHERE run_id IN ({rph})", vrf_run_ids)
                    cur.execute(f"DELETE FROM playbook_runs WHERE id IN ({rph})", vrf_run_ids)
                    removed["playbook_runs"] += max(0, cur.rowcount)
                if vrf_pb_ids:
                    pph = ",".join("?" for _ in vrf_pb_ids)
                    cur.execute(f"DELETE FROM playbook_versions WHERE playbook_id IN ({pph})", vrf_pb_ids)
                    cur.execute(f"DELETE FROM playbooks WHERE id IN ({pph})", vrf_pb_ids)
                    removed["playbooks"] += max(0, cur.rowcount)
                cur.execute("SELECT id FROM playbooks")
                pb_ids = {r[0] for r in cur.fetchall()}
                seed_check["playbooks_ok"] = set(SEED_PLAYBOOKS).issubset(pb_ids)
            else:
                seed_check["playbooks_ok"] = True

            # Clean vrf- incidents, alerts, artifacts, timeline & links (never touch seed incidents/alerts)
            has_inc_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incidents'"
            ).fetchone()
            if has_inc_tbl:
                cur.execute(
                    "SELECT id FROM incidents WHERE (id LIKE 'vrf-%' OR title LIKE '%vrf-%' OR source_id LIKE 'vrf-%') AND id NOT IN (?, ?)",
                    tuple(SEED_INCIDENTS),
                )
                vrf_inc_ids = [r[0] for r in cur.fetchall()]
                if vrf_inc_ids:
                    iph = ",".join("?" for _ in vrf_inc_ids)
                    # Also clean playbook runs linked exclusively to vrf- incidents
                    has_links_tbl = cur.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_links'"
                    ).fetchone()
                    if has_links_tbl:
                        cur.execute(
                            f"SELECT target_id, meta_json FROM incident_links WHERE incident_id IN ({iph}) AND link_type = 'kb_doc'",
                            vrf_inc_ids,
                        )
                        vrf_kb_filenames: Set[str] = set()
                        for _tid, mjson in cur.fetchall():
                            try:
                                meta_obj = json.loads(mjson or "{}")
                                if isinstance(meta_obj, dict) and meta_obj.get("filename"):
                                    vrf_kb_filenames.add(str(meta_obj["filename"]))
                            except Exception:
                                pass
                        if vrf_kb_filenames:
                            kb_row = conn.execute(
                                "SELECT value FROM kv_state WHERE key = 'knowledge_bases'"
                            ).fetchone()
                            if kb_row:
                                kbs_json = json.loads(kb_row[0])
                                kb_changed = False
                                for kb_obj in kbs_json:
                                    docs_list = kb_obj.get("documents") or []
                                    kept_docs = [
                                        d
                                        for d in docs_list
                                        if str(d.get("filename", "")) not in vrf_kb_filenames
                                    ]
                                    if len(kept_docs) != len(docs_list):
                                        removed["kb_docs"] += len(docs_list) - len(kept_docs)
                                        kb_obj["documents"] = kept_docs
                                        kb_changed = True
                                if kb_changed:
                                    conn.execute(
                                        "UPDATE kv_state SET value = ? WHERE key = 'knowledge_bases'",
                                        (json.dumps(kbs_json, ensure_ascii=False),),
                                    )
                    if has_links_tbl and has_pb_tbl:
                        cur.execute(
                            f"SELECT target_id FROM incident_links WHERE incident_id IN ({iph}) AND link_type = 'playbook_run'",
                            vrf_inc_ids,
                        )
                        linked_runs = [r[0] for r in cur.fetchall() if r[0]]
                        if linked_runs:
                            lph = ",".join("?" for _ in linked_runs)
                            cur.execute(f"DELETE FROM playbook_approvals WHERE run_id IN ({lph})", linked_runs)
                            removed["playbook_approvals"] += max(0, cur.rowcount)
                            cur.execute(f"DELETE FROM playbook_step_logs WHERE run_id IN ({lph})", linked_runs)
                            cur.execute(f"DELETE FROM playbook_runs WHERE id IN ({lph})", linked_runs)
                            removed["playbook_runs"] += max(0, cur.rowcount)
                    for child_tbl in ("incident_artifacts", "incident_timeline", "incident_links", "incident_tasks"):
                        if cur.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (child_tbl,)
                        ).fetchone():
                            cur.execute(f"DELETE FROM {child_tbl} WHERE incident_id IN ({iph})", vrf_inc_ids)
                    cur.execute(f"DELETE FROM incidents WHERE id IN ({iph})", vrf_inc_ids)
                    removed["incidents"] += max(0, cur.rowcount)
                cur.execute("SELECT id FROM incidents")
                inc_ids = {r[0] for r in cur.fetchall()}
                seed_check["incidents_ok"] = set(SEED_INCIDENTS).issubset(inc_ids)
            else:
                seed_check["incidents_ok"] = True

            # Clean standalone vrf- incident checklist tasks (e.g. attached to seed incidents during E2E)
            has_itask_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_tasks'"
            ).fetchone()
            if has_itask_tbl:
                cur.execute(
                    "DELETE FROM incident_tasks WHERE id LIKE 'vrf-%' OR title LIKE '%vrf-%' OR notes LIKE '%vrf-%'"
                )
                removed["incident_tasks"] += max(0, cur.rowcount)

            has_alt_tbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts'"
            ).fetchone()
            if has_alt_tbl:
                cur.execute(
                    "DELETE FROM alerts WHERE (id LIKE 'vrf-%' OR title LIKE '%vrf-%' OR rule_id LIKE 'vrf-%' OR fingerprint LIKE 'vrf-%') AND id NOT IN (?, ?, ?, ?)",
                    tuple(SEED_ALERTS),
                )
                removed["alerts"] += max(0, cur.rowcount)
                cur.execute("SELECT id FROM alerts")
                alt_ids = {r[0] for r in cur.fetchall()}
                seed_check["alerts_ok"] = set(SEED_ALERTS).issubset(alt_ids)
            else:
                seed_check["alerts_ok"] = True

            # Clean vrf- lookup tables & protect 3 baseline seed lookup tables
            has_ltbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_lookup_tables'"
            ).fetchone()
            if has_ltbl:
                cur.execute(
                    "DELETE FROM incident_lookup_tables WHERE (id LIKE 'vrf-%' OR name LIKE '%vrf-%') AND id NOT IN (?, ?, ?)",
                    tuple(SEED_LOOKUP_TABLES),
                )
                removed["lookup_tables"] += max(0, cur.rowcount)
                cur.execute("SELECT id FROM incident_lookup_tables")
                ltbl_ids = {r[0] for r in cur.fetchall()}
                seed_check["lookup_tables_ok"] = set(SEED_LOOKUP_TABLES).issubset(ltbl_ids)
            else:
                seed_check["lookup_tables_ok"] = True

            # Clean vrf- automation rules & protect 3 baseline seed rules
            has_rtbl = cur.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_automation_rules'"
            ).fetchone()
            if has_rtbl:
                cur.execute(
                    "DELETE FROM incident_automation_rules WHERE (id LIKE 'vrf-%' OR name LIKE '%vrf-%') AND id NOT IN (?, ?, ?)",
                    tuple(SEED_AUTOMATION_RULES),
                )
                removed["automation_rules"] += max(0, cur.rowcount)
                cur.execute("SELECT id FROM incident_automation_rules")
                rtbl_ids = {r[0] for r in cur.fetchall()}
                seed_check["automation_rules_ok"] = set(SEED_AUTOMATION_RULES).issubset(rtbl_ids)
            else:
                seed_check["automation_rules_ok"] = True

            conn.commit()
            for table in ("agent_tool_permissions", "gateway_audit"):
                if business.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",(table,)).fetchone():
                    business.execute(f"DELETE FROM {table} WHERE profile LIKE 'vrf-%'")
            business.commit()
        finally:
            conn.close()
            business.close()

    # Clean vrf- DBOS workflow records in dbos_playbooks.sqlite if present
    dbos_db = BACKEND_DATA_DIR / "workflows" / "dbos_playbooks.sqlite"
    if dbos_db.exists():
        try:
            dconn = sqlite3.connect(str(dbos_db))
            try:
                dcur = dconn.cursor()
                for tbl in ("operation_outputs", "workflow_events", "streams", "workflow_status"):
                    has_t = dcur.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                    ).fetchone()
                    if has_t:
                        dcur.execute(f"DELETE FROM {tbl} WHERE workflow_uuid LIKE '%vrf-%'")
                dconn.commit()
            finally:
                dconn.close()
        except Exception:
            pass

    # Verify seed profiles & static Distribution catalog still exist intact on disk
    seed_check["profiles_ok"] = all((profiles_dir / p).is_dir() for p in SEED_PROFILES)
    catalog_dir = ROOT / "profiles_catalog"
    seed_check["catalog_ok"] = all(
        (catalog_dir / slug / "distribution.yaml").is_file()
        for slug in (
            "incident-triage",
            "sec-product-ops",
            "biz-consult",
            "phishing-analyst",
            "vuln-assessor",
            "threat-hunter",
        )
    )

    ok = (
        seed_check["profiles_ok"]
        and seed_check["kbs_ok"]
        and seed_check["catalog_ok"]
        and seed_check["playbooks_ok"]
        and seed_check["incidents_ok"]
        and seed_check["alerts_ok"]
        and seed_check["lookup_tables_ok"]
        and seed_check["automation_rules_ok"]
    )
    report = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "passed": ok,
        "removed": removed,
        "seed_integrity": seed_check,
    }
    out_path = _write_evidence("cleanup.json", report)
    print(f"[cleanup] {'PASS' if ok else 'FAIL'} | removed={removed} | seeds={seed_check} | {out_path.relative_to(ROOT)}")
    return 0 if ok else 1


# ==================== Subcommand: check-diff (Lightweight L5) ====================


def cmd_check_diff(diff_range: str, files_arg: str = "") -> int:
    changed_files: Set[str] = set()
    git_available = (ROOT / ".git").exists()

    if files_arg:
        for item in files_arg.split(","):
            item = item.strip()
            if item:
                changed_files.add(item)
    elif git_available:
        cmds = (
            [["git", "diff", "--name-only", diff_range]]
            if diff_range
            else [
                ["git", "diff", "--name-only"],
                ["git", "diff", "--cached", "--name-only"],
                ["git", "ls-files", "--others", "--exclude-standard"],
            ]
        )
        for c in cmds:
            rc, out, _ = _run_cmd(c)
            if rc == 0:
                for line in out.splitlines():
                    line = line.strip()
                    if line:
                        changed_files.add(line)

    affected_domains: Set[str] = set()
    recommended_layers: Set[str] = set()
    unmapped_code_files: List[str] = []

    # Retired modules have no active domain mapping. Their removal still needs full coverage.
    deleted_files: Set[str] = set()
    if git_available and not files_arg:
        rc, out, _ = _run_cmd(["git", "diff", "--name-only", "--diff-filter=D", diff_range or "HEAD"])
        if rc == 0:
            deleted_files = set(out.splitlines())
    removed_sources = []
    for f in sorted(changed_files):
        if f in deleted_files and f.endswith((".ts", ".tsx", ".vue", ".py", ".sh", ".yml", ".yaml", ".mk")):
            removed_sources.append(f)
            for domain, _, layers in DOMAIN_RULES:
                affected_domains.add(domain)
                recommended_layers.update(layers)
            continue
        if (f.startswith((".verification/", "docs/", "artifacts/", "tests/", "scripts/verify.py")) and f != "docs/agno-runtime-plan-v1.md") or f.endswith("__init__.py"):
            continue
        matched = False
        for domain, prefixes, layers in DOMAIN_RULES:
            if any(f == p or f.startswith(p) for p in prefixes):
                affected_domains.add(domain)
                recommended_layers.update(layers)
                matched = True
        if not matched and (
            f == "Makefile"
            or f.endswith((".ts", ".tsx", ".vue", ".py", ".sh", ".yml", ".yaml", ".mk"))
            or f.startswith(("docker/", ".env"))
        ):
            unmapped_code_files.append(f)

    domains_list = sorted(affected_domains)
    l1_domains = [d for d in domains_list if d != "deploy"]
    layers_list = [l for l in ("L0", "L3", "L4", "L1") if l in recommended_layers]
    suggested_cmds: List[str] = []
    if "L0" in layers_list:
        suggested_cmds.append("python3 scripts/verify.py run --layer L0")
    if "L3" in layers_list:
        suggested_cmds.append("python3 scripts/verify.py doctor")
    if "L4" in layers_list:
        suggested_cmds.append("python3 scripts/verify.py run --layer L4")
    if "L1" in layers_list and l1_domains:
        grp = f" --group {','.join(l1_domains)}"
        suggested_cmds.append(f"python3 scripts/verify.py run --layer L1{grp}")

    plan = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "git_repo_detected": git_available,
        "changed_files": sorted(changed_files),
        "changed_files_count": len(changed_files),
        "affected_domains": domains_list,
        "recommended_layers": layers_list,
        "suggested_commands": suggested_cmds,
        "removed_sources": removed_sources,
        "potential_map_drift_files": unmapped_code_files,
    }
    out_path = _write_evidence("diff_plan.json", plan)
    print(f"[L5 check-diff] changed={len(changed_files)} | domains={domains_list} | layers={layers_list}")
    if not git_available and not files_arg:
        print("  Note: No .git directory in workspace; pass --files path1,path2 to compute targeted plan.")
    elif suggested_cmds:
        print("  Recommended commands:")
        for sc in suggested_cmds:
            print(f"    $ {sc}")
    else:
        print("  No core app source files changed; no layer rerun required.")
    if unmapped_code_files:
        print(f"  [Map Drift Notice] Unmapped source files (consider updating .verification/features.md): {unmapped_code_files}")
    print(f"  evidence: {out_path.relative_to(ROOT)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="SecOps v1.2 Minimal Verification CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="L3 runtime health check")

    p_run = sub.add_parser("run", help="Run verification layers")
    p_run.add_argument("--layer", default="all", choices=["L0", "L1", "L3", "L4", "all"])
    p_run.add_argument("--group", default="", help="Optional comma-separated L1 groups")

    sub.add_parser("cleanup", help="Clean vrf-* test residues and verify seed integrity")

    p_diff = sub.add_parser("check-diff", help="Lightweight L5 diff-to-layer mapper")
    p_diff.add_argument("--range", dest="diff_range", default="", help="Optional git diff range (e.g. HEAD~1..HEAD)")
    p_diff.add_argument("--files", dest="files_arg", default="", help="Comma-separated changed file paths (works without .git)")

    args = parser.parse_args()
    if args.command == "doctor":
        return cmd_doctor()
    if args.command == "run":
        return cmd_run(args.layer, args.group)
    if args.command == "cleanup":
        return cmd_cleanup()
    if args.command == "check-diff":
        return cmd_check_diff(args.diff_range, args.files_arg)
    return 2


if __name__ == "__main__":
    sys.exit(main())
