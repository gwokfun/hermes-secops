"""
SecOps v1.2 Full-Stack Automated Verification Test Suite.

Validates the live end-to-end stack:
  Express Proxy (3000) -> FastAPI Platform Backend (18080, BRIDGE_MODE=remote)
  -> Standalone Agent-Bridge (19000) -> Agno SDK
  -> Local Fake OpenAI LLM (18999) + Real Git Snapshots + SQLite Persistence.

Usage:
  .venv/bin/python tests/test_v12_e2e.py
"""

import argparse
import asyncio
import json
import os
import re
import socket
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional

import httpx
import websockets

BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:3000")
WS_BASE_URL = BASE_URL.replace("http://", "ws://", 1).replace("https://", "wss://", 1)
BRIDGE_URL = os.getenv("TEST_BRIDGE_URL", "http://127.0.0.1:19000")
BRIDGE_DATA_DIR = Path(os.getenv("BRIDGE_DATA_DIR", Path(__file__).resolve().parents[1] / ".runtime_data" / "bridge"))


@dataclass
class CaseResult:
    case_id: str
    suite: str
    title: str
    passed: bool
    duration_ms: int
    detail: str = ""
    error: str = ""


class TestRunner:
    def __init__(self) -> None:
        self.results: List[CaseResult] = []
        self.ctx: dict[str, Any] = {}

    async def run_case(
        self,
        case_id: str,
        suite: str,
        title: str,
        fn: Callable[[httpx.AsyncClient], Coroutine[Any, Any, str]],
        client: httpx.AsyncClient,
    ) -> None:
        t0 = time.perf_counter()
        try:
            detail = await fn(client)
            ms = int((time.perf_counter() - t0) * 1000)
            self.results.append(CaseResult(case_id, suite, title, True, ms, detail=detail or "OK"))
            print(f"  [PASS] {case_id} ({ms}ms) - {title} | {detail}")
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            err_msg = f"{type(exc).__name__}: {exc}"
            self.results.append(CaseResult(case_id, suite, title, False, ms, error=err_msg))
            print(f"  [FAIL] {case_id} ({ms}ms) - {title} | {err_msg}")


runner = TestRunner()


# ==================== Suite A: Health & RBAC ====================


async def tc_a1_health(client: httpx.AsyncClient) -> str:
    r = await client.get("/api/health")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["version"] == "1.2.0", data
    assert data["bridge_mode"] == "remote", data
    assert str(data.get("python_version", "")).startswith("3.14."), data
    assert data.get("agno_locked_version") == "3.3.3", data
    assert data.get("openviking_locked_version") == "0.5.6.2", data
    async with httpx.AsyncClient(base_url=BRIDGE_URL, timeout=10.0) as bc:
        bh = (await bc.get("/bridge/health")).json()
        assert bh["status"] == "ok", bh
        assert str(bh.get("python_version", "")).startswith("3.14."), bh
        assert bh.get("agno_version") == "3.3.3", bh
        assert bh.get("openviking_locked_version") == "0.5.6.2", bh
        assert bh.get("openviking_mode") in ("embedded", "remote"), bh
        assert bh.get("openviking_status") in ("embedded", "connected", "unreachable"), bh
        assert bh["engine"] == "agno" and bh["agno_version"] == "3.3.3"
        runner.ctx["engine"] = bh["engine"]
    return (
        f"bridge_mode={data['bridge_mode']}, py={bh['python_version']}, "
        f"engine={bh['engine']}, ov={bh['openviking_mode']}/{bh['openviking_status']}"
    )


async def tc_a2_me(client: httpx.AsyncClient) -> str:
    r = await client.get("/api/v1/me")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["user"]["role"] == "platform_admin", data
    assert data["max_upload_mb"] == 50, data
    return f"user={data['user']['user_id']}, role={data['user']['role']}"


async def tc_a3_rbac(client: httpx.AsyncClient) -> str:
    # readonly cannot mutate profile or provider
    r1 = await client.patch(
        "/api/v1/profiles/biz-consult",
        headers={"X-Dev-Role": "readonly"},
        json={"description": "should fail"},
    )
    assert r1.status_code == 403 and r1.json()["code"] == "FORBIDDEN", (r1.status_code, r1.text)

    r2 = await client.post(
        "/api/v1/providers/apply",
        headers={"X-Dev-Role": "agent_admin", "X-Dev-Allowed-Profiles": "biz-consult"},
        json={"provider_id": "prov-internal-gateway", "api_key": "", "target_profiles": ["biz-consult"]},
    )
    assert r2.status_code == 403 and r2.json()["code"] == "FORBIDDEN", (r2.status_code, r2.text)

    # agent_admin allowed only biz-consult -> forbidden on incident-triage
    r3 = await client.patch(
        "/api/v1/profiles/incident-triage",
        headers={"X-Dev-Role": "agent_admin", "X-Dev-Allowed-Profiles": "biz-consult"},
        json={"description": "cross-profile forbidden"},
    )
    assert r3.status_code == 403, (r3.status_code, r3.text)

    # agent_admin allowed biz-consult -> succeeds on biz-consult
    orig = (await client.get("/api/v1/profiles/biz-consult")).json()["profile"]["description"]
    r4 = await client.patch(
        "/api/v1/profiles/biz-consult",
        headers={"X-Dev-Role": "agent_admin", "X-Dev-Allowed-Profiles": "biz-consult"},
        json={"description": orig},
    )
    assert r4.status_code == 200, (r4.status_code, r4.text)

    # readonly cannot access deferred tasks or runtime ops endpoints
    r5 = await client.get("/api/v1/tasks", headers={"X-Dev-Role": "readonly"})
    assert r5.status_code == 403 and r5.json()["code"] == "FORBIDDEN", (r5.status_code, r5.text)
    r6 = await client.get("/api/v1/runtime/processes", headers={"X-Dev-Role": "readonly"})
    assert r6.status_code == 403 and r6.json()["code"] == "FORBIDDEN", (r6.status_code, r6.text)
    return "readonly=403(mutate/tasks/runtime), agent_admin cross-profile=403, allowed=200"


async def tc_a4_bridge_token(client: httpx.AsyncClient) -> str:
    async with httpx.AsyncClient(base_url=BRIDGE_URL, timeout=10.0) as bc:
        r_missing = await bc.get("/api/v1/profiles")
        assert r_missing.status_code == 401, (r_missing.status_code, r_missing.text)
        r_wrong = await bc.get("/api/v1/profiles", headers={"X-Bridge-Token": "wrong-token"})
        assert r_wrong.status_code == 401, (r_wrong.status_code, r_wrong.text)
    return "missing/wrong X-Bridge-Token rejected with 401"


# ==================== Suite B: Profiles (1 Agent = 1 Profile) ====================


async def tc_b1_seed_profiles(client: httpx.AsyncClient) -> str:
    r = await client.get("/api/v1/profiles")
    assert r.status_code == 200, r.text
    items = r.json()["items"]
    names = [p["name"] for p in items]
    assert names[:3] == ["incident-triage", "sec-product-ops", "biz-consult"], names
    by_name = {p["name"]: p for p in items}
    assert by_name["incident-triage"]["tier"] == "resident"
    assert by_name["sec-product-ops"]["tier"] == "on_demand"
    assert by_name["biz-consult"]["tier"] == "on_demand"
    # Verify no lightweight agent mode fields remain
    assert all("mode" not in p for p in items)
    return f"3 finalized profiles verified: {names[:3]}"


async def tc_b2_create_and_slug_guard(client: httpx.AsyncClient) -> str:
    # Path traversal slug must be rejected
    bad = await client.post(
        "/api/v1/profiles",
        json={"name": "../evil-path", "display_name": "Bad"},
    )
    assert bad.status_code == 400 and bad.json()["code"] == "BAD_REQUEST", (bad.status_code, bad.text)

    slug = f"vrf-prof-{int(time.time()) % 100000}"
    r = await client.post(
        "/api/v1/profiles",
        json={
            "name": slug,
            "display_name": "vrf-临时研判助手",
            "description": "自动化测试临时 Profile",
            "tier": "on_demand",
            "task_concurrency_limit": 2,
        },
    )
    assert r.status_code == 200, r.text
    runner.ctx["qa_profile"] = slug
    pdir = BRIDGE_DATA_DIR / "profiles" / slug
    assert all((pdir / path).is_file() for path in ("AGENTS.md", "SOUL.md", "profile_meta.json", "mcp_servers.json"))
    assert not (pdir / "config.yaml").exists()
    assert json.loads((pdir / "profile_meta.json").read_text())["name"] == slug
    return f"traversal=400, created={slug} with prompts and profile metadata"


async def tc_b3_update_prompts(client: httpx.AsyncClient) -> str:
    slug = runner.ctx["qa_profile"]
    marker = "# QA Custom Agents Instructions\n- Verify disk persistence.\n"
    r = await client.put(
        f"/api/v1/profiles/{slug}/prompts",
        json={"agents_md": marker, "soul_md": "# QA Soul\nStrict readonly."},
    )
    assert r.status_code == 200, r.text
    on_disk = (BRIDGE_DATA_DIR / "profiles" / slug / "AGENTS.md").read_text(encoding="utf-8")
    assert on_disk == marker, on_disk
    return f"AGENTS.md/SOUL.md persisted on disk for {slug}"


async def tc_b4_high_risk_tool_audit(client: httpx.AsyncClient) -> str:
    slug = runner.ctx["qa_profile"]
    r = await client.patch(
        f"/api/v1/profiles/{slug}",
        json={"enabled_toolsets": ["openviking_search", "terminal"]},
    )
    assert r.status_code == 200, r.text
    audits = (await client.get("/api/v1/audit/management")).json()["items"]
    matched = [a for a in audits if a["profile"] == slug and a["high_risk"] is True]
    assert matched, f"Expected high_risk mgmt_audit for {slug}"
    return f"high_risk mgmt_audit recorded ({matched[0]['id']})"


async def tc_b5_restart_and_delete_profile(client: httpx.AsyncClient) -> str:
    slug = runner.ctx["qa_profile"]
    rr = await client.post(f"/api/v1/profiles/{slug}/restart")
    assert rr.status_code == 200, rr.text
    rt = rr.json()["profile"]["runtime"]
    assert rt["status"] == "running" and rt["pid"] is None and rt["memory_rss_mb"]==0, rt

    dr = await client.delete(f"/api/v1/profiles/{slug}")
    assert dr.status_code == 200, dr.text
    check = await client.get(f"/api/v1/profiles/{slug}")
    assert check.status_code == 404, check.status_code
    return f"restarted PID={rt['pid']} then cleanly deleted {slug}"


async def tc_b6_profile_native_distribution_and_upstream_sync(client: httpx.AsyncClient) -> str:
    # 1. RBAC guard: readonly & agent_admin cannot list native profiles
    for role in ("readonly", "agent_admin"):
        r_forbid = await client.get("/api/v1/profiles/native", headers={"X-Dev-Role": role})
        assert r_forbid.status_code == 403 and r_forbid.json()["code"] == "FORBIDDEN", (
            role,
            r_forbid.status_code,
            r_forbid.text,
        )

    # 2. platform_admin fetches real on-disk native profiles (6 catalog Distribution + local directories)
    r_nat = await client.get("/api/v1/profiles/native")
    assert r_nat.status_code == 200, r_nat.text
    nat_payload = r_nat.json()
    items = nat_payload.get("items") or []
    summary = nat_payload.get("summary") or {}
    assert summary.get("catalog_count", 0) >= 6, nat_payload
    by_id = {i["source_id"]: i for i in items}
    assert "catalog:phishing-analyst" in by_id, by_id.keys()
    phishing_item = by_id["catalog:phishing-analyst"]

    # 3. Path traversal & adopt_native slug mismatch must be rejected with 400
    r_bad_path = await client.post(
        "/api/v1/profiles",
        json={
            "name": "vrf-prof-badadopt",
            "display_name": "vrf-非法纳管",
            "creation_mode": "adopt_native",
            "source_ref": "bridge:../etc",
        },
    )
    assert r_bad_path.status_code == 400 and r_bad_path.json()["code"] == "BAD_REQUEST", (
        r_bad_path.status_code,
        r_bad_path.text,
    )
    r_bad_mismatch = await client.post(
        "/api/v1/profiles",
        json={
            "name": "vrf-prof-renamed",
            "display_name": "vrf-改名纳管应被拒绝",
            "creation_mode": "adopt_native",
            "source_ref": "catalog:phishing-analyst",
        },
    )
    assert r_bad_mismatch.status_code == 400 and r_bad_mismatch.json()["code"] == "BAD_REQUEST", (
        r_bad_mismatch.status_code,
        r_bad_mismatch.text,
    )

    ts = int(time.time()) % 100000
    created_slugs: List[tuple[str, bool]] = []
    try:
        # 4. Derive from real on-disk catalog Distribution profile (catalog:phishing-analyst)
        drv_slug = f"vrf-prof-drv-{ts}"
        r_drv = await client.post(
            "/api/v1/profiles",
            json={
                "name": drv_slug,
                "display_name": "vrf-钓鱼研判派生",
                "description": phishing_item["prefill"]["description"],
                "tier": "on_demand",
                "task_concurrency_limit": 2,
                "creation_mode": "derive",
                "source_ref": "catalog:phishing-analyst",
            },
        )
        assert r_drv.status_code == 200, r_drv.text
        created_slugs.append((drv_slug, True))
        drv_prof = r_drv.json()["profile"]
        assert drv_prof["lineage_mode"] == "derived", drv_prof
        assert drv_prof["derived_from"] == "phishing-analyst", drv_prof
        assert drv_prof["bound_kb_ids"] == ["kb-soc-runbooks"], drv_prof["bound_kb_ids"]
        # Independent empty OpenViking memory namespace
        drv_mem = (await client.get(f"/api/v1/profiles/{drv_slug}/memories")).json()
        assert drv_mem["viking_uri"] == f"viking://user/{drv_slug}/memories/", drv_mem
        assert drv_mem["items"] == [], drv_mem
        # Shared .env inherited with 0600 permissions and zero service tokens
        drv_env = BRIDGE_DATA_DIR / "profiles" / drv_slug / ".env"
        if drv_env.exists():
            assert (os.stat(drv_env).st_mode & 0o777) == 0o600
            env_txt = drv_env.read_text(encoding="utf-8")
            assert "BRIDGE_SERVICE_TOKEN" not in env_txt and "OPENVIKING_API_KEY" not in env_txt

        # 5. Check per-module upstream diff API & detach_lineage action on derived profile
        r_diff = await client.get(f"/api/v1/profiles/{drv_slug}/upstream-diff")
        assert r_diff.status_code == 200, r_diff.text
        diff_data = r_diff.json().get("diff") or {}
        assert {"prompts", "tools_mcp", "skills"}.issubset(diff_data.keys()), diff_data.keys()
        assert diff_data["lineage_mode"] == "derived", diff_data

        r_detach = await client.post(
            f"/api/v1/profiles/{drv_slug}/upstream-action",
            json={"action": "detach_lineage"},
        )
        assert r_detach.status_code == 200, r_detach.text
        assert r_detach.json()["profile"]["lineage_mode"] == "standalone", r_detach.json()

        assert all(i["source_scope"] in {"catalog_distribution", "bridge_profiles_dir", "platform_profiles"} for i in items)
        rejected = await client.post("/api/v1/profiles", json={
            "creation_mode": "derive", "name": "vrf-unsupported-source", "display_name": "invalid",
            "source_ref": "external:default",
        })
        assert rejected.status_code == 400, rejected.text
    finally:
        for s, del_files in created_slugs:
            q = "?delete_files=true" if del_files else ""
            await client.delete(f"/api/v1/profiles/{s}{q}")

    return (
        f"native={summary.get('catalog_count', 0)} catalog/{len(items)} total, "
        f"derived={drv_slug}(diff+detach_ok)"
    )


async def tc_b7_profile_upstream_diff_selective_sync_and_rbac(client: httpx.AsyncClient) -> str:
    ts = int(time.time() * 1000) % 1000000
    slug = f"vrf-prof-sync-{ts}"
    created = False
    try:
        # 1. Derive a temporary profile from real catalog Distribution phishing-analyst
        r_cr = await client.post(
            "/api/v1/profiles",
            json={
                "name": slug,
                "display_name": "vrf-上游同步实机验证",
                "tier": "on_demand",
                "task_concurrency_limit": 2,
                "creation_mode": "derive",
                "source_ref": "catalog:phishing-analyst",
            },
        )
        assert r_cr.status_code == 200, r_cr.text
        created = True
        orig_agents = r_cr.json()["profile"]["agents_md"]

        # 2. RBAC enforcement on upstream-diff / upstream-sync / upstream-action
        ro_hdrs = {"X-Dev-Role": "readonly"}
        assert (await client.get(f"/api/v1/profiles/{slug}/upstream-diff", headers=ro_hdrs)).status_code == 403
        assert (
            await client.post(
                f"/api/v1/profiles/{slug}/upstream-sync",
                headers=ro_hdrs,
                json={"sync_agents_md": True},
            )
        ).status_code == 403
        assert (
            await client.post(
                f"/api/v1/profiles/{slug}/upstream-action",
                headers=ro_hdrs,
                json={"action": "ignore_version"},
            )
        ).status_code == 403

        cross_hdrs = {"X-Dev-Role": "agent_admin", "X-Dev-Allowed-Profiles": "biz-consult"}
        assert (await client.get(f"/api/v1/profiles/{slug}/upstream-diff", headers=cross_hdrs)).status_code == 403
        assert (
            await client.post(
                f"/api/v1/profiles/{slug}/upstream-sync",
                headers=cross_hdrs,
                json={"sync_agents_md": True},
            )
        ).status_code == 403

        # 3. Mutate AGENTS.md & SOUL.md locally, trim enabled_toolsets so upstream has pending tool diff, & add local custom MCP
        local_agents_marker = "# VRF Local Agents Override\nTemporary local edit.\n"
        local_soul_marker = "# VRF Local Soul Override\nKeep custom executive tone.\n"
        r_pr = await client.put(
            f"/api/v1/profiles/{slug}/prompts",
            json={"agents_md": local_agents_marker, "soul_md": local_soul_marker},
        )
        assert r_pr.status_code == 200, r_pr.text

        r_tl = await client.patch(
            f"/api/v1/profiles/{slug}",
            json={"enabled_toolsets": ["openviking_search"]},
        )
        assert r_tl.status_code == 200, r_tl.text

        r_mcp = await client.post(
            f"/api/v1/profiles/{slug}/mcp-servers",
            json={
                "name": "vrf-本地私有MCP",
                "category": "SIEM",
                "transport": "http",
                "target": "http://127.0.0.1:19988/mcp",
                "tools": ["query_vrf_local"],
            },
        )
        assert r_mcp.status_code == 200, r_mcp.text
        local_mcp_id = r_mcp.json()["server"]["id"]

        # 4. Inspect upstream-diff canonical top-level schema & protected local MCP
        r_diff = await client.get(f"/api/v1/profiles/{slug}/upstream-diff")
        assert r_diff.status_code == 200, r_diff.text
        diff = r_diff.json().get("diff") or {}
        assert "modules" not in diff, diff.keys()
        for k in ("prompts", "tools_mcp", "skills"):
            assert k in diff and isinstance(diff[k], dict), (k, diff)
        assert diff["prompts"]["agents_md"]["status"] == "local_only_modified", diff["prompts"]["agents_md"]
        assert diff["prompts"]["soul_md"]["status"] == "local_only_modified", diff["prompts"]["soul_md"]
        assert diff["tools_mcp"]["tools"]["has_change"] is True and len(diff["tools_mcp"]["tools"]["added"]) >= 1
        assert diff["has_updates"] is True and diff["pending_count"] >= 1
        protected_ids = {m["id"] for m in diff["tools_mcp"]["protected_local_mcps"]}
        assert local_mcp_id in protected_ids, diff["tools_mcp"]["protected_local_mcps"]

        # Also check structured diff_lines item shape on seed incident-triage if any prompt diff lines exist
        r_it_diff = await client.get("/api/v1/profiles/incident-triage/upstream-diff")
        assert r_it_diff.status_code == 200, r_it_diff.text
        it_diff = r_it_diff.json()["diff"]
        for pkey in ("agents_md", "soul_md"):
            for dl in it_diff["prompts"][pkey].get("diff_lines") or []:
                assert isinstance(dl, dict) and set(dl.keys()) == {"type", "text"}, dl

        # 5. Empty upstream-sync selection must fail with 400 BAD_REQUEST
        r_empty = await client.post(
            f"/api/v1/profiles/{slug}/upstream-sync",
            json={
                "sync_agents_md": False,
                "sync_soul_md": False,
                "sync_tools": False,
                "mcp_ids": [],
                "skill_ids": [],
            },
        )
        assert r_empty.status_code == 400 and r_empty.json()["code"] == "BAD_REQUEST", (
            r_empty.status_code,
            r_empty.text,
        )

        # 6. Selective sync: ONLY AGENTS.md + tools (keep custom SOUL.md & local MCP untouched)
        r_sync = await client.post(
            f"/api/v1/profiles/{slug}/upstream-sync",
            json={
                "sync_agents_md": True,
                "sync_soul_md": False,
                "sync_tools": True,
                "mcp_ids": [],
                "skill_ids": [],
            },
        )
        assert r_sync.status_code == 200, r_sync.text
        sync_body = r_sync.json()
        sync_meta = sync_body["sync"]
        prof_after = sync_body["profile"]
        assert sync_meta["pre_snapshot_id"] and sync_meta["post_snapshot_id"], sync_meta
        assert sync_meta["applied"]["agents_md"] is True and sync_meta["applied"]["soul_md"] is False
        assert sync_meta["applied"]["tools"] is True
        assert prof_after["agents_md"] == orig_agents
        assert prof_after["soul_md"] == local_soul_marker
        assert any(m["id"] == local_mcp_id for m in prof_after["mcp_servers"]), prof_after["mcp_servers"]
        assert sync_meta["remaining_diff"]["tools_mcp"]["tools"]["has_change"] is False

        snaps = (await client.get("/api/v1/snapshots")).json()["items"]
        snap_ids = {s["id"] for s in snaps}
        assert sync_meta["pre_snapshot_id"] in snap_ids and sync_meta["post_snapshot_id"] in snap_ids

        # 7. upstream-action: invalid -> 400; ignore_version -> ignored=True; detach_lineage -> standalone & diff=404
        r_bad_act = await client.post(
            f"/api/v1/profiles/{slug}/upstream-action",
            json={"action": "unknown_action"},
        )
        assert r_bad_act.status_code == 400, (r_bad_act.status_code, r_bad_act.text)

        r_ign = await client.post(
            f"/api/v1/profiles/{slug}/upstream-action",
            json={"action": "ignore_version"},
        )
        assert r_ign.status_code == 200 and r_ign.json().get("ignored_version"), r_ign.text
        diff_after_ign = (await client.get(f"/api/v1/profiles/{slug}/upstream-diff")).json()["diff"]
        assert diff_after_ign["ignored"] is True, diff_after_ign

        r_det = await client.post(
            f"/api/v1/profiles/{slug}/upstream-action",
            json={"action": "detach_lineage"},
        )
        assert r_det.status_code == 200 and r_det.json()["profile"]["lineage_mode"] == "standalone", r_det.text
        r_after_det = await client.get(f"/api/v1/profiles/{slug}/upstream-diff")
        assert r_after_det.status_code == 404 and r_after_det.json()["code"] == "NOT_FOUND", (
            r_after_det.status_code,
            r_after_det.text,
        )
    finally:
        if created:
            await client.delete(f"/api/v1/profiles/{slug}?delete_files=true")

    return f"selective sync(AGENTS+tools, protected SOUL+local MCP), pre/post snapshots, RBAC 403, & ignore/detach->404 ok ({slug})"


# ==================== Suite C: Conversations, Deep-Link & WS Streaming ====================


async def tc_c1_deeplink_conversation(client: httpx.AsyncClient) -> str:
    r = await client.post(
        "/api/v1/conversations",
        json={
            "profile": "incident-triage",
            "source_type": "alert",
            "source_id": "vrf-ALERT-2026-888",
        },
    )
    assert r.status_code == 200, r.text
    conv = r.json()["conversation"]
    assert conv["source_type"] == "alert" and conv["source_id"] == "vrf-ALERT-2026-888"
    assert conv["last_seq"] == 1
    msgs = (await client.get(f"/api/v1/conversations/{conv['id']}/messages?after_seq=0")).json()["items"]
    assert len(msgs) == 1 and "vrf-ALERT-2026-888" in (msgs[0]["content"] or "")
    runner.ctx["qa_conv_id"] = conv["id"]
    return f"conv={conv['id']} prefilled alert context (seq=1)"


async def tc_c2_ws_streaming_agno(client: httpx.AsyncClient) -> str:
    conv_id = runner.ctx["qa_conv_id"]
    # Wait for resident incident-triage if still warming up
    for _ in range(40):
        procs = (await client.get("/api/v1/runtime/processes")).json()["items"]
        it = next(p for p in procs if p["profile"] == "incident-triage")
        if it["status"] == "running":
            break
        await asyncio.sleep(0.5)

    uri = f"{WS_BASE_URL}/ws/v1/conversations/{conv_id}?after_seq=1"
    deltas: List[str] = []
    seqs: List[int] = []
    async with websockets.connect(uri, open_timeout=10) as ws:
        ready = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ready["type"] == "status" and ready["state"] == "ready", ready

        await ws.send(json.dumps({"type": "ping"}))
        pong = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert pong["type"] == "pong", pong

        await ws.send(json.dumps({"type": "send_message", "text": "请研判主机 10.20.14.88 异常外联（标记 VRF_TURN1_CTX）"}))
        while True:
            ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=60))
            if "seq" in ev:
                seqs.append(ev["seq"])
            if ev["type"] == "text_delta":
                deltas.append(ev["delta"])
            elif ev["type"] == "error":
                raise AssertionError(f"WS returned error frame: {ev}")
            elif ev["type"] == "turn_end":
                break

        # Turn 2 in same conversation to verify multi-turn context continuity without leaking prompt tags
        turn2_deltas: List[str] = []
        await ws.send(json.dumps({"type": "send_message", "text": "继续：基于上一轮研判总结建议动作"}))
        while True:
            ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=60))
            if "seq" in ev:
                seqs.append(ev["seq"])
            if ev["type"] == "text_delta":
                turn2_deltas.append(ev["delta"])
            elif ev["type"] == "error":
                raise AssertionError(f"WS Turn 2 error frame: {ev}")
            elif ev["type"] == "turn_end":
                break

    full_text = "".join(deltas)
    turn2_text = "".join(turn2_deltas)
    assert len(full_text) > 20 and len(turn2_text) > 15, (full_text, turn2_text)
    # Verify monotonic seq
    assert all(seqs[i] <= seqs[i + 1] for i in range(len(seqs) - 1)), seqs
    # Verify SQLite persistence matches & clean user message storage
    hist = (await client.get(f"/api/v1/conversations/{conv_id}/messages?after_seq=0")).json()
    assert len(hist["items"]) >= 5, hist
    user_msgs = [m for m in hist["items"] if m["role"] == "user"]
    assert all("<conversation_history" not in (m.get("content") or "") for m in user_msgs), user_msgs
    runner.ctx["qa_conv_last_seq"] = hist["last_seq"]
    return f"2 turns streamed ({len(full_text)}+{len(turn2_text)} chars), persisted last_seq={hist['last_seq']}"


async def tc_c3_ws_after_seq_replay(client: httpx.AsyncClient) -> str:
    conv_id = runner.ctx["qa_conv_id"]
    uri = f"{WS_BASE_URL}/ws/v1/conversations/{conv_id}?after_seq=1"
    replayed_seqs: List[int] = []
    async with websockets.connect(uri, open_timeout=10) as ws:
        while True:
            ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            if ev["type"] == "status" and ev.get("state") == "ready":
                break
            replayed_seqs.append(ev["seq"])
    assert len(replayed_seqs) >= 1, "Expected replayed assistant message(s) for seq > 1"
    assert all(s > 1 for s in replayed_seqs), replayed_seqs
    return f"replayed seqs={replayed_seqs} (all > after_seq=1)"


async def tc_c4_ondemand_cold_start(client: httpx.AsyncClient) -> str:
    r = await client.post(
        "/api/v1/conversations",
        json={"profile": "sec-product-ops", "title": "vrf-按需冷启验证"},
    )
    assert r.status_code == 200, r.text
    conv_id = r.json()["conversation"]["id"]
    runner.ctx["qa_ondemand_conv_id"] = conv_id

    uri = f"{WS_BASE_URL}/ws/v1/conversations/{conv_id}?after_seq=0"
    saw_starting = False
    deltas: List[str] = []
    async with websockets.connect(uri, open_timeout=10) as ws:
        ready = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ready["state"] == "ready"
        await ws.send(json.dumps({"type": "send_message", "text": "核查 WAF 942100 误报规则"}))
        while True:
            ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=60))
            if ev["type"] == "status" and ev.get("state") == "agent_starting":
                saw_starting = True
            elif ev["type"] == "text_delta":
                deltas.append(ev["delta"])
            elif ev["type"] == "error":
                raise AssertionError(f"Cold-start WS error: {ev}")
            elif ev["type"] == "turn_end":
                break

    assert len("".join(deltas)) > 15
    procs = (await client.get("/api/v1/runtime/processes")).json()["items"]
    ops = next(p for p in procs if p["profile"] == "sec-product-ops")
    assert ops["status"] == "running" and ops["pid"] is None and ops["memory_rss_mb"]==0, ops
    return f"saw_agent_starting={saw_starting}, sec-product-ops PID={ops['pid']}, RSS={ops['memory_rss_mb']}MB"


async def tc_c5_archive_conversations(client: httpx.AsyncClient) -> str:
    for key in ("qa_conv_id", "qa_ondemand_conv_id"):
        cid = runner.ctx.get(key)
        if cid:
            ar = await client.patch(f"/api/v1/conversations/{cid}/archive")
            assert ar.status_code == 200 and ar.json()["conversation"]["archived"] is True
    active_ids = [c["id"] for c in (await client.get("/api/v1/conversations?include_archived=false")).json()["items"]]
    assert runner.ctx["qa_conv_id"] not in active_ids
    all_ids = [c["id"] for c in (await client.get("/api/v1/conversations?include_archived=true")).json()["items"]]
    assert runner.ctx["qa_conv_id"] in all_ids
    return "archived sessions hidden from active list and visible with include_archived=true"


async def tc_c6_tool_output_and_ws_cancel_guard(client: httpx.AsyncClient) -> str:
    # 1. Missing message tool-output returns 404 NOT_FOUND
    r404 = await client.get("/api/v1/messages/msg-vrf-missing/tool-output")
    assert r404.status_code == 404 and r404.json()["code"] == "NOT_FOUND", (r404.status_code, r404.text)

    # 2. Nonexistent conversation WS returns NOT_FOUND error frame & closes
    bad_ws_uri = f"{WS_BASE_URL}/ws/v1/conversations/conv-vrf-missing?after_seq=0"
    async with websockets.connect(bad_ws_uri, open_timeout=10) as bad_ws:
        err_ev = json.loads(await asyncio.wait_for(bad_ws.recv(), timeout=5))
        assert err_ev["type"] == "error" and err_ev["code"] == "NOT_FOUND", err_ev

    # 3. Create vrf- conversation, run a long read-only skill probe to verify /tool-output, then test WS cancel on timeout prompt
    cr = await client.post(
        "/api/v1/conversations",
        json={"profile": "incident-triage", "title": "vrf-tool-output-and-cancel"},
    )
    assert cr.status_code == 200, cr.text
    cid = cr.json()["conversation"]["id"]

    ws_uri = f"{WS_BASE_URL}/ws/v1/conversations/{cid}?after_seq=0"
    async def active_sessions():
        items = (await client.get("/api/v1/runtime/processes")).json()["items"]
        return next(p["active_sessions"] for p in items if p["profile"] == "incident-triage")

    async def read_until(ws, terminal):
        events = []
        async with asyncio.timeout(10):
            while True:
                event = json.loads(await ws.recv())
                assert event["type"] != "error", event
                events.append(event)
                if event.get("state") == terminal or event["type"] == terminal:
                    return events

    async def ordinary_turn(ws):
        start = time.monotonic()
        await ws.send(json.dumps({"type": "send_message", "text": "请简短回复收到"}))
        events = await read_until(ws, "turn_end")
        assert not any(e["type"].startswith("tool_call") for e in events)
        assert {e["message_id"] for e in events if e["type"] == "text_delta"} == {events[-1]["message_id"]}
        return time.monotonic() - start

    expected = "只读技能正文。" * 1600 + "vrf-end-of-output"
    skill = "vrf-long-" + os.urandom(5).hex()
    folder = BRIDGE_DATA_DIR / "profiles" / "incident-triage" / "skills" / skill
    folder.mkdir(parents=True)
    source = folder / "SKILL.md"
    try:
        source.write_text(f"---\nname: {skill}\ndescription: Long output test\n---\n{expected}", encoding="utf-8")
        async with websockets.connect(ws_uri, open_timeout=10) as ws:
            await read_until(ws, "ready")
            await ws.send(json.dumps({"type": "send_message", "text": f"[skill_probe:{skill}] 读取技能"}))
            events = await read_until(ws, "turn_end")
            start, end = [e for e in events if e["type"].startswith("tool_call")]
            assert start["type"] == "tool_call_start" and end["type"] == "tool_call_end"
            mid = end["message_id"]
            assert start["message_id"] == mid and end["tool_name"] == "get_skill_instructions"
            assert end["status"] == "ok" and end["has_full_output"] is True
            assert end["result_summary"] == expected[:8000] and "rawOutput" not in end
            url = f"/api/v1/messages/{mid}/tool-output"
            detail = await client.get(url)
            assert detail.status_code == 200 and detail.json()["output"] == expected

            baseline = await ordinary_turn(ws)
            idle = await active_sessions()
            await ws.send(json.dumps({"type": "send_message", "text": "[simulate_timeout] 测试中断"}))
            await asyncio.sleep(0.4)
            assert await active_sessions() == idle + 1
            sent = time.monotonic()
            await ws.send(json.dumps({"type": "cancel"}))
            interrupted = await read_until(ws, "interrupted")
            ack = time.monotonic() - sent
            assert all(e["type"] == "status" for e in interrupted)
            assert await active_sessions() == idle
            stopped = time.monotonic() - sent
            followup = await ordinary_turn(ws)
            assert stopped < 2 and followup < baseline + 2, (stopped, baseline, followup)
    finally:
        source.unlink(missing_ok=True)
        folder.rmdir()

    async with websockets.connect(ws_uri, open_timeout=10) as ws:
        replay = await read_until(ws, "ready")
        assert [e for e in replay if e["type"] == "tool_call_end"] == [end]
        assert len([e for e in replay if e["type"] == "text_delta"]) == 3
        msgs = (await client.get(f"/api/v1/conversations/{cid}/messages?after_seq=0")).json()["items"]
        tool = next(m for m in msgs if m["id"] == mid)
        assert tool["has_full_output"] and tool["result_summary"] == end["result_summary"]
        detail = await client.get(url)
        assert detail.status_code == 200 and detail.json()["output"] == expected
        other = await client.get(url, headers={"X-Dev-User-Id": "vrf-other-analyst", "X-Dev-Role": "readonly"})
        assert other.status_code == 403 and other.json()["code"] == "FORBIDDEN", other.status_code

    await client.patch(f"/api/v1/conversations/{cid}/archive")
    return (f"tool-output 404/200/403, replay={len(expected)} chars, interrupted={ack:.3f}s, "
            f"idle={stopped:.3f}s, baseline={baseline:.3f}s, followup={followup:.3f}s")



# ==================== Suite D: Shared Skills & Mirror Sync ====================


async def tc_d1_d2_shared_skills_sync(client: httpx.AsyncClient) -> str:
    shared = (await client.get("/api/v1/skills/shared")).json()["items"]
    machine = (await client.get("/api/v1/skills/machine")).json()["items"]
    assert len(shared) >= 3 and len(machine) >= 2

    sk_name = f"vrf-skill-{int(time.time()) % 100000}"
    cr = await client.post(
        f"/api/v1/skills/shared/{sk_name}",
        json={
            "title": "QA 测试技能",
            "category": "事件研判",
            "description": "自动化测试共享技能",
            "allowed_tools": ["openviking_search"],
            "tags": ["qa"],
            "content": "# QA Skill v1\nInitial content.\n",
        },
    )
    assert cr.status_code == 200, cr.text

    ur = await client.put(
        f"/api/v1/skills/shared/{sk_name}",
        json={
            "title": "QA 测试技能 v2",
            "category": "事件研判",
            "description": "已更新",
            "allowed_tools": ["openviking_search"],
            "tags": ["qa", "v2"],
            "content": "# QA Skill v2\nUpdated content.\n",
        },
    )
    assert ur.status_code == 200, ur.text

    # Bind to biz-consult & sync mirror
    orig_skills = (await client.get("/api/v1/profiles/biz-consult")).json()["profile"]["shared_skills"]
    await client.patch(
        "/api/v1/profiles/biz-consult",
        json={"shared_skills": [*orig_skills, sk_name]},
    )
    sr = await client.post("/api/v1/profiles/biz-consult/skills/sync")
    assert sr.status_code == 200, sr.text
    mirrored = BRIDGE_DATA_DIR / "profiles" / "biz-consult" / "skills" / f"shared-{sk_name}.md"
    assert mirrored.exists() and "QA Skill v2" in mirrored.read_text(encoding="utf-8")

    # Cleanup
    dr = await client.delete(f"/api/v1/skills/shared/{sk_name}")
    assert dr.status_code == 200, dr.text
    await client.post("/api/v1/profiles/biz-consult/skills/sync")
    assert not mirrored.exists()
    return f"created/updated/mirrored/cleaned shared skill {sk_name}"


async def tc_d2_shared_skill_slug_and_duplicate_guard(client: httpx.AsyncClient) -> str:
    bad_slug = await client.post(
        "/api/v1/skills/shared/Bad_Skill_Slug!",
        json={"title": "Invalid", "content": "# invalid"},
    )
    assert bad_slug.status_code == 400 and bad_slug.json()["code"] == "BAD_REQUEST", (
        bad_slug.status_code,
        bad_slug.text,
    )

    dup = await client.post(
        "/api/v1/skills/shared/siem-alert-triage-sop",
        json={"title": "Dup", "content": "# dup"},
    )
    assert dup.status_code == 400 and dup.json()["code"] == "BAD_REQUEST", (dup.status_code, dup.text)
    return "invalid skill slug=400 BAD_REQUEST, duplicate shared skill=400 BAD_REQUEST"


# ==================== Suite E: Tools & Per-Profile MCP ====================


async def tc_e1_toolset_metadata(client: httpx.AsyncClient) -> str:
    items = (await client.get("/api/v1/toolsets/metadata")).json()["items"]
    term = next(t for t in items if t["id"] == "terminal")
    assert term["risk_level"] == "high" and term["is_default"] is False

    pr = await client.patch(
        "/api/v1/toolsets/metadata",
        json={"toolset_id": "http_readonly_query", "is_default": True},
    )
    assert pr.status_code == 200 and pr.json()["item"]["is_default"] is True
    # Restore
    await client.patch(
        "/api/v1/toolsets/metadata",
        json={"toolset_id": "http_readonly_query", "is_default": False},
    )
    return f"{len(items)} built-in toolsets metadata verified & toggled cleanly"


async def tc_e2_profile_mcp_lifecycle(client: httpx.AsyncClient) -> str:
    secret_plain = "qa-super-secret-token-9876"
    ar = await client.post(
        "/api/v1/profiles/incident-triage/mcp-servers",
        json={
            "name": "QA EDR 只读 MCP",
            "category": "终端安全",
            "transport": "http",
            "target": "http://edr-mcp.internal:8099/mcp",
            "secret": secret_plain,
            "tools": ["list_host_alerts", "get_process_tree"],
        },
    )
    assert ar.status_code == 200, ar.text
    srv = ar.json()["server"]
    # Secret must NEVER be echoed in plaintext
    assert secret_plain not in json.dumps(srv), srv
    assert srv["secret_configured"] is True and srv["secret_masked"].endswith("9876")

    tr = await client.post(f"/api/v1/profiles/incident-triage/mcp-servers/{srv['id']}/test")
    assert tr.status_code == 200 and tr.json()["ok"] is True

    cr = await client.post(
        "/api/v1/profiles/incident-triage/mcp-servers/copy",
        json={"mcp_id": srv["id"], "target_profiles": ["biz-consult"]},
    )
    assert cr.status_code == 200 and "biz-consult" in cr.json()["copied_to"]

    # Cleanup both profiles
    await client.delete(f"/api/v1/profiles/incident-triage/mcp-servers/{srv['id']}")
    biz_mcps = (await client.get("/api/v1/profiles/biz-consult/mcp-servers")).json()["items"]
    for m in biz_mcps:
        if m["name"] == "QA EDR 只读 MCP":
            await client.delete(f"/api/v1/profiles/biz-consult/mcp-servers/{m['id']}")
    return f"added (masked secret), tested, copied to biz-consult, cleaned up"


async def tc_e3_mcp_gateway_catalog_and_granular_auth(client: httpx.AsyncClient) -> str:
    # 1. Full catalog read + service-type grouping + cross-network out-net/waf/getlogs
    r_cat = await client.get("/api/v1/mcp-gateway/catalog")
    assert r_cat.status_code == 200, (r_cat.status_code, r_cat.text)
    cat = r_cat.json()
    assert cat["gateway"]["status"] == "connected", cat["gateway"]
    assert cat["gateway"]["config_mode"] == "env_readonly"
    assert cat["summary"]["total_tools"] >= 10 and cat["summary"]["cross_network_tools"] >= 3
    service_types = {s["service_type"] for s in cat["services"]}
    assert {"waf", "siem", "edr", "cmdb", "ti", "incident"}.issubset(service_types), service_types

    outnet_waf = next((t for t in cat["tools"] if t["name"] == "out-net/waf/getlogs"), None)
    assert outnet_waf is not None, "out-net/waf/getlogs missing from MCP Gateway catalog"
    assert outnet_waf["service_type"] == "waf"
    assert outnet_waf["network_zone"] == "out-net"
    assert outnet_waf["is_cross_network"] is True

    assert not any(t["name"].startswith("out-net/agent/") for t in cat["tools"])

    # 2. Server-side service_type + network_zone filtering
    r_filt = await client.get("/api/v1/mcp-gateway/catalog?service_type=waf&network_zone=out-net")
    assert r_filt.status_code == 200
    filt_tools = r_filt.json()["tools"]
    assert len(filt_tools) >= 2 and all(
        t["service_type"] == "waf" and t["network_zone"] == "out-net" for t in filt_tools
    ), filt_tools

    # 3. Sync RBAC: readonly blocked (403), admin allowed (200)
    ro_headers = {"X-Dev-User-Id": "vrf-ro", "X-Dev-Username": "vrf-ro", "X-Dev-Role": "readonly"}
    r_sync_ro = await client.post("/api/v1/mcp-gateway/sync", headers=ro_headers)
    assert r_sync_ro.status_code == 403, (r_sync_ro.status_code, r_sync_ro.text)
    r_sync_ok = await client.post("/api/v1/mcp-gateway/sync")
    assert r_sync_ok.status_code == 200 and r_sync_ok.json()["gateway"]["status"] == "connected"

    # 4. Admin-only test invocation: readonly & agent_admin blocked (403), platform_admin succeeds on out-net/waf/getlogs
    aa_headers = {"X-Dev-User-Id": "vrf-aa", "X-Dev-Username": "vrf-aa", "X-Dev-Role": "agent_admin"}
    r_test_ro = await client.post(
        "/api/v1/mcp-gateway/tools/test",
        headers=ro_headers,
        json={"tool_name": "out-net/waf/getlogs", "arguments": {"limit": 5}},
    )
    assert r_test_ro.status_code == 403, r_test_ro.status_code
    r_test_aa = await client.post(
        "/api/v1/mcp-gateway/tools/test",
        headers=aa_headers,
        json={"tool_name": "out-net/waf/getlogs", "arguments": {"limit": 5}},
    )
    assert r_test_aa.status_code == 403, r_test_aa.status_code

    r_test_ok = await client.post(
        "/api/v1/mcp-gateway/tools/test",
        json={"tool_name": "out-net/waf/getlogs", "arguments": {"domain": "api.corp-example.com", "limit": 5}},
    )
    assert r_test_ok.status_code == 200, (r_test_ok.status_code, r_test_ok.text)
    test_body = r_test_ok.json()
    assert test_body["ok"] is True and test_body["tool_name"] == "out-net/waf/getlogs"
    assert isinstance(test_body.get("output_json"), dict) and test_body["output_json"].get("network_zone") == "out-net"

    r_test_agent = await client.post(
        "/api/v1/mcp-gateway/tools/test",
        json={"tool_name": "out-net/agent/run_task", "arguments": {"prompt": "核查外网 WAF 异常状态"}},
    )
    assert r_test_agent.status_code in (400, 404), r_test_agent.text

    # High-risk tool test without confirm_high_risk must be rejected with 400
    r_high_deny = await client.post(
        "/api/v1/mcp-gateway/tools/test",
        json={"tool_name": "out-net/waf/block_ip", "arguments": {"ip": "198.51.100.24"}, "confirm_high_risk": False},
    )
    assert r_high_deny.status_code == 400, (r_high_deny.status_code, r_high_deny.text)

    # 5. Per-Profile granular gateway_tools authorization & reverse-index reflection
    slug = "vrf-gw-auth"
    try:
        r_cr = await client.post(
            "/api/v1/profiles",
            json={
                "name": slug,
                "display_name": "vrf-网关授权测试智能体",
                "description": "验证 MCP Gateway 按服务类型与单工具粒度授权",
                "tier": "on_demand",
                "task_concurrency_limit": 2,
                "model": "qwen3-72b-secops",
                "reasoning_effort": "Low",
                "agents_md": "# vrf-gw-auth\nOnly read-only WAF tools.",
                "soul_md": "# soul\nConcise.",
                "use_default_tools": True,
                "bound_kb_ids": [],
                "gateway_tools": ["waf/list_rules", "out-net/waf/getlogs"],
            },
        )
        assert r_cr.status_code == 200, (r_cr.status_code, r_cr.text)
        prof = r_cr.json()["profile"]
        assert set(prof.get("gateway_tools") or []) == {"waf/list_rules", "out-net/waf/getlogs"}

        r_cat2 = await client.get("/api/v1/mcp-gateway/catalog?service_type=waf")
        assert r_cat2.status_code == 200
        outnet_after = next(t for t in r_cat2.json()["tools"] if t["name"] == "out-net/waf/getlogs")
        assert slug in outnet_after["authorized_profiles"], outnet_after["authorized_profiles"]

        # Granting high-risk gateway tool updates Backend grants and audit
        r_upd = await client.patch(
            f"/api/v1/profiles/{slug}",
            json={"gateway_tools": ["waf/list_rules", "out-net/waf/getlogs", "out-net/waf/block_ip"]},
        )
        assert r_upd.status_code == 200, (r_upd.status_code, r_upd.text)
        assert "out-net/waf/block_ip" in (r_upd.json()["profile"].get("gateway_tools") or [])
        # Use the same Agno client as the runtime, including the live revocation path.
        from bridge.tool_client import authorized_tools
        from backend.tools.policy import alias
        async with authorized_tools(slug) as toolkit:
            assert set(toolkit.functions) == {alias(t) for t in r_upd.json()["profile"]["gateway_tools"]}
            key = alias("out-net/waf/getlogs")
            args = {"domain":"vrf-test.corp.example","limit":1}
            result = await toolkit.session.call_tool(key,args)
            assert "out-net/waf/getlogs" in str(result.content)
            cleared = await client.patch(f"/api/v1/profiles/{slug}",json={"gateway_tools":[]})
            assert cleared.status_code == 200 and cleared.json()["profile"]["gateway_tools"] == []
            assert not await toolkit.session.list_tools()
            denied = await toolkit.session.call_tool(key,args,raise_on_error=False)
            assert denied.is_error
        async with authorized_tools(slug) as empty:
            assert empty is None
    finally:
        await client.delete(f"/api/v1/profiles/{slug}")

    return f"MCP Gateway catalog ({cat['summary']['total_tools']} tools, {cat['summary']['cross_network_tools']} cross-network), out-net/waf/getlogs test, RBAC & granular profile auth OK"


# ==================== Suite F: OpenViking KB & Per-Agent Memories ====================


async def tc_f1_kb_streaming_upload_recall(client: httpx.AsyncClient) -> str:
    kbs = (await client.get("/api/v1/knowledge-bases")).json()["items"]
    assert len(kbs) >= 3
    kb_id = next((k["id"] for k in kbs if k["id"] == "kb-soc-runbooks"), kbs[0]["id"])

    payload_text = "# QA Zero-Day Playbook\nCheck PowerShell parent process and C2 beacons.\n" * 20
    # 1. Reject non-.md format (only Markdown .md supported)
    bad = await client.post(
        f"/api/v1/knowledge-bases/{kb_id}/documents",
        json={"filename": "vrf-invalid.pdf", "content": "not markdown"},
    )
    assert bad.status_code == 400, (bad.status_code, bad.text)

    # 2. Create Markdown doc via JSON copy-paste endpoint (auto-appends .md)
    up = await client.post(
        f"/api/v1/knowledge-bases/{kb_id}/documents",
        json={"filename": "vrf-zeroday-playbook", "content": payload_text},
    )
    assert up.status_code == 200, (up.status_code, up.text)
    doc = up.json()["document"]
    assert doc["filename"] == "vrf-zeroday-playbook.md" and doc["status"] == "indexed"

    reidx = await client.post(f"/api/v1/knowledge-bases/{kb_id}/reindex")
    assert reidx.status_code == 200 and reidx.json()["ok"] is True

    rec = await client.post(
        "/api/v1/knowledge-bases/recall",
        json={"query": "zeroday playbook powershell", "profile": "incident-triage"},
    )
    assert rec.status_code == 200 and len(rec.json()["hits"]) >= 1
    hit = next(h for h in rec.json()["hits"] if h["filename"] == "vrf-zeroday-playbook.md")

    # Progressive L1 overview & L2 read + cross-KB 403 isolation
    ov_l1 = await client.post(
        "/api/v1/knowledge-bases/overview",
        json={"uri": hit["viking_uri"], "profile": "incident-triage"},
    )
    assert ov_l1.status_code == 200 and ov_l1.json()["layer"] == "L1_overview", ov_l1.text
    ov_l2 = await client.post(
        "/api/v1/knowledge-bases/read",
        json={"uri": hit["viking_uri"], "profile": "incident-triage"},
    )
    assert ov_l2.status_code == 200 and "Zero-Day Playbook" in ov_l2.json()["content"], ov_l2.text
    denied = await client.post(
        "/api/v1/knowledge-bases/overview",
        json={"uri": hit["viking_uri"], "profile": "biz-consult"},
    )
    assert denied.status_code == 403, (denied.status_code, denied.text)

    await client.delete(f"/api/v1/knowledge-bases/{kb_id}/documents/{doc['id']}")
    return f"pasted md {doc['id']} (rejected non-.md), L0->L1->L2 progressive read & 403 isolation ok, cleaned"


async def tc_f2_agent_memories(client: httpx.AsyncClient) -> str:
    r = await client.get("/api/v1/profiles/incident-triage/memories")
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["viking_uri"] == "viking://user/incident-triage/memories/"
    assert len(data["items"]) >= 1
    for item in data["items"]:
        for k in ("id", "viking_uri", "category", "summary", "source_conversation_id", "committed_at"):
            assert k in item and item[k], (k, item)
    return f"uri={data['viking_uri']}, count={len(data['items'])} (schema aligned)"


async def tc_f3_option_c_mcp_kb_probe(client: httpx.AsyncClient) -> str:
    cr = await client.post(
        "/api/v1/conversations",
        json={"profile": "incident-triage", "title": "vrf-optionc-mcp-probe"},
    )
    assert cr.status_code == 200, cr.text
    conv_id = cr.json()["conversation"]["id"]

    uri = f"{WS_BASE_URL}/ws/v1/conversations/{conv_id}?after_seq=0"
    tool_events: List[dict] = []
    deltas: List[str] = []
    async with websockets.connect(uri, open_timeout=10) as ws:
        ready = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
        assert ready["state"] == "ready", ready
        await ws.send(json.dumps({"type": "send_message", "text": "[kb_probe] 检索 powershell c2 研判基线"}))
        while True:
            ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=60))
            if ev["type"] in ("tool_call_start", "tool_call_end"):
                tool_events.append(ev)
            elif ev["type"] == "text_delta":
                deltas.append(ev["delta"])
            elif ev["type"] == "error":
                raise AssertionError(f"WS error during [kb_probe]: {ev}")
            elif ev["type"] == "turn_end":
                break

    full_text = "".join(deltas)
    # Verify the in-process kb_find call returns scoped hits.
    if runner.ctx.get("engine") == "agno":
        assert any("kb_find" in str(e.get("tool_name", "")) for e in tool_events), (
            f"Expected real Agno to invoke kb_find tool, got events: {tool_events}"
        )
        assert "kb-soc-runbooks" in full_text, f"Expected grounded kb-soc-runbooks hit in reply: {full_text!r}"
    else:
        assert len(tool_events) >= 1 and len(full_text) > 15
    # Verify user message stored cleanly without leaked <long_term_memories> tag
    msgs = (await client.get(f"/api/v1/conversations/{conv_id}/messages?after_seq=0")).json()["items"]
    user_msgs = [m for m in msgs if m["role"] == "user"]
    assert all("<long_term_memories" not in (m.get("content") or "") for m in user_msgs), user_msgs
    return f"invoked MCP tool events={len(tool_events)}, grounded kb-soc-runbooks reply ({len(full_text)} chars)"


async def tc_f4_create_custom_kb_and_memory_delete(client: httpx.AsyncClient) -> str:
    kb_name = f"vrf-kb-{int(time.time()) % 100000}"
    cr = await client.post(
        "/api/v1/knowledge-bases",
        json={"name": kb_name, "description": "自动化测试临时知识库"},
    )
    assert cr.status_code == 200, cr.text
    kb = cr.json()["knowledge_base"]
    assert kb["name"] == kb_name and kb["viking_uri"].startswith("viking://resources/kb-"), kb

    kbs = (await client.get("/api/v1/knowledge-bases")).json()["items"]
    kb_ids = {k["id"] for k in kbs}
    assert kb["id"] in kb_ids
    assert {"kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"}.issubset(kb_ids)

    # Seed KB deletion must be rejected (400)
    seed_del = await client.delete("/api/v1/knowledge-bases/kb-soc-runbooks")
    assert seed_del.status_code == 400, (seed_del.status_code, seed_del.text)

    # Readonly role cannot delete custom KB (403)
    ro_headers = {"X-Dev-User-Id": "vrf-ro", "X-Dev-Username": "vrf-ro", "X-Dev-Role": "readonly"}
    ro_del = await client.delete(f"/api/v1/knowledge-bases/{kb['id']}", headers=ro_headers)
    assert ro_del.status_code == 403, (ro_del.status_code, ro_del.text)

    # Admin can cleanly delete newly created custom KB while preserving 3 seed KBs
    del_res = await client.delete(f"/api/v1/knowledge-bases/{kb['id']}")
    assert del_res.status_code == 200 and del_res.json().get("ok") is True, del_res.text
    kbs_after = (await client.get("/api/v1/knowledge-bases")).json()["items"]
    kb_ids_after = {k["id"] for k in kbs_after}
    assert kb["id"] not in kb_ids_after
    assert {"kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"}.issubset(kb_ids_after)

    # Idempotent memory deletion on nonexistent vrf- ID leaves seed memories intact
    before_mems = (await client.get("/api/v1/profiles/biz-consult/memories")).json()["items"]
    dr = await client.delete("/api/v1/profiles/biz-consult/memories/mem-vrf-nonexistent")
    assert dr.status_code == 200 and dr.json()["ok"] is True, dr.text
    after_mems = (await client.get("/api/v1/profiles/biz-consult/memories")).json()["items"]
    assert len(after_mems) == len(before_mems)
    return f"created & deleted {kb['id']} ({kb_name}), seed KB 400 / readonly 403 guarded, 3 seed KBs preserved"


# ==================== Suite G: Single-Shot Tasks ====================


async def tc_g1_g2_task_idempotency_and_text(client: httpx.AsyncClient) -> str:
    idem = f"vrf-idem-text-{int(time.time())}"
    body = {
        "agent": "incident-triage",
        "input": "简述对核心主机异常外联的只读研判要点",
        "idempotency_key": idem,
        "timeout_sec": 60,
    }
    r1 = await client.post("/api/v1/tasks", json=body)
    assert r1.status_code == 202, (r1.status_code, r1.text)
    tid = r1.json()["task"]["task_id"]

    r2 = await client.post("/api/v1/tasks", json=body)
    assert r2.status_code == 200 and r2.json()["task"]["deduplicated"] is True
    assert r2.json()["task"]["task_id"] == tid

    final = None
    for _ in range(120):
        t = (await client.get(f"/api/v1/tasks/{tid}")).json()["task"]
        if t["status"] in ("succeeded", "failed", "cancelled"):
            final = t
            break
        await asyncio.sleep(0.5)
    assert final and final["status"] == "succeeded", final
    assert len(final["result_text"] or "") > 15
    return f"202->200 dedup ok, task={tid} succeeded ({len(final['result_text'])} chars)"


async def tc_g3_task_structured_json(client: httpx.AsyncClient) -> str:
    idem = f"vrf-idem-json-{int(time.time())}"
    body = {
        "agent": "incident-triage",
        "input": "对主机 10.20.14.88 异常外联 185.220.101.42 输出结构化研判结论",
        "idempotency_key": idem,
        "output_schema": {
            "type": "object",
            "required": ["verdict", "confidence", "summary"],
        },
        "timeout_sec": 60,
    }
    r = await client.post("/api/v1/tasks", json=body)
    assert r.status_code == 202, r.text
    tid = r.json()["task"]["task_id"]

    final = None
    for _ in range(120):
        t = (await client.get(f"/api/v1/tasks/{tid}")).json()["task"]
        if t["status"] in ("succeeded", "failed", "cancelled"):
            final = t
            break
        await asyncio.sleep(0.5)
    assert final and final["status"] == "succeeded", f"Expected succeeded with valid JSON, got: {final}"
    assert isinstance(final["result_json"], dict) and "verdict" in final["result_json"], final
    return f"structured task={tid} parsed JSON keys={list(final['result_json'].keys())}"


async def tc_g4_task_schema_parse_failed(client: httpx.AsyncClient) -> str:
    idem = f"vrf-idem-badjson-{int(time.time())}"
    body = {
        "agent": "incident-triage",
        "input": "[sim:bad_json] 请输出非 JSON 文本用于校验 SCHEMA_PARSE_FAILED",
        "idempotency_key": idem,
        "output_schema": {"type": "object", "required": ["verdict"]},
        "timeout_sec": 60,
    }
    r = await client.post("/api/v1/tasks", json=body)
    assert r.status_code == 202, r.text
    tid = r.json()["task"]["task_id"]

    final = None
    for _ in range(120):
        t = (await client.get(f"/api/v1/tasks/{tid}")).json()["task"]
        if t["status"] in ("succeeded", "failed", "cancelled"):
            final = t
            break
        await asyncio.sleep(0.5)
    assert final and final["status"] == "failed" and final["error_code"] == "SCHEMA_PARSE_FAILED", final
    return f"task={tid} accurately returned SCHEMA_PARSE_FAILED"


async def tc_g5_task_cancel(client: httpx.AsyncClient) -> str:
    idem = f"vrf-idem-cancel-{int(time.time())}"
    r = await client.post(
        "/api/v1/tasks",
        json={
            "agent": "biz-consult",
            "input": "测试任务取消流程",
            "idempotency_key": idem,
            "timeout_sec": 60,
        },
    )
    assert r.status_code == 202, r.text
    tid = r.json()["task"]["task_id"]
    cr = await client.post(f"/api/v1/tasks/{tid}/cancel")
    assert cr.status_code == 200 and cr.json()["task"]["status"] == "cancelled", cr.text
    return f"task={tid} cancelled cleanly"


async def tc_g6_task_ui_presets_schema(client: httpx.AsyncClient) -> str:
    ts = int(time.time())
    # Default 4-field TaskDebugView schema
    r1 = await client.post(
        "/api/v1/tasks",
        json={
            "agent": "incident-triage",
            "input": "研判主机 prod-app-07 外连 185.220.101.42:443 的高危 PowerShell 告警",
            "output_schema": {
                "type": "object",
                "required": ["verdict", "confidence", "iocs", "suggested_action"],
            },
            "idempotency_key": f"vrf-ui-default-{ts}",
            "timeout_sec": 60,
        },
    )
    assert r1.status_code == 202, r1.text
    t1_id = r1.json()["task"]["task_id"]
    t1 = None
    for _ in range(120):
        cur = (await client.get(f"/api/v1/tasks/{t1_id}")).json()["task"]
        if cur["status"] in ("succeeded", "failed", "cancelled"):
            t1 = cur
            break
        await asyncio.sleep(0.5)
    assert t1 and t1["status"] == "succeeded", t1
    assert {"verdict", "confidence", "iocs", "suggested_action"}.issubset(
        (t1["result_json"] or {}).keys()
    ), t1

    # UI preset [simulate_schema_error]
    r2 = await client.post(
        "/api/v1/tasks",
        json={
            "agent": "incident-triage",
            "input": "[simulate_schema_error] 测试任务调试台 Schema 失败预设",
            "output_schema": {"type": "object", "required": ["verdict"]},
            "idempotency_key": f"vrf-ui-serr-{ts}",
            "timeout_sec": 60,
        },
    )
    assert r2.status_code == 202, r2.text
    t2_id = r2.json()["task"]["task_id"]
    t2 = None
    for _ in range(120):
        cur = (await client.get(f"/api/v1/tasks/{t2_id}")).json()["task"]
        if cur["status"] in ("succeeded", "failed", "cancelled"):
            t2 = cur
            break
        await asyncio.sleep(0.5)
    assert t2 and t2["status"] == "failed" and t2["error_code"] == "SCHEMA_PARSE_FAILED", t2
    return f"default 4-field schema ok ({t1_id}) & [simulate_schema_error] -> SCHEMA_PARSE_FAILED ({t2_id})"


async def tc_g7_task_timeout_execution(client: httpx.AsyncClient) -> str:
    ts = int(time.time())
    r = await client.post(
        "/api/v1/tasks",
        json={
            "agent": "incident-triage",
            "input": "[simulate_timeout] 测试任务超时并自动触发 取消当前回合",
            "idempotency_key": f"vrf-ui-timeout-{ts}",
            "timeout_sec": 5,
        },
    )
    assert r.status_code == 202, r.text
    tid = r.json()["task"]["task_id"]
    final = None
    for _ in range(60):
        cur = (await client.get(f"/api/v1/tasks/{tid}")).json()["task"]
        if cur["status"] in ("succeeded", "failed", "cancelled"):
            final = cur
            break
        await asyncio.sleep(0.5)
    assert final and final["status"] == "failed" and final["error_code"] == "EXECUTION_TIMEOUT", final
    return f"task={tid} accurately timed out with EXECUTION_TIMEOUT"


async def tc_g7_task_list_404_and_disabled_agent(client: httpx.AsyncClient) -> str:
    # 1. Task list contract & missing task 404
    tlist = (await client.get("/api/v1/tasks")).json()["items"]
    assert isinstance(tlist, list), tlist
    r404 = await client.get("/api/v1/tasks/task-vrf-missing")
    assert r404.status_code == 404 and r404.json()["code"] == "NOT_FOUND", (r404.status_code, r404.text)

    # 2. Disabled temporary vrf- profile rejected with 503 AGENT_UNAVAILABLE
    slug = f"vrf-prof-tdis-{int(time.time()) % 100000}"
    cr = await client.post("/api/v1/profiles", json={"name": slug, "display_name": "vrf-停用任务测试"})
    assert cr.status_code == 200, cr.text
    try:
        pr = await client.patch(f"/api/v1/profiles/{slug}", json={"enabled": False})
        assert pr.status_code == 200 and pr.json()["profile"]["enabled"] is False
        tr = await client.post(
            "/api/v1/tasks",
            json={"agent": slug, "input": "should fail on disabled profile", "idempotency_key": f"vrf-dis-{slug}"},
        )
        assert tr.status_code == 503 and tr.json()["code"] == "AGENT_UNAVAILABLE", (tr.status_code, tr.text)
    finally:
        await client.delete(f"/api/v1/profiles/{slug}")
    return f"tasks list({len(tlist)}), missing=404, disabled profile task=503 AGENT_UNAVAILABLE"


async def tc_g8_single_task_templates_variables_and_execute_api(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Built-in templates include "事件研判" with default 600s timeout; built-in delete/update blocked with 400
    tpl_res = await client.get("/api/v1/single-tasks/templates")
    assert tpl_res.status_code == 200, tpl_res.text
    tpls = tpl_res.json()["items"]
    incident_tpl = next((t for t in tpls if t["id"] == "tpl-single-incident-triage"), None)
    assert incident_tpl is not None and incident_tpl["default_timeout_sec"] == 600, tpls
    assert (await client.delete("/api/v1/single-tasks/templates/tpl-single-incident-triage")).status_code == 400
    assert (
        await client.put(
            "/api/v1/single-tasks/templates/tpl-single-incident-triage",
            json={"name": "不允许篡改", "default_agent": "incident-triage", "default_goal": "x"},
        )
    ).status_code == 400

    # 2. Custom template CRUD -> console submit with variable substitution & goal/boundaries/criteria
    tpl_id = f"vrf-tpl-st-{uniq}"
    cr_tpl = await client.post(
        "/api/v1/single-tasks/templates",
        json={
            "id": tpl_id,
            "name": f"vrf-单次变量模板-{uniq}",
            "category": "安全核查",
            "description": "E2E 验证单次模板预设变量替换",
            "default_agent": "incident-triage",
            "default_title": "vrf-核查 {{target_host}}",
            "default_goal": "针对主机 {{target_host}} 开展 {{check_scope}} 安全排查",
            "default_boundaries": "仅针对 {{target_host}} 执行只读排查",
            "default_criteria": [
                {"id": "c1", "title": "确认 {{target_host}} 关键进程与外联状态"},
                {"id": "c2", "title": "输出人工跟进建议"},
            ],
            "default_timeout_sec": 600,
        },
    )
    assert cr_tpl.status_code == 201, cr_tpl.text
    tpl_obj = cr_tpl.json()["template"]
    var_keys = {v["key"] for v in tpl_obj.get("variables", [])}
    assert {"target_host", "check_scope"}.issubset(var_keys), tpl_obj

    try:
        # Update custom template
        up_tpl = await client.put(
            f"/api/v1/single-tasks/templates/{tpl_id}",
            json={
                "name": f"vrf-单次变量模板-已更新-{uniq}",
                "category": "安全核查",
                "default_agent": "incident-triage",
                "default_goal": "针对主机 {{target_host}} 开展 {{check_scope}} 深度排查",
                "default_boundaries": "仅针对 {{target_host}} 执行只读排查",
                "default_criteria": [{"id": "c1", "title": "核验 {{target_host}} 关键证据"}],
                "default_timeout_sec": 600,
            },
        )
        assert up_tpl.status_code == 200 and "深度排查" in up_tpl.json()["template"]["default_goal"]

        # Submit console single task using custom template + variables (default 600s)
        sub = await client.post(
            "/api/v1/single-tasks",
            json={
                "template_id": tpl_id,
                "variables": {"target_host": "10.88.77.66", "check_scope": "近24小时外联"},
                "idempotency_key": f"vrf-st-tpl-{uniq}",
            },
        )
        assert sub.status_code == 202, sub.text
        st_rec = sub.json()["task"]
        assert st_rec["timeout_sec"] == 600
        assert "10.88.77.66" in st_rec["goal"] and "近24小时外联" in st_rec["goal"]
        assert "10.88.77.66" in st_rec["boundaries"]
        assert st_rec["trigger_source"] == "manual"
        tid = st_rec["task_id"]

        final = None
        for _ in range(120):
            cur = (await client.get(f"/api/v1/single-tasks/{tid}")).json()["task"]
            if cur["status"] in ("succeeded", "failed", "cancelled"):
                final = cur
                break
            await asyncio.sleep(0.5)
        assert final and final["status"] == "succeeded", final
        assert len(final.get("criteria_results") or []) == 1, final

        # 3. Built-in "事件研判" sync API: empty event_name & event_id -> 400; event_id only -> 200
        bad_sync = await client.post(
            "/api/v1/single-tasks/execute",
            json={
                "template_id": "tpl-single-incident-triage",
                "variables": {"time_window": "近 24 小时"},
            },
        )
        assert bad_sync.status_code == 400 and bad_sync.json()["code"] == "BAD_REQUEST", bad_sync.text

        ok_sync = await client.post(
            "/api/v1/single-tasks/execute",
            json={
                "template_id": "tpl-single-incident-triage",
                "variables": {"event_id": f"vrf-INC-{uniq}"},
                "idempotency_key": f"vrf-st-sync-{uniq}",
                "timeout_sec": 60,
            },
            timeout=90.0,
        )
        assert ok_sync.status_code == 200, ok_sync.text
        sync_task = ok_sync.json()["task"]
        assert sync_task["status"] == "succeeded"
        assert sync_task["trigger_source"] == "api"
        assert f"vrf-INC-{uniq}" in sync_task["title"] and f"vrf-INC-{uniq}" in sync_task["goal"]
        assert len(sync_task.get("criteria_results") or []) == 3
    finally:
        del_r = await client.delete(f"/api/v1/single-tasks/templates/{tpl_id}")
        assert del_r.status_code == 200

    return f"single template CRUD, variable substitution (600s), & 事件研判 sync API ({sync_task['task_id']}) verified"


async def tc_g9_single_task_sync_concurrency_and_ui_modules(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Fire 4 concurrent sync single-task calls against concurrency=3 semaphore
    async def _run_one(idx: int) -> Dict[str, Any]:
        r = await client.post(
            "/api/v1/single-tasks/execute",
            json={
                "template_id": "tpl-single-policy-check",
                "variables": {"asset_target": f"vrf-conc-asset-{uniq}-{idx}"},
                "idempotency_key": f"vrf-conc-{uniq}-{idx}",
                "timeout_sec": 60,
            },
            timeout=120.0,
        )
        assert r.status_code == 200, (idx, r.status_code, r.text)
        return r.json()["task"]

    results = await asyncio.gather(*[_run_one(i) for i in range(4)])
    assert all(t["status"] == "succeeded" and t["trigger_source"] == "api" for t in results), results

    # Verify filter by trigger_source=api & keyword
    flt = await client.get("/api/v1/single-tasks", params={"trigger_source": "api", "q": f"vrf-conc-asset-{uniq}"})
    assert flt.status_code == 200 and len(flt.json()["items"]) == 4, flt.text

    # 2. Verify Vite serves all unified Task Center Vue modules (and TaskDebugView removed)
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    headers = {"Host": h, "Origin": f"https://{h}", "Referer": f"https://{h}/"}
    task_modules = [
        "/src/App.vue",
        "/src/components/tasks/TaskCenterView.vue",
        "/src/components/tasks/SingleTaskView.vue",
        "/src/components/tasks/SingleTaskCreateDrawer.vue",
        "/src/components/tasks/SingleTaskTemplateModal.vue",
        "/src/components/tasks/ScheduledTaskView.vue",
        "/src/components/tasks/ScheduledTaskDrawer.vue",
        "/src/components/tasks/TaskApiGuideModal.vue",
    ]
    for path in task_modules:
        r = await client.get(path, headers=headers)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        if path == "/src/App.vue":
            assert "TaskCenterView" in r.text and "TaskDebugView" not in r.text

    return f"4 concurrent sync API executions succeeded under limit=3 & {len(task_modules)} Task Center UI modules loaded (200)"


async def tc_g10_scheduled_tasks_cron_macros_and_trigger_e2e(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Cron preview + malformed cron rejection
    prev = await client.post(
        "/api/v1/scheduled-tasks/preview-cron",
        json={"cron_expr": "0 9 * * *", "timezone": "Asia/Shanghai", "count": 3},
    )
    assert prev.status_code == 200 and len(prev.json()["next_runs"]) == 3, prev.text
    bad_prev = await client.post(
        "/api/v1/scheduled-tasks/preview-cron",
        json={"cron_expr": "not-a-cron"},
    )
    assert bad_prev.status_code == 400, bad_prev.text

    single_sched_id = ""
    swarm_sched_id = ""
    created_swarm_id = ""
    try:
        # 2. Single-shot schedule (bound template + {{today}} macro, default 600s)
        cr_s = await client.post(
            "/api/v1/scheduled-tasks",
            json={
                "name": f"vrf-单次定时-{uniq}",
                "description": "E2E 验证单次定时任务模板变量与时间宏",
                "enabled": True,
                "target_type": "single",
                "source_mode": "template",
                "template_id": "tpl-single-policy-check",
                "variables": {"asset_target": "vrf-sched-asset-{{today}}"},
                "cron_expr": "0 9 * * *",
                "timezone": "Asia/Shanghai",
                "overlap_policy": "skip",
            },
        )
        assert cr_s.status_code == 201, cr_s.text
        sched_s = cr_s.json()["schedule"]
        single_sched_id = sched_s["id"]
        assert sched_s["timeout_sec"] == 600 and sched_s["next_run_at"], sched_s

        # Toggle disable -> next_run_at cleared; re-enable -> restored
        p_off = await client.patch(f"/api/v1/scheduled-tasks/{single_sched_id}", json={"enabled": False})
        assert p_off.status_code == 200 and p_off.json()["schedule"]["next_run_at"] is None
        p_on = await client.patch(f"/api/v1/scheduled-tasks/{single_sched_id}", json={"enabled": True})
        assert p_on.status_code == 200 and p_on.json()["schedule"]["next_run_at"]

        # Manual trigger -> verify target single task & runs log
        trig_s = await client.post(f"/api/v1/scheduled-tasks/{single_sched_id}/trigger")
        assert trig_s.status_code == 200, trig_s.text
        run_s = trig_s.json()["run"]
        assert run_s["status"] == "triggered" and run_s["target_id"], run_s
        assert "{{" not in (run_s.get("rendered_variables") or {}).get("asset_target", ""), run_s

        target_single = await client.get(f"/api/v1/single-tasks/{run_s['target_id']}")
        assert target_single.status_code == 200, target_single.text
        ts_obj = target_single.json()["task"]
        assert ts_obj["trigger_source"] == "schedule" and ts_obj["schedule_id"] == single_sched_id, ts_obj

        runs_res = await client.get(f"/api/v1/scheduled-tasks/{single_sched_id}/runs")
        assert runs_res.status_code == 200 and len(runs_res.json()["items"]) >= 1

        # 3. Swarm schedule (custom form, default 1800s) -> trigger creates swarm
        cr_w = await client.post(
            "/api/v1/scheduled-tasks",
            json={
                "name": f"vrf-协作定时-{uniq}",
                "description": "E2E 验证协作定时自定义触发",
                "enabled": True,
                "target_type": "swarm",
                "source_mode": "custom",
                "custom_payload": {
                    "title": f"vrf-定时协作任务-{uniq}",
                    "goal": "定时核查 {{today}} 安全态势",
                    "workers": [{"profile": "incident-triage", "title": "态势节点"}],
                    "verifier": "biz-consult",
                    "synthesizer": "incident-triage",
                },
                "cron_expr": "0 10 * * *",
                "timezone": "Asia/Shanghai",
                "overlap_policy": "skip",
            },
        )
        assert cr_w.status_code == 201, cr_w.text
        sched_w = cr_w.json()["schedule"]
        swarm_sched_id = sched_w["id"]
        assert sched_w["timeout_sec"] == 1800, sched_w

        trig_w = await client.post(f"/api/v1/scheduled-tasks/{swarm_sched_id}/trigger")
        assert trig_w.status_code == 200, trig_w.text
        run_w = trig_w.json()["run"]
        assert run_w["status"] == "triggered" and run_w["target_id"], run_w
        created_swarm_id = run_w["target_id"]
        sw_det = await client.get(f"/api/v1/swarms/{created_swarm_id}")
        assert sw_det.status_code == 200 and sw_det.json()["swarm"]["timeout_sec"] == 1800
    finally:
        if created_swarm_id:
            await client.post(f"/api/v1/swarms/{created_swarm_id}/control", json={"action": "cancel"})
        if single_sched_id:
            await client.delete(f"/api/v1/scheduled-tasks/{single_sched_id}")
        if swarm_sched_id:
            await client.delete(f"/api/v1/scheduled-tasks/{swarm_sched_id}")

    return f"Cron preview, single/swarm schedules (600s/1800s), {{today}} macro, & manual triggers ({single_sched_id}, {swarm_sched_id}) verified"


# ==================== Suite H: Providers, Pool, Snapshots & Audits ====================


async def tc_h1_provider_write_only_secret(client: httpx.AsyncClient) -> str:
    secret_val = "sk-qa-writeonly-secret-4321"
    r = await client.post(
        "/api/v1/providers/apply",
        json={
            "provider_id": "prov-internal-gateway",
            "api_key": secret_val,
            "base_url": "http://127.0.0.1:18999/v1",
            "target_profiles": ["biz-consult"],
        },
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert secret_val not in json.dumps(data), "Plaintext API key leaked in response!"
    assert data["provider"]["api_key_masked"].endswith("4321")

    env_file = BRIDGE_DATA_DIR / "profiles" / "biz-consult" / ".env"
    assert env_file.exists()
    mode = stat.S_IMODE(env_file.stat().st_mode)
    assert mode == 0o600, f"Expected 0600 on .env, got {oct(mode)}"
    # Verify .env is NOT tracked in Git
    tracked = subprocess.check_output(
        ["git", "ls-files"], cwd=str(BRIDGE_DATA_DIR / "profiles"), text=True
    )
    assert ".env" not in tracked, f".env leaked into git tracking: {tracked}"
    return "write-only secret masked, .env chmod 0600, excluded from git"


async def tc_h2_runtime_processes(client: httpx.AsyncClient) -> str:
    data: Dict[str, Any] = {}
    running: List[Dict[str, Any]] = []
    # If an earlier test triggered pending_config_change drain/restart on a resident profile,
    # wait briefly for the in-flight recycle to finish cold-starting.
    for _ in range(20):
        r = await client.get("/api/v1/runtime/processes")
        assert r.status_code == 200, r.text
        data = r.json()
        assert data.get("openviking", {}).get("mode") in ("embedded", "remote"), data
        running = [p for p in data["items"] if p["status"] in ("running", "pending_recycle")]
        if running and data.get("shared_rss_mb",0)>0:
            break
        recycling = any(
            p.get("tier") == "resident" and p.get("pending_config_change")
            for p in data.get("items", [])
        )
        if not recycling:
            break
        await asyncio.sleep(0.4)
    assert len(running) >= 1 and data["engine"]=="agno" and data["shared_rss_mb"]>0 and all(r["pid"] is None for r in running), data
    return f"running={len(running)}, ov={data['openviking']['mode']}/{data['openviking']['status']}, sample={running[0]['profile']}(PID={running[0]['pid']}, RSS={running[0]['memory_rss_mb']}MB)"


async def tc_h3_git_snapshot_rollback(client: httpx.AsyncClient) -> str:
    snaps = (await client.get("/api/v1/snapshots")).json()["items"]
    assert len(snaps) >= 2
    target_sha = snaps[0]["id"]
    orig_desc = (await client.get("/api/v1/profiles/biz-consult")).json()["profile"]["description"]

    await client.patch(
        "/api/v1/profiles/biz-consult",
        json={"description": "QA 即将被 Git 回滚的临时描述"},
    )
    changed = (await client.get("/api/v1/profiles/biz-consult")).json()["profile"]["description"]
    assert changed == "QA 即将被 Git 回滚的临时描述"

    rb = await client.post(f"/api/v1/snapshots/{target_sha}/rollback")
    assert rb.status_code == 200 and rb.json()["ok"] is True, rb.text

    restored = (await client.get("/api/v1/profiles/biz-consult")).json()["profile"]["description"]
    assert restored == orig_desc, (restored, orig_desc)
    return f"rolled back to {target_sha} and restored profile config cleanly"


async def tc_h4_audits(client: httpx.AsyncClient) -> str:
    perms = (await client.get("/api/v1/audit/permissions")).json()["items"]
    mgmts = (await client.get("/api/v1/audit/management")).json()["items"]
    assert len(perms) >= 1 and len(mgmts) >= 3
    return f"permission_logs={len(perms)}, mgmt_audits={len(mgmts)}"


async def tc_h5_agents_providers_and_disabled_conv_guard(client: httpx.AsyncClient) -> str:
    # 1. Providers list must never expose plaintext api_key
    provs = (await client.get("/api/v1/providers")).json()["items"]
    assert len(provs) >= 2 and all("api_key" not in p for p in provs), provs

    # 2. Disabled temporary vrf- profile hidden from /api/v1/agents?enabled=true & blocked on conversation creation
    slug = f"vrf-prof-adis-{int(time.time()) % 100000}"
    cr = await client.post("/api/v1/profiles", json={"name": slug, "display_name": "vrf-停用对话测试"})
    assert cr.status_code == 200, cr.text
    try:
        enabled_names = [a["name"] for a in (await client.get("/api/v1/agents?enabled=true")).json()["items"]]
        assert slug in enabled_names
        await client.patch(f"/api/v1/profiles/{slug}", json={"enabled": False})
        after_names = [a["name"] for a in (await client.get("/api/v1/agents?enabled=true")).json()["items"]]
        assert slug not in after_names

        bad_conv = await client.post("/api/v1/conversations", json={"profile": slug, "title": "vrf-disabled-conv"})
        assert bad_conv.status_code == 503 and bad_conv.json()["code"] == "AGENT_UNAVAILABLE", (
            bad_conv.status_code,
            bad_conv.text,
        )
    finally:
        await client.delete(f"/api/v1/profiles/{slug}")
    return f"providers={len(provs)} masked, enabled=true filter & disabled conv 503 AGENT_UNAVAILABLE ok"


# ==================== Suite I: Frontend Entry ====================


async def tc_i1_frontend_html(client: httpx.AsyncClient) -> str:
    r = await client.get("/")
    assert r.status_code == 200, r.status_code
    assert '<div id="root"></div>' in r.text and "SecOps" in r.text, r.text[:300]

    entry = await client.get("/src/main.ts")
    assert entry.status_code == 200 and ('mount("#root")' in entry.text or "mount('#root')" in entry.text), (
        entry.status_code,
        entry.text[:240],
    )

    spa_route = await client.get("/agents", headers={"Accept": "text/html"})
    assert spa_route.status_code == 200 and '<div id="root"></div>' in spa_route.text, spa_route.status_code
    return f"GET / ({len(r.text)}B), /src/main.ts (200), SPA fallback /agents (200) verified"


async def tc_i2_preview_host_and_vite_crawl(client: httpx.AsyncClient) -> str:
    dev_host = "ais-dev-preview-check.asia-northeast1.run.app"
    pre_host = "ais-pre-preview-check.asia-northeast1.run.app"
    for h in (dev_host, pre_host):
        res = await client.get("/", headers={"Host": h})
        assert res.status_code == 200 and '<div id="root"></div>' in res.text, (h, res.status_code)

    headers = {"Host": dev_host, "Origin": f"https://{dev_host}", "Referer": f"https://{dev_host}/"}
    visited: set[str] = set()
    queue = ["/", "/src/main.ts"]
    import_re = re.compile(r'''(?:from|import)\s*["'](/[^"']+)["']|src=["'](/[^"']+)["']''')
    failures: List[tuple[str, int]] = []
    while queue:
        path = queue.pop(0)
        if path in visited:
            continue
        visited.add(path)
        res = await client.get(path, headers=headers)
        if res.status_code >= 400:
            failures.append((path, res.status_code))
        elif any(t in res.headers.get("content-type", "") for t in ("javascript", "html", "css")):
            for m in import_re.finditer(res.text):
                nxt = m.group(1) or m.group(2)
                if nxt and not nxt.startswith("//") and nxt not in visited:
                    queue.append(nxt)
    assert not failures, f"Vite asset failures under preview Host: {failures[:5]}"
    assert len(visited) >= 30, f"Too few crawled assets: {len(visited)}"
    return f"dev/pre Hosts allowed; crawled {len(visited)} Vite HTML/JS/CSS assets with 0 errors"


async def tc_i3_vite_client_ws_disabled(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    r = await client.get("/@vite/client", headers={"Host": h})
    assert r.status_code == 200, r.status_code
    assert "transport.connect(createHMRHandler(handleMessage))" not in r.text, (
        "/@vite/client still invokes dead HMR WebSocket connect!"
    )
    assert "updateStyle" in r.text and "createHotContext" in r.text, (
        "/@vite/client missing required Vue/CSS runtime exports"
    )
    return "/@vite/client WS connect disabled; updateStyle/createHotContext exports intact"


async def tc_i4_proxy_headers_and_ws_404_guard(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    # Hop-by-hop headers must be stripped cleanly without causing FastAPI/h11 400
    r = await client.get(
        "/api/v1/me",
        headers={
            "Host": h,
            "Origin": f"https://{h}",
            "Connection": "keep-alive",
            "TE": "trailers",
        },
    )
    assert r.status_code == 200, (r.status_code, r.text)

    # Unknown non-/ws/ WebSocket upgrade must immediately return 404 (not hang)
    def _probe_unknown_ws() -> str:
        with socket.create_connection(("127.0.0.1", 3000), timeout=3.0) as s:
            req = (
                "GET /not-a-ws-endpoint HTTP/1.1\r\n"
                f"Host: {h}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            )
            s.sendall(req.encode("ascii"))
            return s.recv(256).decode("latin1", errors="ignore")

    raw_resp = await asyncio.to_thread(_probe_unknown_ws)
    assert "404 Not Found" in raw_resp, f"Expected immediate 404 on unknown WS upgrade, got: {raw_resp!r}"
    return "hop-by-hop headers stripped (200) & unknown WS upgrade closed with 404"


async def tc_i5_all_seven_pages_zero_400_sweep(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    headers = {"Host": h, "Origin": f"https://{h}", "Referer": f"https://{h}/"}
    endpoints = [
        "/api/v1/me",
        "/api/v1/agents?enabled=true",
        "/api/v1/conversations?include_archived=false",
        "/api/v1/conversations?include_archived=true",
        "/api/v1/profiles",
        "/api/v1/profiles/native",
        "/api/v1/profiles/incident-triage/upstream-diff",
        "/api/v1/profiles/incident-triage/mcp-servers",
        "/api/v1/profiles/sec-product-ops/mcp-servers",
        "/api/v1/profiles/biz-consult/mcp-servers",
        "/api/v1/skills/shared",
        "/api/v1/skills/machine",
        "/api/v1/mcp-gateway/catalog",
        "/api/v1/toolsets/metadata",
        "/api/v1/knowledge-bases",
        "/api/v1/profiles/incident-triage/memories",
        "/api/v1/profiles/sec-product-ops/memories",
        "/api/v1/profiles/biz-consult/memories",
        "/api/v1/tasks",
        "/api/v1/single-tasks/templates",
        "/api/v1/single-tasks",
        "/api/v1/scheduled-tasks",
        "/api/v1/swarms?view=active",
        "/api/v1/swarms?view=archived",
        "/api/v1/swarms/templates",
        "/api/v1/swarms/prefill",
        "/api/v1/playbooks",
        "/api/v1/playbooks/capabilities",
        "/api/v1/playbooks/runs",
        "/api/v1/playbooks/approvals",
        "/api/v1/alerts",
        "/api/v1/incidents",
        "/api/v1/incidents/lookup-tables",
        "/api/v1/incidents/automation-rules",
        "/api/v1/incidents/metrics",
        "/api/v1/providers",
        "/api/v1/runtime/processes",
        "/api/v1/snapshots",
        "/api/v1/audit/permissions",
        "/api/v1/audit/management",
    ]
    bad: List[tuple[str, int]] = []
    for ep in endpoints:
        r = await client.get(ep, headers=headers)
        if r.status_code >= 400:
            bad.append((ep, r.status_code))
    assert not bad, f"Page read endpoints returned 4xx/5xx: {bad}"
    return f"all {len(endpoints)} read endpoints across 8 unified pages returned 200 (zero 400s)"


# ==================== Suite J: Multi-Agent Kanban Swarm Workbench (v2.2) ====================


async def _poll_swarm_until(
    client: httpx.AsyncClient,
    swarm_id: str,
    target_statuses: set[str],
    timeout_sec: float = 120.0,
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        r = await client.get(f"/api/v1/swarms/{swarm_id}")
        assert r.status_code == 200, (r.status_code, r.text)
        last = r.json()["swarm"]
        if last["status"] in target_statuses:
            return last
        await asyncio.sleep(1.5)
    raise AssertionError(
        f"Swarm {swarm_id} timed out after {timeout_sec}s waiting for {target_statuses}; "
        f"last_status={last.get('status')}, nodes={[(n['role'], n['status'], n.get('last_failure_error')) for n in last.get('nodes', [])]}"
    )


async def tc_agno_skill(client: httpx.AsyncClient) -> str:
    res = await client.post("/api/v1/single-tasks/execute",
        json={"agent":"incident-triage","goal":"[skill_probe] 读取时间线技能","title":"vrf-skill-probe"},timeout=45)
    assert res.status_code == 200, res.text[:300]
    task = res.json()["task"]
    source = Path(__file__).resolve().parents[1] / "profiles_catalog/incident-triage/skills/alert-timeline-correlator/SKILL.md"
    body = source.read_text(encoding="utf-8").split("---", 2)[2].strip()
    assert task["status"] == "succeeded" and body and body in task["result_text"], task.get("error_code")
    assert "get_skill_instructions" in task["result_text"]
    return "verified local SKILL.md via Agno function calling"


async def tc_agno_planning(client: httpx.AsyncClient) -> str:
    payload = dict(title="vrf-自动规划", goal="核对记录并说明缺口", planner="incident-triage",
                   candidate_profiles=["incident-triage", "biz-consult"], planning_mode="auto",
                   board_prefix="vrf-auto", idempotency_key=f"vrf-plan-{time.time_ns()}")
    res = await client.post("/api/v1/swarms/execute", json=payload, timeout=60)
    assert res.status_code == 200, res.text[:500]
    board = res.json()["swarm"]
    assert board["planning_mode"] == "auto" and board["status"] == "completed"
    workers = [n for n in board["nodes"] if n["role"] == "worker"]
    assert {n["assignee"] for n in workers} == set(payload["candidate_profiles"])
    assert all(n["status"] == "done" and len(n["runs"]) == 1 for n in workers)
    again = await client.post("/api/v1/swarms",json=payload)
    assert again.json()["swarm"]["id"] == board["id"]
    return "planner, workers, verification, synthesis and idempotent submit"


async def tc_j1_swarm_native_e2e_and_mcp_readonly(client: httpx.AsyncClient) -> str:
    # 1. Alert prefill (no forced read-only constraints_note downgrade)
    pf = await client.get(
        "/api/v1/swarms/prefill",
        params={"source_type": "alert", "source_id": "ALERT-20261129-SWARM"},
    )
    assert pf.status_code == 200, pf.text
    pf_data = pf.json()
    assert pf_data["source_id"] == "ALERT-20261129-SWARM" and len(pf_data["criteria"]) >= 3, pf_data
    assert pf_data.get("scope", {}).get("constraints_note", "") == "", pf_data.get("scope")

    # 2. All platform users (consistent across roles) can use every enabled Profile to create/comment on Swarms
    ro_headers = {"X-Dev-User-Id": "vrf-operator", "X-Dev-Role": "readonly"}
    cr = await client.post(
        "/api/v1/swarms",
        headers=ro_headers,
        json={
            "title": "vrf-事件协作研判-主链路",
            "goal": "核查 ALERT-20261129-SWARM 是否涉及 PowerShell 失陷并给出证据引用与缺口说明",
            "background": pf_data.get("background", "告警上下文"),
            "source_type": "alert",
            "source_id": "ALERT-20261129-SWARM",
            "source_url": "/alerts/ALERT-20261129-SWARM",
            "related_objects": ["ALERT-20261129-SWARM", "10.20.4.18"],
            "criteria": [
                {"id": "c1", "title": "核对知识库中 PowerShell 研判指引"},
                {"id": "c2", "title": "对照终端与 VPN 记录确认受影响设备"},
                {"id": "c3", "title": "给出结论、原始证据引用与未确认事项"},
            ],
            "workers": [
                {"profile": "incident-triage", "title": "身份与告警时间线核查"},
                {"profile": "sec-product-ops", "title": "终端与安全策略核查"},
            ],
            "verifier": "biz-consult",
            "synthesizer": "incident-triage",
            "timeout_sec": 300,
            "idempotency_key": f"vrf-swarm-j1-{int(time.time())}",
            "board_prefix": "vrf-msn",
        },
    )
    assert cr.status_code == 201, (cr.status_code, cr.text)
    swarm = cr.json()["swarm"]
    sid = swarm["id"]
    assert sid.startswith("vrf-msn-"), sid

    # 3. Any authenticated user can post clue comments consistently
    cm = await client.post(
        f"/api/v1/swarms/{sid}/comments",
        headers=ro_headers,
        json={"content": "补充线索：源主机 10.20.4.18 近期无变更窗口"},
    )
    assert cm.status_code == 200 and len(cm.json()["swarm"]["comments"]) >= 1

    # 4. Poll until DBOS dispatch finishes full DAG
    final = await _poll_swarm_until(client, sid, {"completed", "failed"}, timeout_sec=150.0)
    assert final["status"] == "completed", (
        final["status"],
        final.get("failure_reason"),
        [(n["role"], n["status"], n["result"][:120]) for n in final["nodes"]],
    )

    # 5. Verify profile_permissions inherits the configured Profile toolsets cleanly (no forced read-only downgrade)
    profiles_by_name = {
        p["name"]: p for p in (await client.get("/api/v1/profiles")).json()["items"]
    }
    assert len(final["profile_permissions"]) >= 3, final["profile_permissions"]
    for pp in final["profile_permissions"]:
        expected_tools = profiles_by_name[pp["name"]]["enabled_toolsets"]
        assert pp["enabled_toolsets"] == expected_tools, (pp, expected_tools)

    worker_nodes = [n for n in final["nodes"] if n["role"] == "worker"]
    assert len(worker_nodes) == 2 and all(n["status"] == "done" for n in worker_nodes), worker_nodes
    worker_texts = " ".join(n["result"] for n in worker_nodes)
    assert "viking://" in worker_texts or "kb_find" in worker_texts or "kb-" in worker_texts, worker_texts[:300]

    # Verify persistent node log is readable
    w_with_log = next((n for n in worker_nodes if n["has_log"]), worker_nodes[0])
    log_res = await client.get(f"/api/v1/swarms/{sid}/nodes/{w_with_log['task_id']}/log")
    assert log_res.status_code == 200 and len(log_res.json().get("content", "")) > 0, log_res.text

    # Verify structured Synthesizer result includes satisfied + insufficient_evidence
    fr = final["final_result"]
    assert fr and fr.get("verdict") and fr.get("summary"), fr
    statuses = {c["status"] for c in fr["criteria_results"]}
    assert "satisfied" in statuses and "insufficient_evidence" in statuses, fr["criteria_results"]

    # Detail readable across roles
    ro_get = await client.get(f"/api/v1/swarms/{sid}", headers=ro_headers)
    assert ro_get.status_code == 200
    return f"native Swarm {sid} completed across roles (2 workers->verifier->synthesizer), Profile permissions inherited & kb_find MCP verified"


async def tc_j2_swarm_cancel_lock_and_retry(client: httpx.AsyncClient) -> str:
    cr = await client.post(
        "/api/v1/swarms",
        json={
            "title": "vrf-慢任务取消与重试测试",
            "goal": "[sim:swarm_slow] 验证取消后不再重新派发且重试保留历史记录",
            "workers": [
                {"profile": "incident-triage", "title": "慢速核查节点 A"},
                {"profile": "sec-product-ops", "title": "慢速核查节点 B"},
            ],
            "verifier": "biz-consult",
            "synthesizer": "incident-triage",
            "timeout_sec": 300,
            "idempotency_key": f"vrf-swarm-j2-{int(time.time())}",
            "board_prefix": "vrf-msn",
        },
    )
    assert cr.status_code == 201, cr.text
    sid = cr.json()["swarm"]["id"]

    # Wait until at least one worker is running
    running_state = await _poll_swarm_until(client, sid, {"running", "completed", "failed"}, timeout_sec=45.0)
    assert running_state["status"] == "running", running_state["status"]

    # Cancel -> must set cancelled_at, terminate live worker PIDs, and prevent re-dispatch
    cancel_res = await client.post(
        f"/api/v1/swarms/{sid}/control",
        json={"action": "cancel"},
    )
    assert cancel_res.status_code == 200, cancel_res.text
    cancelled = cancel_res.json()["swarm"]
    assert cancelled["status"] == "cancelled" and cancelled["cancelled_at"], cancelled
    assert cancelled["active_pids"] == [], cancelled["active_pids"]

    # Wait past one 3s background dispatch interval to prove NO re-dispatch occurred
    await asyncio.sleep(4.2)
    after_wait = (await client.get(f"/api/v1/swarms/{sid}")).json()["swarm"]
    assert after_wait["status"] == "cancelled" and after_wait["active_pids"] == [], (
        after_wait["status"],
        after_wait["active_pids"],
    )

    # Retry -> clears cancelled_at, unblocks cards, and runs again while preserving prior runs
    retry_res = await client.post(
        f"/api/v1/swarms/{sid}/control",
        json={"action": "retry"},
    )
    assert retry_res.status_code == 200, retry_res.text
    retried = retry_res.json()["swarm"]
    assert retried["cancelled_at"] is None and retried["status"] in ("queued", "running"), retried

    # Cancel again cleanly so the slow swarm doesn't linger during subsequent tests
    await asyncio.sleep(1.5)
    await client.post(f"/api/v1/swarms/{sid}/control", json={"action": "cancel"})
    return f"Swarm {sid} cancel locked dispatch (0 live PIDs after 4.2s) & retry reactivated cleanly"


async def tc_j3_swarm_invalid_synthesizer_retry_and_archive_restore(client: httpx.AsyncClient) -> str:
    cr = await client.post(
        "/api/v1/swarms",
        json={
            "title": "vrf-非法汇总重试与归档还原测试",
            "goal": "[sim:bad_swarm_json] 验证非法汇总输出不会误判 completed 且支持新建汇总卡片重试",
            "workers": [
                {"profile": "incident-triage", "title": "身份核查"},
                {"profile": "sec-product-ops", "title": "策略核查"},
            ],
            "verifier": "biz-consult",
            "synthesizer": "incident-triage",
            "timeout_sec": 300,
            "idempotency_key": f"vrf-swarm-j3-{int(time.time())}",
            "board_prefix": "vrf-msn",
        },
    )
    assert cr.status_code == 201, cr.text
    sid = cr.json()["swarm"]["id"]
    orig_synth_id = cr.json()["swarm"]["synthesizer_task_id"]

    # Poll until Synthesizer completes with invalid prose -> MUST be derived as `failed`
    failed_state = await _poll_swarm_until(client, sid, {"failed", "completed"}, timeout_sec=150.0)
    assert failed_state["status"] == "failed", (failed_state["status"], failed_state.get("final_result"))
    assert failed_state["invalid_synthesizer_done"] is True, failed_state

    # Retry -> creates a NEW Synthesizer card linked to Verifier and updates synthesizer_task_id
    retry_res = await client.post(
        f"/api/v1/swarms/{sid}/control",
        json={"action": "retry"},
    )
    assert retry_res.status_code == 200, retry_res.text
    retried = retry_res.json()["swarm"]
    new_synth_id = retried["synthesizer_task_id"]
    assert new_synth_id != orig_synth_id, (orig_synth_id, new_synth_id)

    # Poll until new Synthesizer card completes with valid JSON -> `completed`
    completed = await _poll_swarm_until(client, sid, {"completed", "failed"}, timeout_sec=90.0)
    assert completed["status"] == "completed" and completed["final_result"] is not None, (
        completed["status"],
        completed.get("failure_reason"),
    )
    synth_nodes = [n for n in completed["nodes"] if n["role"] == "synthesizer"]
    assert len(synth_nodes) >= 2, f"Expected both historical and new synthesizer cards, got {len(synth_nodes)}"

    # Rename, Archive, verify view=archived, then Restore without mutating native cards
    rn = await client.post(
        f"/api/v1/swarms/{sid}/control",
        json={"action": "rename", "title": "vrf-已重命名协作任务"},
    )
    assert rn.status_code == 200 and rn.json()["swarm"]["title"] == "vrf-已重命名协作任务"

    arch = await client.post(f"/api/v1/swarms/{sid}/control", json={"action": "archive"})
    assert arch.status_code == 200 and arch.json()["swarm"]["status"] == "archived"

    arch_list = (await client.get("/api/v1/swarms?view=archived")).json()["items"]
    assert any(i["id"] == sid for i in arch_list), arch_list

    rest = await client.post(f"/api/v1/swarms/{sid}/control", json={"action": "restore"})
    assert rest.status_code == 200 and rest.json()["swarm"]["status"] == "completed"
    assert len(rest.json()["swarm"]["nodes"]) == len(completed["nodes"])
    return f"invalid done Synthesizer -> failed -> new synth card {new_synth_id} -> completed -> archive/restore ok"


async def tc_j4_swarm_list_prefill_idempotency_and_guards(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    title = f"vrf-协作列表幂等与延续-{uniq}"
    idem_key = f"vrf-swarm-j4-{uniq}"
    payload = {
        "title": title,
        "goal": "核查 ALT-J4 告警并验证幂等去重、列表筛选与继续调查",
        "source_type": "alert",
        "source_id": "ALT-J4",
        "source_url": "/alerts/ALT-J4",
        "related_objects": ["ALT-J4", "10.9.9.9"],
        "criteria": [
            {"id": "c1", "title": "核对知识库研判依据"},
            {"id": "c2", "title": "确认受影响资产与缺口"},
        ],
        "workers": [
            {"profile": "incident-triage", "title": "告警时间线核查"},
        ],
        "verifier": "biz-consult",
        "synthesizer": "incident-triage",
        "timeout_sec": 300,
        "idempotency_key": idem_key,
        "board_prefix": "vrf-msn",
    }

    cr1 = await client.post("/api/v1/swarms", json=payload)
    assert cr1.status_code == 201, cr1.text
    sid = cr1.json()["swarm"]["id"]

    # 1. Idempotency dedup: repeating same idempotency_key returns existing swarm cleanly
    cr2 = await client.post("/api/v1/swarms", json=payload)
    assert cr2.status_code == 201, cr2.text
    dup = cr2.json()["swarm"]
    assert dup["id"] == sid and dup.get("deduplicated") is True, dup

    # Wait for parent swarm completion so status filter & continuation prefill have final_result
    done = await _poll_swarm_until(client, sid, {"completed", "failed"}, timeout_sec=150.0)
    assert done["status"] == "completed", (done["status"], done.get("failure_reason"))

    # 2. List search, status filter & pagination
    lst_match = await client.get(
        "/api/v1/swarms",
        params={"view": "active", "q": title, "status": "completed", "page": 1, "page_size": 5},
    )
    assert lst_match.status_code == 200, lst_match.text
    lm = lst_match.json()
    assert lm["total"] == 1 and lm["items"][0]["id"] == sid, lm
    assert lm["items"][0]["source_url"] == "/alerts/ALT-J4"
    assert lm["items"][0]["related_objects"] == ["ALT-J4", "10.9.9.9"]
    assert lm["items"][0]["criteria_progress"]["total"] >= 2

    lst_miss = await client.get(
        "/api/v1/swarms",
        params={"view": "active", "q": title, "status": "cancelled", "page": 1, "page_size": 5},
    )
    assert lst_miss.status_code == 200 and lst_miss.json()["total"] == 0, lst_miss.text

    # 3. Parent continuation prefill ("基于此任务继续调查") & child swarm linking
    pf_child = await client.get("/api/v1/swarms/prefill", params={"parent_swarm_id": sid})
    assert pf_child.status_code == 200, pf_child.text
    pfc = pf_child.json()
    assert pfc["parent_swarm_ids"] == [sid] and pfc["source_id"] == "ALT-J4", pfc
    assert pfc["source_url"] == "/alerts/ALT-J4" and sid in pfc["background"], pfc

    child_cr = await client.post(
        "/api/v1/swarms",
        json={
            "title": f"vrf-延续调查-{uniq}",
            "goal": "[sim:swarm_slow] 基于来源任务继续深挖",
            "source_type": pfc["source_type"],
            "source_id": pfc["source_id"],
            "source_url": pfc["source_url"],
            "related_objects": pfc["related_objects"],
            "parent_swarm_ids": [sid],
            "workers": [{"profile": "incident-triage", "title": "延续核查"}],
            "verifier": "biz-consult",
            "synthesizer": "incident-triage",
            "idempotency_key": f"vrf-swarm-j4-child-{uniq}",
            "board_prefix": "vrf-msn",
        },
    )
    assert child_cr.status_code == 201, child_cr.text
    child_id = child_cr.json()["swarm"]["id"]
    try:
        child_det = await client.get(f"/api/v1/swarms/{child_id}")
        assert child_det.status_code == 200
        assert any(p["id"] == sid for p in child_det.json()["swarm"]["parent_swarms"])
        # Non-archived swarm restore -> 409
        bad_rest = await client.post(f"/api/v1/swarms/{child_id}/control", json={"action": "restore"})
        assert bad_rest.status_code == 409, bad_rest.text
    finally:
        await client.post(f"/api/v1/swarms/{child_id}/control", json={"action": "cancel"})

    # 4. Full-stack HTTP error & validation boundaries (404 / 400 / 503 / 409)
    assert (await client.get("/api/v1/swarms/vrf-msn-nonexistent")).status_code == 404
    assert (await client.get(f"/api/v1/swarms/{sid}/nodes/t_notonboard/log")).status_code == 404
    assert (await client.get(f"/api/v1/swarms/{sid}/nodes/../etc/log")).status_code in (400, 404)

    for bad_body in (
        {"title": "vrf-empty", "goal": "   ", "board_prefix": "vrf-msn"},
        {"title": "vrf-bad-url", "goal": "Check", "source_url": "javascript:alert(1)", "board_prefix": "vrf-msn"},
        {
            "title": "vrf-too-many-parents",
            "goal": "Check",
            "parent_swarm_ids": [f"vrf-msn-{i}" for i in range(9)],
            "board_prefix": "vrf-msn",
        },
    ):
        r_bad = await client.post("/api/v1/swarms", json=bad_body)
        assert r_bad.status_code == 400, (bad_body, r_bad.status_code, r_bad.text)

    # Disabled profile -> 503 AGENT_UNAVAILABLE
    dis_slug = f"vrf-prof-swdis-{uniq}"
    cp = await client.post(
        "/api/v1/profiles",
        json={"name": dis_slug, "display_name": "vrf-Swarm停用节点"},
    )
    assert cp.status_code == 200, cp.text
    try:
        dp = await client.patch(f"/api/v1/profiles/{dis_slug}", json={"enabled": False})
        assert dp.status_code == 200, dp.text
        r_dis = await client.post(
            "/api/v1/swarms",
            json={
                "title": "vrf-disabled-worker",
                "goal": "Should fail 503",
                "workers": [{"profile": dis_slug, "title": "disabled"}],
                "verifier": "biz-consult",
                "synthesizer": "incident-triage",
                "board_prefix": "vrf-msn",
            },
        )
        assert r_dis.status_code == 503 and r_dis.json()["code"] == "AGENT_UNAVAILABLE", r_dis.text
    finally:
        await client.delete(f"/api/v1/profiles/{dis_slug}")

    # Archive completed parent -> then comment while archived must return 409
    arch_ok = await client.post(f"/api/v1/swarms/{sid}/control", json={"action": "archive"})
    assert arch_ok.status_code == 200, arch_ok.text
    cm_arch = await client.post(f"/api/v1/swarms/{sid}/comments", json={"content": "归档后应拒绝补充"})
    assert cm_arch.status_code == 409, cm_arch.text

    # 5. Swarm Templates CRUD + built-in protection + prefill by template_id
    tpl_list_res = await client.get("/api/v1/swarms/templates")
    assert tpl_list_res.status_code == 200, tpl_list_res.text
    tpl_items = tpl_list_res.json()["items"]
    assert len(tpl_items) >= 3 and any(t["id"] == "tpl-incident-triage" and t["is_builtin"] for t in tpl_items)

    # Built-in template delete/update must be rejected with 400
    assert (await client.delete("/api/v1/swarms/templates/tpl-incident-triage")).status_code == 400
    assert (
        await client.put(
            "/api/v1/swarms/templates/tpl-incident-triage",
            json={"name": "不允许修改内置模板", "default_workers": [{"profile": "incident-triage", "title": "w"}]},
        )
    ).status_code == 400

    tpl_id = f"vrf-tpl-j4-{uniq}"
    cr_tpl = await client.post(
        "/api/v1/swarms/templates",
        json={
            "id": tpl_id,
            "name": f"vrf-J4协作模板-{uniq}",
            "category": "专项核查",
            "mission_type": "j4_audit",
            "description": "J4 端到端测试协作任务模板",
            "default_goal": "按模板核查告警关联资产与策略配置",
            "default_background": "模板预设背景说明",
            "default_scope": {
                "tenant": "secops-prod",
                "targets": ["10.77.0.1"],
                "time_window": "最近 12 小时",
                "constraints_note": "生产环境先只读研判",
            },
            "default_criteria": [
                {"id": "c1", "title": "核对知识库与历史告警"},
                {"id": "c2", "title": "输出策略优化与处置建议"},
            ],
            "default_workers": [
                {"profile": "incident-triage", "title": "告警与身份核查"},
                {"profile": "sec-product-ops", "title": "安全产品策略核查"},
            ],
            "default_verifier": "biz-consult",
            "default_synthesizer": "incident-triage",
            "default_timeout_sec": 420,
        },
    )
    assert cr_tpl.status_code == 201, cr_tpl.text
    try:
        pf_by_tpl = await client.get(
            "/api/v1/swarms/prefill",
            params={"source_type": "alert", "source_id": "ALT-TPL-J4", "template_id": tpl_id},
        )
        assert pf_by_tpl.status_code == 200, pf_by_tpl.text
        pf_tpl_json = pf_by_tpl.json()
        assert pf_tpl_json["template_id"] == tpl_id
        assert "按模板核查告警关联资产与策略配置" in pf_tpl_json["goal"], pf_tpl_json
        assert "ALT-TPL-J4" in pf_tpl_json["related_objects"] and "10.77.0.1" in pf_tpl_json["related_objects"]

        up_tpl = await client.put(
            f"/api/v1/swarms/templates/{tpl_id}",
            json={
                "name": f"vrf-J4协作模板-已更新-{uniq}",
                "category": "专项核查",
                "default_goal": "更新后的模板目标",
                "default_workers": [{"profile": "incident-triage", "title": "单节点核查"}],
                "default_verifier": "biz-consult",
                "default_synthesizer": "incident-triage",
                "default_timeout_sec": 300,
            },
        )
        assert up_tpl.status_code == 200 and up_tpl.json()["template"]["default_goal"] == "更新后的模板目标"
    finally:
        del_tpl = await client.delete(f"/api/v1/swarms/templates/{tpl_id}")
        assert del_tpl.status_code == 200 and del_tpl.json()["deleted"] is True

    return f"Swarm {sid} idempotency/list/pagination/parent-prefill/{child_id}, template CRUD & 400/404/409/503 guards verified"


async def tc_j5_swarm_templates_and_dag_topology_e2e(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    headers = {"Host": h, "Origin": f"https://{h}", "Referer": f"https://{h}/"}

    # 1. Verify Vite serves all Swarm Template & Interactive DAG Topology modules with 200 and expected symbols
    swarm_modules = [
        "/src/components/swarms/SwarmTopologyCanvas.vue",
        "/src/components/swarms/SwarmDetailView.vue",
        "/src/components/swarms/SwarmTemplateManagerModal.vue",
        "/src/components/swarms/SwarmCreateDrawer.vue",
        "/src/components/swarms/SwarmCenterView.vue",
        "/src/components/ChatWorkspace.vue",
    ]
    mod_bodies: Dict[str, str] = {}
    for path in swarm_modules:
        r = await client.get(path, headers=headers)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        mod_bodies[path] = r.text

    topo_js = mod_bodies["/src/components/swarms/SwarmTopologyCanvas.vue"]
    for sym in (
        "dag-edge-flowing",
        "retry_of",
        "highlightPathOnly",
        "connectedNodeIds",
        "resolveNodeVisualState",
        "linkHorizontal",
    ):
        assert sym in topo_js, f"Compiled SwarmTopologyCanvas.vue missing symbol: {sym}"

    detail_js = mod_bodies["/src/components/swarms/SwarmDetailView.vue"]
    for sym in ("SwarmTopologyCanvas", "inspectorTab", "selectedNodeRelations", "switchInspectorTab"):
        assert sym in detail_js, f"Compiled SwarmDetailView.vue missing symbol: {sym}"

    assert "SwarmTemplateManagerModal" in mod_bodies["/src/components/swarms/SwarmCenterView.vue"]
    assert "createSwarmTemplate" in mod_bodies["/src/components/swarms/SwarmCreateDrawer.vue"]
    assert "isSlashCommandMode" in mod_bodies["/src/components/ChatWorkspace.vue"]

    # 2. Create custom template -> prefill with alert context -> launch Swarm -> verify DAG links & node-specific clue comments
    uniq = int(time.time() * 1000) % 1000000
    tpl_id = f"vrf-tpl-j5-{uniq}"
    cr_tpl = await client.post(
        "/api/v1/swarms/templates",
        json={
            "id": tpl_id,
            "name": f"vrf-J5拓扑验证模板-{uniq}",
            "category": "拓扑研判",
            "mission_type": "dag_verify",
            "description": "验证模板预填与四阶段 DAG 拓扑边/节点详情联动",
            "default_goal": "[sim:swarm_slow] 按模板验证 DAG 四阶段节点、有向连线与节点定向线索",
            "default_background": "J5 模板预设背景",
            "default_scope": {
                "tenant": "prod-dag",
                "targets": ["10.66.1.9"],
                "time_window": "最近 6 小时",
                "constraints_note": "只读核查",
            },
            "default_criteria": [
                {"id": "c1", "title": "验证黑板分派与并行查证拓扑边"},
                {"id": "c2", "title": "验证交叉核验与汇总汇聚拓扑边"},
            ],
            "default_workers": [
                {"profile": "incident-triage", "title": "拓扑查证节点 A"},
                {"profile": "sec-product-ops", "title": "拓扑查证节点 B"},
            ],
            "default_verifier": "biz-consult",
            "default_synthesizer": "incident-triage",
            "default_timeout_sec": 300,
        },
    )
    assert cr_tpl.status_code == 201, cr_tpl.text
    tpl_data = cr_tpl.json()["template"]

    sid = ""
    try:
        pf = (
            await client.get(
                "/api/v1/swarms/prefill",
                params={"source_type": "alert", "source_id": "ALT-J5-DAG", "template_id": tpl_id},
            )
        ).json()
        assert pf["template_id"] == tpl_id and "10.66.1.9" in pf["related_objects"], pf

        cr_sw = await client.post(
            "/api/v1/swarms",
            json={
                "title": f"vrf-DAG拓扑联动验证-{uniq}",
                "goal": tpl_data["default_goal"],
                "background": pf["background"],
                "mission_type": tpl_data["mission_type"],
                "source_type": pf["source_type"],
                "source_id": pf["source_id"],
                "related_objects": pf["related_objects"],
                "scope": pf["scope"],
                "criteria": pf["criteria"],
                "workers": tpl_data["default_workers"],
                "verifier": tpl_data["default_verifier"],
                "synthesizer": tpl_data["default_synthesizer"],
                "timeout_sec": tpl_data["default_timeout_sec"],
                "idempotency_key": f"vrf-swarm-j5-{uniq}",
                "board_prefix": "vrf-msn",
            },
        )
        assert cr_sw.status_code == 201, cr_sw.text
        swarm = cr_sw.json()["swarm"]
        sid = swarm["id"]

        # Verify 4-stage DAG nodes and directed links (parent_of + blocks) for SwarmTopologyCanvas
        roles = {n["role"] for n in swarm["nodes"]}
        assert roles == {"root", "worker", "verifier", "synthesizer"}, roles
        link_types = {l["link_type"] for l in swarm["links"]}
        assert "parent_of" in link_types and "blocks" in link_types, swarm["links"]
        node_ids = {n["task_id"] for n in swarm["nodes"]}
        for l in swarm["links"]:
            assert l["from_task_id"] in node_ids and l["to_task_id"] in node_ids, l

        # Post a node-targeted clue comment (matching Node Detail Inspector '写入当前节点')
        target_worker = next(n for n in swarm["nodes"] if n["role"] == "worker")
        cm_res = await client.post(
            f"/api/v1/swarms/{sid}/comments",
            json={"task_id": target_worker["task_id"], "content": "定向写入 Worker 节点的排查线索"},
        )
        assert cm_res.status_code == 200, cm_res.text
        updated_comments = cm_res.json()["swarm"]["comments"]
        assert any(
            c["task_id"] == target_worker["task_id"] and "定向写入 Worker 节点" in c["body"]
            for c in updated_comments
        ), updated_comments
    finally:
        if sid:
            await client.post(f"/api/v1/swarms/{sid}/control", json={"action": "cancel"})
        await client.delete(f"/api/v1/swarms/templates/{tpl_id}")

    return f"loaded {len(swarm_modules)} Swarm topology/template Vite modules & verified template->DAG links/node-inspector contract ({sid})"


async def tc_j6_swarm_template_variables_and_sync_execute_api(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Verify built-in 事件研判 swarm template has default_timeout_sec=1800 and rejects missing variables
    tpls = (await client.get("/api/v1/swarms/templates")).json()["items"]
    inc_tpl = next((t for t in tpls if t["id"] == "tpl-incident-triage"), None)
    assert inc_tpl is not None and inc_tpl["default_timeout_sec"] == 1800, tpls

    bad_sync = await client.post(
        "/api/v1/swarms/execute",
        json={
            "template_id": "tpl-incident-triage",
            "variables": {"time_window": "近 24 小时"},
            "board_prefix": "vrf-msn",
        },
    )
    assert bad_sync.status_code == 400 and bad_sync.json()["code"] == "BAD_REQUEST", bad_sync.text

    # 2. Verify async create without explicit timeout uses default 1800s
    cr_def = await client.post(
        "/api/v1/swarms",
        json={
            "template_id": "tpl-incident-triage",
            "variables": {"event_id": f"vrf-INC-DEF-{uniq}"},
            "board_prefix": "vrf-msn",
            "idempotency_key": f"vrf-sw-def1800-{uniq}",
        },
    )
    assert cr_def.status_code == 201, cr_def.text
    def_swarm = cr_def.json()["swarm"]
    assert def_swarm["timeout_sec"] == 1800 and f"vrf-INC-DEF-{uniq}" in def_swarm["original_goal"]
    await client.post(f"/api/v1/swarms/{def_swarm['id']}/control", json={"action": "cancel"})

    # 3. Synchronous blocking Swarm execution API (POST /api/v1/swarms/execute)
    exec_res = await client.post(
        "/api/v1/swarms/execute",
        json={
            "template_id": "tpl-incident-triage",
            "variables": {"event_name": f"vrf-同步协作研判-{uniq}"},
            "board_prefix": "vrf-msn",
            "timeout_sec": 150,
            "idempotency_key": f"vrf-sw-sync-{uniq}",
        },
        timeout=180.0,
    )
    assert exec_res.status_code == 200, exec_res.text
    payload = exec_res.json()
    assert payload["swarm_id"].startswith("vrf-msn-") and payload["status"] == "completed", payload
    assert payload.get("verdict") and payload.get("summary"), payload
    assert len(payload.get("criteria_results") or []) >= 1
    assert payload["swarm"]["source_type"] == "api"

    return f"Swarm default 1800s, 事件研判 var guard, & sync execute API ({payload['swarm_id']}) completed"


# ==================== Suite K: Floating Assistant (TinyRobot + Page Context) ====================


async def tc_k1_floating_assistant_vite_modules(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    headers = {"Host": h, "Origin": f"https://{h}", "Referer": f"https://{h}/"}

    targets = [
        "/src/components/FloatingAssistant.vue",
        "/src/components/MessageContent.vue",
        "/src/stores/chatSessionStore.ts",
        "/src/services/pageContext.ts",
        "/src/App.vue",
    ]
    bodies: Dict[str, str] = {}
    for path in targets:
        r = await client.get(path, headers=headers)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        bodies[path] = r.text

    fa_js = bodies["/src/components/FloatingAssistant.vue"]
    for sym in ("TrContainer", "TrBubble", "TrPrompts", "TrSuggestionPills", "TrSender"):
        assert sym in fa_js, f"Compiled FloatingAssistant.vue missing TinyRobot symbol: {sym}"
    assert "captureCurrentPageContext" in fa_js and "useChatSessionStore" in fa_js, fa_js[:300]

    pc_js = bodies["/src/services/pageContext.ts"]
    assert "formatMessageWithPageContext" in pc_js and "parseMessageWithPageContext" in pc_js, pc_js[:300]
    assert "FloatingAssistant" in bodies["/src/App.vue"]
    return f"all {len(targets)} floating-assistant Vite modules loaded (200) with TinyRobot + pageContext bindings"


async def tc_k2_floating_assistant_page_context_sync(client: httpx.AsyncClient) -> str:
    # 1. Create a vrf- conversation representing the active session synced between ChatWorkspace and FloatingAssistant
    cr = await client.post(
        "/api/v1/conversations",
        json={"profile": "incident-triage", "title": "vrf-floating-assistant-sync"},
    )
    assert cr.status_code == 200, cr.text
    conv_id = cr.json()["conversation"]["id"]

    # 2. Send a structured page-context message formatted identically to pageContext.ts over 1:1 WS
    context_payload = (
        "[页面上下文 | 协作任务 · 协作任务中心]\n"
        "当前页面：协作任务（swarms）\n"
        "抓取时间：21:20:00\n"
        "关键标题：协作任务中心 / 验收清单\n"
        "用户划选片段：\n"
        "可疑主机 10.88.12.7 异常外联\n"
        "页面内容摘要：\n"
        "VRF-SWARM-CTX | running | 2/3 节点完成\n"
        "[/页面上下文]\n\n"
        "请结合当前协作任务页面内容总结风险与下一步动作"
    )

    deltas: List[str] = []
    uri = f"{WS_BASE_URL}/ws/v1/conversations/{conv_id}?after_seq=0"
    try:
        async with websockets.connect(uri, open_timeout=10) as ws:
            ready = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            assert ready["type"] == "status" and ready["state"] == "ready", ready

            await ws.send(json.dumps({"type": "send_message", "text": context_payload}))
            while True:
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=60))
                if ev["type"] == "text_delta":
                    deltas.append(ev["delta"])
                elif ev["type"] == "error":
                    raise AssertionError(f"Floating assistant WS error: {ev}")
                elif ev["type"] == "turn_end":
                    break

        full_reply = "".join(deltas)
        assert len(full_reply) > 15, full_reply

        # 3. Verify SQLite history synced for both FloatingAssistant and ChatWorkspace views
        hist = (await client.get(f"/api/v1/conversations/{conv_id}/messages?after_seq=0")).json()
        user_msgs = [m for m in hist["items"] if m["role"] == "user"]
        assistant_msgs = [m for m in hist["items"] if m["role"] == "assistant" and m["event_type"] == "text"]
        assert len(user_msgs) >= 1 and len(assistant_msgs) >= 1, hist
        saved_user = user_msgs[-1]["content"] or ""
        assert saved_user.startswith("[页面上下文 | 协作任务 · 协作任务中心]"), saved_user
        assert "[/页面上下文]" in saved_user and "请结合当前协作任务页面内容总结风险与下一步动作" in saved_user
        assert "<conversation_history" not in saved_user
    finally:
        await client.patch(f"/api/v1/conversations/{conv_id}/archive")

    return f"conv={conv_id} page-context turn streamed ({len(full_reply)} chars) & synced to SQLite"


# ==================== Suite L: Playbook Orchestration (DBOS Transact v4.0) ====================


async def tc_l1_playbook_crud_publish_ai_assist_and_rbac(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000

    # 1. Verify capabilities catalog (14 node types + agents + gateway_tools + mcp_servers)
    cap_res = await client.get("/api/v1/playbooks/capabilities")
    assert cap_res.status_code == 200, cap_res.text
    caps = cap_res.json()
    assert len(caps["node_catalog"]) == 14, len(caps["node_catalog"])
    assert len(caps["agents"]) >= 3 and len(caps["gateway_tools"]) >= 3, caps

    # 2. Verify 2 built-in seed playbook templates exist & are protected against deletion
    pb_list = (await client.get("/api/v1/playbooks")).json()["items"]
    pb_ids = {p["id"] for p in pb_list}
    assert "tpl-pb-high-risk-triage" in pb_ids and "tpl-pb-batch-ioc-hunt" in pb_ids, pb_ids

    del_seed = await client.delete("/api/v1/playbooks/tpl-pb-high-risk-triage")
    assert del_seed.status_code == 400, (del_seed.status_code, del_seed.text)

    # 3. RBAC guard: readonly role cannot create/publish/run playbooks (403 FORBIDDEN)
    ro_headers = {"X-Dev-User-Id": "vrf-ro-user", "X-Dev-Role": "readonly"}
    ro_create = await client.post(
        "/api/v1/playbooks",
        headers=ro_headers,
        json={"name": "vrf-ro-denied", "category": "事件处置", "dsl": {}},
    )
    assert ro_create.status_code == 403, ro_create.text

    # 4. AI Assist playbook generation + DAG/AST validation
    ai_res = await client.post(
        "/api/v1/playbooks/ai-assist",
        json={
            "prompt": "当收到高危 C2 外联告警时，先查询威胁情报网关，再调用 incident-triage 智能体研判，若为 CRITICAL 则挂起人工审批，通过后自动下发防火墙封禁。",
            "agent": "incident-triage",
            "auto_save": False,
        },
    )
    assert ai_res.status_code == 200, ai_res.text
    ai_data = ai_res.json()
    is_valid = ai_data.get("valid") is True or ai_data.get("validation", {}).get("valid") is True
    assert is_valid and len(ai_data["dsl"]["nodes"]) >= 5, ai_data

    # 5. Validate endpoint rejects cycle DSL
    bad_val = await client.post(
        "/api/v1/playbooks/validate",
        json={
            "dsl": {
                "schema_version": "1.0",
                "variables": [],
                "nodes": [
                    {"id": "n_trig", "type": "trigger_manual", "label": "Start"},
                    {"id": "n_1", "type": "logic_transform", "label": "A"},
                    {"id": "n_2", "type": "logic_transform", "label": "B"},
                ],
                "edges": [
                    {"id": "e1", "source": "n_trig", "target": "n_1"},
                    {"id": "e2", "source": "n_1", "target": "n_2"},
                    {"id": "e3", "source": "n_2", "target": "n_1"},
                ],
            }
        },
    )
    assert bad_val.status_code == 200 and bad_val.json()["valid"] is False, bad_val.text

    # 6. Create custom playbook -> Update -> Publish version snapshot -> Delete
    pb_id = f"vrf-pb-l1-{uniq}"
    cr = await client.post(
        "/api/v1/playbooks",
        json={
            "id": pb_id,
            "name": f"vrf-L1剧本-{uniq}",
            "description": "L1 CRUD 与版本快照验证",
            "category": "事件处置",
            "dsl": ai_data["dsl"],
            "status": "draft",
        },
    )
    assert cr.status_code == 201, cr.text
    try:
        up = await client.put(
            f"/api/v1/playbooks/{pb_id}",
            json={"name": f"vrf-L1剧本-已更新-{uniq}", "description": "Updated description"},
        )
        assert up.status_code == 200 and up.json()["playbook"]["name"] == f"vrf-L1剧本-已更新-{uniq}"

        pub = await client.post(
            f"/api/v1/playbooks/{pb_id}/publish",
            json={"change_note": "vrf L1 release v2"},
        )
        assert pub.status_code == 200, pub.text
        pub_pb = pub.json()["playbook"]
        assert pub_pb["status"] == "published" and pub_pb["current_version"] >= 2

        vers = await client.get(f"/api/v1/playbooks/{pb_id}/versions")
        assert vers.status_code == 200 and len(vers.json()["items"]) >= 2
    finally:
        dl = await client.delete(f"/api/v1/playbooks/{pb_id}")
        assert dl.status_code == 200 and dl.json()["deleted"] is True

    return f"14 node catalog, 2 seed templates, RBAC 403 guard, AI assist DAG synthesis, & {pb_id} CRUD/publish verified"


async def tc_l2_playbook_dbos_execution_hitl_approval_ws_and_fork_replay(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    pb_id = f"vrf-pb-l2-{uniq}"

    # 1. Clone tpl-pb-high-risk-triage as a vrf- playbook so all runs/approvals are isolated
    seed_pb = (await client.get("/api/v1/playbooks/tpl-pb-high-risk-triage")).json()["playbook"]
    cr = await client.post(
        "/api/v1/playbooks",
        json={
            "id": pb_id,
            "name": f"vrf-高危告警封禁审批闭环-{uniq}",
            "description": "验证 DBOS 持久化执行、HITL 审批挂起唤醒、WS after_seq 补帧与步级 Fork 重放",
            "category": "事件处置",
            "dsl": seed_pb["dsl"],
            "status": "published",
        },
    )
    assert cr.status_code == 201, cr.text

    try:
        # 2. Trigger run with idempotency_key (dedup check) and CRITICAL severity so it hits HITL approval
        idem_key = f"vrf-alert-{uniq}"
        run_req = {
            "variables": {
                "alert_id": f"ALT-VRF-{uniq}",
                "alert_title": "核心网关可疑 C2 外联告警",
                "src_ip": "198.51.100.77",
                "severity": "CRITICAL",
            },
            "trigger_source": "webhook",
            "idempotency_key": idem_key,
        }
        r1 = await client.post(f"/api/v1/playbooks/{pb_id}/run", json=run_req)
        assert r1.status_code == 201, r1.text
        run_id = r1.json()["run"]["id"]

        # Deduplicated repeat request returns the same run_id
        r2 = await client.post(f"/api/v1/playbooks/{pb_id}/run", json=run_req)
        assert r2.status_code == 201 and r2.json()["run"]["id"] == run_id

        # 3. Poll until the DBOS workflow suspends at waiting_approval (`DBOS.recv_async`)
        deadline = time.monotonic() + 25.0
        waiting_run: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            det_resp = (await client.get(f"/api/v1/playbooks/runs/{run_id}")).json()
            det = det_resp["run"]
            if det["status"].lower() in ("waiting_approval", "succeeded", "failed"):
                waiting_run = det
                break
            await asyncio.sleep(0.25)
        assert waiting_run.get("status", "").lower() == "waiting_approval", waiting_run

        # 4. Find pending approval in Approval Inbox and approve it (`DBOS.send_async`)
        aprs = (await client.get("/api/v1/playbooks/approvals?status=pending")).json()["items"]
        target_apr = next((a for a in aprs if a["run_id"] == run_id), None)
        assert target_apr is not None, f"Pending approval for run {run_id} not found in {aprs}"

        dec_res = await client.post(
            f"/api/v1/playbooks/approvals/{target_apr['id']}/decide",
            json={"decision": "approved", "comment": "值班专家确认封禁 198.51.100.77"},
        )
        assert dec_res.status_code == 200 and dec_res.json()["approval"]["status"].lower() == "approved", dec_res.text

        # 5. Poll until DBOS workflow wakes up, executes firewall block + archive, and reaches succeeded
        deadline = time.monotonic() + 25.0
        completed_resp: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            det_resp = (await client.get(f"/api/v1/playbooks/runs/{run_id}")).json()
            if det_resp["run"]["status"].lower() in ("succeeded", "failed"):
                completed_resp = det_resp
                break
            await asyncio.sleep(0.25)
        assert completed_resp.get("run", {}).get("status", "").lower() == "succeeded", completed_resp
        steps_list = completed_resp.get("steps") or completed_resp.get("run", {}).get("steps", [])
        step_ids = {s["node_id"]: s["status"].lower() for s in steps_list}
        assert step_ids.get("n_fw_block") == "succeeded" and step_ids.get("n_archive") == "succeeded", step_ids

        # 6. Verify 1:1 WebSocket stream with after_seq=0 replays monotonic seq events
        ws_uri = f"{WS_BASE_URL}/ws/v1/playbooks/runs/{run_id}?after_seq=0"
        replayed_seqs: List[int] = []
        async with websockets.connect(ws_uri, open_timeout=10) as ws:
            first_msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))
            if "seq" in first_msg:
                replayed_seqs.append(int(first_msg["seq"]))
            for _ in range(25):
                try:
                    ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=0.4))
                    if "seq" in ev and ev.get("type") != "ping":
                        replayed_seqs.append(int(ev["seq"]))
                except asyncio.TimeoutError:
                    break
        assert len(replayed_seqs) >= 1 and replayed_seqs == sorted(replayed_seqs), replayed_seqs

        # 7. Step Fork Replay (`POST /api/v1/playbooks/runs/{run_id}/fork`)
        fork_res = await client.post(
            f"/api/v1/playbooks/runs/{run_id}/fork",
            json={"start_step": 2},
        )
        assert fork_res.status_code == 201, fork_res.text
        fork_run = fork_res.json()["run"]
        assert fork_run.get("forked_from_run_id") == run_id and fork_run["forked_from_step"] == 2, fork_run
        fork_id = fork_run["id"]
        for _ in range(30):
            fork = (await client.get(f"/api/v1/playbooks/runs/{fork_id}")).json()["run"]
            if fork["status"] not in ("running", "queued"):
                break
            await asyncio.sleep(.2)
        assert fork_id != run_id and fork["status"] in ("succeeded","waiting_approval"), fork["status"]
        original = (await client.get(f"/api/v1/playbooks/runs/{run_id}")).json()["run"]
        assert original["status"] == "succeeded"
        if fork["status"] == "waiting_approval":
            await client.post(f"/api/v1/playbooks/runs/{fork_id}/cancel")
    finally:
        await client.delete(f"/api/v1/playbooks/{pb_id}")

    return f"DBOS run={run_id} waiting_approval -> HITL approved -> succeeded, WS after_seq replay & fork={fork_run['id']} verified"


async def tc_l3_playbook_studio_chat_slash_and_scheduled_playbook_e2e(client: httpx.AsyncClient) -> str:
    h = "ais-dev-preview-check.asia-northeast1.run.app"
    headers = {"Host": h, "Origin": f"https://{h}", "Referer": f"https://{h}/"}

    # 1. Verify Playbook Studio, Vue Flow Canvas Editor, ChatWorkspace /playbook, FloatingAssistant & ScheduledTaskDrawer Vite modules
    pb_modules = [
        "/src/components/playbooks/PlaybookStudioView.vue",
        "/src/components/playbooks/PlaybookCanvasEditor.vue",
        "/src/components/ChatWorkspace.vue",
        "/src/components/FloatingAssistant.vue",
        "/src/components/tasks/ScheduledTaskDrawer.vue",
        "/src/components/tasks/ScheduledTaskView.vue",
        "/src/App.vue",
    ]
    bodies: Dict[str, str] = {}
    for path in pb_modules:
        r = await client.get(path, headers=headers)
        assert r.status_code == 200, (path, r.status_code, r.text[:200])
        bodies[path] = r.text

    assert "VueFlow" in bodies["/src/components/playbooks/PlaybookCanvasEditor.vue"]
    assert "PlaybookCanvasEditor" in bodies["/src/components/playbooks/PlaybookStudioView.vue"]
    assert "/playbook" in bodies["/src/components/ChatWorkspace.vue"]
    assert "aiAssistPlaybook" in bodies["/src/components/ChatWorkspace.vue"]
    assert "/playbook" in bodies["/src/components/FloatingAssistant.vue"]
    assert "playbook" in bodies["/src/components/tasks/ScheduledTaskDrawer.vue"]
    assert "PlaybookStudioView" in bodies["/src/App.vue"]

    # 2. Create a scheduled task with target_type='playbook' targeting tpl-pb-batch-ioc-hunt & trigger it manually
    uniq = int(time.time() * 1000) % 1000000
    cr_sched = await client.post(
        "/api/v1/scheduled-tasks",
        json={
            "name": f"vrf-定时批量IoC狩猎剧本-{uniq}",
            "enabled": True,
            "target_type": "playbook",
            "source_mode": "template",
            "template_id": "tpl-pb-batch-ioc-hunt",
            "variables": {
                "hunt_batch_id": "vrf-HUNT-{{DATE}}",
                "ioc_list": ["198.51.100.77", "203.0.113.88"],
            },
            "cron_expr": "0 */4 * * *",
            "timezone": "Asia/Shanghai",
            "overlap_policy": "skip",
        },
    )
    assert cr_sched.status_code == 201, cr_sched.text
    sched = cr_sched.json()["schedule"]
    sched_id = sched["id"]
    assert sched["target_type"] == "playbook" and sched["template_id"] == "tpl-pb-batch-ioc-hunt", sched

    try:
        trig = await client.post(f"/api/v1/scheduled-tasks/{sched_id}/trigger")
        assert trig.status_code == 200, trig.text
        run_entry = trig.json()["run"]
        assert run_entry["status"] == "triggered" and run_entry["target_id"], run_entry
        pb_run_id = run_entry["target_id"]

        # Poll the triggered batch IoC hunt playbook run (ForEach + Swarm) until succeeded
        deadline = time.monotonic() + 25.0
        final_run: Dict[str, Any] = {}
        while time.monotonic() < deadline:
            det = (await client.get(f"/api/v1/playbooks/runs/{pb_run_id}")).json()["run"]
            if det["status"].lower() in ("succeeded", "failed"):
                final_run = det
                break
            await asyncio.sleep(0.25)
        assert final_run.get("status", "").lower() == "succeeded", final_run
        foreach_out = final_run.get("context", {}).get("nodes", {}).get("n_foreach_ioc", {})
        assert foreach_out.get("total") == 2, foreach_out
    finally:
        await client.delete(f"/api/v1/scheduled-tasks/{sched_id}")

    return f"loaded {len(pb_modules)} Playbook/VueFlow/Chat/Scheduler modules & verified scheduled playbook trigger ({pb_run_id} ForEach+Swarm succeeded)"


# ==================== Suite M: Alert & Incident Hub (v5.0) ====================


async def tc_m1_alerts_folding_promote_iocs_and_state_machine(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Seed alerts & incidents present
    r_al = await client.get("/api/v1/alerts")
    assert r_al.status_code == 200, r_al.text
    seed_alert_ids = {a["id"] for a in r_al.json()["items"]}
    assert {"seed-alt-edr-ps-001", "seed-alt-dns-tunnel-004"}.issubset(seed_alert_ids), seed_alert_ids

    r_inc = await client.get("/api/v1/incidents")
    assert r_inc.status_code == 200, r_inc.text
    seed_inc_ids = {i["id"] for i in r_inc.json()["items"]}
    assert {"seed-inc-powershell-c2", "seed-inc-waf-sqli"}.issubset(seed_inc_ids), seed_inc_ids

    # 2. Ingest alert with defanged IOCs + second hit to verify fingerprint folding
    alert_body = {
        "title": f"vrf-EDR 检测到异常外联 {uniq}",
        "source": "EDR",
        "severity": "high",
        "rule_id": f"vrf-rule-{uniq}",
        "asset": "srv-vrf-01.corp.internal",
        "src_ip": "10.33.1.12",
        "dst_ip": "198.51.100.91",
        "description": "外联载荷地址 hxxp://198[.]51[.]100[.]91/stage.bin，漏洞 CVE-2024-3400",
    }
    ing1 = await client.post("/api/v1/alerts", json=alert_body)
    assert ing1.status_code == 201, ing1.text
    a1 = ing1.json()
    assert a1["folded"] is False and a1["alert"]["hit_count"] == 1

    ing2 = await client.post("/api/v1/alerts", json=alert_body)
    assert ing2.status_code == 200, ing2.text
    a2 = ing2.json()
    assert a2["folded"] is True and a2["alert"]["id"] == a1["alert"]["id"] and a2["alert"]["hit_count"] == 2

    # 3. Promote alert -> incident + verify extracted IOCs
    promo = await client.post(f"/api/v1/alerts/{a1['alert']['id']}/promote", json={})
    assert promo.status_code == 201, promo.text
    inc_id = promo.json()["incident"]["id"]

    det = (await client.get(f"/api/v1/incidents/{inc_id}")).json()
    art_vals = {x["normalized_value"] for x in det["artifacts"]}
    assert "198.51.100.91" in art_vals and "CVE-2024-3400" in art_vals, art_vals

    # 4. Add comment containing another defanged IOC -> auto extract
    cm = await client.post(
        f"/api/v1/incidents/{inc_id}/comments",
        json={"content": "补充调查：关联恶意域名 c2-drop[.]vrf-example[.]org"},
    )
    assert cm.status_code == 201 and cm.json()["extracted_iocs_added"] >= 1, cm.text

    # 5. State machine guard before verdict (open -> resolved rejected with 400)
    bad_st = await client.patch(f"/api/v1/incidents/{inc_id}", json={"status": "resolved"})
    assert bad_st.status_code == 400 and bad_st.json()["code"] == "BAD_REQUEST", (bad_st.status_code, bad_st.text)

    # 6. Update verdict (auto-advances open -> triaging) & complete legal transitions
    vr = await client.post(
        f"/api/v1/incidents/{inc_id}/verdict",
        json={
            "verdict": "true_positive",
            "confidence": 0.91,
            "summary": "确认真实外联攻击",
            "evidence": ["命中 C2 IP 198.51.100.91"],
            "recommended_actions": ["封禁 198.51.100.91"],
        },
    )
    assert vr.status_code == 200 and vr.json()["incident"]["verdict"] == "true_positive", vr.text
    assert vr.json()["incident"]["status"] == "triaging", vr.json()["incident"]

    assert (await client.patch(f"/api/v1/incidents/{inc_id}", json={"status": "resolved", "resolution_summary": "已处置"})).status_code == 200
    cl = await client.patch(f"/api/v1/incidents/{inc_id}", json={"status": "closed"})
    assert cl.status_code == 200 and cl.json()["incident"]["status"] == "closed"

    bad_closed = await client.patch(f"/api/v1/incidents/{inc_id}", json={"status": "resolved"})
    assert bad_closed.status_code == 400 and bad_closed.json()["code"] == "BAD_REQUEST", (bad_closed.status_code, bad_closed.text)

    return f"folded alert {a1['alert']['id']} (hits=2) -> promoted {inc_id}, extracted IOCs & validated state transitions"


async def tc_m2_incident_playbook_approval_kb_archive_and_ui_modules(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    # 1. Create vrf- incident and verify IncidentHubView.vue module loads
    cr = await client.post(
        "/api/v1/incidents",
        json={
            "title": f"vrf-高危外联处置闭环测试 {uniq}",
            "summary": "检测到 10.20.14.88 外联 185.220.101.42，需触发高危研判与审批剧本。",
            "severity": "critical",
            "category": "c2",
            "affected_assets": ["prod-app-07.corp.local"],
        },
    )
    assert cr.status_code == 201, cr.text
    inc_id = cr.json()["incident"]["id"]

    # 2. Trigger built-in HITL playbook -> poll linked approval -> approve -> verify timeline
    pb = await client.post(
        f"/api/v1/incidents/{inc_id}/actions/run-playbook",
        json={"playbook_id": "tpl-pb-high-risk-triage"},
    )
    assert pb.status_code == 201, pb.text
    run_id = pb.json()["run"]["id"]

    pending_apr = None
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        det = (await client.get(f"/api/v1/incidents/{inc_id}")).json()
        aprs = [a for a in det.get("approvals", []) if a.get("status") == "pending"]
        if aprs:
            pending_apr = aprs[0]
            break
        await asyncio.sleep(0.3)
    assert pending_apr is not None, f"Expected linked pending approval on incident {inc_id} for run {run_id}"

    dec = await client.post(
        f"/api/v1/playbooks/approvals/{pending_apr['id']}/decide",
        json={"decision": "approve", "comment": "vrf-E2E 一键批准"},
    )
    assert dec.status_code == 200 and dec.json()["approval"]["status"] == "approved", dec.text

    # 3. Archive postmortem to KB
    kb_res = await client.post(
        f"/api/v1/incidents/{inc_id}/actions/archive-kb",
        json={"kb_id": "kb-soc-runbooks"},
    )
    assert kb_res.status_code == 201 and kb_res.json()["link"]["link_type"] == "kb_doc", kb_res.text

    # 4. Verify Vite serves IncidentHubView.vue cleanly
    headers = {"Host": "ais-dev-preview.run.app"}
    ui_r = await client.get("/src/components/incidents/IncidentHubView.vue", headers=headers)
    assert ui_r.status_code == 200 and "安全事件中心" in ui_r.text, (ui_r.status_code, ui_r.text[:200])

    return f"incident={inc_id}, playbook={run_id} HITL approved ({pending_apr['id']}), KB archived & IncidentHubView.vue 200 OK"


async def tc_m3_incident_p1_ioc_drilldown_batch_triage_and_drawers(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    shared_ip = "203.0.113.177"

    # 1. Ingest 3 vrf- alerts sharing the same IOC IP with varying severities
    alert_ids: List[str] = []
    for idx, (sev, src) in enumerate([("medium", "ids"), ("critical", "edr"), ("high", "waf")], start=1):
        r = await client.post(
            "/api/v1/alerts",
            json={
                "title": f"vrf-批量处置告警-{idx}-{uniq}",
                "source": src,
                "severity": sev,
                "rule_id": f"vrf-batch-rule-{idx}-{uniq}",
                "asset": f"srv-batch-{idx}.corp.local",
                "src_ip": f"10.55.0.{idx}",
                "dst_ip": shared_ip,
                "description": f"外联可疑节点 {shared_ip.replace('.', '[.]')}/stage{idx}",
            },
        )
        assert r.status_code == 201, r.text
        alert_ids.append(r.json()["alert"]["id"])

    # 2. Batch suppress -> activate
    b_sup = await client.post("/api/v1/alerts/batch", json={"alert_ids": alert_ids[:2], "action": "suppress"})
    assert b_sup.status_code == 200 and b_sup.json()["updated_count"] == 2, b_sup.text
    b_act = await client.post("/api/v1/alerts/batch", json={"alert_ids": alert_ids[:2], "action": "activate"})
    assert b_act.status_code == 200 and b_act.json()["updated_count"] == 2, b_act.text

    # 3. Batch promote_new merges alerts[0..1] into one critical incident
    b_pro = await client.post(
        "/api/v1/alerts/batch",
        json={
            "alert_ids": alert_ids[:2],
            "action": "promote_new",
            "title": f"vrf-批量合并升级事件 {uniq}",
        },
    )
    assert b_pro.status_code == 200 and b_pro.json()["updated_count"] == 2, b_pro.text
    inc1 = b_pro.json()["incident"]
    assert inc1 and inc1["severity"] == "critical" and inc1["alert_count"] == 2, inc1
    inc1_id = inc1["id"]

    # 4. Batch merge adds alert_ids[2] and skips already-promoted alert_ids[0]
    b_mrg = await client.post(
        "/api/v1/alerts/batch",
        json={
            "alert_ids": [alert_ids[2], alert_ids[0]],
            "action": "merge",
            "target_incident_id": inc1_id,
        },
    )
    assert b_mrg.status_code == 200 and b_mrg.json()["updated_count"] == 1, b_mrg.text
    assert len(b_mrg.json()["skipped"]) == 1 and b_mrg.json()["incident"]["alert_count"] == 3, b_mrg.text

    # 5. Create second incident with same IOC and test GET /api/v1/incidents/by-artifact
    r_inc2 = await client.post(
        "/api/v1/incidents",
        json={
            "title": f"vrf-IOC跨事件关联测试 {uniq}",
            "summary": f"发现另一主机访问 {shared_ip.replace('.', '[.]')} 节点",
            "severity": "high",
            "category": "c2",
        },
    )
    assert r_inc2.status_code == 201, r_inc2.text
    inc2_id = r_inc2.json()["incident"]["id"]

    r_drill = await client.get(
        "/api/v1/incidents/by-artifact",
        params={"value": shared_ip.replace(".", "[.]"), "artifact_type": "ipv4", "exclude_incident_id": inc1_id},
    )
    assert r_drill.status_code == 200, r_drill.text
    drill_ids = {x["id"] for x in r_drill.json()["items"]}
    assert inc2_id in drill_ids and inc1_id not in drill_ids, r_drill.json()

    # 6. Batch incident actions: false_positive -> reopen -> close + mixed set_status skip
    b_fp = await client.post(
        "/api/v1/incidents/batch",
        json={"incident_ids": [inc1_id, inc2_id, "vrf-nonexistent-inc"], "action": "false_positive"},
    )
    assert b_fp.status_code == 200 and b_fp.json()["updated_count"] == 2 and len(b_fp.json()["skipped"]) == 1, b_fp.text

    b_re = await client.post(
        "/api/v1/incidents/batch",
        json={"incident_ids": [inc1_id, inc2_id], "action": "reopen"},
    )
    assert b_re.status_code == 200 and b_re.json()["updated_count"] == 2, b_re.text

    b_cl = await client.post(
        "/api/v1/incidents/batch",
        json={"incident_ids": [inc1_id], "action": "close", "resolution_summary": "vrf-批量处置关闭"},
    )
    assert b_cl.status_code == 200 and b_cl.json()["updated_count"] == 1, b_cl.text

    b_mix = await client.post(
        "/api/v1/incidents/batch",
        json={"incident_ids": [inc1_id, inc2_id], "action": "set_status", "status": "resolved"},
    )
    assert b_mix.status_code == 200 and b_mix.json()["succeeded_ids"] == [inc2_id], b_mix.text
    assert len(b_mix.json()["skipped"]) == 1 and b_mix.json()["skipped"][0]["id"] == inc1_id, b_mix.text

    # 7. Verify Vite serves modular drawer & modal components cleanly
    headers = {"Host": "ais-dev-preview.run.app"}
    for mod in (
        "/src/components/incidents/IncidentDetailDrawer.vue",
        "/src/components/incidents/AlertDetailDrawer.vue",
        "/src/components/incidents/IncidentModals.vue",
        "/src/components/incidents/incidentHelpers.ts",
    ):
        resp = await client.get(mod, headers=headers)
        assert resp.status_code == 200, (mod, resp.status_code)

    return f"batch alerts->inc1({inc1_id}, alerts=3), IOC drill-down->inc2({inc2_id}), batch incidents & 4 drawer modules 200 OK"


async def tc_m4_incident_followup_notes_and_chat_writeback_e2e(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    cr = await client.post(
        "/api/v1/incidents",
        json={
            "title": f"vrf-跟进说明端到端测试 {uniq}",
            "summary": "验证人工跟进与智能体研判/处理结果统一写入能力",
            "severity": "high",
            "category": "c2",
        },
    )
    assert cr.status_code == 201, cr.text
    inc_id = cr.json()["incident"]["id"]

    # 1. Manual follow-up note with >700 chars + defanged IOC
    long_content = (
        f"人工排查记录 {uniq}："
        + ("核查 EDR 进程树、网络外联与认证日志，确认可疑横向移动迹象；" * 24)
        + " 发现新外联地址 198[.]51[.]100[.]222 与域名 beacon[.]vrf-note[.]net。"
    )
    assert len(long_content) > 700
    r_manual = await client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={
            "content": long_content,
            "note_type": "manual_note",
            "title": "人工一线排查核实",
            "actor_type": "user",
            "source_type": "manual",
        },
    )
    assert r_manual.status_code == 201, r_manual.text
    man_body = r_manual.json()
    assert man_body["extracted_iocs_added"] >= 2, man_body
    assert man_body["timeline_entry"]["detail"]["full_content"] == long_content

    # 2. Agent-attributed triage_result write-back from conversation (ChatWorkspace flow)
    r_agent = await client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={
            "content": "对话研判摘录：确认 198.51.100.222 为高危 C2 节点，建议封禁并排查同网段主机。",
            "note_type": "triage_result",
            "title": "对话研判摘录 · incident-triage",
            "actor_type": "agent",
            "actor_id": "incident-triage",
            "source_type": "conversation",
            "source_id": f"vrf-conv-note-{uniq}",
            "verdict_candidate": {
                "verdict": "true_positive",
                "confidence": 0.93,
                "summary": "确认真实 C2 通信",
                "evidence": ["外联 198.51.100.222"],
                "recommended_actions": ["封禁 198.51.100.222"],
            },
        },
    )
    assert r_agent.status_code == 201, r_agent.text

    # 3. Remediation result note + invalid note_type 400 guard
    r_rem = await client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={
            "content": "WAF/FW 已完成 198.51.100.222 阻断策略下发，复测无后续外联。",
            "note_type": "remediation_result",
            "title": "边界封禁处置回执",
            "actor_type": "user",
        },
    )
    assert r_rem.status_code == 201, r_rem.text

    r_bad = await client.post(
        f"/api/v1/incidents/{inc_id}/notes",
        json={"content": "非法类型测试", "note_type": "not_allowed"},
    )
    assert r_bad.status_code == 400 and r_bad.json()["code"] == "BAD_REQUEST", (r_bad.status_code, r_bad.text)

    # 4. Verify persisted detail has all 3 follow-up notes, auto-extracted IOCs & auto conversation link
    det = (await client.get(f"/api/v1/incidents/{inc_id}")).json()
    ev_types = {t["event_type"] for t in det["timeline"]}
    assert {"followup_note", "triage_note", "remediation_note"}.issubset(ev_types), ev_types
    assert any(a["normalized_value"] == "198.51.100.222" for a in det["artifacts"])
    assert any(l["link_type"] == "conversation" and l["target_id"] == f"vrf-conv-note-{uniq}" for l in det["links"])

    # 5. Verify Vite serves updated IncidentDetailDrawer.vue & ChatWorkspace.vue cleanly
    headers = {"Host": "ais-dev-preview.run.app"}
    for mod, marker in (
        ("/src/components/incidents/IncidentDetailDrawer.vue", "添加跟进说明"),
        ("/src/components/ChatWorkspace.vue", "写入事件跟进说明"),
    ):
        resp = await client.get(mod, headers=headers)
        assert resp.status_code == 200 and marker in resp.text, (mod, resp.status_code)

    return f"inc={inc_id}, 3 follow-up types + >700-char body + IOC extraction + conversation link + UI modules 200 OK"


async def tc_m5_lookup_tables_automation_rules_and_mcp_enrichment(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000

    # 1. Seed lookup tables & rules present + delete seed blocked with 403
    r_tbls = await client.get("/api/v1/incidents/lookup-tables")
    assert r_tbls.status_code == 200, r_tbls.text
    tbl_ids = {t["id"] for t in r_tbls.json()["items"]}
    assert {"seed-tbl-known-scanners", "seed-tbl-vip-assets", "seed-tbl-trusted-egress"}.issubset(tbl_ids)

    del_seed_tbl = await client.delete("/api/v1/incidents/lookup-tables/seed-tbl-known-scanners")
    assert del_seed_tbl.status_code == 403, del_seed_tbl.text

    r_rules = await client.get("/api/v1/incidents/automation-rules")
    assert r_rules.status_code == 200, r_rules.text
    rule_ids = {r["id"] for r in r_rules.json()["items"]}
    assert {"seed-rule-suppress-scanner", "seed-rule-vip-escalate", "seed-rule-auto-triage-c2"}.issubset(rule_ids)

    # 2. Custom Lookup Table CRUD + Automation Rule CRUD + Dry-Run Test
    tbl_id = ""
    rule_id = ""
    try:
        cr_tbl = await client.post(
            "/api/v1/incidents/lookup-tables",
            json={
                "id": f"vrf-tbl-m5-{uniq}",
                "name": f"vrf-M5测试网段表-{uniq}",
                "key_type": "cidr",
                "description": "E2E 验证 CIDR 查找表与规则关联",
                "entries": [{"value": "10.77.0.0/24", "note": "测试网段", "tag": "vrf_net"}],
            },
        )
        assert cr_tbl.status_code == 201, cr_tbl.text
        tbl_id = cr_tbl.json()["table"]["id"]

        cr_rule = await client.post(
            "/api/v1/incidents/automation-rules",
            json={
                "id": f"vrf-rule-m5-{uniq}",
                "name": f"vrf-M5网段升级规则-{uniq}",
                "description": "命中测试网段自动提升至 critical",
                "event_type": "alert_ingest",
                "enabled": True,
                "priority": 40,
                "conditions": [{"field": "src_ip", "op": "in_lookup_table", "value": tbl_id}],
                "actions": [{"type": "escalate_severity", "value": "critical"}],
            },
        )
        assert cr_rule.status_code == 201, cr_rule.text
        rule_id = cr_rule.json()["rule"]["id"]

        dry = await client.post(
            f"/api/v1/incidents/automation-rules/{rule_id}/test",
            json={"sample_payload": {"src_ip": "10.77.0.88", "severity": "low"}},
        )
        assert dry.status_code == 200 and dry.json()["matched"] is True, dry.text

        # 3. Live alert ingest tests: custom CIDR rule escalation + seed scanner suppression
        alt_vip = await client.post(
            "/api/v1/alerts",
            json={
                "title": f"vrf-M5 CIDR 升级告警 {uniq}",
                "source": "edr",
                "severity": "low",
                "rule_id": f"vrf-m5-vip-{uniq}",
                "src_ip": "10.77.0.88",
                "dst_ip": "185.220.101.42",
                "asset": f"vrf-srv-{uniq}",
            },
        )
        assert alt_vip.status_code == 201 and alt_vip.json()["alert"]["severity"] == "critical", alt_vip.text

        alt_sup = await client.post(
            "/api/v1/alerts",
            json={
                "title": f"vrf-M5 扫描器抑制告警 {uniq}",
                "source": "waf",
                "severity": "low",
                "rule_id": f"vrf-m5-sup-{uniq}",
                "src_ip": "192.0.2.50",
                "asset": "edge-gw",
            },
        )
        assert alt_sup.status_code == 201 and alt_sup.json()["alert"]["status"] == "suppressed", alt_sup.text

        # 4. Promote VIP alert -> incident -> MCP Gateway IOC enrichment + lookup cross-match
        promo = await client.post(f"/api/v1/alerts/{alt_vip.json()['alert']['id']}/promote", json={})
        assert promo.status_code == 201, promo.text
        inc_id = promo.json()["incident"]["id"]

        enr = await client.post(f"/api/v1/incidents/{inc_id}/artifacts/enrich", json={})
        assert enr.status_code == 200, enr.text
        enr_body = enr.json()
        assert enr_body["enriched_count"] >= 1, enr_body
        assert any(
            item["normalized_value"] == "185.220.101.42"
            and item["reputation"] == "malicious"
            and item["enrichment"].get("threat_score", 0) >= 80
            for item in enr_body["items"]
        ), enr_body

        det = (await client.get(f"/api/v1/incidents/{inc_id}")).json()
        assert any(t["event_type"] == "ioc_enriched" for t in det["timeline"]), det["timeline"]
    finally:
        if rule_id:
            await client.delete(f"/api/v1/incidents/automation-rules/{rule_id}")
        if tbl_id:
            await client.delete(f"/api/v1/incidents/lookup-tables/{tbl_id}")

    return f"lookup_table={tbl_id}, rule={rule_id} dry-run & escalation, scanner suppress, & MCP IOC enrichment ({inc_id}) verified"


async def tc_m6_checklist_slash_commands_and_metrics(client: httpx.AsyncClient) -> str:
    uniq = int(time.time() * 1000) % 1000000
    cr = await client.post(
        "/api/v1/incidents",
        json={
            "title": f"vrf-M6 清单指令与指标闭环 {uniq}",
            "summary": "主机 prod-app-07.corp.local 访问 185.220.101.42",
            "severity": "high",
            "category": "c2",
            "affected_assets": ["prod-app-07.corp.local"],
        },
    )
    assert cr.status_code == 201, cr.text
    inc_id = cr.json()["incident"]["id"]

    # 1. Checklist Task CRUD -> done -> appears in detail & delete
    tk_cr = await client.post(
        f"/api/v1/incidents/{inc_id}/tasks",
        json={
            "title": f"vrf-阻断恶意IP外联 {uniq}",
            "priority": "P0",
            "playbook_id": "tpl-pb-high-risk-triage",
        },
    )
    assert tk_cr.status_code == 201, tk_cr.text
    task_id = tk_cr.json()["task"]["id"]

    tk_done = await client.patch(
        f"/api/v1/incidents/{inc_id}/tasks/{task_id}",
        json={"status": "done"},
    )
    assert tk_done.status_code == 200 and tk_done.json()["task"]["status"] == "done", tk_done.text

    # 2. Inline /commands (/lookup, /whois, /enrich + invalid /unknown -> 400)
    cmd_lk = await client.post(
        f"/api/v1/incidents/{inc_id}/commands",
        json={"command_text": "/lookup prod-app-07.corp.local"},
    )
    assert cmd_lk.status_code == 201 and cmd_lk.json()["command"] == "lookup", cmd_lk.text
    assert cmd_lk.json()["result"]["matches"], cmd_lk.text

    cmd_who = await client.post(
        f"/api/v1/incidents/{inc_id}/commands",
        json={"command_text": "/whois 185.220.101.42"},
    )
    assert cmd_who.status_code == 201 and cmd_who.json()["command"] == "whois", cmd_who.text

    cmd_bad = await client.post(
        f"/api/v1/incidents/{inc_id}/commands",
        json={"command_text": "/invalid_cmd 1.1.1.1"},
    )
    assert cmd_bad.status_code == 400 and cmd_bad.json()["code"] == "BAD_REQUEST", cmd_bad.text

    det = (await client.get(f"/api/v1/incidents/{inc_id}")).json()
    assert any(t["id"] == task_id and t["status"] == "done" for t in det.get("tasks") or [])
    assert any(t["event_type"] == "triage_note" and "/lookup" in (t.get("detail") or {}).get("title", "") for t in det["timeline"])

    tk_del = await client.delete(f"/api/v1/incidents/{inc_id}/tasks/{task_id}")
    assert tk_del.status_code == 200 and tk_del.json()["deleted"] is True

    # 3. SOC Metrics endpoint validation
    met = await client.get("/api/v1/incidents/metrics")
    assert met.status_code == 200, met.text
    met_body = met.json()
    for key in ("summary", "verdict_breakdown", "severity_breakdown", "source_stats", "rule_stats", "task_stats", "approval_stats"):
        assert key in met_body, f"Metrics missing {key}"
    assert met_body["summary"]["total_incidents"] >= 3

    # 4. Verify Vite serves updated Incident UI modules cleanly
    headers = {"Host": "ais-dev-preview.run.app"}
    for mod, marker in (
        ("/src/components/incidents/IncidentHubView.vue", "查找表与规则"),
        ("/src/components/incidents/IncidentDetailDrawer.vue", "处置清单"),
        ("/src/components/incidents/IncidentModals.vue", "规则沙箱试跑"),
    ):
        resp = await client.get(mod, headers=headers)
        assert resp.status_code == 200 and marker in resp.text, (mod, resp.status_code)

    return f"inc={inc_id}, task={task_id} CRUD, /lookup & /whois commands, SOC metrics, & 3 UI modules 200 OK"


async def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SecOps v1.2 E2E Verification Suite")
    parser.add_argument(
        "--group",
        default="",
        help="Comma-separated core domain groups to run: auth,profile,chat,incidents,floating-assistant,kb-skill,task,preview,swarms,playbooks (default: all)",
    )
    parser.add_argument(
        "--case",
        default="",
        help="Optional comma-separated test case IDs to run (e.g. TC-J4)",
    )
    parser.add_argument(
        "--report-json",
        default=os.getenv("TEST_REPORT_JSON", ""),
        help="Optional path to write structured JSON results",
    )
    args = parser.parse_args(argv)

    cases = [
        ("TC-A1", "auth", "系统健康与鉴权", "健康检查与远端 Bridge/Agno 连通性", tc_a1_health),
        ("TC-A2", "auth", "系统健康与鉴权", "当前用户身份与上传配额查询", tc_a2_me),
        ("TC-A3", "auth", "系统健康与鉴权", "RBAC 角色与 Profile 越权拦截", tc_a3_rbac),
        ("TC-A4", "auth", "系统健康与鉴权", "Bridge 服务间令牌鉴权拦截", tc_a4_bridge_token),
        ("TC-B1", "profile", "Profile 生命周期", "初始三大固化 Profile 与无轻量智能体验证", tc_b1_seed_profiles),
        ("TC-B2", "profile", "Profile 生命周期", "新建 Profile 与路径穿越 Slug 防护", tc_b2_create_and_slug_guard),
        ("TC-B3", "profile", "Profile 生命周期", "AGENTS.md / SOUL.md 在线编辑落盘", tc_b3_update_prompts),
        ("TC-B4", "profile", "Profile 生命周期", "高危工具授予触发高危管理审计", tc_b4_high_risk_tool_audit),
        ("TC-B5", "profile", "Profile 生命周期", "Profile 立即重启生效与删除清理", tc_b5_restart_and_delete_profile),
        ("TC-B6", "profile", "Profile 生命周期", "真实原生/Distribution Profile 纳管解绑、派生与分模块上游比对接口校验", tc_b6_profile_native_distribution_and_upstream_sync),
        ("TC-B7", "profile", "Profile 生命周期", "上游分模块选择性同步、Git 快照、本地 MCP/SOUL 保护、RBAC 与忽略/断开血缘校验", tc_b7_profile_upstream_diff_selective_sync_and_rbac),
        ("TC-C1", "chat", "对话与 WS 透传", "告警深链创建会话并预填上下文", tc_c1_deeplink_conversation),
        ("TC-C2", "chat", "对话与 WS 透传", "Agno 1:1 WS 流式对话与落盘", tc_c2_ws_streaming_agno),
        ("TC-C3", "chat", "对话与 WS 透传", "断线重连 after_seq 游标精准补帧", tc_c3_ws_after_seq_replay),
        ("TC-C4", "chat", "对话与 WS 透传", "按需 Profile 冷启动 agent_starting 与拉起", tc_c4_ondemand_cold_start),
        ("TC-C5", "chat", "对话与 WS 透传", "会话归档与活跃列表过滤", tc_c5_archive_conversations),
        ("TC-C6", "chat", "对话与 WS 透传", "工具全量输出调阅(404/200)、无效 WS 与取消中断", tc_c6_tool_output_and_ws_cancel_guard),
        ("TC-D1", "kb-skill", "技能库与同步", "共享技能增改删与 Profile 镜像同步落盘", tc_d1_d2_shared_skills_sync),
        ("TC-D2", "kb-skill", "技能库与同步", "共享技能 Slug 越权校验与重名冲突拦截", tc_d2_shared_skill_slug_and_duplicate_guard),
        ("TC-E1", "kb-skill", "工具与 MCP", "全局内置工具风险等级与默认标记维护", tc_e1_toolset_metadata),
        ("TC-E2", "kb-skill", "工具与 MCP", "Profile 级 MCP 新增(只写脱敏)、测试与跨 Profile 复制", tc_e2_profile_mcp_lifecycle),
        ("TC-E3", "kb-skill", "工具与 MCP", "MCP Gateway 全量目录、跨网 out-net/waf/getlogs 调试与 Profile 细粒度授权", tc_e3_mcp_gateway_catalog_and_granular_auth),
        ("TC-F1", "kb-skill", "知识库与记忆", "OpenViking 知识库流式上传、重索引与召回", tc_f1_kb_streaming_upload_recall),
        ("TC-F2", "kb-skill", "知识库与记忆", "每智能体 OpenViking 长期记忆隔离读取", tc_f2_agent_memories),
        ("TC-F3", "kb-skill", "知识库与记忆", "方案C 推理中调用 kb_find 与提示词无污染校验", tc_f3_option_c_mcp_kb_probe),
        ("TC-F4", "kb-skill", "知识库与记忆", "自定义知识库创建、种子保留与记忆删除接口校验", tc_f4_create_custom_kb_and_memory_delete),
        ("TC-G1", "task", "单次任务调试台", "单次任务幂等去重(202->200)与真实 Agno 执行", tc_g1_g2_task_idempotency_and_text),
        ("TC-G2", "task", "单次任务调试台", "带 output_schema 结构化 JSON 任务执行校验", tc_g3_task_structured_json),
        ("TC-G3", "task", "单次任务调试台", "非法结构化输出准确触发 SCHEMA_PARSE_FAILED", tc_g4_task_schema_parse_failed),
        ("TC-G4", "task", "单次任务调试台", "单次任务主动取消接口校验", tc_g5_task_cancel),
        ("TC-G5", "task", "单次任务调试台", "调试台默认 4 字段 Schema 与失败预设校验", tc_g6_task_ui_presets_schema),
        ("TC-G6", "task", "单次任务调试台", "任务超时自动触发 EXECUTION_TIMEOUT 与取消", tc_g7_task_timeout_execution),
        ("TC-G7", "task", "单次任务调试台", "任务列表查询、404 边界与停用 Profile 503 拦截", tc_g7_task_list_404_and_disabled_agent),
        ("TC-G8", "task", "统一任务中心", "单次任务预设变量模板 CRUD、事件研判双变量校验与同步执行 API", tc_g8_single_task_templates_variables_and_execute_api),
        ("TC-G9", "task", "统一任务中心", "单次任务同步 API 默认并发 3 限流压测与任务中心前端模块加载", tc_g9_single_task_sync_concurrency_and_ui_modules),
        ("TC-G10", "task", "统一任务中心", "定时任务 Cron 预览、时间宏展开、启停切换与单次/协作手动触发闭环", tc_g10_scheduled_tasks_cron_macros_and_trigger_e2e),
        ("TC-H1", "profile", "运行时运维中心", "模型提供商只写凭据、0600 权限与 Git 忽略", tc_h1_provider_write_only_secret),
        ("TC-H2", "profile", "运行时运维中心", "Agno 共享进程内存与角色隔离", tc_h2_runtime_processes),
        ("TC-H3", "profile", "运行时运维中心", "Git 配置快照生成与一键回滚还原", tc_h3_git_snapshot_rollback),
        ("TC-H4", "profile", "运行时运维中心", "工具权限日志与管理变更审计可读", tc_h4_audits),
        ("TC-H5", "profile", "运行时运维中心", "Agents 启用过滤、Providers 脱敏与停用建会话拦截", tc_h5_agents_providers_and_disabled_conv_guard),
        ("TC-I1", "preview", "前端与预览网关", "前端首页路由与 SPA 挂载点可用性", tc_i1_frontend_html),
        ("TC-I2", "preview", "前端与预览网关", "Preview 域名 Host 放行与全量 Vite 模块无报错加载", tc_i2_preview_host_and_vite_crawl),
        ("TC-I3", "preview", "前端与预览网关", "/@vite/client 无死链 HMR WebSocket 建连校验", tc_i3_vite_client_ws_disabled),
        ("TC-I4", "preview", "前端与预览网关", "反代逐跳头剥离与非 /ws/ 升级 404 防挂起", tc_i4_proxy_headers_and_ws_404_guard),
        ("TC-I5", "preview", "前端与预览网关", "全部 8 个统一页面只读接口零 400 全量巡检", tc_i5_all_seven_pages_zero_400_sweep),
        ("TC-AGNO-SKILL", "kb-skill", "工具与技能", "按需读取角色技能", tc_agno_skill),
        ("TC-AGNO", "swarms", "多智能体协作任务", "Agno 自动规划与实际分派", tc_agno_planning),
        ("TC-J1", "swarms", "多智能体协作任务", "DBOS 协作全用户一致调用、Profile 权限继承、MCP 调用与结构化验收", tc_j1_swarm_native_e2e_and_mcp_readonly),
        ("TC-J2", "swarms", "多智能体协作任务", "Swarm 严格取消锁死防重派发与重试恢复验证", tc_j2_swarm_cancel_lock_and_retry),
        ("TC-J3", "swarms", "多智能体协作任务", "非法 done 汇总卡片新建重试与终态无损归档还原", tc_j3_swarm_invalid_synthesizer_retry_and_archive_restore),
        ("TC-J4", "swarms", "多智能体协作任务", "协作任务幂等去重、列表筛选分页、派生继续调查与 400/404/409/503 边界", tc_j4_swarm_list_prefill_idempotency_and_guards),
        ("TC-J5", "swarms", "多智能体协作任务", "协作任务模板预填创建、交互式四阶段 DAG 拓扑边与右侧节点详情联动校验", tc_j5_swarm_templates_and_dag_topology_e2e),
        ("TC-J6", "swarms", "多智能体协作任务", "协作任务 1800s 默认超时、模板变量校验与同步阻塞执行 API", tc_j6_swarm_template_variables_and_sync_execute_api),
        ("TC-K1", "floating-assistant", "悬浮助手", "TinyRobot 悬浮助手前端模块与页面上下文抓取模块加载校验", tc_k1_floating_assistant_vite_modules),
        ("TC-K2", "floating-assistant", "悬浮助手", "悬浮助手附带页面上下文消息 1:1 WS 流式交互与同步落盘校验", tc_k2_floating_assistant_page_context_sync),
        ("TC-L1", "playbooks", "剧本编排中心", "14 类节点目录、2 个内置 SOAR 模板保护、RBAC 越权拦截、AI 对话编排与版本发布快照", tc_l1_playbook_crud_publish_ai_assist_and_rbac),
        ("TC-L2", "playbooks", "剧本编排中心", "DBOS 持久化执行、HITL 人工审批挂起与唤醒、1:1 WS after_seq 补帧与步级 Fork 重放", tc_l2_playbook_dbos_execution_hitl_approval_ws_and_fork_replay),
        ("TC-L3", "playbooks", "剧本编排中心", "Vue Flow 画布模块、对话 /playbook 指令与定时任务 target_type=playbook 联动触发闭环", tc_l3_playbook_studio_chat_slash_and_scheduled_playbook_e2e),
        ("TC-M1", "incidents", "安全事件中心", "种子告警事件保护、告警指纹折叠、升级事件 IOC 自动提取、研判写回与状态机流转守卫", tc_m1_alerts_folding_promote_iocs_and_state_machine),
        ("TC-M2", "incidents", "安全事件中心", "事件联动 DBOS 高危剧本审批闭环、复盘归档知识库与 IncidentHubView 前端模块加载", tc_m2_incident_playbook_approval_kb_archive_and_ui_modules),
        ("TC-M3", "incidents", "安全事件中心", "P1 跨事件 IOC 钻取、告警/事件批量处置闭环与抽屉组件模块加载", tc_m3_incident_p1_ioc_drilldown_batch_triage_and_drawers),
        ("TC-M4", "incidents", "安全事件中心", "事件跟进说明(人工/智能体/处理结果)全文落盘、IOC 提取、对话回写与前端模块校验", tc_m4_incident_followup_notes_and_chat_writeback_e2e),
        ("TC-M5", "incidents", "安全事件中心", "内置查找表与自动化规则(含CIDR匹配/Dry-Run演练/自动抑制升级)与 MCP Gateway IOC 富化闭环", tc_m5_lookup_tables_automation_rules_and_mcp_enrichment),
        ("TC-M6", "incidents", "安全事件中心", "事件处置清单 CRUD、行内斜杠指令(/lookup /whois)执行与 SOC 运营指标看板端到端校验", tc_m6_checklist_slash_commands_and_metrics),
    ]

    selected_groups = {g.strip() for g in args.group.split(",") if g.strip()}
    valid_groups = {c[1] for c in cases}
    unknown = selected_groups - valid_groups
    if unknown:
        print(f"Unknown --group value(s): {sorted(unknown)}. Valid: {sorted(valid_groups)}", file=sys.stderr)
        return 2

    if selected_groups:
        cases = [c for c in cases if c[1] in selected_groups]

    selected_cases = {c.strip() for c in args.case.split(",") if c.strip()}
    if selected_cases:
        cases = [c for c in cases if c[0] in selected_cases]

    scope_label = ",".join(sorted(selected_groups)) if selected_groups else "all"
    print(f"=== Running {len(cases)} E2E Test Cases (group={scope_label}) against {BASE_URL} ===")
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=60.0) as client:
        for cid, _group, suite, title, fn in cases:
            await runner.run_case(cid, suite, title, fn, client)

    passed = sum(1 for r in runner.results if r.passed)
    failed = len(runner.results) - passed
    print(f"\n=== SUMMARY: {passed}/{len(runner.results)} PASSED, {failed} FAILED ===")

    if args.report_json:
        Path(args.report_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report_json).write_text(
            json.dumps([r.__dict__ for r in runner.results], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
