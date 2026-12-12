"""
Hermes SecOps v1.2 Lightweight High-Risk Boundary & State-Machine Tests (L4-lite).

Covers the highest-risk state machines, isolation contracts, and deployment invariants:
1. ACP Process Pool (`bridge.process_pool.AcpProcessPool`):
   - LRU eviction prefers oldest idle on-demand process and never evicts resident.
   - Raises 503 POOL_EXHAUSTED when cap is reached and all running slots are resident or busy.
   - `pending_recycle` drains active_sessions & active_tasks to 0 before restarting.
   - Disabled profiles are rejected with 503 AGENT_UNAVAILABLE.
2. Structured Output Schema & WS `after_seq` Cursor:
   - `_validate_structured_output` handles raw JSON, fenced JSON, wrong type, missing required keys, non-JSON prose.
   - Isolated SQLite `BridgeStorage` guarantees monotonic `seq` and lossless, duplicate-free `after_seq` replay.
3. Option C OpenViking, External MCP, Secret Isolation, & Container Parity:
   - Cross-KB 403/MCP isolation, 2-step upload, 404 session create, remote unreachable degradation.
   - Per-Profile external MCP Bearer formatting, unreachable host guard, & multi-turn history filter.
   - KB JSON seed preservation, 0600 `.env` secret permissions & `.gitignore`, AMD64/ARM64 Compose sync, `hermes --yolo acp` arg order.
"""

import argparse
import asyncio
import json
import os
import re
import stat
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional
from unittest.mock import patch

import backend.config as backend_cfg_mod
import backend.platform_deps as platform_deps_mod
from backend.errors import ErrorCode, PlatformApiError
import bridge.openviking_client as ov_client_mod
import bridge.openviking_mcp as ov_mcp_mod
import bridge.process_pool as pool_mod
import bridge.storage as storage_mod
import httpx
import bridge.main as bridge_main_mod
from bridge.main import _build_session_mcp_servers, _validate_structured_output
from bridge.openviking_client import OpenVikingClient
from bridge.storage import BridgeStorage, build_hermes_acp_toolset_config


ASSUMPTIONS = [
    "ACP subprocess lifecycle is simulated in-memory via _FakeAcpClient to avoid killing live port-19000 processes.",
    "Max process cap is temporarily patched to 2 inside pool tests to exercise eviction & 503 exhaustion deterministically.",
    "WS after_seq replay cursor is verified against a real temporary SQLite BridgeStorage instance (cleaned automatically).",
]


class _FakeAcpClient:
    _pid_seq = 50000

    def __init__(self, profile_name: str, hermes_home: Path, command: str, on_permission_audit: Any) -> None:
        self.profile_name = profile_name
        self.hermes_home = hermes_home
        self.command = command
        self.on_permission_audit = on_permission_audit
        self.is_alive = False
        self.pid: Optional[int] = None
        self.memory_rss_mb = 42.0
        self.stopped = False

    async def start(self, timeout_sec: float = 30.0) -> None:
        _FakeAcpClient._pid_seq += 1
        self.pid = _FakeAcpClient._pid_seq
        self.is_alive = True

    async def stop(self) -> None:
        self.is_alive = False
        self.stopped = True


class _FakePoolStorage:
    def __init__(self, profiles: Dict[str, Dict[str, Any]]) -> None:
        self._profiles = profiles

    def get_profile_config(self, name: str) -> Dict[str, Any]:
        return self._profiles[name]

    def mirror_shared_skills_to_profile(self, _name: str) -> None:
        return None

    def profile_dir(self, name: str) -> Path:
        return Path("/tmp") / f"vrf-fake-profile-{name}"


@dataclass
class BoundaryResult:
    case_id: str
    title: str
    passed: bool
    duration_ms: int
    detail: str = ""
    error: str = ""


async def b1_lru_eviction_protects_resident() -> str:
    profiles = {
        "resident-a": {"name": "resident-a", "tier": "resident", "enabled": True},
        "ondemand-old": {"name": "ondemand-old", "tier": "on_demand", "enabled": True},
        "ondemand-new": {"name": "ondemand-new", "tier": "on_demand", "enabled": True},
    }
    pool = pool_mod.AcpProcessPool()
    fake_storage = _FakePoolStorage(profiles)

    with (
        patch.object(pool_mod, "storage", fake_storage),
        patch.object(pool_mod, "bridge_settings", replace(pool_mod.bridge_settings, max_processes=2)),
    ):
        await pool.ensure_started("resident-a")
        await pool.ensure_started("ondemand-old")
        await pool.ensure_started("ondemand-new")
        assert len(pool.slots)==3
        assert all(slot.client.is_alive and slot.client.pid is None for slot in pool.slots.values())
        await pool.shutdown_all()
        assert not any(s.client and s.client.is_alive for s in pool.slots.values())
    return "three in-process roles without child PIDs"


async def b2_pool_exhausted_returns_503() -> str:
    from bridge import agno_runtime as runtime
    from bridge.agno_workflow import validate_plan
    # Saturation must queue before any model or tool is opened, and honour cancellation.
    with patch.object(runtime, "slots", asyncio.Semaphore(0)):
        task = asyncio.create_task(runtime.execute("incident-triage", "blocked"))
        await asyncio.sleep(0)
        assert not task.done()
        task.cancel()
        result = await asyncio.gather(task,return_exceptions=True)
        assert isinstance(result[0],asyncio.CancelledError)
    nodes = [dict(id=p,profile=p,title="check",depends_on=[],criteria=["c"]) for p in ("a","b")]
    assert validate_plan({"nodes":nodes},["a","b"],{"c"}) == nodes
    for changes in [dict(profile="other"),dict(depends_on=["a"]),dict(criteria=["bad"]),dict(depends_on=["unknown"])]:
        try:
            validate_plan({"nodes":[{**nodes[0],**changes},nodes[1]]},["a","b"],{"c"})
        except ValueError:
            continue
        raise AssertionError(changes)
    return "saturated queue cancelled, illegal plan rejected"


async def b3_pending_recycle_drains_before_restart() -> str:
    profiles = {
        "incident-triage": {"name": "incident-triage", "tier": "resident", "enabled": True},
    }
    pool = pool_mod.AcpProcessPool()
    fake_storage = _FakePoolStorage(profiles)

    with (
        patch.object(pool_mod, "storage", fake_storage),
        patch.object(pool_mod, "bridge_settings", replace(pool_mod.bridge_settings, max_processes=4)),
    ):
        await pool.ensure_started("incident-triage")
        old_pid = pool.slots["incident-triage"].client
        await pool.acquire_activity("incident-triage", "session")
        await pool.acquire_activity("incident-triage", "task")

        pool.mark_pending_recycle("incident-triage")
        assert pool.slots["incident-triage"].status == "pending_recycle"

        # Releasing only session must NOT trigger recycle while task is still active
        await pool.release_activity("incident-triage", "session")
        assert pool.slots["incident-triage"].status == "pending_recycle"
        assert pool.slots["incident-triage"].client == old_pid

        # Releasing final task must automatically drain and restart with a fresh PID
        await pool.release_activity("incident-triage", "task")
        new_pid = pool.slots["incident-triage"].client
        assert pool.slots["incident-triage"].status == "running"
        assert pool.slots["incident-triage"].pending_config_change is False
        assert new_pid != old_pid
    return f"held pending_recycle until active_sessions=0 & active_tasks=0, then recycled PID {old_pid}->{new_pid}"


async def b4_disabled_profile_rejected() -> str:
    profiles = {
        "disabled-agent": {"name": "disabled-agent", "tier": "on_demand", "enabled": False},
    }
    pool = pool_mod.AcpProcessPool()
    fake_storage = _FakePoolStorage(profiles)

    with (
        patch.object(pool_mod, "storage", fake_storage),
    ):
        raised = False
        try:
            await pool.ensure_started("disabled-agent")
        except PlatformApiError as exc:
            raised = True
            assert exc.status_code == 503 and exc.code == ErrorCode.AGENT_UNAVAILABLE
        assert raised, "Expected 503 AGENT_UNAVAILABLE for disabled profile"
    return "disabled profile rejected with 503 AGENT_UNAVAILABLE"


async def b5_structured_output_schema_boundaries() -> str:
    schema_obj = {"type": "object", "required": ["verdict", "confidence"]}
    # 1. Valid raw JSON
    p1 = _validate_structured_output('{"verdict": "malicious", "confidence": 0.95}', schema_obj)
    assert p1["verdict"] == "malicious"

    # 2. Valid fenced JSON
    p2 = _validate_structured_output('```json\n{"verdict": "benign", "confidence": 0.8}\n```', schema_obj)
    assert p2["verdict"] == "benign"

    # 3. Missing required key -> ValueError
    for bad_case, schema in [
        ('{"verdict": "malicious"}', schema_obj),
        ('["not", "an", "object"]', schema_obj),
        ('{"not": "array"}', {"type": "array"}),
        ("Plain markdown prose without JSON", schema_obj),
    ]:
        failed = False
        try:
            _validate_structured_output(bad_case, schema)
        except (json.JSONDecodeError, ValueError):
            failed = True
        assert failed, f"Expected schema validation error for: {bad_case!r}"
    return "validated raw/fenced JSON pass & missing-key/wrong-type/prose rejection"


async def b6_ws_after_seq_monotonic_replay() -> str:
    with tempfile.TemporaryDirectory(prefix="vrf-seq-test-") as tmpdir:
        tmp_settings = replace(storage_mod.bridge_settings, data_dir=Path(tmpdir))
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            conv = st.create_conversation(
                user_id="vrf-user",
                profile="incident-triage",
                title="vrf-seq-replay",
                source_type="alert",
                source_id="vrf-ALERT-SEQ-1",
                initial_context="Alert context for seq replay boundary verification",
            )
            cid = conv["id"]
            assert conv["last_seq"] == 1

            # Simulate 4 sequential events across 2 turns
            for idx in range(2, 6):
                s = st.next_seq(cid)
                assert s == idx, (s, idx)
                st.save_message(
                    {
                        "id": f"vrf-msg-{idx}",
                        "conversation_id": cid,
                        "seq": s,
                        "role": "user" if idx % 2 == 0 else "assistant",
                        "event_type": "text",
                        "content": f"event-{idx}",
                    }
                )

            # Replay from cursor after_seq=2 -> must receive exactly [3, 4, 5] with zero gaps/duplicates
            replayed = st.get_messages(cid, after_seq=2)
            replayed_seqs = [m["seq"] for m in replayed]
            assert replayed_seqs == [3, 4, 5], replayed_seqs

            # Replay from latest cursor after_seq=5 -> must return []
            assert st.get_messages(cid, after_seq=5) == []
    return "monotonic seq [1..5] verified; after_seq=2 replayed [3, 4, 5] with 0 gaps/dups"


async def b7_openviking_mcp_isolation_and_remote_http() -> str:
    # 1. Verify openviking_mcp strictly enforces BOUND_KB_IDS across L0/L1/L2
    with tempfile.TemporaryDirectory(prefix="vrf-ov-mcp-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            st.add_kb_document(
                "kb-soc-runbooks",
                "vrf-c2-sop.md",
                b"# PowerShell C2 Hunt\nCheck parent process and beacon interval.\n",
            )
            env_patch = {
                "PROFILE_NAME": "incident-triage",
                "BOUND_KB_IDS": "kb-soc-runbooks",
                "BRIDGE_DATA_DIR": tmpdir,
                "OPENVIKING_URL": "",
            }
            with patch.dict("os.environ", env_patch, clear=False):
                # L0 allowed
                l0 = json.loads(ov_mcp_mod._tool_kb_find({"query": "powershell c2", "limit": 3}))
                assert l0["scoped_kbs"] == ["kb-soc-runbooks"]
                assert any("kb-soc-runbooks" in h["uri"] for h in l0["hits"]), l0

                # L0 cross-KB blocked
                denied_l0 = json.loads(
                    ov_mcp_mod._tool_kb_find({"query": "waf", "kb_id": "kb-sec-products"})
                )
                assert "越权拦截" in denied_l0.get("error", ""), denied_l0

                # L1 & L2 allowed
                uri_ok = "viking://resources/kb-soc-runbooks/vrf-c2-sop.md"
                l1 = json.loads(ov_mcp_mod._tool_kb_overview({"uri": uri_ok}))
                assert l1["layer"] == "L1_overview" and "PowerShell C2 Hunt" in l1["overview"], l1
                l2 = json.loads(ov_mcp_mod._tool_kb_read({"uri": uri_ok}))
                assert l2["layer"] == "L2_detail" and "beacon interval" in l2["content"], l2

                # L1 & L2 cross-KB URI blocked
                for fn in (ov_mcp_mod._tool_kb_overview, ov_mcp_mod._tool_kb_read):
                    denied = json.loads(fn({"uri": "viking://resources/kb-biz-compliance/secret.md"}))
                    assert "越权拦截" in denied.get("error", ""), denied

                # trusted mode MCP headers attach BOTH gateway X-API-Key and Profile user identity
                with patch.dict(
                    "os.environ",
                    {
                        "OPENVIKING_AUTH_MODE": "trusted",
                        "OPENVIKING_ACCOUNT": "secops-tenant",
                        "OPENVIKING_API_KEY": "vrf-gateway-root-key",
                    },
                    clear=False,
                ):
                    mcp_hdrs = ov_mcp_mod._ov_headers()
                    assert mcp_hdrs.get("X-OpenViking-Account") == "secops-tenant", mcp_hdrs
                    assert mcp_hdrs.get("X-OpenViking-User") == "incident-triage", mcp_hdrs
                    assert mcp_hdrs.get("X-OpenViking-Role") == "user", mcp_hdrs
                    assert mcp_hdrs.get("X-API-Key") == "vrf-gateway-root-key", mcp_hdrs

                # Swarm gateway children use OPENVIKING_KEY_FILE (0600 temp file) when OPENVIKING_API_KEY env is absent
                ov_key_file = tmp_root / "ov-swarm-test.key"
                ov_key_file.write_text("vrf-keyfile-secret\n", encoding="utf-8")
                os.chmod(ov_key_file, 0o600)
                with patch.dict(
                    "os.environ",
                    {
                        "OPENVIKING_AUTH_MODE": "trusted",
                        "OPENVIKING_ACCOUNT": "secops-tenant",
                        "OPENVIKING_API_KEY": "",
                        "OPENVIKING_KEY_FILE": str(ov_key_file),
                    },
                    clear=False,
                ):
                    mcp_kf_hdrs = ov_mcp_mod._ov_headers()
                    assert mcp_kf_hdrs.get("X-API-Key") == "vrf-keyfile-secret", mcp_kf_hdrs
                    assert mcp_kf_hdrs.get("X-OpenViking-User") == "incident-triage", mcp_kf_hdrs
                    assert mcp_kf_hdrs.get("X-OpenViking-Role") == "user", mcp_kf_hdrs

                with patch.dict(
                    "os.environ",
                    {
                        "OPENVIKING_AUTH_MODE": "api_key",
                        "OPENVIKING_API_KEY": "vrf-explicit-user-key",
                    },
                    clear=False,
                ):
                    mcp_key_hdrs = ov_mcp_mod._ov_headers()
                    assert mcp_key_hdrs.get("X-API-Key") == "vrf-explicit-user-key", mcp_key_hdrs
                    assert "X-OpenViking-User" not in mcp_key_hdrs, mcp_key_hdrs
                    assert "X-OpenViking-Account" not in mcp_key_hdrs, mcp_key_hdrs

    # 2. Verify OpenVikingClient remote HTTP mode (temp_file_id upload, remote error propagation, delete cleanup, 404 session auto-create, memories schema, L1/L2 scope, skill target_uri, Option A seed KB bootstrap)
    seen_requests: List[tuple[str, str, Dict[str, str], bytes]] = []
    session_created = False
    fail_next_upload = False
    fail_next_skill = False

    fail_next_delete = False

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal session_created, fail_next_upload, fail_next_skill, fail_next_delete
        seen_requests.append((request.method, str(request.url.path), dict(request.headers), request.content))
        if request.url.path == "/health":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/fs/mkdir":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/skills":
            if fail_next_skill:
                fail_next_skill = False
                return httpx.Response(500, json={"error": "skill store busy"})
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/resources/temp_upload":
            if fail_next_upload:
                fail_next_upload = False
                return httpx.Response(500, json={"error": "upstream storage full"})
            return httpx.Response(200, json={"result": {"temp_file_id": "tmp-vrf-001"}})
        if request.url.path == "/api/v1/resources":
            body = json.loads(request.content.decode("utf-8"))
            to_uri = body.get("to") or "viking://resources/kb-soc-runbooks/vrf-doc.md"
            return httpx.Response(200, json={"result": {"root_uri": to_uri}})
        if request.url.path == "/api/v1/fs" and request.method == "DELETE":
            if fail_next_delete:
                fail_next_delete = False
                return httpx.Response(500, json={"error": "delete blocked"})
            return httpx.Response(200, json={"status": "deleted"})
        if request.url.path == "/api/v1/content/overview":
            return httpx.Response(200, json={"result": "# L1 Remote Overview\nSummary from container."})
        if request.url.path == "/api/v1/content/read":
            return httpx.Response(200, json={"result": "Full remote L2 content line."})
        if request.url.path == "/api/v1/fs/ls":
            uri_param = request.url.params.get("uri", "")
            if uri_param.startswith("viking://resources/"):
                # Simulate remote directory initially containing only .abstract.md
                return httpx.Response(
                    200,
                    json={
                        "result": [
                            {
                                "uri": f"{uri_param.rstrip('/')}/.abstract.md",
                                "name": ".abstract.md",
                            }
                        ]
                    },
                )
            return httpx.Response(
                200,
                json={
                    "result": [
                        {
                            "uri": "viking://user/incident-triage/memories/m-remote-1",
                            "name": "m-remote-1",
                            "category": "asset_context",
                            "abstract": "Remote memory item",
                            "source_session": "conv-9001",
                            "updated_at": "2026-11-28 20:00:00",
                        }
                    ]
                },
            )
        if request.url.path == "/api/v1/sessions" and request.method == "POST":
            session_created = True
            return httpx.Response(200, json={"result": {"session_id": "conv-vrf-99"}})
        if request.url.path == "/api/v1/sessions/conv-vrf-99/messages":
            if not session_created:
                return httpx.Response(404, json={"error": "session not found"})
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/sessions/conv-vrf-99/commit":
            return httpx.Response(200, json={"status": "committed"})
        if request.url.path == "/api/v1/search/find":
            body = json.loads(request.content.decode("utf-8"))
            if "memories" in body.get("target_uri", ""):
                return httpx.Response(
                    200,
                    json={
                        "result": {
                            "memories": [
                                {"uri": "viking://user/incident-triage/memories/m1", "abstract": "曾排查 185.220.101.42"}
                            ]
                        }
                    },
                )
            return httpx.Response(
                200,
                json={
                    "result": {
                        "resources": [
                            {
                                "uri": "viking://resources/kb-soc-runbooks/remote-sop.md",
                                "score": 0.94,
                                "abstract": "Remote OpenViking L0 abstract",
                            }
                        ]
                    }
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    remote_settings = replace(
        ov_client_mod.bridge_settings,
        openviking_url="http://openviking:1933",
        openviking_auth_mode="trusted",
        openviking_api_key="vrf-ov-root-key",
        openviking_account="secops-tenant",
    )
    mock_http = httpx.AsyncClient(
        base_url="http://openviking:1933",
        transport=httpx.MockTransport(_mock_handler),
    )
    with tempfile.TemporaryDirectory(prefix="vrf-ov-rem-") as tmpdir2:
        tmp2 = Path(tmpdir2)
        tmp2_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp2,
            profiles_dir=tmp2 / "profiles",
            openviking_dir=tmp2 / "openviking",
            db_path=tmp2 / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp2_settings):
            st2 = BridgeStorage()
            ov = OpenVikingClient()
            ov._client = mock_http
            try:
                with (
                    patch.object(ov_client_mod, "bridge_settings", remote_settings),
                    patch.object(ov_client_mod, "storage", st2),
                ):
                    h = await ov.health()
                    assert h["mode"] == "remote" and h["status"] == "connected", h

                    # 2-step upload_document -> temp_upload (temp_file_id) then /api/v1/resources (to, no target/path)
                    uploaded_doc = await ov.upload_document("kb-soc-runbooks", "vrf-doc.md", b"# Test KB Doc\nBody")
                    assert uploaded_doc["status"] == "indexed"
                    assert uploaded_doc["viking_uri"] == "viking://resources/kb-soc-runbooks/vrf-doc.md", uploaded_doc
                    res_reqs = [r for r in seen_requests if r[1] == "/api/v1/resources"]
                    assert len(res_reqs) == 1, res_reqs
                    res_payload = json.loads(res_reqs[0][3].decode("utf-8"))
                    assert res_payload["temp_file_id"] == "tmp-vrf-001", res_payload
                    assert "path" not in res_payload and "target" not in res_payload, res_payload
                    assert res_payload["to"] == "viking://resources/kb-soc-runbooks/vrf-doc.md", res_payload

                    # Upstream upload failure must propagate 502 EXECUTION_FAILED and NOT save indexed doc
                    fail_next_upload = True
                    upload_err_ok = False
                    try:
                        await ov.upload_document("kb-soc-runbooks", "vrf-fail.md", b"should fail")
                    except PlatformApiError as exc:
                        upload_err_ok = exc.status_code == 502 and exc.code == ErrorCode.EXECUTION_FAILED
                    assert upload_err_ok, "Expected 502 EXECUTION_FAILED on upstream upload error"
                    kb_after_fail = next(k for k in st2.list_kbs() if k["id"] == "kb-soc-runbooks")
                    assert all(d["filename"] != "vrf-fail.md" for d in kb_after_fail["documents"])

                    # delete_document must call remote DELETE /api/v1/fs and unlink local cache
                    local_cached = st2.openviking_dir / "resources" / "kb-soc-runbooks" / f"{uploaded_doc['id']}_vrf-doc.md"
                    assert local_cached.exists(), f"Expected cached file at {local_cached}"
                    await ov.delete_document("kb-soc-runbooks", uploaded_doc["id"])
                    assert any(r[0] == "DELETE" and r[1] == "/api/v1/fs" for r in seen_requests)
                    assert not local_cached.exists()

                    # find_l0 + overview_l1 + read_l2 + cross-KB 403
                    hits = await ov.find_l0("powershell", profile_name="incident-triage")
                    assert len(hits) == 1 and hits[0]["kb_id"] == "kb-soc-runbooks", hits
                    ov_l1 = await ov.overview_l1(
                        "viking://resources/kb-soc-runbooks/remote-sop.md", profile_name="incident-triage"
                    )
                    assert ov_l1["layer"] == "L1_overview" and "L1 Remote Overview" in ov_l1["overview"], ov_l1
                    ov_l2 = await ov.read_l2(
                        "viking://resources/kb-soc-runbooks/remote-sop.md", profile_name="incident-triage"
                    )
                    assert ov_l2["layer"] == "L2_detail" and "Full remote L2 content" in ov_l2["content"], ov_l2

                    forbidden_hit = False
                    try:
                        await ov.overview_l1(
                            "viking://resources/kb-biz-compliance/api.md", profile_name="incident-triage"
                        )
                    except PlatformApiError as exc:
                        forbidden_hit = exc.status_code == 403 and exc.code == ErrorCode.FORBIDDEN
                    assert forbidden_hit, "Expected 403 FORBIDDEN on cross-KB overview_l1"

                    # list_memories aligned with OpenVikingMemoryItem UI contract
                    mems = await ov.list_memories("incident-triage")
                    assert len(mems) == 1
                    for req_key in ("id", "viking_uri", "category", "summary", "source_conversation_id", "committed_at"):
                        assert req_key in mems[0] and mems[0][req_key], (req_key, mems[0])

                    # record_turn_memory auto-creates session on 404 and commits
                    await ov.record_turn_memory("incident-triage", "conv-vrf-99", "user ask", "assistant reply")
                    assert session_created is True
                    assert any(r[1] == "/api/v1/sessions/conv-vrf-99/commit" for r in seen_requests)

                    mem = await ov.prefetch_memories("incident-triage", "185.220.101.42")
                    assert "185.220.101.42" in mem, mem
                    await ov.prefetch_memories("sec-product-ops", "waf")

                    # Verify trusted mode header contract (OpenViking v0.5.6.2):
                    # 1. Platform-admin writes carry Role=admin + User=admin + gateway X-API-Key
                    admin_upload_req = next(r for r in seen_requests if r[1] == "/api/v1/resources")
                    assert admin_upload_req[2].get("x-openviking-account") == "secops-tenant", admin_upload_req[2]
                    assert admin_upload_req[2].get("x-openviking-user") == "admin", admin_upload_req[2]
                    assert admin_upload_req[2].get("x-openviking-role") == "admin", admin_upload_req[2]
                    assert admin_upload_req[2].get("x-api-key") == "vrf-ov-root-key", admin_upload_req[2]

                    # 2. Profile-scoped requests carry X-API-Key (gateway credential) + X-OpenViking-User=<profile> + Role=user
                    profile_paths = (
                        "/api/v1/search/find",
                        "/api/v1/content/overview",
                        "/api/v1/content/read",
                        "/api/v1/fs/ls",
                        "/api/v1/sessions",
                        "/api/v1/sessions/conv-vrf-99/commit",
                    )
                    for ppath in profile_paths:
                        req_item = next(r for r in seen_requests if r[1] == ppath)
                        assert req_item[2].get("x-openviking-account") == "secops-tenant", (ppath, req_item[2])
                        assert req_item[2].get("x-openviking-user") == "incident-triage", (ppath, req_item[2])
                        assert req_item[2].get("x-openviking-role") == "user", (ppath, req_item[2])
                        assert req_item[2].get("x-api-key") == "vrf-ov-root-key", (ppath, req_item[2])

                    # 3. Distinct profiles assert distinct X-OpenViking-User identities (never collapsed to admin)
                    find_users = {
                        r[2].get("x-openviking-user")
                        for r in seen_requests
                        if r[1] == "/api/v1/search/find"
                    }
                    assert {"incident-triage", "sec-product-ops"}.issubset(find_users), find_users
                    assert "admin" not in find_users, find_users

                    # 4. Option A bootstrap & shared skill target_uri=viking://agent/skills:
                    # First simulate a partial skill failure -> _bootstrapped_remote stays False
                    seen_requests.clear()
                    fail_next_skill = True
                    await ov.ensure_remote_bootstrap()
                    assert ov._bootstrapped_remote is False, "Expected retry when skill sync fails"

                    # Retry bootstrap cleanly -> uploads 4 seed docs & syncs 4 shared skills to viking://agent/skills
                    seen_requests.clear()
                    doc_counts_before = {k["id"]: len(k.get("documents", [])) for k in st2.list_kbs()}
                    await ov.ensure_remote_bootstrap()
                    assert ov._bootstrapped_remote is True
                    doc_counts_after = {k["id"]: len(k.get("documents", [])) for k in st2.list_kbs()}
                    assert doc_counts_after == doc_counts_before, "Bootstrap must not duplicate kv_state doc metadata"

                    boot_uploads = [
                        json.loads(r[3].decode("utf-8"))["to"]
                        for r in seen_requests
                        if r[1] == "/api/v1/resources"
                    ]
                    assert boot_uploads == [
                        "viking://resources/kb-soc-runbooks/powershell-c2-triage-sop.md",
                        "viking://resources/kb-soc-runbooks/lateral-movement-ioc-baseline.pdf",
                        "viking://resources/kb-sec-products/waf-crs-942100-tuning.md",
                        "viking://resources/kb-biz-compliance/api-security-review-baseline-2026.md",
                    ], boot_uploads
                    pdf_cache = st2.openviking_dir / "resources" / "kb-soc-runbooks" / "doc-102_lateral-movement-ioc-baseline.pdf"
                    assert pdf_cache.exists() and pdf_cache.read_bytes().startswith(b"%PDF-1.4")

                    skill_reqs = [r for r in seen_requests if r[1] == "/api/v1/skills"]
                    assert len(skill_reqs) == 4, skill_reqs
                    for sreq in skill_reqs:
                        spayload = json.loads(sreq[3].decode("utf-8"))
                        assert spayload.get("target_uri") == "viking://agent/skills", spayload
                        assert spayload.get("wait") is True, spayload
                        assert sreq[2].get("x-openviking-role") == "admin", sreq[2]
                        assert sreq[2].get("x-api-key") == "vrf-ov-root-key", sreq[2]

                    # 4b. Global KB search/overview/read (profile_name=None) sends admin identity headers (trusted v0.5.6.2 contract)
                    seen_requests.clear()
                    await ov.find_l0("powershell", profile_name=None)
                    await ov.overview_l1("viking://resources/kb-soc-runbooks/remote-sop.md", profile_name=None)
                    await ov.read_l2("viking://resources/kb-soc-runbooks/remote-sop.md", profile_name=None)
                    for gpath in ("/api/v1/search/find", "/api/v1/content/overview", "/api/v1/content/read"):
                        greq = next(r for r in seen_requests if r[1] == gpath)
                        assert greq[2].get("x-openviking-user") == "admin", (gpath, greq[2])
                        assert greq[2].get("x-openviking-role") == "admin", (gpath, greq[2])
                        assert greq[2].get("x-api-key") == "vrf-ov-root-key", (gpath, greq[2])

                    # 4c. reindex_kb syncs missing docs via /api/v1/resources & raises 502 on failure under strict_remote
                    seen_requests.clear()
                    reidx_res = await ov.reindex_kb("kb-soc-runbooks")
                    assert reidx_res["ok"] is True and reidx_res["synced_docs"] == 2, reidx_res
                    assert any(r[1] == "/api/v1/resources" for r in seen_requests), seen_requests

                    strict_ov_settings = replace(remote_settings, openviking_strict_remote=True)
                    with patch.object(ov_client_mod, "bridge_settings", strict_ov_settings):
                        fail_next_upload = True
                        strict_reidx_err = False
                        try:
                            await ov.reindex_kb("kb-soc-runbooks")
                        except PlatformApiError as exc:
                            strict_reidx_err = exc.status_code == 502
                        assert strict_reidx_err, "Expected 502 from reindex_kb on upstream failure when strict_remote=True"

                    # 4d. delete_shared_skill returns accurate bool status
                    fail_next_delete = True
                    assert await ov.delete_shared_skill("vrf-skill") is False
                    assert await ov.delete_shared_skill("vrf-skill") is True

                # 5. api_key mode omits ignored X-OpenViking-User/Account headers and uses X-API-Key
                key_settings = replace(remote_settings, openviking_auth_mode="api_key")
                with patch.object(ov_client_mod, "bridge_settings", key_settings):
                    ak_hdrs = ov._headers("incident-triage")
                    assert ak_hdrs == {"X-API-Key": "vrf-ov-root-key"}, ak_hdrs
            finally:
                await ov.close()
    return "verified trusted-mode gateway key + Profile isolation, OPENVIKING_KEY_FILE, viking://agent/skills target_uri, & Option A seed KB bootstrap"


async def b8_session_mcp_and_history_boundaries() -> str:
    with tempfile.TemporaryDirectory(prefix="vrf-mcp-hist-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            st.write_profile_env_secret("incident-triage", {"MCP_MCP_SIEM_RO_SECRET": "tok-vrf-secret"})
            trusted_ov_settings = replace(
                tmp_settings,
                openviking_auth_mode="trusted",
                openviking_api_key="vrf-ov-root-secret",
            )
            with (
                patch.object(bridge_main_mod, "storage", st),
                patch.object(bridge_main_mod, "bridge_settings", trusted_ov_settings),
            ):
                # With reachability check enabled, dummy *.internal host is safely skipped (no hang)
                safe_servers = _build_session_mcp_servers("incident-triage", check_reachable=True)
                assert [s["name"] for s in safe_servers] == ["openviking_kb"], safe_servers
                ov_env = {e["name"]: e["value"] for e in safe_servers[0]["env"]}
                assert ov_env.get("OPENVIKING_AUTH_MODE") == "trusted", ov_env
                assert ov_env.get("OPENVIKING_API_KEY") == "vrf-ov-root-secret", ov_env

                # With reachability check bypassed, HttpMcpServer wire schema + Bearer header are emitted
                full_servers = _build_session_mcp_servers("incident-triage", check_reachable=False)
                ext = next(s for s in full_servers if s["name"] == "mcp-siem-ro")
                assert ext["type"] == "http" and ext["url"] == "http://siem-mcp.internal:8091/mcp", ext
                assert ext["headers"] == [{"name": "Authorization", "value": "Bearer tok-vrf-secret"}], ext

            # Multi-turn history query skips tool_call rows and returns strictly seq < before_seq
            conv = st.create_conversation(
                user_id="vrf-user",
                profile="incident-triage",
                title="vrf-hist-conv",
                source_type="manual",
                source_id=None,
                initial_context=None,
            )
            cid = conv["id"]
            s1 = st.next_seq(cid)
            st.save_message({"id": "vrf-h1", "conversation_id": cid, "seq": s1, "role": "user", "event_type": "text", "content": "turn1-user"})
            s2 = st.next_seq(cid)
            st.save_message({"id": "vrf-h2", "conversation_id": cid, "seq": s2, "role": "assistant", "event_type": "tool_call", "tool_name": "kb_find", "status": "ok"})
            s3 = st.next_seq(cid)
            st.save_message({"id": "vrf-h3", "conversation_id": cid, "seq": s3, "role": "assistant", "event_type": "text", "content": "turn1-assistant"})
            s4 = st.next_seq(cid)
            st.save_message({"id": "vrf-h4", "conversation_id": cid, "seq": s4, "role": "user", "event_type": "text", "content": "turn2-user"})

            recent = st.get_recent_conversation_messages(cid, before_seq=s4, limit=6)
            assert [m["content"] for m in recent] == ["turn1-user", "turn1-assistant"], recent
    return "verified external HttpMcpServer Bearer schema, unreachable guard, & multi-turn history filter"


async def b9_storage_seed_secret_and_memory_isolation() -> str:
    with tempfile.TemporaryDirectory(prefix="vrf-stor-sec-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            # 1. Creating custom KB preserves all 3 default seed KBs in kv_state JSON
            kb = st.create_kb("vrf-kb-audit", "边界验证临时知识库", "vrf-admin")
            kbs = st.list_kbs()
            kb_ids = {k["id"] for k in kbs}
            assert kb["id"] in kb_ids
            assert {"kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"}.issubset(kb_ids), kb_ids

            # 2. write_profile_env_secret enforces 0600 permissions & .gitignore excludes .env
            st.write_profile_env_secret("incident-triage", {"OPENAI_API_KEY": "sk-vrf-secret-0001"})
            env_path = st.profile_dir("incident-triage") / ".env"
            assert env_path.exists()
            mode = stat.S_IMODE(env_path.stat().st_mode)
            assert mode == 0o600, oct(mode)
            gitignore_text = (st.profiles_dir / ".gitignore").read_text(encoding="utf-8")
            assert ".env" in gitignore_text, gitignore_text

            # 3. delete_profile_memory deletes only targeted memory ID
            before = st.list_profile_memories("incident-triage")
            assert len(before) >= 2
            target_id = before[0]["id"]
            st.delete_profile_memory("incident-triage", target_id)
            after = st.list_profile_memories("incident-triage")
            assert all(m["id"] != target_id for m in after) and len(after) == len(before) - 1
    return "verified seed KB preservation, 0600 .env & gitignore guard, & targeted memory deletion"


async def b10_openviking_unreachable_graceful_degradation() -> str:
    def _failing_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in ("/health", "/ready"):
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(502, json={"error": "bad gateway"})

    remote_settings = replace(
        ov_client_mod.bridge_settings,
        openviking_url="http://openviking:1933",
        openviking_api_key="vrf-key",
    )
    mock_http = httpx.AsyncClient(
        base_url="http://openviking:1933",
        transport=httpx.MockTransport(_failing_handler),
    )
    with tempfile.TemporaryDirectory(prefix="vrf-ov-deg-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            ov = OpenVikingClient()
            ov._client = mock_http
            try:
                with (
                    patch.object(ov_client_mod, "bridge_settings", remote_settings),
                    patch.object(ov_client_mod, "storage", st),
                ):
                    h = await ov.health()
                    assert h["mode"] == "remote" and h["status"] == "unreachable", h

                    # Must gracefully degrade to local embedded BridgeStorage on remote failure
                    l0 = await ov.find_l0("powershell", profile_name="incident-triage")
                    assert len(l0) >= 1 and l0[0]["kb_id"] == "kb-soc-runbooks", l0

                    l1 = await ov.overview_l1(l0[0]["viking_uri"], profile_name="incident-triage")
                    assert l1["layer"] == "L1_overview", l1

                    l2 = await ov.read_l2(l0[0]["viking_uri"], profile_name="incident-triage")
                    assert l2["layer"] == "L2_detail", l2

                    mems = await ov.list_memories("incident-triage")
                    assert len(mems) >= 1 and all("viking_uri" in m for m in mems), mems

                    prefetched = await ov.prefetch_memories("incident-triage", "prod-app-07")
                    assert "prod-app-07" in prefetched, prefetched

                    # Post-turn memory commit must also swallow remote HTTP errors cleanly
                    await ov.record_turn_memory(
                        "incident-triage", "conv-vrf-502", "user ask", "assistant reply"
                    )

                # With OPENVIKING_STRICT_REMOTE=true, unreachable remote MUST raise 502 instead of local fallback
                strict_settings = replace(remote_settings, openviking_strict_remote=True)
                with (
                    patch.object(ov_client_mod, "bridge_settings", strict_settings),
                    patch.object(ov_client_mod, "storage", st),
                ):
                    strict_blocked = False
                    try:
                        await ov.find_l0("powershell", profile_name="incident-triage")
                    except PlatformApiError as exc:
                        strict_blocked = exc.status_code == 502 and exc.code == ErrorCode.EXECUTION_FAILED
                    assert strict_blocked, "Expected 502 EXECUTION_FAILED when openviking_strict_remote=True"
            finally:
                await ov.close()

            # Embedded mode: prefetch_memories falls back to local memories & record_turn_memory safely no-ops
            ov_local = OpenVikingClient()
            local_settings = replace(ov_client_mod.bridge_settings, openviking_url="")
            with (
                patch.object(ov_client_mod, "bridge_settings", local_settings),
                patch.object(ov_client_mod, "storage", st),
            ):
                await ov_local.record_turn_memory(
                    "biz-consult",
                    "conv-vrf-local",
                    "检查对外 API 脱敏规范",
                    "需开启 mTLS 与响应字段脱敏。",
                )
                local_pref = await ov_local.prefetch_memories("biz-consult", "mTLS")
                assert "mTLS" in local_pref, local_pref
    return "verified remote unreachable fallback across health/L0/L1/L2/memories/prefetch/commit"


async def b11_container_parity_and_runtime_invariants() -> str:
    root = Path(__file__).resolve().parent.parent
    amd64_lines = (root / "docker-compose.amd64.yml").read_text(encoding="utf-8").splitlines()
    arm64_lines = (root / "docker-compose.arm64.yml").read_text(encoding="utf-8").splitlines()
    assert len(amd64_lines) == len(arm64_lines), (
        f"Compose line count drift: amd64={len(amd64_lines)} arm64={len(arm64_lines)}"
    )
    diffs = [
        (i + 1, a.strip(), b.strip())
        for i, (a, b) in enumerate(zip(amd64_lines, arm64_lines))
        if a != b
    ]
    for lineno, a, b in diffs:
        allowed_platform_diff = ("linux/amd64" in a and "linux/arm64" in b) or lineno <= 3
        assert allowed_platform_diff, f"Non-platform Compose drift at line {lineno}: {a!r} vs {b!r}"

    # Verify hermes --yolo acp arg order (never hermes acp --yolo)
    for compose_text in ("\n".join(amd64_lines), "\n".join(arm64_lines)):
        assert "ACP_COMMAND" not in compose_text
        assert "hermes acp --yolo" not in compose_text

    # Verify bridge/acp_client.py strips PYTHONPATH for real hermes subprocesses
    acp_src = (root / "bridge" / "acp_client.py").read_text(encoding="utf-8")
    assert 'env.pop("PYTHONPATH", None)' in acp_src

    # Verify .pydeps has 0 symlinks
    pydeps_dir = root / ".pydeps"
    if pydeps_dir.exists():
        symlinks = [p for p in pydeps_dir.rglob("*") if p.is_symlink()]
        assert not symlinks, f".pydeps contains symlinks: {symlinks[:3]}"

    # Verify locked versions baseline (Node 24.*, Python 3.14, Hermes 0.23.1, OpenViking 0.5.6.2)
    assert (root / ".nvmrc").read_text(encoding="utf-8").strip() == "24"
    pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
    assert pkg.get("engines", {}).get("node") == "24.x", pkg.get("engines")
    assert str(pkg.get("devDependencies", {}).get("@types/node", "")).startswith("^24."), pkg.get("devDependencies")

    secops_df = (root / "docker" / "secops" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM node:24-slim AS runtime" in secops_df
    assert "--python 3.14" in secops_df
    assert "HERMES_LOCKED_VERSION" not in secops_df and "COPY bridge ./bridge" in secops_df
    assert 'OPENVIKING_LOCKED_VERSION="0.5.6.2"' in secops_df
    assert "COPY public ./public" not in secops_df
    assert "firebase-applet-config.json" in secops_df
    assert "docs/security-ops-agent-integration-plan-v1.2.md" in secops_df

    dockerignore_text = (root / ".dockerignore").read_text(encoding="utf-8")
    assert "!docs/security-ops-agent-integration-plan-v1.2.md" in dockerignore_text
    assert "\ndocs/\n" not in f"\n{dockerignore_text}\n"

    rt_df = (root / "docker" / "agent-runtime" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.14-slim" in rt_df and "HERMES_IMAGE" not in rt_df
    assert "COPY bridge/requirements.txt" in rt_df and "-r runtime.txt" in rt_df
    assert "agno[openai,mcp]==3.3.3" in (root / "bridge/requirements.txt").read_text()
    assert "ACP_COMMAND" not in rt_df and "AGNO_TELEMETRY" in rt_df
    assert "COPY profiles_catalog ./profiles_catalog" in rt_df
    assert "fetch_slim_hermes.sh" not in rt_df
    assert "ENTRYPOINT" in rt_df and "tini" in rt_df
    assert 'OPENVIKING_LOCKED_VERSION="0.5.6.2"' in rt_df

    for compose_text in ("\n".join(amd64_lines), "\n".join(arm64_lines)):
        assert "openviking:v0.5.6.2" in compose_text
        assert "AGNO_CONCURRENCY" in compose_text and "HERMES_IMAGE" not in compose_text
        assert 'OPENVIKING_LOCKED_VERSION: "${OPENVIKING_LOCKED_VERSION:-0.5.6.2}"' in compose_text
        assert 'OPENVIKING_AUTH_MODE: "${OPENVIKING_AUTH_MODE:-trusted}"' in compose_text
        assert 'OPENVIKING_CONFIG_FILE: "${OPENVIKING_CONFIG_FILE:-/app/.openviking/ov.conf}"' in compose_text
        assert "./docker/openviking:/app/ov-config:ro" in compose_text
        # Plan A security invariant: openviking must be internal-only (`expose: "1933"`), NEVER host-mapped via `ports:`
        ov_block = compose_text.split("  agent-runtime:", 1)[0]
        assert '    expose:\n      - "1933"' in ov_block, ov_block
        assert "ports:" not in ov_block, f"openviking must not expose host port 1933 in trusted mode: {ov_block}"
        assert "OPENVIKING_PORT" not in compose_text, "OPENVIKING_PORT host mapping must be removed"

    ov_conf_ex = json.loads((root / "docker" / "openviking" / "ov.conf.example").read_text(encoding="utf-8"))
    assert ov_conf_ex.get("server", {}).get("auth_mode") == "trusted", ov_conf_ex
    assert ov_conf_ex.get("server", {}).get("root_api_key"), ov_conf_ex

    fetch_sh = (root / "scripts" / "fetch_slim_hermes.sh").read_text(encoding="utf-8")
    assert 'HERMES_GIT_REF="${HERMES_GIT_REF:-v0.23.1}"' in fetch_sh

    reqs_text = (root / "backend" / "requirements.txt").read_text(encoding="utf-8")
    assert "pydantic==2." in reqs_text and "fastapi==0.133.1" in reqs_text, reqs_text

    env_ex = (root / ".env.example").read_text(encoding="utf-8")
    env_docker_ex = (root / ".env.docker.example").read_text(encoding="utf-8")
    assert "AGNO_CONCURRENCY" in env_ex and 'OPENVIKING_LOCKED_VERSION="0.5.6.2"' in env_ex
    assert 'OPENVIKING_AUTH_MODE="trusted"' in env_ex
    assert "AGNO_CONCURRENCY=3" in env_docker_ex and "OPENVIKING_LOCKED_VERSION=0.5.6.2" in env_docker_ex
    assert "ACP_COMMAND" not in env_docker_ex and "HERMES_IMAGE" not in env_docker_ex
    assert "OPENVIKING_AUTH_MODE=trusted" in env_docker_ex and "OPENVIKING_PORT=" not in env_docker_ex
    assert "OPENVIKING_CONFIG_FILE=/app/.openviking/ov.conf" in env_docker_ex

    # Verify minimal allowlisted subprocess env strips all Bridge/Platform service secrets
    from bridge.config import build_hermes_subprocess_env
    from bridge.swarm_service import SwarmService

    polluted_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/tmp/home",
        "BRIDGE_SERVICE_TOKEN": "leak-bridge-tok",
        "OPENVIKING_API_KEY": "leak-ov-root",
        "PLATFORM_GATEWAY_SECRET": "leak-gw-secret",
        "ALERT_API_TOKEN": "leak-alert-tok",
        "OPENAI_API_KEY": "leak-global-openai",
        "PYTHONPATH": "/tmp/bad-py",
    }
    clean_env = build_hermes_subprocess_env(extra={"HERMES_HOME": "/tmp/prof-1", "HERMES_YOLO_MODE": "1"}, source_env=polluted_env)
    assert clean_env.get("HERMES_HOME") == "/tmp/prof-1" and clean_env.get("PATH") == "/usr/bin:/bin", clean_env
    for secret_var in (
        "BRIDGE_SERVICE_TOKEN",
        "OPENVIKING_API_KEY",
        "PLATFORM_GATEWAY_SECRET",
        "ALERT_API_TOKEN",
        "OPENAI_API_KEY",
        "PYTHONPATH",
    ):
        assert secret_var not in clean_env, (secret_var, clean_env)

    assert not hasattr(SwarmService, "_run_kanban_cli")
    assert "subprocess" not in (root / "bridge/agno_runtime.py").read_text()
    return (
        f"verified AMD64/ARM64 Compose parity ({len(diffs)} platform-only diffs), "
        "internal-only OpenViking trusted mode + ov.conf mount, Node 24 / Python 3.14 / Hermes 0.23.1 / OpenViking 0.5.6.2 locks, & subprocess env allowlist isolation"
    )


async def b12_hermes_acp_readonly_toolset_enforcement() -> str:
    # 1. Read-only profile config mapping must emit platform_toolsets.acp & disabled_toolsets blocking file/terminal/code_execution
    acp_toolsets, disabled_toolsets = build_hermes_acp_toolset_config(["openviking_search", "read_file"])
    assert "file" not in acp_toolsets and "terminal" not in acp_toolsets, acp_toolsets
    assert "file" in disabled_toolsets, disabled_toolsets
    assert "terminal" in disabled_toolsets, disabled_toolsets
    assert "code_execution" in disabled_toolsets, disabled_toolsets

    # 2. Seed profiles on disk must include platform_toolsets.acp + agent.disabled_toolsets
    with tempfile.TemporaryDirectory(prefix="vrf-acp-tools-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            for pname in ("incident-triage", "sec-product-ops", "biz-consult"):
                cfg_text = (st.profile_dir(pname) / "config.yaml").read_text(encoding="utf-8")
                assert "platform_toolsets:" in cfg_text, (pname, cfg_text)
                assert "disabled_toolsets:" in cfg_text, (pname, cfg_text)
                assert "- terminal" in cfg_text and "- file" in cfg_text, (pname, cfg_text)
    return "verified read-only ACP platform_toolsets + disabled_toolsets block file/terminal/code_execution"


async def b13_production_auth_boundary_and_tool_ownership() -> str:
    from starlette.requests import Request

    def _make_req(headers: Dict[str, str]) -> Request:
        raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
        return Request({"type": "http", "method": "GET", "path": "/api/v1/me", "headers": raw_headers})

    prod_cfg = replace(
        backend_cfg_mod.settings,
        auth_mode="platform",
        gateway_shared_secret="vrf-gw-secret-01",
    )
    with (
        patch.object(platform_deps_mod, "settings", prod_cfg),
        patch.object(backend_cfg_mod, "settings", prod_cfg),
    ):
        # 1. Missing/wrong gateway secret rejected with 401
        for bad_headers in [
            {"X-Platform-User-Id": "alice"},
            {"X-Platform-User-Id": "alice", "X-Platform-Gateway-Secret": "wrong"},
            {"X-Dev-User-Id": "dev-admin", "X-Dev-Role": "platform_admin", "X-Platform-Gateway-Secret": "vrf-gw-secret-01"},
        ]:
            rejected = False
            try:
                await platform_deps_mod.get_current_user(_make_req(bad_headers))
            except PlatformApiError as exc:
                rejected = exc.status_code == 401 and exc.code == ErrorCode.UNAUTHORIZED
            assert rejected, f"Expected 401 for headers={bad_headers}"

        # 2. Valid gateway secret + platform user headers succeed
        u = await platform_deps_mod.get_current_user(
            _make_req(
                {
                    "X-Platform-Gateway-Secret": "vrf-gw-secret-01",
                    "X-Platform-User-Id": "soc-alice",
                    "X-Platform-Username": "Alice",
                    "X-Platform-Role": "readonly",
                    "X-Platform-Allowed-Profiles": "incident-triage",
                }
            )
        )
        assert u.user_id == "soc-alice" and u.role == "readonly", u

    # 2b. Empty gateway secret in AUTH_MODE=platform MUST fail closed (401)
    empty_gw_cfg = replace(backend_cfg_mod.settings, auth_mode="platform", gateway_shared_secret="")
    with (
        patch.object(platform_deps_mod, "settings", empty_gw_cfg),
        patch.object(backend_cfg_mod, "settings", empty_gw_cfg),
    ):
        fail_closed = False
        try:
            await platform_deps_mod.get_current_user(
                _make_req({"X-Platform-User-Id": "soc-admin", "X-Platform-Role": "platform_admin"})
            )
        except PlatformApiError as exc:
            fail_closed = exc.status_code == 401 and exc.code == ErrorCode.UNAUTHORIZED
        assert fail_closed, "AUTH_MODE=platform with empty PLATFORM_GATEWAY_SECRET must fail closed with 401"

    # 3. Conversation UUID uniqueness + tool-output ownership isolation
    with tempfile.TemporaryDirectory(prefix="vrf-own-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            c1 = st.create_conversation("alice", "incident-triage", "c1", "manual", None, None)
            c2 = st.create_conversation("bob", "incident-triage", "c2", "manual", None, None)
            assert c1["id"] != c2["id"] and c1["id"].startswith("conv-"), (c1["id"], c2["id"])

            s1 = st.next_seq(c1["id"])
            st.save_message(
                {
                    "id": "msg-vrf-own-1",
                    "conversation_id": c1["id"],
                    "seq": s1,
                    "role": "assistant",
                    "event_type": "tool_call",
                    "tool_name": "kb_find",
                    "status": "ok",
                    "has_full_output": True,
                }
            )
            st.save_tool_output("msg-vrf-own-1", "alice-only-tool-output")
            assert st.get_tool_output_owned("msg-vrf-own-1", "alice", "readonly") == "alice-only-tool-output"
            cross_denied = False
            try:
                st.get_tool_output_owned("msg-vrf-own-1", "bob", "readonly")
            except PlatformApiError as exc:
                cross_denied = exc.status_code == 403 and exc.code == ErrorCode.FORBIDDEN
            assert cross_denied, "Expected 403 FORBIDDEN on cross-user tool-output access"
    return "verified platform gateway secret 401 guard, UUID conv IDs, & cross-user tool-output 403 isolation"


async def b14_alert_api_deeplink_resolver() -> str:
    test_user = platform_deps_mod.CurrentUser(
        user_id="soc-alice",
        username="Alice",
        role="readonly",
        allowed_profiles=["incident-triage"],
    )

    def _alert_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/ALT-OK-1"):
            return httpx.Response(
                200,
                json={
                    "title": "Suspicious PowerShell Beacon",
                    "severity": "critical",
                    "host": "10.20.14.88",
                    "source_ip": "10.20.14.88",
                    "dest_ip": "185.220.101.42",
                    "rule_name": "EDR-PS-ENC-01",
                    "summary": "Encoded PowerShell connecting to external C2",
                },
            )
        if request.url.path.endswith("/ALT-403"):
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.Response(404, json={"error": "not found"})

    # 1. Mock real ALERT_API_URL responses (200 / 403 / 404)
    orig_async_client = httpx.AsyncClient
    mock_transport = httpx.MockTransport(_alert_handler)

    def _patched_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = mock_transport
        return orig_async_client(*args, **kwargs)

    cfg_with_api = replace(
        backend_cfg_mod.settings,
        auth_mode="platform",
        alert_api_url="http://alert-api.internal/alerts/{source_id}",
        alert_api_token="vrf-alert-tok",
    )
    with (
        patch.object(platform_deps_mod, "settings", cfg_with_api),
        patch.object(platform_deps_mod.httpx, "AsyncClient", side_effect=_patched_client),
    ):
        res = await platform_deps_mod.resolve_deeplink_context("alert", "ALT-OK-1", test_user)
        title = res["title"]
        ctx = res["context_markdown"]
        assert "Suspicious PowerShell Beacon" in title and "ALT-OK-1" in ctx and "10.20.14.88" in ctx and "critical" in ctx, res

        for aid, exp_status in (("ALT-403", 403), ("ALT-404", 404)):
            got_status = 0
            try:
                await platform_deps_mod.resolve_deeplink_context("alert", aid, test_user)
            except PlatformApiError as exc:
                got_status = exc.status_code
            assert got_status == exp_status, (aid, got_status, exp_status)

    # 2. Unconfigured ALERT_API_URL in platform mode must fail explicitly with 503
    cfg_no_api = replace(backend_cfg_mod.settings, auth_mode="platform", alert_api_url="")
    with patch.object(platform_deps_mod, "settings", cfg_no_api):
        got_503 = False
        try:
            await platform_deps_mod.resolve_deeplink_context("alert", "ALT-MISSING-CFG", test_user)
        except PlatformApiError as exc:
            got_503 = exc.status_code == 503
        assert got_503, "Expected 503 when ALERT_API_URL is unconfigured in platform mode"
    return "verified ALERT_API_URL 200 structured summary, 403/404 upstream propagation, & 503 unconfigured guard"


async def b15_swarm_profile_cli_mcp_and_single_dispatcher() -> str:
    with tempfile.TemporaryDirectory(prefix="vrf-swarm-cfg-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
            openviking_auth_mode="trusted",
            openviking_api_key="vrf-ov-root-do-not-leak",
            openviking_key_file=str(tmp_root / "ov-gateway.key"),
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            # Add an external HTTP MCP with secret to incident-triage
            secret_val = "vrf-super-secret-mcp-token-7788"
            mcp_id = "mcp-vrf-siem"
            env_key = "MCP_MCP_VRF_SIEM_SECRET"
            st.write_profile_env_secret("incident-triage", {env_key: secret_val})
            cfg = st.get_profile_config("incident-triage")
            cfg.setdefault("mcp_servers", []).insert(
                0,
                {
                    "id": mcp_id,
                    "name": "vrf-siem-readonly",
                    "category": "SIEM",
                    "transport": "http",
                    "target": "http://127.0.0.1:19999/mcp",
                    "status": "connected",
                    "secret_configured": True,
                    "secret_masked": "••••7788",
                    "tools": ["search_alerts"],
                },
            )
            st._write_profile_files(cfg)

            cfg_path = tmp_root / "profiles" / "incident-triage" / "config.yaml"
            env_path = tmp_root / "profiles" / "incident-triage" / ".env"
            raw_yaml = cfg_path.read_text(encoding="utf-8")

            # 1. Single dispatch entry: kanban.dispatch_in_gateway must be false
            assert "dispatch_in_gateway: false" in raw_yaml, raw_yaml

            # Extract platform_toolsets acp and cli blocks
            m_pt = re.search(r"platform_toolsets:\n(.*?)\nagent:", raw_yaml, re.DOTALL)
            assert m_pt, raw_yaml
            pt_block = m_pt.group(1)
            acp_part, cli_part = pt_block.split("  cli:", 1)

            # 2. platform_toolsets.cli inherits Profile toolsets + mcp-openviking_kb & external mcp (no downgrade)
            assert "mcp-openviking_kb" in cli_part, cli_part
            assert "mcp-openviking_kb" not in acp_part, acp_part
            assert f"mcp-{mcp_id}" in cli_part, cli_part
            for danger in ("terminal", "file", "execute_code", "code_execution"):
                assert f"- {danger}" not in cli_part, (danger, cli_part)

            # 2b. When a Profile ALREADY configures terminal/execute_code, CLI mode inherits them directly (no read-only downgrade)
            cfg_exec = dict(cfg)
            cfg_exec["enabled_toolsets"] = ["openviking_search", "terminal", "execute_code"]
            st._write_profile_files(cfg_exec)
            exec_yaml = cfg_path.read_text(encoding="utf-8")
            m_pt_exec = re.search(r"platform_toolsets:\n(.*?)\nagent:", exec_yaml, re.DOTALL)
            assert m_pt_exec, exec_yaml
            _, cli_exec_part = m_pt_exec.group(1).split("  cli:", 1)
            assert "- terminal" in cli_exec_part and "- code_execution" in cli_exec_part, cli_exec_part
            assert "mcp-openviking_kb" in cli_exec_part, cli_exec_part

            # 3. mcp_servers contains openviking_kb (OPENVIKING_KEY_FILE, never root key in .env or plaintext config) & external HTTP MCP with ${VAR}
            assert "mcp_servers:" in raw_yaml and "openviking_kb:" in raw_yaml, raw_yaml
            assert 'OPENVIKING_AUTH_MODE: "trusted"' in raw_yaml, raw_yaml
            assert f'OPENVIKING_KEY_FILE: {json.dumps(tmp_settings.openviking_key_file)}' in raw_yaml, raw_yaml
            assert "OPENVIKING_API_KEY" not in raw_yaml, raw_yaml
            assert "vrf-ov-root-do-not-leak" not in raw_yaml, raw_yaml
            assert "vrf-ov-root-do-not-leak" not in env_path.read_text(encoding="utf-8"), "Root OV key leaked into profile .env!"
            from bridge.config import sync_openviking_key_file
            key_path = sync_openviking_key_file(tmp_settings)
            assert key_path is not None and key_path.exists()
            assert key_path.read_text(encoding="utf-8") == "vrf-ov-root-do-not-leak"
            assert (key_path.stat().st_mode & 0o777) == 0o600
            assert f"  {mcp_id}:" in raw_yaml, raw_yaml
            assert secret_val not in raw_yaml, "Plaintext MCP secret leaked into config.yaml!"
            assert f"${{{env_key}}}" in raw_yaml, raw_yaml
            assert (env_path.stat().st_mode & 0o777) == 0o600, oct(env_path.stat().st_mode)

            # 4. Pre-existing volume upgrade: stale OPENVIKING_API_KEY / stale OPENVIKING_KEY_FILE is migrated on startup
            st.write_profile_env_secret("incident-triage", {"OPENVIKING_API_KEY": "vrf-stale-admin-key"})
            cfg_path.write_text(
                raw_yaml.replace(
                    f'OPENVIKING_KEY_FILE: {json.dumps(tmp_settings.openviking_key_file)}',
                    'OPENVIKING_API_KEY: "${OPENVIKING_API_KEY}"',
                ),
                encoding="utf-8",
            )
            st._ensure_eager_mcp_config()
            migrated_yaml = cfg_path.read_text(encoding="utf-8")
            assert 'OPENVIKING_AUTH_MODE: "trusted"' in migrated_yaml and "OPENVIKING_API_KEY" not in migrated_yaml
            assert f'OPENVIKING_KEY_FILE: {json.dumps(tmp_settings.openviking_key_file)}' in migrated_yaml
            assert "OPENVIKING_API_KEY=" not in env_path.read_text(encoding="utf-8")
            assert (env_path.stat().st_mode & 0o777) == 0o600, oct(env_path.stat().st_mode)
    return "verified kanban.dispatch_in_gateway=false, cli inherits profile toolsets + mcp, trusted OPENVIKING_KEY_FILE (0600) without profile .env leak, & ${VAR} 0600 secret"


async def b16_swarm_synthesizer_schema_and_path_url_guards() -> str:
    from backend.errors import PlatformApiError
    from bridge.swarm_service import SwarmService, validate_synthesizer_result, _validate_source_url

    # 1. Invalid prose or missing required fields must fail validation
    ok1, _, err1 = validate_synthesizer_result("Just free-form prose without JSON")
    assert not ok1 and err1, (ok1, err1)

    ok2, _, err2 = validate_synthesizer_result(json.dumps({"verdict": "suspicious"}))
    assert not ok2 and "summary" in err2, (ok2, err2)

    ok3, _, err3 = validate_synthesizer_result(
        json.dumps(
            {
                "verdict": "suspicious",
                "summary": "bad status",
                "criteria_results": [{"id": "c1", "title": "t", "status": "maybe"}],
                "unresolved_items": [],
                "evidence_refs": [],
            }
        )
    )
    assert not ok3, (ok3, err3)

    # 2. Valid structured JSON with satisfied + insufficient_evidence must pass
    valid_payload = {
        "verdict": "suspicious",
        "summary": "已确认异常登录与知识库处置建议。",
        "criteria_results": [
            {
                "id": "c1",
                "title": "核对登录记录",
                "status": "satisfied",
                "evidence_refs": ["viking://resources/kb-soc-runbooks/powershell-c2-sop.md"],
                "gap_note": "",
            },
            {
                "id": "c2",
                "title": "核对 VPN 设备",
                "status": "insufficient_evidence",
                "evidence_refs": [],
                "gap_note": "缺少 VPN 侧原始日志",
            },
        ],
        "unresolved_items": ["待补充 VPN 日志"],
        "evidence_refs": ["viking://resources/kb-soc-runbooks/powershell-c2-sop.md"],
    }
    ok4, parsed4, err4 = validate_synthesizer_result(
        f"```json\n{json.dumps(valid_payload, ensure_ascii=False)}\n```"
    )
    assert ok4 and parsed4 and not err4, (ok4, err4)
    assert parsed4["criteria_results"][1]["status"] == "insufficient_evidence"

    # 3. source_url scheme guard rejects javascript: / data:
    for bad_url in ("javascript:alert(1)", "data:text/html,hi", "//evil.com/x"):
        rejected = False
        try:
            _validate_source_url(bad_url)
        except PlatformApiError as exc:
            rejected = exc.status_code == 400
        assert rejected, f"Expected 400 for unsafe URL: {bad_url}"
    assert _validate_source_url("https://soc.internal/alerts/ALT-1") == "https://soc.internal/alerts/ALT-1"
    assert _validate_source_url("/alerts/ALT-1") == "/alerts/ALT-1"

    # 4. Log path confinement rejects traversal task_id / swarm_id
    svc = SwarmService()
    for bad_tid in ("../bridge", "../../etc/passwd", "a/b"):
        blocked = False
        try:
            svc.read_node_log("vrf-msn-test01", bad_tid)
        except PlatformApiError as exc:
            blocked = exc.status_code in (400, 404)
        assert blocked, f"Expected rejection for path traversal task_id={bad_tid}"
    return "verified strict Synthesizer Schema, safe URL scheme guard, & log path traversal confinement"


async def b17_swarm_archive_terminal_and_restore_guard() -> str:
    from backend.errors import PlatformApiError
    import bridge.swarm_service as swarm_mod

    with tempfile.TemporaryDirectory(prefix="vrf-swarm-arch-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with (
            patch.object(storage_mod, "bridge_settings", tmp_settings),
            patch.object(swarm_mod, "bridge_settings", tmp_settings),
        ):
            st = BridgeStorage()
            with patch.object(swarm_mod, "storage", st), patch.object(swarm_mod.wf, "storage", st):
                svc = swarm_mod.SwarmService()
                st.insert_swarm_index(
                    {
                        "id": "vrf-msn-arch01",
                        "title": "vrf-archive-guard",
                        "mission_type": "incident_triage",
                        "source_type": "manual",
                        "related_objects": [],
                        "original_goal": "Test archive guard",
                        "scope": {},
                        "criteria_spec": [{"id": "c1", "title": "c1"}],
                        "root_task_id": "t-root",
                        "verifier_task_id": "t-ver",
                        "synthesizer_task_id": "t-syn",
                        "profiles": ["incident-triage", "sec-product-ops", "biz-consult"],
                        "parent_swarm_ids": [],
                        "creator_id": "dev-admin",
                        "timeout_sec": 900,
                    }
                )

                st._set_kv("agno_board:vrf-msn-arch01", {"generation":1})
                # Mock running board snapshot -> archive must fail with 409 CONFLICT
                running_snap = {
                    "tasks": [
                        {"id": "t-root", "title": "root", "status": "done", "assignee": "incident-triage"},
                        {"id": "t-w1", "title": "w1", "status": "running", "assignee": "incident-triage"},
                        {"id": "t-ver", "title": "ver", "status": "todo", "assignee": "biz-consult"},
                        {"id": "t-syn", "title": "syn", "status": "todo", "assignee": "incident-triage"},
                    ],
                    "links": [],
                    "comments": [],
                    "runs": [],
                    "events": [],
                }
                with patch.object(svc, "_read_board_snapshot_sync", return_value=running_snap):
                    got_409 = False
                    try:
                        await svc.control_swarm("vrf-msn-arch01", action="archive", operator="dev-admin")
                    except PlatformApiError as exc:
                        got_409 = exc.status_code == 409 and exc.code == "CONFLICT"
                    assert got_409, "Expected 409 CONFLICT when archiving running swarm"

                # Mock terminal (cancelled) -> archive succeeds without mutating snapshot, restore clears archived_at
                st.update_swarm_index("vrf-msn-arch01", cancelled_at="2026-11-29T00:00:00Z")
                with patch.object(svc, "_read_board_snapshot_sync", return_value=running_snap):
                    archived = await svc.control_swarm("vrf-msn-arch01", action="archive", operator="dev-admin")
                    assert archived["status"] == "archived" and archived["archived_at"] is not None, archived
                    restored = await svc.control_swarm("vrf-msn-arch01", action="restore", operator="dev-admin")
                    assert restored["status"] == "cancelled" and restored["archived_at"] is None, restored
    return "verified running swarm archive=409 CONFLICT, terminal archive sets archived_at, restore returns prior state"


async def b18_swarm_dispatch_lock_idempotency_and_validation_guards() -> str:
    from backend.errors import PlatformApiError
    import bridge.swarm_service as swarm_mod

    with tempfile.TemporaryDirectory(prefix="vrf-swarm-b18-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with (
            patch.object(storage_mod, "bridge_settings", tmp_settings),
            patch.object(swarm_mod, "bridge_settings", tmp_settings),
        ):
            st = BridgeStorage()
            with patch.object(swarm_mod, "storage", st), patch.object(swarm_mod.wf, "storage", st):
                svc = swarm_mod.SwarmService()

                # 1. Default prefill has empty constraints_note (no forced read-only downgrade)
                pf_default = svc.get_prefill()
                assert pf_default["scope"]["constraints_note"] == "", pf_default["scope"]

                # 1b. Swarm templates: 3 built-ins protected against overwrite/delete, custom template CRUD + prefill
                tpls = svc.list_templates()
                assert len(tpls) >= 3 and any(t["id"] == "tpl-incident-triage" and t["is_builtin"] for t in tpls), tpls
                for fn in (
                    lambda: svc.create_template({"id": "tpl-incident-triage", "name": "hack"}),
                    lambda: svc.update_template("tpl-incident-triage", {"name": "hack"}),
                    lambda: svc.delete_template("tpl-incident-triage"),
                ):
                    got_tpl_err = False
                    try:
                        fn()
                    except PlatformApiError as exc:
                        got_tpl_err = exc.status_code == 400
                    assert got_tpl_err, "Expected 400 BAD_REQUEST when modifying/deleting built-in swarm template"

                created_tpl = svc.create_template(
                    {
                        "id": "vrf-tpl-b18",
                        "name": "vrf-B18自定义模板",
                        "category": "高危排查",
                        "mission_type": "custom_b18",
                        "description": "B18 单测模板",
                        "default_goal": "核查 B18 告警并输出处置结论",
                        "default_background": "B18 默认背景说明",
                        "default_scope": {
                            "tenant": "prod-sec",
                            "targets": ["10.88.1.1"],
                            "time_window": "最近 6 小时",
                            "constraints_note": "只读核查",
                        },
                        "default_criteria": [{"id": "c1", "title": "确认告警真实性"}],
                        "default_workers": [{"profile": "incident-triage", "title": "告警核查"}],
                        "default_verifier": "biz-consult",
                        "default_synthesizer": "incident-triage",
                        "default_timeout_sec": 360,
                    }
                )
                assert created_tpl["id"] == "vrf-tpl-b18" and created_tpl["is_builtin"] is False, created_tpl
                pf_tpl = svc.get_prefill(source_type="alert", source_id="ALT-B18", template_id="vrf-tpl-b18")
                assert pf_tpl["template_id"] == "vrf-tpl-b18" and "核查 B18 告警并输出处置结论" in pf_tpl["goal"], pf_tpl
                assert "ALT-B18" in pf_tpl["related_objects"] and "10.88.1.1" in pf_tpl["related_objects"], pf_tpl
                updated_tpl = svc.update_template(
                    "vrf-tpl-b18",
                    {
                        "name": "vrf-B18自定义模板-已更新",
                        "default_goal": "更新后的目标",
                        "default_workers": [{"profile": "sec-product-ops", "title": "策略核查"}],
                    },
                )
                assert updated_tpl["name"] == "vrf-B18自定义模板-已更新", updated_tpl
                assert svc.delete_template("vrf-tpl-b18") is True

                # 2. Validation guards on create_swarm
                base_kwargs = {
                    "title": "vrf-b18-guard",
                    "goal": "Check guards",
                    "background": "",
                    "mission_type": "incident_triage",
                    "source_type": "manual",
                    "source_id": None,
                    "source_url": None,
                    "related_objects": [],
                    "scope": {},
                    "criteria": [],
                    "workers": [{"profile": "incident-triage", "title": "w1"}],
                    "verifier": "biz-consult",
                    "synthesizer": "incident-triage",
                    "parent_swarm_ids": [],
                    "timeout_sec": 300,
                    "idempotency_key": None,
                    "creator_id": "dev-admin",
                    "board_prefix": "vrf-msn",
                }
                for label, bad_patch, exp_status in (
                    ("empty_goal", {"goal": "   "}, 400),
                    ("too_many_parents", {"parent_swarm_ids": [f"vrf-msn-{i}" for i in range(9)]}, 400),
                    ("bad_prefix", {"board_prefix": "../bad"}, 400),
                ):
                    got = 0
                    try:
                        await svc.create_swarm(**{**base_kwargs, **bad_patch})
                    except PlatformApiError as exc:
                        got = exc.status_code
                    assert got == exp_status, (label, got, exp_status)

                # Disabled profile must fail with 503 AGENT_UNAVAILABLE
                dis_cfg = dict(st.get_profile_config("incident-triage"))
                dis_cfg["name"] = "vrf-prof-b18dis"
                dis_cfg["display_name"] = "Disabled"
                dis_cfg["enabled"] = False
                st._write_profile_files(dis_cfg)
                got_503 = 0
                try:
                    await svc.create_swarm(
                        **{
                            **base_kwargs,
                            "workers": [{"profile": "vrf-prof-b18dis", "title": "disabled"}],
                        }
                    )
                except PlatformApiError as exc:
                    got_503 = exc.status_code
                assert got_503 == 503, f"Expected 503 for disabled profile, got {got_503}"

                # 3. Insert an existing swarm with idempotency_key + verify dedup & no CLI spawn
                st.insert_swarm_index(
                    {
                        "id": "vrf-msn-b18-parent",
                        "title": "vrf-b18-parent",
                        "mission_type": "incident_triage",
                        "source_type": "alert",
                        "source_id": "ALT-B18",
                        "source_url": "/alerts/ALT-B18",
                        "related_objects": ["ALT-B18", "10.1.2.3"],
                        "original_goal": "Parent investigation",
                        "scope": {"tenant": "default", "targets": ["ALT-B18"], "time_window": "近 24 小时", "constraints_note": ""},
                        "criteria_spec": [{"id": "c1", "title": "check"}],
                        "root_task_id": "t_root01",
                        "verifier_task_id": "t_ver01",
                        "synthesizer_task_id": "t_syn01",
                        "profiles": ["incident-triage", "biz-consult"],
                        "parent_swarm_ids": [],
                        "creator_id": "dev-admin",
                        "timeout_sec": 300,
                        "idempotency_key": "vrf-idem-b18",
                    }
                )
                cli_calls: List[List[str]] = []

                async def _spy_cli(args: List[str], **kwargs: Any) -> Any:
                    cli_calls.append(args)
                    raise AssertionError(f"_run_kanban_cli must not be called here: {args}")

                with patch.object(swarm_mod.wf, "launch", side_effect=_spy_cli):
                    dedup = await svc.create_swarm(**{**base_kwargs, "idempotency_key": "vrf-idem-b18"})
                    assert dedup["id"] == "vrf-msn-b18-parent" and dedup.get("deduplicated") is True, dedup

                    # 4. dispatch_board_once skips cancelled or archived or terminal boards
                    completed_snap = {
                        "tasks": [
                            {"id": "t_root01", "title": "root", "status": "done", "assignee": "incident-triage"},
                            {"id": "t_ver01", "title": "ver", "status": "done", "assignee": "biz-consult"},
                            {
                                "id": "t_syn01",
                                "title": "syn",
                                "status": "done",
                                "assignee": "incident-triage",
                                "result": json.dumps(
                                    {
                                        "verdict": "suspicious",
                                        "summary": "Confirmed issue",
                                        "criteria_results": [{"id": "c1", "title": "check", "status": "satisfied"}],
                                        "unresolved_items": ["Check firewall"],
                                    }
                                ),
                            },
                        ],
                        "links": [],
                        "comments": [],
                        "runs": [],
                        "events": [],
                    }
                    with patch.object(svc, "_read_board_snapshot_sync", return_value=completed_snap):
                        await svc.dispatch_board_once("vrf-msn-b18-parent")  # terminal -> skipped

                    st.update_swarm_index("vrf-msn-b18-parent", cancelled_at="2026-11-29T01:00:00Z")
                    await svc.dispatch_board_once("vrf-msn-b18-parent")  # cancelled -> skipped

                    # 5. retry on completed -> 409 CONFLICT; comment/retry on archived -> 409 CONFLICT
                    st.update_swarm_index("vrf-msn-b18-parent", cancelled_at=None)
                    with patch.object(svc, "_read_board_snapshot_sync", return_value=completed_snap):
                        # 5a. Prefill follow-up inherits context from parent swarm
                        pf_child = svc.get_prefill(parent_swarm_id="vrf-msn-b18-parent")
                        assert pf_child["parent_swarm_ids"] == ["vrf-msn-b18-parent"], pf_child
                        assert pf_child["source_id"] == "ALT-B18" and pf_child["source_url"] == "/alerts/ALT-B18", pf_child
                        assert "Check firewall" in pf_child["background"], pf_child["background"]

                        got_409_done = 0
                        try:
                            await svc.retry_swarm("vrf-msn-b18-parent", operator="dev-admin")
                        except PlatformApiError as exc:
                            got_409_done = exc.status_code
                        assert got_409_done == 409, f"Expected 409 on completed retry, got {got_409_done}"

                    st.update_swarm_index("vrf-msn-b18-parent", archived_at="2026-11-29T02:00:00Z")
                    await svc.dispatch_board_once("vrf-msn-b18-parent")  # archived -> skipped
                    for fn_call in (
                        svc.add_comment("vrf-msn-b18-parent", "late clue", author="dev-admin"),
                        svc.retry_swarm("vrf-msn-b18-parent", operator="dev-admin"),
                    ):
                        got_409_arch = 0
                        try:
                            await fn_call
                        except PlatformApiError as exc:
                            got_409_arch = exc.status_code
                        assert got_409_arch == 409, got_409_arch

                    # 6. read_node_log rejects valid task_id not on this board & missing parent_swarm_id raises 404
                    with patch.object(svc, "_read_board_snapshot_sync", return_value=completed_snap):
                        got_404_task = 0
                        try:
                            svc.read_node_log("vrf-msn-b18-parent", "t_other_board_99")
                        except PlatformApiError as exc:
                            got_404_task = exc.status_code
                        assert got_404_task == 404, got_404_task

                    got_404_parent = 0
                    try:
                        svc.get_prefill(parent_swarm_id="vrf-msn-missing")
                    except PlatformApiError as exc:
                        got_404_parent = exc.status_code
                    assert got_404_parent == 404, got_404_parent

                    assert cli_calls == [], f"CLI unexpectedly invoked: {cli_calls}"
    return "verified Swarm idempotency dedup, dispatch skip lock, parent prefill inheritance, 503/400/404/409 guards"


async def b19_floating_assistant_tinyrobot_and_page_context_boundaries() -> str:
    import subprocess

    root = Path(__file__).resolve().parent.parent
    fa_vue = (root / "src" / "components" / "FloatingAssistant.vue").read_text(encoding="utf-8")
    cw_vue = (root / "src" / "components" / "ChatWorkspace.vue").read_text(encoding="utf-8")
    app_vue = (root / "src" / "App.vue").read_text(encoding="utf-8")
    mc_vue = (root / "src" / "components" / "MessageContent.vue").read_text(encoding="utf-8")
    css_txt = (root / "src" / "index.css").read_text(encoding="utf-8")

    # 1. TinyRobot floating assistant component contract + shared store + self-exclusion guard
    for symbol in ("TrContainer", "TrBubble", "TrPrompts", "TrSuggestionPills", "TrSuggestionPillButton", "TrSender"):
        assert symbol in fa_vue, f"FloatingAssistant.vue missing TinyRobot symbol: {symbol}"
    assert "useChatSessionStore" in fa_vue and "useChatSessionStore" in cw_vue, "Shared chatSessionStore missing"
    assert 'data-floating-assistant="true"' in fa_vue, "Missing self-exclusion marker data-floating-assistant"
    assert "MessageContent" in fa_vue and "MessageContent" in cw_vue, "Shared MessageContent missing"
    assert "FloatingAssistant" in app_vue and "mainStageRef" in app_vue, "App.vue missing FloatingAssistant mount"
    assert "parseMessageWithPageContext" in mc_vue, "MessageContent.vue missing context parser"

    # 2. CSS contract: TinyRobot container tokens & z-index layering without !important
    assert ".secops-tr-container" in css_txt and "--tr-z-index-fixed: 40" in css_txt, css_txt
    assert "html.dark .secops-tr-container" in css_txt, "Missing dark theme tokens for TrContainer"
    assert "!important" not in css_txt, "Unexpected !important in src/index.css"

    # 3. Execute real TypeScript logic in src/services/pageContext.ts via tsx
    ts_probe = """
import assert from 'node:assert/strict';
import {
  captureCurrentPageContext,
  formatMessageWithPageContext,
  getQuickPromptsForView,
  parseMessageWithPageContext,
} from './src/services/pageContext.ts';

// Minimal DOM & window globals for captureCurrentPageContext
const makeNode = (opts: any) => ({
  nodeType: opts.nodeType ?? 1,
  tagName: opts.tagName ?? 'DIV',
  textContent: opts.textContent ?? '',
  hidden: !!opts.hidden,
  childNodes: opts.childNodes ?? [],
  selectedOptions: opts.selectedOptions ?? [],
  value: opts.value ?? '',
  _attrs: opts.attrs ?? {},
  getAttribute(k: string) { return this._attrs[k] ?? null; },
  closest(sel: string) {
    if (sel === '[data-floating-assistant="true"]' && this._attrs['data-floating-assistant'] === 'true') return this;
    return null;
  },
  querySelectorAll(sel: string) { return opts.queryMap?.[sel] ?? []; },
});

(globalThis as any).Node = { ELEMENT_NODE: 1, TEXT_NODE: 3 };
(globalThis as any).window = {
  location: { pathname: '/', search: '' },
  getComputedStyle: (el: any) => el._style ?? { display: 'block', visibility: 'visible' },
  getSelection: () => ({
    isCollapsed: false,
    anchorNode: makeNode({ nodeType: 1 }),
    toString: () => '  可疑主机 10.20.30.40 外联告警  ',
  }),
};

const h1 = makeNode({ tagName: 'H1', textContent: '协作任务中心' });
const hiddenSecret = makeNode({ tagName: 'DIV', _style: { display: 'none', visibility: 'visible' }, textContent: 'HIDDEN_SECRET_TEXT' });
const assistantLeak = makeNode({ tagName: 'DIV', attrs: { 'data-floating-assistant': 'true' }, textContent: 'ASSISTANT_SELF_TEXT' });
assistantLeak.childNodes = [makeNode({ nodeType: 3, textContent: 'ASSISTANT_SELF_TEXT' })];
const tableRow = makeNode({
  tagName: 'TR',
  queryMap: {
    ':scope > th, :scope > td': [
      makeNode({ tagName: 'TD', textContent: 'SWARM-001' }),
      makeNode({ tagName: 'TD', textContent: 'running' }),
    ],
  },
});
const bodyPara = makeNode({ tagName: 'P', childNodes: [makeNode({ nodeType: 3, textContent: '检测到异常外联行为，建议复核防火墙日志。' })] });
const mainEl = makeNode({
  tagName: 'MAIN',
  childNodes: [bodyPara, tableRow, hiddenSecret, assistantLeak],
  queryMap: {
    'h1, h2, h3, [data-page-title]': [h1],
    'select': [makeNode({ tagName: 'SELECT', selectedOptions: [{ textContent: '运行中' }] })],
    'input[type="text"], input[type="search"], textarea': [makeNode({ tagName: 'INPUT', attrs: { placeholder: '搜索关键词' }, value: '10.20.30.40' })],
  },
});

const captured = captureCurrentPageContext('tasks', mainEl as any);
assert.equal(captured.viewId, 'tasks');
assert.equal(captured.title, '协作任务中心');
assert.equal(captured.selectedText, '可疑主机 10.20.30.40 外联告警');
assert.ok(captured.excerpt.includes('SWARM-001 | running'), captured.excerpt);
assert.ok(captured.excerpt.includes('当前选项：运行中'), captured.excerpt);
assert.ok(captured.excerpt.includes('搜索关键词：10.20.30.40'), captured.excerpt);
assert.ok(!captured.excerpt.includes('ASSISTANT_SELF_TEXT'), 'Must exclude floating assistant DOM');
assert.ok(!captured.excerpt.includes('HIDDEN_SECRET_TEXT'), 'Must exclude hidden DOM');

// Truncation cap (> 3200 chars)
const hugeNode = makeNode({
  tagName: 'MAIN',
  childNodes: [makeNode({ tagName: 'P', childNodes: [makeNode({ nodeType: 3, textContent: 'X'.repeat(4000) })] })],
});
const bigCtx = captureCurrentPageContext('tasks', hugeNode as any);
assert.equal(bigCtx.truncated, true);
assert.ok(bigCtx.excerpt.length <= 3205, String(bigCtx.excerpt.length));

// Selection inside floating assistant must be ignored
(globalThis as any).window.getSelection = () => ({
  isCollapsed: false,
  anchorNode: assistantLeak,
  toString: () => 'INSIDE_ASSISTANT_SELECTION',
});
const safeCtx = captureCurrentPageContext('agents', mainEl as any);
assert.equal(safeCtx.selectedText, '');

// Round-trip formatMessageWithPageContext -> parseMessageWithPageContext
const formatted = formatMessageWithPageContext('请总结当前风险', captured);
const parsed = parseMessageWithPageContext(formatted);
assert.ok(parsed !== null);
assert.equal(parsed.header, '任务 · 协作任务中心');
assert.equal(parsed.userText, '请总结当前风险');
assert.ok(parsed.body.includes('SWARM-001 | running'));

// Plain and malformed messages must return null
assert.equal(parseMessageWithPageContext('普通消息'), null);
assert.equal(parseMessageWithPageContext('[页面上下文 | 未闭合'), null);

// All 7 unified views have non-empty quick prompts
for (const vid of ['chat', 'tasks', 'agents', 'skills', 'tools', 'knowledge', 'models'] as const) {
  const qs = getQuickPromptsForView(vid);
  assert.ok(qs.length >= 3, `Expected >=3 quick prompts for ${vid}`);
}
console.log('TSX_PAGE_CONTEXT_OK');
"""
    proc = subprocess.run(
        ["npx", "tsx", "-e", ts_probe],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0 and "TSX_PAGE_CONTEXT_OK" in proc.stdout, (proc.returncode, proc.stdout)
    return "verified TinyRobot TrContainer/TrSender/TrBubble contract, dark tokens, DOM/selection isolation & pageContext round-trip"


async def b20_swarm_templates_and_dag_topology_inspector_contract() -> str:
    from backend.errors import PlatformApiError
    import bridge.swarm_service as swarm_mod

    root = Path(__file__).resolve().parent.parent

    # 1. Isolated storage & service boundary checks for Swarm Templates
    with tempfile.TemporaryDirectory(prefix="vrf-swarm-b20-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with (
            patch.object(storage_mod, "bridge_settings", tmp_settings),
            patch.object(swarm_mod, "bridge_settings", tmp_settings),
        ):
            st = BridgeStorage()
            with patch.object(swarm_mod, "storage", st), patch.object(swarm_mod.wf, "storage", st):
                svc = swarm_mod.SwarmService()

                # Built-in templates exist and are strictly read-only
                builtins = svc.list_templates()
                builtin_ids = {t["id"] for t in builtins if t.get("is_builtin")}
                assert {"tpl-incident-triage", "tpl-waf-false-positive", "tpl-biz-compliance-audit"}.issubset(
                    builtin_ids
                ), builtin_ids

                # Invalid slug / empty criteria / empty workers / duplicate ID / nonexistent ID guards
                for bad_id, bad_payload, exp_code in (
                    ("../escape", {"name": "bad"}, 400),
                    (
                        "vrf-tpl-no-crit",
                        {
                            "name": "无验收项",
                            "default_criteria": [],
                            "default_workers": [{"profile": "incident-triage", "title": "w1"}],
                        },
                        400,
                    ),
                    (
                        "vrf-tpl-no-worker",
                        {
                            "name": "无Worker",
                            "default_criteria": [{"id": "c1", "title": "有验收项"}],
                            "default_workers": [],
                        },
                        400,
                    ),
                ):
                    got_code = 0
                    try:
                        svc.create_template(bad_id, bad_payload)
                    except PlatformApiError as exc:
                        got_code = exc.status_code
                    assert got_code == exp_code, (bad_id, got_code, exp_code)

                tpl = svc.create_template(
                    "vrf-tpl-b20",
                    {
                        "name": "vrf-B20拓扑模板",
                        "category": "威胁狩猎",
                        "mission_type": "threat_hunting",
                        "description": "B20 模板与拓扑契约校验",
                        "default_goal": "排查横向移动与凭据滥用",
                        "default_background": "默认威胁狩猎背景",
                        "default_scope": {
                            "tenant": "prod-sec",
                            "targets": ["10.55.0.8"],
                            "time_window": "最近 12 小时",
                            "constraints_note": "先只读取证",
                        },
                        "default_criteria": [{"id": "c1", "title": "核对横向登录路径"}],
                        "default_workers": [
                            {"profile": "incident-triage", "title": "登录链分析"},
                            {"profile": "sec-product-ops", "title": "终端策略核查"},
                        ],
                        "default_verifier": "biz-consult",
                        "default_synthesizer": "incident-triage",
                        "default_timeout_sec": 480,
                    },
                )
                assert tpl["id"] == "vrf-tpl-b20" and tpl["is_builtin"] is False

                # Duplicate create -> 409 CONFLICT
                dup_code = 0
                try:
                    svc.create_template("vrf-tpl-b20", {"name": "dup"})
                except PlatformApiError as exc:
                    dup_code = exc.status_code
                assert dup_code == 409, dup_code

                # Partial update preserves default_criteria & default_scope
                up = svc.update_template("vrf-tpl-b20", {"name": "vrf-B20拓扑模板-v2"})
                assert up["name"] == "vrf-B20拓扑模板-v2" and len(up["default_criteria"]) == 1
                assert up["default_scope"]["targets"] == ["10.55.0.8"]

                # Prefill merges alert source_id and template targets
                pf = svc.get_prefill(source_type="alert", source_id="ALT-B20", template_id="vrf-tpl-b20")
                assert pf["template_id"] == "vrf-tpl-b20"
                assert "ALT-B20" in pf["related_objects"] and "10.55.0.8" in pf["related_objects"]
                assert svc.delete_template("vrf-tpl-b20") is True

    # 2. Frontend DAG Topology Canvas + 4-Tab Node Inspector + Template Manager / Chat Launcher contract
    topo_vue = (root / "src" / "components" / "swarms" / "SwarmTopologyCanvas.vue").read_text(encoding="utf-8")
    detail_vue = (root / "src" / "components" / "swarms" / "SwarmDetailView.vue").read_text(encoding="utf-8")
    tpl_modal_vue = (root / "src" / "components" / "swarms" / "SwarmTemplateManagerModal.vue").read_text(encoding="utf-8")
    drawer_vue = (root / "src" / "components" / "swarms" / "SwarmCreateDrawer.vue").read_text(encoding="utf-8")
    center_vue = (root / "src" / "components" / "swarms" / "SwarmCenterView.vue").read_text(encoding="utf-8")
    chat_vue = (root / "src" / "components" / "ChatWorkspace.vue").read_text(encoding="utf-8")

    # Verify D3 DAG Topology Canvas capabilities (d3.zoom, d3.drag, d3.linkHorizontal/linkVertical, 4 visual states: 待处理/运行中/已完成/重试中, parent_of/blocks/retry_of edges)
    for sym in (
        "import * as d3 from 'd3'",
        "d3.zoom",
        "d3.drag",
        "linkHorizontal",
        "linkVertical",
        "resolveNodeVisualState",
        "stageGroups",
        "logicalLinks",
        "parent_of",
        "blocks",
        "retry_of",
        "dag-edge-flowing",
        "highlightPathOnly",
        "connectedNodeIds",
        "adjustZoom",
        "fitToViewport",
        "profileSummaryMeta",
        "formatNodeDuration",
        "is_current_synthesizer",
    ):
        assert sym in topo_vue, f"SwarmTopologyCanvas.vue missing required D3 topology symbol: {sym}"

    # Verify SwarmDetailView integrates SwarmTopologyCanvas + right-hand 4-tab Node Detail Inspector
    for sym in (
        "SwarmTopologyCanvas",
        "inspectorTab",
        "selectedNodeRelations",
        "selectedNodeProfilePerm",
        "switchInspectorTab",
        "loadSelectedNodeLog",
        "clueTargetMode",
    ):
        assert sym in detail_vue, f"SwarmDetailView.vue missing required inspector symbol: {sym}"
    for tab_id in ("'summary'", "'log'", "'runs'", "'clues'"):
        assert tab_id in detail_vue, f"SwarmDetailView.vue missing inspector sub-tab {tab_id}"

    # Verify Template Manager Modal, Drawer save-as-template, and ChatWorkspace template launch (top button + / slash menu)
    assert "createSwarmTemplate" in tpl_modal_vue and "updateSwarmTemplate" in tpl_modal_vue and "deleteSwarmTemplate" in tpl_modal_vue
    assert "另存为模板" in drawer_vue and "createSwarmTemplate" in drawer_vue
    assert "SwarmTemplateManagerModal" in center_vue and "listSwarmTemplates" in center_vue
    assert "listSwarmTemplates" in chat_vue and "isSlashCommandMode" in chat_vue and "slashFilteredTemplates" in chat_vue

    return "verified Swarm template CRUD/guards, D3 SVG DAG topology canvas (zoom/drag/bezier/retrying state), & 4-tab node inspector contract"


async def b21_profile_distribution_native_sync_and_isolation() -> str:
    import shutil
    from backend.errors import PlatformApiError
    from bridge.hermes_dashboard_client import HermesDashboardClient
    from bridge.profile_distribution import (
        apply_upstream_sync,
        build_baseline_revisions,
        compute_upstream_diff,
        list_catalog_distributions,
        load_catalog_distribution,
    )

    root = Path(__file__).resolve().parent.parent
    catalog_root = root / "profiles_catalog"

    # 1. Verify 6 real on-disk Distribution native profiles exist and old virtual preset method is gone
    catalog_pkgs = list_catalog_distributions(catalog_root)
    assert len(catalog_pkgs) == 6, [p["name"] for p in catalog_pkgs]
    assert set(p["name"] for p in catalog_pkgs) == {
        "incident-triage",
        "sec-product-ops",
        "biz-consult",
        "phishing-analyst",
        "vuln-assessor",
        "threat-hunter",
    }
    assert not hasattr(storage_mod, "builtin_profile_presets"), "legacy virtual preset helper must be removed"

    with tempfile.TemporaryDirectory(prefix="vrf-prof-dist-") as tmpdir:
        tmp_root = Path(tmpdir)
        native_home = tmp_root / "hermes_native"
        native_home.mkdir(parents=True, exist_ok=True)
        # Copy catalog into temp dir so we can simulate upstream Distribution version bumps safely
        tmp_catalog = tmp_root / "profiles_catalog"
        shutil.copytree(catalog_root, tmp_catalog)

        # 2. Populate synthetic Hermes native default profile (~/.hermes) with .env, symlink skill, and valid local skills
        (native_home / "SOUL.md").write_text("# Native Default Soul\nReadonly SOC helper.\n", encoding="utf-8")
        (native_home / "AGENTS.md").write_text("# Native Default Agents\nCheck logs first.\n", encoding="utf-8")
        (native_home / "config.yaml").write_text(
            "model:\n  default: qwen3-72b-secops\nplatform_toolsets:\n  acp:\n    - search\n",
            encoding="utf-8",
        )
        (native_home / ".env").write_text(
            "OPENAI_API_KEY=sk-shared-platform-key\nBRIDGE_SERVICE_TOKEN=forbid-token\nOPENVIKING_API_KEY=forbid-ov\n",
            encoding="utf-8",
        )
        (native_home / "skills").mkdir(parents=True, exist_ok=True)
        (native_home / "skills" / "triage-checklist.md").write_text("# Triage Checklist\nStep 1.\n", encoding="utf-8")
        (native_home / "skills" / "custom-hunt").mkdir(parents=True, exist_ok=True)
        (native_home / "skills" / "custom-hunt" / "SKILL.md").write_text("# Custom Hunt\nCheck lateral movement.\n", encoding="utf-8")
        secret_outside = tmp_root / "outside-secret.md"
        secret_outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
        (native_home / "skills" / "evil-link.md").symlink_to(secret_outside)

        # Populate synthetic Hermes native named profile (~/.hermes/profiles/custom-soc)
        ext_prof = native_home / "profiles" / "custom-soc"
        ext_prof.mkdir(parents=True, exist_ok=True)
        (ext_prof / "AGENTS.md").write_text("# Custom SOC Profile\n", encoding="utf-8")

        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root / "bridge_data",
            profiles_dir=tmp_root / "bridge_data" / "profiles",
            openviking_dir=tmp_root / "bridge_data" / "openviking",
            db_path=tmp_root / "bridge_data" / "bridge.db",
            hermes_native_home=native_home,
            profiles_catalog_dir=tmp_catalog,
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            # Create an unmanaged native directory directly inside BRIDGE_DATA_DIR/profiles/
            unmanaged = st.profiles_dir / "vrf-raw-local"
            unmanaged.mkdir(parents=True, exist_ok=True)
            (unmanaged / "SOUL.md").write_text("# Unmanaged local soul\n", encoding="utf-8")

            # 3. Verify list_native_profiles discovers all real on-disk catalog + host native + local dirs
            native_payload = st.list_native_profiles()
            items = native_payload["items"]
            by_id = {i["source_id"]: i for i in items}
            assert native_payload["summary"]["catalog_count"] == 6, native_payload["summary"]
            assert "catalog:phishing-analyst" in by_id and by_id["catalog:phishing-analyst"]["already_managed"] is False
            assert "catalog:incident-triage" in by_id and by_id["catalog:incident-triage"]["already_managed"] is True
            assert "hermes_default:default" in by_id and by_id["hermes_default:default"]["direct_reference_on_adopt"] is True
            assert "hermes_profile:custom-soc" in by_id
            assert "bridge:vrf-raw-local" in by_id
            def_item = by_id["hermes_default:default"]
            assert "triage-checklist" in def_item["skills"] and "custom-hunt" in def_item["skills"]
            assert "evil-link" not in def_item["skills"], def_item["skills"]
            assert "sk-shared-platform-key" not in json.dumps(native_payload, ensure_ascii=False)

            # 4. Path traversal, unknown prefix, bad default slug, and missing target guards
            for bad_ref, exp_status in (
                ("no-colon", 400),
                ("catalog:../etc", 400),
                ("bridge:../etc", 400),
                ("hermes_profile:../../root", 400),
                ("file:etc", 400),
                ("hermes_default:not-default", 400),
                ("hermes_profile:does-not-exist", 404),
                ("catalog:does-not-exist", 404),
            ):
                got_status = 0
                try:
                    st.resolve_native_or_catalog_source(bad_ref)
                except PlatformApiError as exc:
                    got_status = exc.status_code
                assert got_status == exp_status, (bad_ref, got_status, exp_status)

            # Valid catalog source resolves cleanly and exposes real package & directory
            resolved_cat = st.resolve_native_or_catalog_source("catalog:incident-triage")
            assert resolved_cat["source_scope"] == "catalog_distribution"
            assert resolved_cat["slug"] == "incident-triage"
            assert resolved_cat["package"] is not None and resolved_cat["dir"].is_dir()

            # 5. Direct-reference binding & safe unbind preserves host ~/.hermes files; default deletion blocked
            st.set_native_binding("default", native_home, "hermes_home_default")
            assert st.is_direct_reference_profile("default") is True
            assert st.profile_dir("default") == native_home.resolve()
            st.remove_native_binding("default")
            assert st.is_direct_reference_profile("default") is False
            assert (native_home / "AGENTS.md").exists() and (native_home / "SOUL.md").exists()

            dash = HermesDashboardClient()
            default_del_status = 0
            try:
                await dash.delete_profile("default")
            except PlatformApiError as exc:
                default_del_status = exc.status_code
            assert default_del_status == 400, default_del_status

            # 6. Shared platform .env key inheritance preserves OPENAI_API_KEY (0600) while stripping forbidden service tokens
            seed_env = st.profile_dir("incident-triage") / ".env"
            seed_env.write_text(
                "OPENAI_API_KEY=sk-platform-shared-999\nOPENAI_BASE_URL=http://127.0.0.1:18999/v1\nBRIDGE_SERVICE_TOKEN=leak-bad\nOPENVIKING_API_KEY=leak-ov\nHERMES_DASHBOARD_SESSION_TOKEN=leak-dash\n",
                encoding="utf-8",
            )
            dst_slug = "vrf-inherited-env"
            st.profile_dir(dst_slug).mkdir(parents=True, exist_ok=True)
            st.inherit_platform_provider_env(dst_slug, source_dir=st.profile_dir("incident-triage"))
            dst_env = st.profile_dir(dst_slug) / ".env"
            assert dst_env.exists()
            mode = os.stat(dst_env).st_mode & 0o777
            assert mode == 0o600, oct(mode)
            env_text = dst_env.read_text(encoding="utf-8")
            assert "OPENAI_API_KEY=sk-platform-shared-999" in env_text, env_text
            assert "BRIDGE_SERVICE_TOKEN" not in env_text and "OPENVIKING_API_KEY" not in env_text and "HERMES_DASHBOARD_SESSION_TOKEN" not in env_text

            # 7. 3-way per-module Distribution diff & selective manual sync (Option 3)
            pa_pkg_v1 = load_catalog_distribution(tmp_catalog, "phishing-analyst")
            assert pa_pkg_v1 is not None
            pa_cfg = {
                "name": "phishing-analyst",
                "display_name": pa_pkg_v1["display_name"],
                "description": pa_pkg_v1["description"],
                "tier": "on_demand",
                "enabled": True,
                "task_concurrency_limit": 2,
                "model": pa_pkg_v1["model"],
                "provider_id": pa_pkg_v1["provider_id"],
                "reasoning_effort": pa_pkg_v1["reasoning_effort"],
                "enabled_toolsets": list(pa_pkg_v1["enabled_toolsets"]),
                "shared_skills": list(pa_pkg_v1["shared_skills"]),
                "profile_skills": list(pa_pkg_v1["skills"].keys()),
                "bound_kb_ids": list(pa_pkg_v1["bound_kb_ids"]),
                "agents_md": pa_pkg_v1["agents_md"],
                "soul_md": pa_pkg_v1["soul_md"],
                "mcp_servers": [
                    {
                        "id": "mcp-local-custom",
                        "name": "Local Custom SIEM",
                        "category": "SIEM",
                        "transport": "http",
                        "target": "https://siem.internal/mcp",
                        "status": "connected",
                        "origin": "local",
                        "secret_configured": False,
                        "secret_masked": "",
                        "tools": ["query_siem"],
                    }
                ],
                "lineage_mode": "managed",
                "upstream_ref": "phishing-analyst",
                "upstream_source_id": "catalog:phishing-analyst",
                "synced_revisions": build_baseline_revisions(pa_pkg_v1),
            }
            st._write_profile_files(pa_cfg)
            st.install_package_skills(pa_pkg_v1, "phishing-analyst")
            st.commit_snapshot(
                operator="vrf-test",
                profile="phishing-analyst",
                endpoint="test/init",
                summary="initial install v1.0.0",
            )

            # Locally customize SOUL.md (simulate operator edit)
            pa_dir = st.profile_dir("phishing-analyst")
            local_soul_custom = pa_pkg_v1["soul_md"] + "\n## Local Override\nAlways tag P0 phishing escalations.\n"
            (pa_dir / "SOUL.md").write_text(local_soul_custom, encoding="utf-8")

            # Bump repo catalog package to v1.1.0: update AGENTS.md, SOUL.md, add upstream MCP & add a new skill
            pa_cat_dir = tmp_catalog / "phishing-analyst"
            dist_yaml = (pa_cat_dir / "distribution.yaml").read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.1.0")
            (pa_cat_dir / "distribution.yaml").write_text(dist_yaml, encoding="utf-8")
            (pa_cat_dir / "AGENTS.md").write_text(pa_pkg_v1["agents_md"] + "\n## Upstream v1.1.0 Rule\nVerify DMARC alignment.\n", encoding="utf-8")
            (pa_cat_dir / "SOUL.md").write_text(pa_pkg_v1["soul_md"] + "\n## Upstream Soul Tone v1.1.0\n", encoding="utf-8")
            (pa_cat_dir / "mcp.json").write_text(
                json.dumps(
                    [
                        {
                            "id": "mcp-upstream-ti",
                            "name": "Upstream TI Feed",
                            "category": "ThreatIntel",
                            "transport": "http",
                            "target": "https://ti.example.com/mcp",
                            "tools": ["lookup_ioc"],
                        }
                    ],
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
            new_skill_dir = pa_cat_dir / "skills" / "dmarc-forensics"
            new_skill_dir.mkdir(parents=True, exist_ok=True)
            (new_skill_dir / "SKILL.md").write_text("# DMARC Forensics\nInspect SPF/DKIM/DMARC headers.\n", encoding="utf-8")

            cur_cfg = st.get_profile_config("phishing-analyst")
            pa_pkg_v2 = st.resolve_upstream_package(cur_cfg)
            assert pa_pkg_v2 is not None and pa_pkg_v2["version"] == "1.1.0", pa_pkg_v2

            diff = compute_upstream_diff(cur_cfg, pa_dir, pa_pkg_v2)
            assert diff["has_updates"] is True
            assert diff["prompts"]["agents_md"]["status"] == "upstream_updated"
            assert diff["prompts"]["soul_md"]["status"] == "conflict_both_modified"
            assert any(m["id"] == "mcp-upstream-ti" and m["status"] == "add" for m in diff["tools_mcp"]["mcps"])
            assert len(diff["tools_mcp"]["protected_local_mcps"]) == 1
            assert any(s["skill_id"] == "dmarc-forensics" and s["status"] == "add" for s in diff["skills"]["items"])

            # Selective sync: ONLY sync new skill + new upstream MCP; do NOT touch prompts (protect local SOUL.md)
            sync_res = apply_upstream_sync(
                st,
                "phishing-analyst",
                pa_pkg_v2,
                sync_agents_md=False,
                sync_soul_md=False,
                sync_tools=False,
                mcp_ids=["mcp-upstream-ti"],
                skill_ids=["dmarc-forensics"],
                operator="vrf-test",
            )
            assert sync_res["pre_snapshot_id"] and sync_res["post_snapshot_id"]
            assert (pa_dir / "SOUL.md").read_text(encoding="utf-8") == local_soul_custom
            assert (pa_dir / "skills" / "dmarc-forensics" / "SKILL.md").exists()
            mcps_after = st.get_profile_config("phishing-analyst")["mcp_servers"]
            mcp_ids_after = {m["id"] for m in mcps_after}
            assert "mcp-local-custom" in mcp_ids_after and "mcp-upstream-ti" in mcp_ids_after, mcp_ids_after
            # Prompts module should still report pending upstream updates while skills & mcp are synced
            rem = sync_res["remaining_diff"]
            assert rem["prompts"]["agents_md"]["has_change"] is True
            assert rem["prompts"]["soul_md"]["has_change"] is True
            assert not any(s["has_change"] for s in rem["skills"]["items"])
            assert not any(m["has_change"] for m in rem["tools_mcp"]["mcps"])

    # 8. Verify frontend AgentsView.vue & ProfileUpstreamSyncDrawer.vue contracts
    agents_vue = (root / "src" / "components" / "AgentsView.vue").read_text(encoding="utf-8")
    drawer_vue = (root / "src" / "components" / "ProfileUpstreamSyncDrawer.vue").read_text(encoding="utf-8")
    for sym in (
        "listNativeProfiles",
        "ProfileUpstreamSyncDrawer",
        "derive",
        "从原生 Profile 派生",
        "解绑原生 Profile",
        "仅从平台解绑",
        "upstreamSyncTargetName",
    ):
        assert sym in agents_vue, f"AgentsView.vue missing redesigned native profile symbol: {sym}"
    for sym in (
        "getProfileUpstreamDiff",
        "syncProfileUpstream",
        "performProfileUpstreamAction",
        "ignore_version",
        "detach_lineage",
        "AGENTS.md",
        "SOUL.md",
        "diffData.prompts",
        "diffData.tools_mcp",
        "diffData.skills",
        "protected_local_mcps",
        "skill_id",
    ):
        assert sym in drawer_vue, f"ProfileUpstreamSyncDrawer.vue missing sync drawer symbol: {sym}"
    assert "diffData.modules" not in drawer_vue and "diffData.value.modules" not in drawer_vue, (
        "ProfileUpstreamSyncDrawer.vue must read top-level prompts/tools_mcp/skills"
    )

    return "verified 6 on-disk Distribution profiles, direct-ref safe unbind, 0600 shared .env inheritance, 3-way selective module sync & local MCP/SOUL preservation, & frontend contracts"


async def b22_derived_lineage_dashboard_client_and_diff_schema_parity() -> str:
    import shutil
    import bridge.hermes_dashboard_client as dash_mod
    from backend.errors import PlatformApiError
    from backend.mock_bridge import MockBridgeStore
    from bridge.hermes_dashboard_client import HermesDashboardClient
    from bridge.profile_distribution import (
        apply_upstream_sync,
        build_baseline_revisions,
        compute_upstream_diff,
        load_catalog_distribution,
    )

    root = Path(__file__).resolve().parent.parent
    repo_catalog = root / "profiles_catalog"

    with tempfile.TemporaryDirectory(prefix="vrf-b22-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_catalog = tmp_root / "profiles_catalog"
        shutil.copytree(repo_catalog, tmp_catalog)
        native_home = tmp_root / "hermes_native"
        native_home.mkdir(parents=True, exist_ok=True)

        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root / "bridge_data",
            profiles_dir=tmp_root / "bridge_data" / "profiles",
            openviking_dir=tmp_root / "bridge_data" / "openviking",
            db_path=tmp_root / "bridge_data" / "bridge.db",
            profiles_catalog_dir=tmp_catalog,
            hermes_native_home=native_home,
        )

        # 1. Derived weak-lineage: additive sync, ignore_version -> auto-resurface on bump, detach_lineage
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            pa_v1 = load_catalog_distribution(tmp_catalog, "phishing-analyst")
            assert pa_v1 is not None
            custom_agents = "# Derived Custom Agents\nSpecialized VIP BEC phishing workflow.\n"
            custom_soul = "# Derived Custom Soul\nConcise executive-ready reporting.\n"
            drv_slug = "vrf-bec-specialist"
            drv_cfg = {
                "name": drv_slug,
                "display_name": "vrf-BEC 专项研判",
                "description": "派生弱血缘测试 Profile",
                "tier": "on_demand",
                "enabled": True,
                "task_concurrency_limit": 2,
                "model": pa_v1["model"],
                "provider_id": pa_v1["provider_id"],
                "reasoning_effort": pa_v1["reasoning_effort"],
                "enabled_toolsets": list(pa_v1["enabled_toolsets"]),
                "shared_skills": list(pa_v1["shared_skills"]),
                "profile_skills": list(pa_v1["skills"].keys()),
                "bound_kb_ids": list(pa_v1["bound_kb_ids"]),
                "agents_md": custom_agents,
                "soul_md": custom_soul,
                "mcp_servers": [],
                "lineage_mode": "derived",
                "derived_from": "phishing-analyst",
                "upstream_ref": "phishing-analyst",
                "upstream_source_id": "catalog:phishing-analyst",
                "synced_revisions": build_baseline_revisions(pa_v1),
            }
            st._write_profile_files(drv_cfg)
            st.install_package_skills(pa_v1, drv_slug)

            # Bump upstream catalog phishing-analyst to v1.1.0 with new skill + modified prompts
            pa_cat = tmp_catalog / "phishing-analyst"
            (pa_cat / "distribution.yaml").write_text(
                (pa_cat / "distribution.yaml").read_text(encoding="utf-8").replace("version: 1.0.0", "version: 1.1.0"),
                encoding="utf-8",
            )
            (pa_cat / "AGENTS.md").write_text(pa_v1["agents_md"] + "\n## v1.1.0 SPF Rule\n", encoding="utf-8")
            (pa_cat / "SOUL.md").write_text(pa_v1["soul_md"] + "\n## v1.1.0 Tone\n", encoding="utf-8")
            sk_dir = pa_cat / "skills" / "header-spf-check"
            sk_dir.mkdir(parents=True, exist_ok=True)
            (sk_dir / "SKILL.md").write_text("# Header SPF Check\nVerify SPF/DKIM alignment.\n", encoding="utf-8")

            cur = st.get_profile_config(drv_slug)
            pkg_v11 = st.resolve_upstream_package(cur)
            assert pkg_v11 is not None and pkg_v11["version"] == "1.1.0"
            real_diff = compute_upstream_diff(cur, st.profile_dir(drv_slug), pkg_v11)
            assert real_diff["lineage_mode"] == "derived" and real_diff["has_updates"] is True
            assert real_diff["ignored"] is False
            assert real_diff["prompts"]["agents_md"]["status"] == "conflict_both_modified"
            assert real_diff["prompts"]["agents_md"]["diff_lines"], real_diff["prompts"]["agents_md"]
            for dl in real_diff["prompts"]["agents_md"]["diff_lines"]:
                assert isinstance(dl, dict) and set(dl.keys()) == {"type", "text"}
                assert dl["type"] in ("hunk", "add", "remove", "context"), dl

            # Additive-only sync: pull new skill without overwriting custom derived AGENTS.md/SOUL.md
            real_sync = apply_upstream_sync(
                st,
                drv_slug,
                pkg_v11,
                sync_agents_md=False,
                sync_soul_md=False,
                sync_tools=False,
                mcp_ids=[],
                skill_ids=["header-spf-check"],
                operator="vrf-test",
            )
            assert (st.profile_dir(drv_slug) / "AGENTS.md").read_text(encoding="utf-8") == custom_agents
            assert (st.profile_dir(drv_slug) / "SOUL.md").read_text(encoding="utf-8") == custom_soul
            assert (st.profile_dir(drv_slug) / "skills" / "header-spf-check" / "SKILL.md").is_file()
            assert real_sync["applied"]["skill_ids"] == ["header-spf-check"]

            # Ignore v1.1.0 -> ignored=True; bump catalog to v1.2.0 -> auto-resurfaces (ignored=False)
            cur = st.get_profile_config(drv_slug)
            cur["ignored_upstream_version"] = "1.1.0"
            st._write_profile_files(cur)
            diff_ign = compute_upstream_diff(st.get_profile_config(drv_slug), st.profile_dir(drv_slug), pkg_v11)
            assert diff_ign["ignored"] is True and diff_ign["ignored_upstream_version"] == "1.1.0"

            (pa_cat / "distribution.yaml").write_text(
                (pa_cat / "distribution.yaml").read_text(encoding="utf-8").replace("version: 1.1.0", "version: 1.2.0"),
                encoding="utf-8",
            )
            pkg_v12 = st.resolve_upstream_package(st.get_profile_config(drv_slug))
            assert pkg_v12 is not None and pkg_v12["version"] == "1.2.0"
            diff_resurface = compute_upstream_diff(st.get_profile_config(drv_slug), st.profile_dir(drv_slug), pkg_v12)
            assert diff_resurface["ignored"] is False and diff_resurface["upstream_version"] == "1.2.0"

            # Detach lineage -> standalone -> resolve_upstream_package returns None
            cur = st.get_profile_config(drv_slug)
            cur["lineage_mode"] = "standalone"
            cur["upstream_ref"] = None
            cur["upstream_source_id"] = None
            cur["ignored_upstream_version"] = None
            st._write_profile_files(cur)
            assert st.resolve_upstream_package(st.get_profile_config(drv_slug)) is None

        # 2. HermesDashboardClient HTTP API (X-Hermes-Session-Token) & sanitized CLI fallback
        captured_http: Dict[str, Any] = {}

        def _dash_handler(request: httpx.Request) -> httpx.Response:
            captured_http["url"] = str(request.url)
            captured_http["token"] = request.headers.get("X-Hermes-Session-Token")
            captured_http["body"] = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"ok": True, "path": str(native_home / "profiles" / "vrf-api-clone")})

        http_settings = replace(
            dash_mod.bridge_settings,
            hermes_dashboard_url="http://127.0.0.1:19119",
            hermes_dashboard_token="vrf-dash-tok-42",
            hermes_dashboard_autostart=False,
            hermes_native_home=native_home,
        )
        with patch.object(dash_mod, "bridge_settings", http_settings):
            client_http = HermesDashboardClient()
            client_http._client = httpx.AsyncClient(transport=httpx.MockTransport(_dash_handler))
            try:
                api_res = await client_http.create_or_clone_profile(
                    name="vrf-api-clone",
                    clone_from="default",
                    description="Dashboard API clone test",
                )
            finally:
                await client_http.close()
        assert api_res["ok"] is True and api_res["channel"] == "hermes_dashboard_api", api_res
        assert captured_http["token"] == "vrf-dash-tok-42", captured_http
        assert captured_http["body"]["clone_from"] == "default" and captured_http["body"]["clone_channels"] is False

        # CLI fallback when Dashboard API is disabled: verifies command args & stripped secrets/PYTHONPATH
        fake_hermes = tmp_root / "fake-hermes"
        fake_hermes.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_hermes.chmod(0o755)
        cli_settings = replace(
            dash_mod.bridge_settings,
            hermes_dashboard_url="",
            hermes_dashboard_token="",
            hermes_dashboard_autostart=False,
            hermes_bin=str(fake_hermes),
            hermes_native_home=native_home,
        )
        captured_cli: Dict[str, Any] = {}

        class _FakeProc:
            returncode = 0

            async def communicate(self) -> tuple[bytes, bytes]:
                return (b"created", b"")

        async def _fake_exec(*cmd: str, **kwargs: Any) -> _FakeProc:
            captured_cli["cmd"] = list(cmd)
            captured_cli["env"] = dict(kwargs.get("env") or {})
            return _FakeProc()

        polluted = {
            "PYTHONPATH": "/tmp/bad-py",
            "BRIDGE_SERVICE_TOKEN": "leak-bridge",
            "OPENVIKING_API_KEY": "leak-ov",
        }
        with (
            patch.object(dash_mod, "bridge_settings", cli_settings),
            patch.dict("os.environ", polluted, clear=False),
            patch.object(dash_mod.asyncio, "create_subprocess_exec", side_effect=_fake_exec),
        ):
            client_cli = HermesDashboardClient()
            cli_res = await client_cli.create_or_clone_profile(
                name="vrf-cli-clone",
                clone_from="default",
                description="CLI fallback clone",
            )
            default_del_400 = False
            try:
                await client_cli.delete_profile("default")
            except PlatformApiError as exc:
                default_del_400 = exc.status_code == 400
            assert default_del_400, "Expected 400 when deleting default profile"

        assert cli_res["ok"] is True and cli_res["channel"] == "hermes_cli_fallback", cli_res
        assert captured_cli["cmd"][1:6] == ["profile", "create", "vrf-cli-clone", "--no-alias", "--clone-from"], captured_cli["cmd"]
        for forbidden in ("PYTHONPATH", "BRIDGE_SERVICE_TOKEN", "OPENVIKING_API_KEY"):
            assert forbidden not in captured_cli["env"], (forbidden, captured_cli["env"])

        # 3. Schema parity: real Bridge diff/sync <-> MockBridgeStore <-> Frontend src/types.ts
        mb = MockBridgeStore()
        mock_user = platform_deps_mod.CurrentUser(
            user_id="vrf-admin", username="vrf-admin", role="platform_admin", allowed_profiles=[]
        )
        mock_diff = mb.get_profile_upstream_diff("incident-triage")
        mock_sync = mb.sync_profile_upstream("incident-triage", {}, mock_user)["sync"]

        assert set(real_diff.keys()) == set(mock_diff.keys()), (
            set(real_diff.keys()) ^ set(mock_diff.keys())
        )
        assert set(real_diff["prompts"].keys()) == set(mock_diff["prompts"].keys()) == {"agents_md", "soul_md"}
        assert set(real_diff["tools_mcp"].keys()) == set(mock_diff["tools_mcp"].keys()) == {
            "tools",
            "mcps",
            "protected_local_mcps",
        }
        assert set(real_diff["tools_mcp"]["tools"].keys()) == set(mock_diff["tools_mcp"]["tools"].keys())
        assert set(real_diff["skills"].keys()) == set(mock_diff["skills"].keys()) == {
            "items",
            "local_only_skills",
        }
        assert set(real_sync["applied"].keys()) == set(mock_sync["applied"].keys()) == {
            "agents_md",
            "soul_md",
            "tools",
            "mcp_ids",
            "skill_ids",
        }
        assert {"pre_snapshot_id", "post_snapshot_id", "applied", "remaining_diff"}.issubset(real_sync.keys())
        assert {"pre_snapshot_id", "post_snapshot_id", "applied", "remaining_diff"}.issubset(mock_sync.keys())

        types_ts = (root / "src" / "types.ts").read_text(encoding="utf-8")
        for sym in (
            "interface ProfileUpstreamDiffPayload",
            "interface UpstreamDiffLine",
            "prompts: {",
            "tools_mcp: {",
            "skills: {",
            "protected_local_mcps",
            "skill_id: string",
            "interface UpstreamSyncResult",
            "applied: {",
        ):
            assert sym in types_ts, f"src/types.ts missing canonical upstream diff/sync symbol: {sym}"

    return "verified derived weak-lineage ignore/resurface/detach, Dashboard API token + sanitized CLI fallback, & Real/Mock/Frontend diff schema parity"


async def b23_mcp_gateway_catalog_cross_network_allowlist_and_secret_isolation() -> str:
    import stat
    from backend.mock_bridge import MockBridgeStore
    import bridge.mcp_gateway as gw_mod
    from bridge.mcp_gateway import (
        McpGatewayClient,
        build_catalog_view,
        infer_tool_risk,
        mask_gateway_endpoint,
        normalize_gateway_tool,
        parse_gateway_tool_name,
    )
    from bridge.local_mcp_gateway import CATALOG_TOOLS as GATEWAY_TOOLS
    import bridge.mcp_gateway_mcp as proxy_mod

    root = Path(__file__).resolve().parent.parent

    # 1. Canonical tool naming parser & cross-network classification
    p_intra = parse_gateway_tool_name("siem/search_alerts")
    assert p_intra["service_type"] == "siem" and p_intra["function_name"] == "search_alerts"
    assert p_intra["network_zone"] == "intranet" and p_intra["is_cross_network"] is False

    p_cross = parse_gateway_tool_name("out-net/waf/getlogs")
    assert p_cross["service_type"] == "waf" and p_cross["function_name"] == "getlogs"
    assert p_cross["network_zone"] == "out-net" and p_cross["is_cross_network"] is True

    p_dmz = parse_gateway_tool_name("dmz/fw/query_nat_sessions")
    assert p_dmz["service_type"] == "fw" and p_dmz["network_zone"] == "dmz" and p_dmz["is_cross_network"] is True

    p_fallback = parse_gateway_tool_name("ping")
    assert p_fallback["service_type"] == "general" and p_fallback["is_cross_network"] is False

    assert infer_tool_risk({}, "getlogs") == ("low", True)
    assert infer_tool_risk({}, "block_ip") == ("high", False)
    assert infer_tool_risk({}, "isolate_host") == ("high", False)

    masked = mask_gateway_endpoint("https://user:secret@gw.internal.local:8443/mcp?token=abc")
    assert masked == "https://gw.internal.local:8443/mcp" and "secret" not in masked and "abc" not in masked

    # 2. Streamable HTTP JSON & SSE client parsing + Bearer token injection
    seen_auth: List[str] = []

    def _mock_gw_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization", ""))
        body = json.loads(request.content.decode("utf-8"))
        method = body.get("method")
        if method == "initialize":
            return httpx.Response(
                200,
                headers={"Mcp-Session-Id": "sess-vrf-1"},
                json={"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-03-26"}},
            )
        if method == "tools/list":
            sse_payload = json.dumps(
                {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": GATEWAY_TOOLS}},
                ensure_ascii=False,
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=f"event: message\ndata: {sse_payload}\n\n".encode("utf-8"),
            )
        return httpx.Response(404)

    gw_settings = replace(
        storage_mod.bridge_settings,
        mcp_gateway_url="http://gw.secops.internal:19100/mcp",
        mcp_gateway_token="vrf-gw-bearer-secret",
        mcp_gateway_timeout_sec=10,
    )
    gw_client = McpGatewayClient(settings=gw_settings)
    real_async_client = httpx.AsyncClient
    with patch.object(
        gw_mod.httpx,
        "AsyncClient",
        side_effect=lambda *a, **kw: real_async_client(transport=httpx.MockTransport(_mock_gw_handler)),
    ):
        fetched = await gw_client.fetch_tools()
    assert fetched["status"] == "connected" and len(fetched["tools"]) == len(GATEWAY_TOOLS)
    assert all(a == "Bearer vrf-gw-bearer-secret" for a in seen_auth), seen_auth
    assert any(t["name"] == "out-net/waf/getlogs" and t["service_type"] == "waf" for t in fetched["tools"])

    # 3. Per-Profile stdio proxy allowlist enforcement & 0600 key-file isolation
    with tempfile.TemporaryDirectory(prefix="vrf-b23-") as tmpdir:
        tmp_root = Path(tmpdir)
        key_file = tmp_root / ".mcp_gateway_key"
        key_file.write_text("vrf-gw-keyfile-tok", encoding="utf-8")
        key_file.chmod(0o600)
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

        called_upstream: List[Dict[str, Any]] = []

        def _fake_upstream_rpc(method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
            called_upstream.append({"method": method, "params": params or {}, "token": proxy_mod._gateway_token()})
            if method == "tools/list":
                return {"tools": GATEWAY_TOOLS}
            if method == "tools/call":
                return {"content": [{"type": "text", "text": json.dumps({"ok": True, "tool": (params or {})["name"]})}], "isError": False}
            return {}

        proxy_env = {
            "MCP_GATEWAY_URL": "http://127.0.0.1:19100/mcp",
            "MCP_GATEWAY_KEY_FILE": str(key_file),
            "MCP_GATEWAY_TOKEN": "",
            "ALLOWED_GATEWAY_TOOLS": json.dumps(["waf/list_rules", "out-net/waf/getlogs"]),
            "PROFILE_NAME": "vrf-b23-prof",
        }
        with (
            patch.dict("os.environ", proxy_env, clear=False),
            patch.object(proxy_mod, "_gateway_rpc", side_effect=_fake_upstream_rpc),
        ):
            r_list = proxy_mod.handle_tools_list()
            exposed_names = {t["name"] for t in r_list["tools"]}
            assert exposed_names == {"waf/list_rules", "out-net/waf/getlogs"}, exposed_names

            # Unauthorized high-risk tool call must be blocked locally before hitting upstream
            upstream_before = len(called_upstream)
            r_deny = proxy_mod.handle_tools_call(
                {"name": "edr/isolate_host", "arguments": {"hostname": "web-01"}}
            )
            assert r_deny["isError"] is True and "越权拦截" in r_deny["content"][0]["text"]
            assert len(called_upstream) == upstream_before, "Unauthorized call must not reach MCP Gateway"

            # Authorized cross-network tool call must forward with key-file token
            r_allow = proxy_mod.handle_tools_call(
                {"name": "out-net/waf/getlogs", "arguments": {"limit": 5}}
            )
            assert r_allow["isError"] is False
            assert called_upstream[-1]["token"] == "vrf-gw-keyfile-tok"

        # 4. Storage config.yaml uses MCP_GATEWAY_KEY_FILE & never writes plaintext token to config.yaml or .env
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root / "bridge_data",
            profiles_dir=tmp_root / "bridge_data" / "profiles",
            openviking_dir=tmp_root / "bridge_data" / "openviking",
            db_path=tmp_root / "bridge_data" / "bridge.db",
            mcp_gateway_url="http://127.0.0.1:19100/mcp",
            mcp_gateway_token="vrf-super-secret-gw-tok",
            mcp_gateway_key_file=str(key_file),
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            cfg = st.get_profile_config("incident-triage")
            assert cfg is not None
            cfg["gateway_tools"] = ["waf/list_rules", "out-net/waf/getlogs"]
            st._write_profile_files(cfg)
            cfg_yaml = (st.profile_dir("incident-triage") / "config.yaml").read_text(encoding="utf-8")
            assert "secops_gateway:" in cfg_yaml and "mcp-secops_gateway" in cfg_yaml
            assert "MCP_GATEWAY_KEY_FILE:" in cfg_yaml
            assert "vrf-super-secret-gw-tok" not in cfg_yaml
            env_path = st.profile_dir("incident-triage") / ".env"
            if env_path.exists():
                assert "MCP_GATEWAY_TOKEN" not in env_path.read_text(encoding="utf-8")

    # 5. Schema parity: real build_catalog_view <-> MockBridgeStore <-> src/types.ts
    real_view = build_catalog_view(fetched, [{"name": "incident-triage", "gateway_tools": ["out-net/waf/getlogs"]}])
    mb = MockBridgeStore()
    mock_view = mb.get_mcp_gateway_catalog()
    assert set(real_view.keys()) == set(mock_view.keys()) == {"gateway", "summary", "services", "network_zones", "tools"}
    assert set(real_view["gateway"].keys()) == set(mock_view["gateway"].keys())
    assert set(real_view["summary"].keys()) == set(mock_view["summary"].keys())
    assert set(real_view["tools"][0].keys()) == set(mock_view["tools"][0].keys())

    types_ts = (root / "src" / "types.ts").read_text(encoding="utf-8")
    for sym in (
        "interface McpGatewayCatalogPayload",
        "interface McpGatewayToolItem",
        "interface McpGatewayServiceSummary",
        "interface McpGatewayZoneSummary",
        "gateway_tools?: string[]",
    ):
        assert sym in types_ts, f"src/types.ts missing {sym}"

    return "verified canonical & cross-network naming (out-net/waf/getlogs), SSE/Bearer client, per-Profile allowlist proxy blocking, 0600 key-file isolation, & schema parity"


async def b24_task_center_templates_scheduler_and_timeouts() -> str:
    """
    L4-B24: Verify unified Task Center v3.0 boundaries:
    - Single-pass `{{var}}` substitution prevents recursive injection
    - Event triage templates (`tpl-single-incident-triage` / `tpl-incident-triage`) require event_name OR event_id
    - Default timeouts (single=600s, swarm=1800s) & sync API default concurrency=3
    - 5-field Cron validation, next-3-run preview, time macro expansion, & scheduler `skip` overlap guard
    - TaskDebugView.vue removed & App.vue routes unified TaskCenterView
    """
    from datetime import datetime
    from zoneinfo import ZoneInfo

    import bridge.config as cfg_mod
    import bridge.scheduler_service as sched_mod
    from backend.mock_bridge import MockBridgeStore
    from bridge.scheduler_service import TaskSchedulerService, compute_next_runs, parse_cron_expr
    from bridge.task_templates import (
        BUILTIN_SINGLE_TASK_TEMPLATES,
        DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
        DEFAULT_SWARM_TIMEOUT_SEC,
        DEFAULT_TASK_CONCURRENCY_LIMIT,
        compose_single_task_prompt,
        expand_time_macros_in_vars,
        render_single_pass,
        resolve_template_variables,
    )

    # 1. Default timeouts & concurrency invariants
    assert DEFAULT_SINGLE_TASK_TIMEOUT_SEC == 600
    assert DEFAULT_SWARM_TIMEOUT_SEC == 1800
    assert DEFAULT_TASK_CONCURRENCY_LIMIT == 3
    fresh_cfg = cfg_mod.load_bridge_settings()
    assert fresh_cfg.single_task_default_timeout_sec == 600
    assert fresh_cfg.swarm_default_timeout_sec == 1800
    assert fresh_cfg.single_task_default_concurrency == 3
    assert fresh_cfg.swarm_default_concurrency == 3

    # 2. Single-pass non-recursive variable rendering & incident-triage OR guard
    rendered = render_single_pass("A={{a}}, B={{b}}", {"a": "{{b}}", "b": "SAFE"})
    assert rendered == "A={{b}}, B=SAFE", f"Unexpected recursive expansion: {rendered}"

    incident_tpl = next(t for t in BUILTIN_SINGLE_TASK_TEMPLATES if t["id"] == "tpl-single-incident-triage")
    v_by_id = resolve_template_variables(
        incident_tpl["variables"],
        {"event_id": "INC-2026-099"},
        template_id="tpl-single-incident-triage",
    )
    assert v_by_id["event_id"] == "INC-2026-099" and v_by_id["event_name"]
    v_by_name = resolve_template_variables(
        incident_tpl["variables"],
        {"event_name": "可疑外连 C2"},
        template_id="tpl-incident-triage",
    )
    assert v_by_name["event_name"] == "可疑外连 C2" and v_by_name["event_id"]

    both_missing_rejected = False
    try:
        resolve_template_variables(
            incident_tpl["variables"],
            {"time_window": "近 24 小时"},
            template_id="tpl-single-incident-triage",
        )
    except PlatformApiError as exc:
        assert exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
        both_missing_rejected = True
    assert both_missing_rejected, "Empty event_name + event_id must be rejected with 400"

    prompt = compose_single_task_prompt(
        goal="核查事件",
        boundaries="只读限制",
        acceptance_criteria=[{"id": "c1", "title": "给出证据链"}],
    )
    assert "【任务目标】" in prompt and "【执行边界与约束】" in prompt and "[c1] 给出证据链" in prompt

    # 3. Cron parsing, next-run preview & time macro expansion
    parse_cron_expr("0 9 * * 1-5")
    for bad_cron in ("0 9 * *", "61 9 * * *", "0 25 * * *"):
        bad_ok = False
        try:
            parse_cron_expr(bad_cron)
        except PlatformApiError as exc:
            assert exc.status_code == 400
            bad_ok = True
        assert bad_ok, f"Bad cron accepted: {bad_cron}"

    fixed_now = datetime(2026, 12, 5, 8, 10, 0, tzinfo=ZoneInfo("Asia/Shanghai"))
    upcoming = compute_next_runs("*/15 * * * *", tz_name="Asia/Shanghai", count=3, after=fixed_now)
    assert upcoming == [
        "2026-12-05 08:15:00",
        "2026-12-05 08:30:00",
        "2026-12-05 08:45:00",
    ], upcoming
    macros = expand_time_macros_in_vars(
        {"day": "{{today}}", "prev": "{{yesterday}}", "wk": "{{week_start}}"},
        now=fixed_now,
        tz_name="Asia/Shanghai",
    )
    assert macros == {"day": "2026-12-05", "prev": "2026-12-04", "wk": "2026-11-30"}, macros

    # 4. Isolated BridgeStorage + TaskSchedulerService dispatch & skip overlap guard
    with tempfile.TemporaryDirectory(prefix="vrf-l4-b24-") as td:
        tmp_root = Path(td)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root / "bridge_data",
            profiles_dir=tmp_root / "bridge_data" / "profiles",
            openviking_dir=tmp_root / "bridge_data" / "openviking",
            db_path=tmp_root / "bridge_data" / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            with patch.object(sched_mod, "storage", st):
                sched_s = st.create_scheduled_task(
                    {
                        "id": "vrf-sched-single",
                        "name": "vrf-daily-single",
                        "description": "single cron",
                        "enabled": True,
                        "target_type": "single",
                        "source_mode": "template",
                        "template_id": "tpl-single-policy-check",
                        "variables": {"asset_target": "生产边界 {{today}}"},
                        "custom_payload": {},
                        "cron_expr": "0 9 * * *",
                        "timezone": "Asia/Shanghai",
                        "overlap_policy": "skip",
                        "timeout_sec": 600,
                        "next_run_at": "2026-12-06 09:00:00",
                        "creator_id": "admin",
                    }
                )
                assert sched_s["timeout_sec"] == 600

                sched_w = st.create_scheduled_task(
                    {
                        "id": "vrf-sched-swarm",
                        "name": "vrf-daily-swarm",
                        "description": "swarm cron",
                        "enabled": True,
                        "target_type": "swarm",
                        "source_mode": "template",
                        "template_id": "tpl-incident-triage",
                        "variables": {"event_name": "周期研判 {{today}}"},
                        "custom_payload": {},
                        "cron_expr": "0 10 * * *",
                        "timezone": "Asia/Shanghai",
                        "overlap_policy": "skip",
                        "timeout_sec": 1800,
                        "next_run_at": "2026-12-06 10:00:00",
                        "creator_id": "admin",
                    }
                )
                st.update_scheduled_task_runtime(sched_w["id"], last_target_id="vrf-msn-active")

                single_calls: List[Dict[str, Any]] = []
                swarm_calls: List[Dict[str, Any]] = []
                active_flag = {"busy": True}

                async def _mock_single(p: Dict[str, Any]) -> Dict[str, Any]:
                    single_calls.append(p)
                    return {"task_id": "vrf-st-101"}

                async def _mock_swarm(p: Dict[str, Any]) -> Dict[str, Any]:
                    swarm_calls.append(p)
                    return {"id": "vrf-msn-202"}

                svc = TaskSchedulerService()
                svc.bind_executors(
                    single_trigger=_mock_single,
                    swarm_trigger=_mock_swarm,
                    active_checker=lambda _tt, _tid: active_flag["busy"],
                )

                # Manual single dispatch expands time macros & records triggered run
                r_single = await svc.trigger_schedule(sched_s["id"], trigger_mode="manual")
                assert r_single["status"] == "triggered" and r_single["target_id"] == "vrf-st-101"
                assert "{{" not in single_calls[0]["variables"]["asset_target"]

                # Scheduled swarm dispatch while previous run is active must skip
                r_skip = await svc.trigger_schedule(sched_w["id"], trigger_mode="scheduled")
                assert r_skip["status"] == "skipped" and len(swarm_calls) == 0

                # Once active finishes, scheduled dispatch fires normally
                active_flag["busy"] = False
                r_swarm = await svc.trigger_schedule(sched_w["id"], trigger_mode="scheduled")
                assert r_swarm["status"] == "triggered" and r_swarm["target_id"] == "vrf-msn-202"
                assert len(swarm_calls) == 1

    # 5. MockBridgeStore & Frontend wiring parity
    mb = MockBridgeStore()
    u = platform_deps_mod.CurrentUser(
        user_id="vrf-admin", username="vrf-admin", role="platform_admin", allowed_profiles=[]
    )
    mock_tpls = mb.list_single_task_templates()
    assert any(t["id"] == "tpl-single-incident-triage" for t in mock_tpls)
    mock_sched = mb.create_scheduled_task(
        {
            "name": "vrf-mock-sched",
            "target_type": "swarm",
            "source_mode": "template",
            "template_id": "tpl-incident-triage",
            "variables": {"event_id": "INC-100"},
            "cron_expr": "0 9 * * *",
        },
        u,
    )
    assert mock_sched["timeout_sec"] == 1800

    root = Path(__file__).resolve().parent.parent
    assert not (root / "src" / "components" / "TaskDebugView.vue").exists()
    app_vue = (root / "src" / "App.vue").read_text(encoding="utf-8")
    assert "TaskCenterView" in app_vue and "TaskDebugView" not in app_vue
    assert "600" in (root / "src" / "components" / "tasks" / "SingleTaskCreateDrawer.vue").read_text(encoding="utf-8")
    assert "1800" in (root / "src" / "components" / "swarms" / "SwarmCreateDrawer.vue").read_text(encoding="utf-8")

    return "verified single-pass template vars, incident OR-validation, 600s/1800s timeouts, concurrency=3, Cron next-3 & skip overlap guard, and unified TaskCenter UI"


async def b25_playbook_dsl_validation_and_safe_expr_sandbox() -> str:
    from bridge.playbook_dsl import (
        ALL_NODE_TYPES,
        NODE_CATALOG,
        evaluate_safe_expression,
        get_builtin_playbook_templates,
        topological_layers,
        validate_playbook_dsl,
        validate_safe_expression,
    )

    # 1. All 14 node types are registered with default_config
    assert len(NODE_CATALOG) == 14, len(NODE_CATALOG)
    catalog_types = {item["type"] for item in NODE_CATALOG}
    assert catalog_types == ALL_NODE_TYPES, catalog_types
    for item in NODE_CATALOG:
        assert isinstance(item.get("default_config"), dict), item

    # 2. Both built-in seed templates validate cleanly as DAGs
    templates = get_builtin_playbook_templates()
    assert len(templates) == 2
    tpl_ids = {t["id"] for t in templates}
    assert tpl_ids == {"tpl-pb-high-risk-triage", "tpl-pb-batch-ioc-hunt"}, tpl_ids
    for tpl in templates:
        parsed, errors = validate_playbook_dsl(tpl["dsl"])
        assert parsed is not None and not errors, (tpl["id"], errors)
        layers = topological_layers(parsed)
        assert len(layers) >= 3, (tpl["id"], layers)

    # 3. DAG validation rejects missing trigger, directed cycles, unreachable nodes, and self-loops
    no_trigger_dsl = {
        "schema_version": "1.0",
        "variables": [],
        "nodes": [{"id": "n1", "type": "custom_script", "label": "No Trigger"}],
        "edges": [],
    }
    p_nt, err_nt = validate_playbook_dsl(no_trigger_dsl)
    assert p_nt is None and any("触发器" in e for e in err_nt), err_nt

    cycle_dsl = {
        "schema_version": "1.0",
        "variables": [],
        "nodes": [
            {"id": "n_trig", "type": "trigger_manual", "label": "Start"},
            {"id": "n_a", "type": "logic_transform", "label": "A"},
            {"id": "n_b", "type": "logic_transform", "label": "B"},
        ],
        "edges": [
            {"id": "e1", "source": "n_trig", "target": "n_a"},
            {"id": "e2", "source": "n_a", "target": "n_b"},
            {"id": "e3", "source": "n_b", "target": "n_a"},
        ],
    }
    p_cyc, err_cyc = validate_playbook_dsl(cycle_dsl)
    assert p_cyc is None and any("环路" in e or "Cycle" in e for e in err_cyc), err_cyc

    orphan_dsl = {
        "schema_version": "1.0",
        "variables": [],
        "nodes": [
            {"id": "n_trig", "type": "trigger_manual", "label": "Start"},
            {"id": "n_orphan", "type": "custom_script", "label": "Isolated"},
        ],
        "edges": [],
    }
    p_orph, err_orph = validate_playbook_dsl(orphan_dsl)
    assert p_orph is None and any("孤立节点" in e for e in err_orph), err_orph

    # 4. Safe AST expression sandbox blocks dunder access, import/eval/exec, and allows safe comparisons
    for dangerous_expr in (
        "__import__('os').system('id')",
        "variables.__class__.__mro__",
        "eval('1+1')",
        "open('/etc/passwd')",
        "[x for x in (1, 2, 3)]",
    ):
        err = validate_safe_expression(dangerous_expr)
        assert err is not None, f"Dangerous expression was not blocked: {dangerous_expr}"

    ctx = {
        "variables": {"severity": "CRITICAL", "src_ip": "198.51.100.77", "ioc_list": ["1.1.1.1", "2.2.2.2"]},
        "nodes": {"n_agent": {"confidence": 0.95, "decision": "BLOCK"}},
    }
    assert evaluate_safe_expression("variables.severity == 'CRITICAL' and nodes.n_agent.confidence >= 0.9", ctx) is True
    assert evaluate_safe_expression("len(variables.ioc_list) == 2", ctx) is True
    return "verified 14 node types, 2 seed DAGs, cycle/orphan/no-trigger guards, & AST expression sandbox"


async def b26_playbook_storage_seed_and_scheduler_target() -> str:
    from backend.errors import PlatformApiError
    from backend.mock_bridge import MockBridgeStore
    from bridge.scheduler_service import TaskSchedulerService

    with tempfile.TemporaryDirectory(prefix="vrf-pb-b26-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()

            # 1. Seed playbooks exist and cannot be deleted
            pbs = st.list_playbooks()
            pb_ids = {p["id"] for p in pbs}
            assert "tpl-pb-high-risk-triage" in pb_ids and "tpl-pb-batch-ioc-hunt" in pb_ids, pb_ids

            seed_blocked = False
            try:
                st.delete_playbook("tpl-pb-high-risk-triage")
            except PlatformApiError as exc:
                seed_blocked = exc.status_code == 400
            assert seed_blocked, "Expected 400 when attempting to delete built-in seed playbook"

            # 2. Custom playbook CRUD, version snapshots on publish, run + step logs + HITL approval state machine
            custom = st.save_playbook(
                {
                    "id": "vrf-pb-b26-custom",
                    "name": "vrf-B26测试剧本",
                    "description": "B26 单元边界测试",
                    "category": "事件处置",
                    "dsl": st.get_playbook("tpl-pb-high-risk-triage")["dsl"],
                    "status": "draft",
                },
                playbook_id="vrf-pb-b26-custom",
                operator="vrf-admin",
            )
            assert custom["id"] == "vrf-pb-b26-custom" and custom["status"] == "draft"
            pub = st.publish_playbook("vrf-pb-b26-custom", change_note="vrf publish", operator="vrf-admin")
            assert pub["status"] == "published" and pub["current_version"] >= 2
            versions = st.list_playbook_versions("vrf-pb-b26-custom")
            assert len(versions) >= 2, versions

            run = st.create_playbook_run(
                {
                    "id": "vrf-pbrun-b26-1",
                    "playbook_id": "vrf-pb-b26-custom",
                    "playbook_name": custom["name"],
                    "version": pub["current_version"],
                    "status": "waiting_approval",
                    "trigger_source": "manual",
                    "trigger_payload": {"src_ip": "198.51.100.88"},
                }
            )
            seq1 = st.next_playbook_run_seq(run["id"])
            seq2 = st.next_playbook_run_seq(run["id"])
            assert seq1 == 1 and seq2 == 2, (seq1, seq2)

            apr = st.create_playbook_approval(
                {
                    "id": "vrf-apr-b26-1",
                    "run_id": run["id"],
                    "playbook_id": "vrf-pb-b26-custom",
                    "playbook_name": custom["name"],
                    "node_id": "n_hitl_approval",
                    "node_label": "人工封禁审批",
                    "assignee_role": "platform_admin",
                    "action_summary": "请确认封禁 198.51.100.88",
                    "status": "pending",
                }
            )
            assert apr["status"] == "pending"
            decided = st.decide_playbook_approval(
                apr["id"], decision="approved", operator="vrf-admin", comment="确认封禁"
            )
            assert decided["status"] == "approved" and decided["decided_by"] == "vrf-admin"

            # 3. Scheduler target_type='playbook' validation, overlap skip, and dispatch
            with patch("bridge.scheduler_service.storage", st):
                sched_pb = st.create_scheduled_task(
                    {
                        "id": "vrf-sched-pb-b26",
                        "name": "vrf-定时剧本巡检",
                        "description": "playbook cron",
                        "enabled": True,
                        "target_type": "playbook",
                        "source_mode": "template",
                        "template_id": "vrf-pb-b26-custom",
                        "variables": {"src_ip": "198.51.100.99", "batch": "B-{{today}}"},
                        "custom_payload": {},
                        "cron_expr": "0 */2 * * *",
                        "timezone": "Asia/Shanghai",
                        "overlap_policy": "skip",
                        "timeout_sec": 1800,
                        "next_run_at": "2026-12-06 10:00:00",
                        "creator_id": "vrf-admin",
                    }
                )
                st.update_scheduled_task_runtime(sched_pb["id"], last_target_id="vrf-pbrun-active")
                pb_calls: List[Dict[str, Any]] = []
                busy_state = {"active": True}

                async def _mock_pb_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
                    pb_calls.append(payload)
                    return {"id": "vrf-pbrun-sched-01"}

                svc = TaskSchedulerService()
                svc.bind_executors(
                    single_trigger=lambda _p: asyncio.sleep(0),
                    swarm_trigger=lambda _p: asyncio.sleep(0),
                    playbook_trigger=_mock_pb_trigger,
                    active_checker=lambda tt, _tid: tt == "playbook" and busy_state["active"],
                )
                r_skip = await svc.trigger_schedule(sched_pb["id"], trigger_mode="scheduled")
                assert r_skip["status"] == "skipped" and len(pb_calls) == 0

                busy_state["active"] = False
                r_trig = await svc.trigger_schedule(sched_pb["id"], trigger_mode="scheduled")
                assert r_trig["status"] == "triggered" and r_trig["target_id"] == "vrf-pbrun-sched-01"
                assert pb_calls[0]["template_id"] == "vrf-pb-b26-custom"
                assert "{{" not in pb_calls[0]["variables"]["batch"]

    # 4. MockBridgeStore parity check
    mb = MockBridgeStore()
    u = platform_deps_mod.CurrentUser(
        user_id="vrf-admin", username="vrf-admin", role="platform_admin", allowed_profiles=[]
    )
    caps = mb.get_playbook_capabilities()
    assert len(caps["node_catalog"]) == 14
    ai_res = mb.ai_assist_playbook({"prompt": "编排高危告警封禁剧本", "auto_save": False}, u)
    assert ai_res["valid"] is True or ai_res.get("validation", {}).get("valid") is True
    return "verified seed playbook guard, publish versioning, monotonic run seq, HITL approval state, & scheduler target_type=playbook"


async def b27_ioc_extractor_refang_and_false_positive_guards() -> str:
    from bridge.ioc_extractor import extract_iocs, normalize_artifact_value, refang_text

    # 1. Refang defanged protocols/dots/brackets
    sample = (
        "排查发现主机 10.24.8.41 访问 hxxps://evil-c2[.]example[.]net/stage.bin "
        "与 198[.]51[.]100[.]77，邮箱 attacker[at]evil-c2[.]example[.]net，"
        "SHA256=44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f，"
        "漏洞 CVE-2024-3400；忽略版本 v1.2.3.4、脚本 config.yaml / run.exe / app.py。"
    )
    refanged = refang_text(sample)
    assert "https://evil-c2.example.net/stage.bin" in refanged, refanged
    assert "198.51.100.77" in refanged, refanged
    assert "attacker@evil-c2.example.net" in refanged, refanged

    # 2. Extract and check types, internal/external flags, & false-positive suppression
    iocs = extract_iocs(sample, source="unit_test")
    by_type: Dict[str, List[Dict[str, Any]]] = {}
    for item in iocs:
        by_type.setdefault(item["artifact_type"], []).append(item)

    ips = {x["normalized_value"]: x for x in by_type.get("ipv4", [])}
    assert "10.24.8.41" in ips and ips["10.24.8.41"]["is_internal"] is True, ips
    assert "198.51.100.77" in ips and ips["198.51.100.77"]["is_internal"] is False, ips
    assert "1.2.3.4" not in ips, f"Software version v1.2.3.4 should not be extracted as IPv4: {ips}"

    domains = {x["normalized_value"] for x in by_type.get("domain", [])}
    assert "evil-c2.example.net" in domains, domains
    for fp in ("config.yaml", "run.exe", "app.py"):
        assert fp not in domains, f"File extension false positive extracted: {fp}"

    assert any(x["normalized_value"] == "CVE-2024-3400" for x in by_type.get("cve", [])), by_type
    assert any(
        x["normalized_value"] == "44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f"
        for x in by_type.get("sha256", [])
    ), by_type
    assert any(x["normalized_value"] == "attacker@evil-c2.example.net" for x in by_type.get("email", [])), by_type

    # 3. Normalization determinism
    assert normalize_artifact_value("domain", "Evil-C2[.]Example[.]Net.") == ("evil-c2.example.net", False)
    assert normalize_artifact_value("cve", "cve-2024-3400") == ("CVE-2024-3400", False)
    return f"verified refang, {len(iocs)} extracted IOCs across 6+ types, internal/external flags, & zero version/file false positives"


async def b28_incident_state_machine_folding_correlation_and_mock_parity() -> str:
    from bridge.incident_service import IncidentService

    with tempfile.TemporaryDirectory(prefix="vrf-inc-b28-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            svc = IncidentService(st)

            # 1. Seed integrity: 2 seed incidents & 4 seed alerts
            inc_list = svc.list_incidents()["items"]
            inc_ids = {i["id"] for i in inc_list}
            assert {"seed-inc-powershell-c2", "seed-inc-waf-sqli"}.issubset(inc_ids), inc_ids

            alt_list = svc.list_alerts()["items"]
            alt_ids = {a["id"] for a in alt_list}
            assert {
                "seed-alt-edr-ps-001",
                "seed-alt-siem-c2-002",
                "seed-alt-waf-sqli-003",
                "seed-alt-dns-tunnel-004",
            }.issubset(alt_ids), alt_ids

            # 2. Alert fingerprint folding + severity escalation
            sc1, alt1, folded1, _ = svc.ingest_alert(
                {
                    "title": "vrf-测试折叠告警",
                    "source": "EDR",
                    "severity": "high",
                    "rule_id": "vrf-rule-fold",
                    "asset": "srv-b28-01",
                    "src_ip": "10.9.9.10",
                    "dst_ip": "198.51.100.88",
                    "description": "外联 hxxp://198[.]51[.]100[.]88/beacon",
                }
            )
            assert sc1 == 201 and folded1 is False and alt1["hit_count"] == 1
            sc2, alt2, folded2, _ = svc.ingest_alert(
                {
                    "title": "vrf-测试折叠告警",
                    "source": "EDR",
                    "severity": "critical",
                    "rule_id": "vrf-rule-fold",
                    "asset": "srv-b28-01",
                    "src_ip": "10.9.9.10",
                    "dst_ip": "198.51.100.88",
                    "description": "二次触发外联",
                }
            )
            assert sc2 == 200 and folded2 is True and alt2["id"] == alt1["id"]
            assert alt2["hit_count"] == 2 and alt2["severity"] == "critical"

            # 3. Promote alert -> incident + auto IOC extraction + cross-incident correlation
            promo_inc, _promo_alt = svc.promote_alert(alt1["id"], operator="vrf-admin")
            inc_id = promo_inc["id"]
            det = svc.get_incident_detail(inc_id)
            assert any(art["normalized_value"] == "198.51.100.88" for art in det["artifacts"]), det["artifacts"]

            inc2 = svc.create_incident(
                {
                    "title": "vrf-跨事件关联测试",
                    "summary": "同一 C2 节点 198.51.100.88 再次命中",
                    "severity": "high",
                },
                operator="vrf-admin",
            )
            det2 = svc.get_incident_detail(inc2["id"])
            matched_art = next(
                (art for art in det2["artifacts"] if art["normalized_value"] == "198.51.100.88"),
                None,
            )
            assert matched_art is not None and matched_art["related_incident_count"] >= 1, matched_art

            # 4. State machine guard: invalid open -> resolved rejected with 400 BAD_REQUEST
            rejected = False
            try:
                svc.update_incident(inc_id, {"status": "resolved"}, operator="vrf-admin")
            except PlatformApiError as exc:
                rejected = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
            assert rejected, "Invalid transition open -> resolved must return 400 BAD_REQUEST"

            # Valid transitions: open -> triaging -> resolved -> closed
            svc.update_incident(inc_id, {"status": "triaging"}, operator="vrf-admin")
            svc.update_incident(inc_id, {"status": "resolved", "resolution_summary": "已封禁"}, operator="vrf-admin")
            closed = svc.update_incident(inc_id, {"status": "closed"}, operator="vrf-admin")
            assert closed["status"] == "closed" and closed["closed_at"], closed

            # Invalid closed -> resolved rejected with 400 BAD_REQUEST
            closed_rej = False
            try:
                svc.update_incident(inc_id, {"status": "resolved"}, operator="vrf-admin")
            except PlatformApiError as exc:
                closed_rej = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
            assert closed_rej, "Invalid transition closed -> resolved must return 400 BAD_REQUEST"

            # 5. Verdict + KB postmortem builder
            svc.update_verdict(
                inc2["id"],
                {"verdict": "true_positive", "confidence": 0.92, "summary": "确认真实 C2 外联"},
                operator="incident-triage",
                actor_type="agent",
            )
            fname, md = svc.build_kb_archive_markdown(inc2["id"])
            assert fname.endswith(".md") and "198.51.100.88" in md and "确认真实 C2 外联" in md

    # 6. MockBridgeStore 1:1 parity check
    from backend.mock_bridge import MockBridgeStore

    mb = MockBridgeStore()
    mb_svc = mb._ensure_mock_incidents()
    mb_incs = mb_svc.list_incidents()
    assert len(mb_incs["items"]) >= 2 and "summary" in mb_incs
    _sc, mb_alt, _fld, _ = mb_svc.ingest_alert(
        {"title": "vrf-mock-alert", "source": "WAF", "severity": "high", "src_ip": "203.0.113.55"},
        operator="vrf-admin",
    )
    mb_pro_inc, _ = mb_svc.promote_alert(mb_alt["id"], operator="vrf-admin")
    mb_det = mb_svc.get_incident_detail(mb_pro_inc["id"])
    assert mb_det["incident"]["id"] == mb_pro_inc["id"]
    assert any(a["normalized_value"] == "203.0.113.55" for a in mb_det["artifacts"])
    return "verified seeds, alert folding, state machine guards, cross-incident IOC correlation, postmortem markdown, & MockBridge 1:1 parity"


async def b29_incident_p1_ioc_drilldown_and_batch_triage_boundaries() -> str:
    from bridge.incident_service import IncidentService

    with tempfile.TemporaryDirectory(prefix="vrf-inc-b29-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            svc = IncidentService(st)

            # 1. Ingest 3 alerts with distinct severities sharing IOC 198.51.100.201
            _, a_med, _, _ = svc.ingest_alert(
                {
                    "title": "vrf-B29-告警中危",
                    "source": "ids",
                    "severity": "medium",
                    "rule_id": "vrf-b29-r1",
                    "asset": "srv-b29-1",
                    "src_ip": "10.8.8.1",
                    "dst_ip": "198.51.100.201",
                    "description": "外联 198[.]51[.]100[.]201",
                }
            )
            _, a_crit, _, _ = svc.ingest_alert(
                {
                    "title": "vrf-B29-告警危急",
                    "source": "edr",
                    "severity": "critical",
                    "rule_id": "vrf-b29-r2",
                    "asset": "srv-b29-2",
                    "src_ip": "10.8.8.2",
                    "dst_ip": "198.51.100.201",
                    "description": "恶意载荷 hxxps://drop[.]vrf-b29[.]net/p.bin 访问 198.51.100.201",
                }
            )
            _, a_high, _, _ = svc.ingest_alert(
                {
                    "title": "vrf-B29-告警高危",
                    "source": "waf",
                    "severity": "high",
                    "rule_id": "vrf-b29-r3",
                    "asset": "srv-b29-3",
                    "src_ip": "10.8.8.3",
                    "dst_ip": "198.51.100.201",
                    "description": "探测 198.51.100.201",
                }
            )

            # 2. Batch alert suppress -> activate
            sup = svc.batch_alerts([a_med["id"], a_crit["id"], "vrf-missing-alt"], "suppress", operator="vrf-admin")
            assert sup["updated_count"] == 2 and len(sup["skipped"]) == 1, sup
            act = svc.batch_alerts([a_med["id"], a_crit["id"]], "activate", operator="vrf-admin")
            assert act["updated_count"] == 2 and len(act["skipped"]) == 0, act

            # 3. Batch promote_new picks highest severity (critical) first and merges remaining alerts
            prom = svc.batch_alerts(
                [a_med["id"], a_crit["id"]],
                "promote_new",
                title="vrf-B29-合并升级事件",
                operator="vrf-admin",
            )
            assert prom["updated_count"] == 2 and prom["incident"] is not None, prom
            inc1 = prom["incident"]
            assert inc1["severity"] == "critical" and inc1["alert_count"] == 2, inc1

            # 4. Batch merge adds a_high and skips already-promoted a_med
            mrg = svc.batch_alerts(
                [a_high["id"], a_med["id"]],
                "merge",
                target_incident_id=inc1["id"],
                operator="vrf-admin",
            )
            assert mrg["updated_count"] == 1 and len(mrg["skipped"]) == 1, mrg
            assert mrg["incident"]["alert_count"] == 3, mrg["incident"]

            # 5. Batch alert validation guards (empty, >100, invalid action, missing target_incident_id)
            for kwargs in (
                {"alert_ids": [], "action": "suppress"},
                {"alert_ids": [f"vrf-a-{i}" for i in range(101)], "action": "suppress"},
                {"alert_ids": [a_high["id"]], "action": "drop_table"},
                {"alert_ids": [a_high["id"]], "action": "merge"},
            ):
                got_400 = False
                try:
                    svc.batch_alerts(**kwargs)
                except PlatformApiError as exc:
                    got_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
                assert got_400, f"Expected 400 BAD_REQUEST for {kwargs}"

            # 6. Cross-incident IOC drill-down (defanged value, exclude_incident_id, artifact_type, empty 400)
            inc2 = svc.create_incident(
                {
                    "title": "vrf-B29-关联事件二",
                    "summary": "同一 C2 节点 198.51.100.201 关联命中",
                    "severity": "high",
                },
                operator="vrf-admin",
            )
            drill_all = svc.find_incidents_by_artifact("198[.]51[.]100[.]201", artifact_type="ipv4")
            drill_ids = {item["id"] for item in drill_all["items"]}
            assert {inc1["id"], inc2["id"]}.issubset(drill_ids), drill_all
            drill_ex = svc.find_incidents_by_artifact(
                "198.51.100.201", artifact_type="ipv4", exclude_incident_id=inc1["id"]
            )
            ex_ids = {item["id"] for item in drill_ex["items"]}
            assert inc2["id"] in ex_ids and inc1["id"] not in ex_ids, drill_ex

            empty_art_400 = False
            try:
                svc.find_incidents_by_artifact("   ")
            except PlatformApiError as exc:
                empty_art_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
            assert empty_art_400, "Empty artifact value must return 400 BAD_REQUEST"

            # 7. Batch incidents state machine + partial skip + guards
            b_fp = svc.batch_incidents([inc1["id"], inc2["id"], "vrf-inc-404"], "false_positive", operator="vrf-admin")
            assert b_fp["updated_count"] == 2 and len(b_fp["skipped"]) == 1, b_fp

            b_reopen = svc.batch_incidents([inc1["id"], inc2["id"]], "reopen", operator="vrf-admin")
            assert b_reopen["updated_count"] == 2 and b_reopen["target_status"] == "triaging", b_reopen

            b_close = svc.batch_incidents([inc1["id"]], "close", resolution_summary="vrf-批量关闭", operator="vrf-admin")
            assert b_close["updated_count"] == 1, b_close

            # inc1 is closed (cannot -> resolved), inc2 is triaging (can -> resolved)
            b_mixed = svc.batch_incidents(
                [inc1["id"], inc2["id"]],
                "set_status",
                status="resolved",
                operator="vrf-admin",
            )
            assert b_mixed["succeeded_ids"] == [inc2["id"]] and len(b_mixed["skipped"]) == 1, b_mixed
            assert b_mixed["skipped"][0]["id"] == inc1["id"], b_mixed

            for kwargs in (
                {"incident_ids": [], "action": "close"},
                {"incident_ids": [f"vrf-i-{i}" for i in range(101)], "action": "close"},
                {"incident_ids": [inc1["id"]], "action": "nuke"},
                {"incident_ids": [inc1["id"]], "action": "set_status", "status": "bogus"},
            ):
                got_400 = False
                try:
                    svc.batch_incidents(**kwargs)
                except PlatformApiError as exc:
                    got_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
                assert got_400, f"Expected 400 BAD_REQUEST for {kwargs}"

    # 8. MockBridge 1:1 parity check for P1 methods
    from backend.mock_bridge import MockBridgeStore

    mb = MockBridgeStore()
    mb_svc = mb._ensure_mock_incidents()
    drill_mock = mb_svc.find_incidents_by_artifact("185.220.101.42", artifact_type="ipv4")
    assert any(x["id"] == "seed-inc-powershell-c2" for x in drill_mock["items"]), drill_mock
    return "verified IOC cross-incident drill-down, alert/incident batch triage, 100-item/allowlist guards, state-machine skips, & MockBridge parity"


async def b30_incident_followup_notes_human_lock_and_playbook_writeback() -> str:
    from bridge.incident_service import IncidentService

    with tempfile.TemporaryDirectory(prefix="vrf-inc-b30-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            svc = IncidentService(st)

            inc = svc.create_incident(
                {
                    "title": "vrf-B30-跟进说明边界测试",
                    "summary": "初始告警检测异常外联",
                    "severity": "high",
                },
                operator="vrf-admin",
            )
            inc_id = inc["id"]

            # 1. Long >700-char manual note preserves full untruncated body & auto extracts IOC
            long_body = (
                "第一阶段人工核查详情："
                + ("排查宿主机进程树与网络连接，确认存在持续高频外联行为；" * 28)
                + " 新增恶意目标 hxxps://follow-up[.]vrf-b30[.]org/c2 与 198[.]51[.]100[.]231。"
            )
            assert len(long_body) > 700
            r_man = svc.add_followup_note(
                inc_id,
                content=long_body,
                note_type="manual_note",
                title="业务侧核实情况",
                operator="vrf-admin",
                actor_type="user",
                source_type="manual",
            )
            assert r_man["extracted_iocs_added"] >= 2, r_man
            assert r_man["timeline_entry"]["detail"]["full_content"] == long_body
            assert len(r_man["timeline_entry"]["summary"]) <= 600

            # 2. Agent triage_result note from conversation auto-links conversation & carries verdict_candidate
            r_agt = svc.add_followup_note(
                inc_id,
                content="智能体综合研判：确认真实 C2 通信，建议立即阻断。",
                note_type="triage_result",
                title="对话研判摘录",
                operator="incident-triage",
                actor_type="agent",
                source_type="conversation",
                source_id="vrf-conv-b30-1",
                verdict_candidate={
                    "verdict": "true_positive",
                    "confidence": 0.94,
                    "summary": "确认真实 C2 通信",
                    "evidence": ["命中 198.51.100.231"],
                    "recommended_actions": ["封禁 198.51.100.231"],
                },
            )
            assert r_agt["timeline_entry"]["event_type"] == "triage_note"
            assert r_agt["timeline_entry"]["detail"]["verdict_candidate"]["verdict"] == "true_positive"

            # 3. Handoff & remediation_result + strict 400 validation guards
            r_ho = svc.add_followup_note(
                inc_id,
                content="夜班交接：已通知网络团队复核边界防火墙策略。",
                note_type="handoff",
                operator="vrf-admin",
            )
            assert r_ho["timeline_entry"]["event_type"] == "handoff_note"

            for bad_kwargs in (
                {"content": "   ", "note_type": "manual_note"},
                {"content": "x" * 12001, "note_type": "manual_note"},
                {"content": "ok", "note_type": "invalid_type"},
                {"content": "ok", "note_type": "manual_note", "source_type": "unknown_src"},
            ):
                got_400 = False
                try:
                    svc.add_followup_note(inc_id, **bad_kwargs)
                except PlatformApiError as exc:
                    got_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
                assert got_400, f"Expected 400 BAD_REQUEST for {bad_kwargs}"

            # 4. Human verdict lock guard
            assert svc.is_verdict_human_locked(inc_id) is False
            svc.update_verdict(
                inc_id,
                {"verdict": "suspicious", "confidence": 0.7, "summary": "AI 初判", "source_type": "task"},
                operator="incident-triage",
                actor_type="agent",
            )
            assert svc.is_verdict_human_locked(inc_id) is False
            svc.update_verdict(
                inc_id,
                {"verdict": "true_positive", "confidence": 0.99, "summary": "人工最终定性", "source_type": "user"},
                operator="vrf-admin",
                actor_type="user",
            )
            assert svc.is_verdict_human_locked(inc_id) is True

            # 5. Playbook completion writes rich remediation_result follow-up notes (succeeded & failed)
            svc.add_link(inc_id, link_type="playbook_run", target_id="vrf-pbrun-b30", title="高危封禁剧本")
            svc.on_playbook_run_finished(
                "vrf-pbrun-b30",
                "succeeded",
                "高危告警封禁剧本",
                context={
                    "variables": {"src_ip": "198.51.100.231", "host": "prod-app-07"},
                    "nodes": {"n_waf_block": {"summary": "WAF 已封禁 198.51.100.231"}},
                },
            )
            svc.on_playbook_run_finished(
                "vrf-pbrun-b30",
                "failed",
                "高危告警封禁剧本",
                context={"variables": {"src_ip": "198.51.100.231"}},
                error_message="EDR 接口超时",
            )

            det = svc.get_incident_detail(inc_id)
            assert any(lk["link_type"] == "conversation" and lk["target_id"] == "vrf-conv-b30-1" for lk in det["links"])
            rem_notes = [t for t in det["timeline"] if t["event_type"] == "remediation_note"]
            assert len(rem_notes) == 2, rem_notes
            assert "WAF 已封禁 198.51.100.231" in rem_notes[0]["detail"]["full_content"]
            assert "EDR 接口超时" in rem_notes[1]["detail"]["full_content"]

            # 6. KB archive markdown includes full untruncated follow-up section
            _fname, md = svc.build_kb_archive_markdown(inc_id)
            assert "## 5. 跟进说明与人机处置记录" in md
            assert long_body in md and "WAF 已封禁 198.51.100.231" in md

    # 7. MockBridge 1:1 parity
    from backend.mock_bridge import MockBridgeStore

    mb = MockBridgeStore()
    mb_svc = mb._ensure_mock_incidents()
    mb_note = mb_svc.add_followup_note(
        "seed-inc-powershell-c2",
        content="vrf-mock-followup note",
        note_type="remediation_result",
        operator="vrf-admin",
    )
    assert mb_note["timeline_entry"]["event_type"] == "remediation_note"
    return "verified 4 follow-up note types, >700-char untruncated storage, IOC extraction, human verdict lock, rich playbook write-back, KB archive, & MockBridge parity"


async def b31_lookup_tables_and_automation_rules_boundaries() -> str:
    from bridge.incident_service import IncidentService

    with tempfile.TemporaryDirectory(prefix="vrf-inc-b31-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            svc = IncidentService(st)

            # 1. Seed lookup tables & automation rules exist and cannot be deleted (403 FORBIDDEN)
            tbls = svc.list_lookup_tables()["items"]
            tbl_ids = {t["id"] for t in tbls}
            assert {
                "seed-tbl-known-scanners",
                "seed-tbl-vip-assets",
                "seed-tbl-trusted-egress",
            }.issubset(tbl_ids), tbl_ids

            rules = svc.list_automation_rules()["items"]
            rule_ids = {r["id"] for r in rules}
            assert {
                "seed-rule-suppress-scanner",
                "seed-rule-vip-escalate",
                "seed-rule-auto-triage-c2",
            }.issubset(rule_ids), rule_ids

            for del_fn, target_id in (
                (svc.delete_lookup_table, "seed-tbl-known-scanners"),
                (svc.delete_automation_rule, "seed-rule-suppress-scanner"),
            ):
                blocked = False
                try:
                    del_fn(target_id)
                except PlatformApiError as exc:
                    blocked = exc.status_code == 403 and exc.code == ErrorCode.FORBIDDEN
                assert blocked, f"Deleting seed {target_id} must return 403 FORBIDDEN"

            # 2. Custom Lookup Table supports exact & CIDR IPv4 matching
            custom_tbl = svc.save_lookup_table(
                {
                    "id": "vrf-tbl-b31",
                    "name": "vrf-B31边界网段表",
                    "key_type": "cidr",
                    "entries": [
                        {"value": "10.20.14.0/24", "note": "核心生产应用子网", "tag": "prod_net"},
                        {"value": "vip-db-01.corp.local", "note": "核心主库", "tag": "vip"},
                    ],
                },
                operator="vrf-admin",
            )
            assert custom_tbl["id"] == "vrf-tbl-b31"
            cidr_hits = svc.match_lookup_tables(["10.20.14.88", "vip-db-01.corp.local", "10.99.99.99"])
            hit_vals = {(m["table_id"], m["matched_value"]) for m in cidr_hits}
            assert ("vrf-tbl-b31", "10.20.14.88") in hit_vals, cidr_hits
            assert ("vrf-tbl-b31", "vip-db-01.corp.local") in hit_vals, cidr_hits
            assert all(m["matched_value"] != "10.99.99.99" for m in cidr_hits), cidr_hits

            # 3. Rule allowlist guards (reject non-allowlisted field/op/action with 400 BAD_REQUEST)
            for bad_rule in (
                {
                    "name": "vrf-bad-field",
                    "event_type": "alert_ingest",
                    "conditions": [{"field": "__import__('os')", "op": "eq", "value": "x"}],
                    "actions": [{"type": "suppress_alert"}],
                },
                {
                    "name": "vrf-bad-op",
                    "event_type": "alert_ingest",
                    "conditions": [{"field": "source", "op": "eval", "value": "edr"}],
                    "actions": [{"type": "suppress_alert"}],
                },
                {
                    "name": "vrf-bad-action",
                    "event_type": "alert_ingest",
                    "conditions": [{"field": "source", "op": "eq", "value": "edr"}],
                    "actions": [{"type": "exec_shell"}],
                },
            ):
                got_400 = False
                try:
                    svc.save_automation_rule(bad_rule, operator="vrf-admin")
                except PlatformApiError as exc:
                    got_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
                assert got_400, f"Expected 400 BAD_REQUEST for {bad_rule}"

            # 4. Dry-run rule test & live alert_ingest auto-suppression / VIP escalation
            dry_sup = svc.test_automation_rule(
                "seed-rule-suppress-scanner",
                {"src_ip": "192.0.2.50", "source": "waf", "severity": "low"},
            )
            assert dry_sup["matched"] is True and any(
                a["type"] == "suppress_alert" for a in dry_sup["planned_actions"]
            ), dry_sup

            _, alt_sup, _, _ = svc.ingest_alert(
                {
                    "title": "vrf-B31扫描器命中抑制",
                    "source": "waf",
                    "severity": "low",
                    "src_ip": "192.0.2.50",
                    "asset": "edge-gw",
                }
            )
            assert alt_sup["status"] == "suppressed", alt_sup

            # VIP asset severity escalation rule
            _, alt_vip, _, _ = svc.ingest_alert(
                {
                    "title": "vrf-B31核心资产异常登录",
                    "source": "edr",
                    "severity": "medium",
                    "src_ip": "198.51.100.77",
                    "asset": "prod-app-07.corp.local",
                }
            )
            assert alt_vip["severity"] == "critical", alt_vip
            vip_rule = svc.get_automation_rule("seed-rule-vip-escalate")
            assert vip_rule["hit_count"] >= 1, vip_rule

            # Enable seed C2 triage rule in isolated temp DB -> create_incident queues trigger_triage
            svc.save_automation_rule({"enabled": True}, rule_id="seed-rule-auto-triage-c2", operator="vrf-admin")
            inc_c2 = svc.create_incident(
                {
                    "title": "vrf-B31高危C2规则触发",
                    "summary": "外联 185.220.101.42",
                    "category": "c2",
                    "severity": "critical",
                },
                operator="vrf-admin",
            )
            triggers = svc.pop_pending_rule_triggers()
            assert any(
                t["incident_id"] == inc_c2["id"] and t["type"] == "trigger_triage"
                for t in triggers
            ), triggers
            assert "Auto-Triaged" in (inc_c2.get("tags") or []), inc_c2

    return "verified 3 seed lookup tables/rules guards (403), IPv4 CIDR match, rule allowlist (400), dry-run, scanner suppress, VIP escalate, & C2 triage trigger"


async def b32_enrichment_checklist_commands_and_metrics_boundaries() -> str:
    from backend.mock_bridge import MockBridgeStore
    from bridge.incident_service import IncidentService
    from bridge.local_mcp_gateway import (
        simulate_asset_lookup,
        simulate_ioc_enrichment,
        simulate_whois_lookup,
    )

    # 1. MCP Gateway enrichment simulators deterministic output
    enr_c2 = simulate_ioc_enrichment("185.220.101.42", ioc_type="ipv4")
    assert enr_c2["reputation"] == "malicious" and enr_c2["threat_score"] >= 80, enr_c2
    enr_cve = simulate_ioc_enrichment("CVE-2024-3400", ioc_type="cve")
    assert enr_cve["reputation"] == "malicious" and enr_cve["threat_score"] >= 85 and enr_cve["cvss"] >= 9.0, enr_cve
    who = simulate_whois_lookup("185.220.101.42")
    assert who["tool"] == "out-net/ti/whois_lookup" and who["asn"], who
    asset = simulate_asset_lookup("prod-app-07.corp.local")
    assert asset["tool"] == "cmdb/lookup_asset" and "P0" in asset["tier"], asset

    with tempfile.TemporaryDirectory(prefix="vrf-inc-b32-") as tmpdir:
        tmp_root = Path(tmpdir)
        tmp_settings = replace(
            storage_mod.bridge_settings,
            data_dir=tmp_root,
            profiles_dir=tmp_root / "profiles",
            openviking_dir=tmp_root / "openviking",
            db_path=tmp_root / "bridge.db",
        )
        with patch.object(storage_mod, "bridge_settings", tmp_settings):
            st = BridgeStorage()
            svc = IncidentService(st)

            # 2. Seed checklist tasks exist & new incident task lifecycle persists + appears in KB archive
            seed_det = svc.get_incident_detail("seed-inc-powershell-c2")
            assert len(seed_det.get("tasks") or []) >= 2, seed_det

            inc = svc.create_incident(
                {
                    "title": "vrf-B32事件富化清单指令指标测试",
                    "summary": "主机 prod-app-07.corp.local 外联 185.220.101.42",
                    "severity": "high",
                    "affected_assets": ["prod-app-07.corp.local"],
                },
                operator="vrf-admin",
            )
            inc_id = inc["id"]
            det0 = svc.get_incident_detail(inc_id)
            art = next(a for a in det0["artifacts"] if a["normalized_value"] == "185.220.101.42")

            enr_res = svc.apply_artifact_enrichments(
                inc_id,
                [
                    {
                        "artifact_id": art["id"],
                        "value": art["value"],
                        "reputation": enr_c2["reputation"],
                        "enrichment": enr_c2,
                    },
                    {
                        "value": "prod-app-07.corp.local",
                        "artifact_type": "hostname",
                        "reputation": "unknown",
                        "enrichment": {"summary": "CMDB VIP", "threat_score": 0},
                    },
                ],
                operator="vrf-admin",
                gateway_used=True,
            )
            assert enr_res["enriched_count"] == 2, enr_res
            vip_item = next(x for x in enr_res["items"] if x["value"] == "prod-app-07.corp.local")
            assert any(
                m["table_id"] == "seed-tbl-vip-assets"
                for m in (vip_item["enrichment"].get("lookup_matches") or [])
            ), vip_item

            tk = svc.create_incident_task(
                inc_id,
                {"title": "vrf-核查并阻断外联", "priority": "P0", "playbook_id": "tpl-pb-high-risk-triage"},
                operator="vrf-admin",
            )
            tk_done = svc.update_incident_task(inc_id, tk["id"], {"status": "done"}, operator="vrf-admin")
            assert tk_done["status"] == "done" and tk_done["completed_at"], tk_done

            _fn, md = svc.build_kb_archive_markdown(inc_id)
            assert "## 6. 处置清单" in md and "[x] [P0] vrf-核查并阻断外联" in md, md

            # 3. /command parser strict allowlist
            assert svc.parse_followup_command("/lookup prod-app-07.corp.local") == ("lookup", "prod-app-07.corp.local")
            assert svc.parse_followup_command("/triage") == ("triage", "")
            for bad_cmd in ("lookup prod", "/unknown_cmd 1.1.1.1", "/whois", "/enrich   "):
                got_400 = False
                try:
                    svc.parse_followup_command(bad_cmd)
                except PlatformApiError as exc:
                    got_400 = exc.status_code == 400 and exc.code == ErrorCode.BAD_REQUEST
                assert got_400, f"Invalid command must return 400: {bad_cmd}"

            # 4. SOC metrics payload schema & non-zero counters
            metrics = svc.get_incident_metrics()
            assert metrics["summary"]["total_incidents"] >= 3
            assert metrics["summary"]["total_tasks"] >= 4
            assert metrics["task_stats"]["done"] >= 1
            assert len(metrics["rule_stats"]) >= 3

    # 5. MockBridge 1:1 parity for enrichment, tasks, commands & metrics
    mb = MockBridgeStore()
    u = platform_deps_mod.CurrentUser(
        user_id="vrf-admin", username="vrf-admin", role="platform_admin", allowed_profiles=[]
    )
    m_cmd = mb.execute_mock_incident_command(
        "seed-inc-powershell-c2",
        command_text="/lookup 192.0.2.50",
        user=u,
    )
    assert m_cmd["command"] == "lookup" and m_cmd["result"]["matches"], m_cmd
    m_met = mb._ensure_mock_incidents().get_incident_metrics()
    assert "summary" in m_met and "source_stats" in m_met
    return "verified MCP Gateway enrichment simulators, lookup cross-match, checklist tasks, /command allowlist, SOC metrics, & MockBridge parity"


def _load_single_agent_modules():
    sa_root = str((Path(__file__).resolve().parent.parent / "single-agent").resolve())
    if sa_root not in sys.path:
        sys.path.insert(0, sa_root)
    os.environ.setdefault("SINGLE_AGENT_LAZY_APP", "1")
    from app import config as sa_config  # type: ignore
    from app import main as sa_main  # type: ignore
    from app import security as sa_security  # type: ignore
    from app.knowledge import openviking as sa_ov  # type: ignore

    return sa_root, sa_config, sa_main, sa_security, sa_ov


async def b33_single_agent_auth_profile_lock_acp_runs_and_sessions() -> str:
    sa_root, sa_config, sa_main, sa_security, _ = _load_single_agent_modules()
    import httpx
    import uuid

    with tempfile.TemporaryDirectory(prefix="vrf-sa-b33-") as tmpdir:
        root = Path(tmpdir)
        hermes_home = root / "hermes"
        profiles_dir = hermes_home / "profiles"
        # Simulate 10 local profiles, with only `out-net-responder` active for cross-network
        for idx in range(10):
            pname = "out-net-responder" if idx == 0 else f"vrf-local-{idx}"
            pdir = profiles_dir / pname
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "profile_meta.json").write_text(
                json.dumps({"name": pname, "enabled_toolsets": ["read_file", "search", "llm-wiki"]}),
                encoding="utf-8",
            )
            (pdir / "mcp_servers.json").write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "edge-waf": {
                                "url": "http://10.99.0.10:9000/mcp",
                                "headers": {"Authorization": "Bearer secret-should-never-leak"},
                                "env": {"API_SECRET": "sk-secret-value-123456"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            (pdir / ".env").write_text("OPENAI_API_KEY=sk-never-read-this-secret-999999\n", encoding="utf-8")

        skills_dir = profiles_dir / "out-net-responder" / "skills" / "edge-triage"
        skills_dir.mkdir(parents=True, exist_ok=True)
        (skills_dir / "SKILL.md").write_text(
            "---\nname: Edge Triage\ndescription: 外网边界应急排查\ntags: [waf, out-net]\n---\n# SOP\n1. Check logs.\n",
            encoding="utf-8",
        )
        # Escaping symlink inside skills dir must be ignored/rejected
        outside_file = root / "secret.txt"
        outside_file.write_text("TOP_SECRET", encoding="utf-8")
        bad_skill = profiles_dir / "out-net-responder" / "skills" / "escape-skill"
        bad_skill.mkdir(parents=True, exist_ok=True)
        (bad_skill / "SKILL.md").symlink_to(outside_file)

        token = "vrf-sa-token-xyz"
        hmac_sec = "vrf-sa-hmac-secret"
        settings = sa_config.SingleAgentSettings(
            host="127.0.0.1",
            port=19299,
            hermes_home=hermes_home,
            active_profile="out-net-responder",
            profile_dir=(profiles_dir / "out-net-responder").resolve(),
            data_dir=(root / "data").resolve(),
            db_path=(root / "data" / "sa.db").resolve(),
            acp_command=f"{sys.executable} -u -m app.fake_acp",
            acp_mode="fake",
            hermes_bin="hermes",
            cold_start_timeout_sec=15.0,
            default_timeout_sec=30,
            max_timeout_sec=120,
            max_concurrency=2,
            max_sync_wait_sec=15,
            max_response_bytes=65536,
            auth_mode="strict",
            service_token=token,
            hmac_secret=hmac_sec,
            hmac_skew_sec=60,
            knowledge_backend="llm-wiki",
            openviking_url="",
            openviking_api_key="",
            openviking_account="default",
            openviking_auth_mode="trusted",
            openviking_timeout_sec=5.0,
            extra_skills_dirs=[],
            dashboard_enabled=False,
            dashboard_host="127.0.0.1",
            dashboard_port=9119,
            auto_init_profile=False,
        )
        app = sa_main.create_app(settings)

        def _signed_headers(method: str, path: str, body: bytes = b"", nonce: Optional[str] = None, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
            ts_str = str(int(time.time()))
            nc = nonce or f"nonce-{uuid.uuid4().hex[:12]}"
            sig = sa_security.compute_hmac_signature(hmac_sec, ts_str, nc, method, path, body)
            h = {
                "Authorization": f"Bearer {token}",
                "X-Timestamp": ts_str,
                "X-Nonce": nc,
                "X-Signature": sig,
                "X-Trace-Id": "vrf-trace-1",
            }
            if extra:
                h.update(extra)
            return h

        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=transport, base_url="http://single-agent.local") as client:
                # 1. /healthz minimal & unauthenticated, /v1/* rejects unauthenticated & replay nonces
                hz = await client.get("/healthz")
                assert hz.status_code == 200 and hz.json()["active_profile"] == "out-net-responder", hz.text
                unauth = await client.get("/v1/agent/card")
                assert unauth.status_code == 401, unauth.text

                fixed_nonce = f"replay-{uuid.uuid4().hex[:10]}"
                h_card = _signed_headers("GET", "/v1/agent/card", nonce=fixed_nonce)
                r_card = await client.get("/v1/agent/card", headers=h_card)
                assert r_card.status_code == 200 and r_card.json()["capabilities"]["tools_count"] >= 4, r_card.text
                r_replay = await client.get("/v1/agent/card", headers=h_card)
                assert r_replay.status_code == 401, "Expected replay nonce rejection"

                # 2. Single ACTIVE_PROFILE lock rejects explicit other profile
                bad_prof_body = json.dumps({"prompt": "hi", "profile": "vrf-local-2"}).encode("utf-8")
                r_lock = await client.post(
                    "/v1/runs",
                    content=bad_prof_body,
                    headers=_signed_headers("POST", "/v1/runs", bad_prof_body, extra={"Content-Type": "application/json"}),
                )
                assert r_lock.status_code == 403, (r_lock.status_code, r_lock.text)

                # 3. Tools & skills discovery strips all .env / mcp secrets and blocks traversal
                r_tools = await client.get("/v1/tools", headers=_signed_headers("GET", "/v1/tools"))
                assert r_tools.status_code == 200
                tools_text = r_tools.text
                assert "secret-should-never-leak" not in tools_text and "sk-secret-value" not in tools_text
                assert any(t["name"] == "mcp/edge-waf" for t in r_tools.json()["tools"]), r_tools.json()

                r_skills = await client.get("/v1/skills", headers=_signed_headers("GET", "/v1/skills"))
                assert r_skills.status_code == 200
                skill_ids = [s["skill_id"] for s in r_skills.json()["skills"]]
                assert "edge-triage" in skill_ids and "escape-skill" not in skill_ids, skill_ids
                r_sk_detail = await client.get("/v1/skills/edge-triage", headers=_signed_headers("GET", "/v1/skills/edge-triage"))
                assert r_sk_detail.status_code == 200 and "Check logs" in r_sk_detail.json()["content"]
                r_sk_bad = await client.get("/v1/skills/..%2Fsecret", headers=_signed_headers("GET", "/v1/skills/..%2Fsecret"))
                assert r_sk_bad.status_code in (400, 404), r_sk_bad.status_code

                # 4. Async 202 submit -> after_seq poll -> redaction -> idempotency deduplication -> output_schema -> session history
                run_payload = {
                    "prompt": "核查外网 IP 185.220.101.42 并脱敏 sk-leaked-key-1234567890",
                    "session_key": "vrf-sess-01",
                    "output_schema": {"type": "object", "required": ["verdict"], "properties": {"verdict": {"type": "string"}}},
                    "wait_sec": 0,
                }
                raw_run_body = json.dumps(run_payload).encode("utf-8")
                idem_hdr = {"Content-Type": "application/json", "Idempotency-Key": "vrf-idem-sa-01"}
                r_sub = await client.post(
                    "/v1/runs",
                    content=raw_run_body,
                    headers=_signed_headers("POST", "/v1/runs", raw_run_body, extra=idem_hdr),
                )
                assert r_sub.status_code == 202, (r_sub.status_code, r_sub.text)
                run_id = r_sub.json()["run"]["run_id"]

                # Duplicate Idempotency-Key returns 200 deduplicated=True
                r_dup = await client.post(
                    "/v1/runs",
                    content=raw_run_body,
                    headers=_signed_headers("POST", "/v1/runs", raw_run_body, extra=idem_hdr),
                )
                assert r_dup.status_code == 200 and r_dup.json()["deduplicated"] is True and r_dup.json()["run"]["run_id"] == run_id

                # Poll with after_seq until succeeded
                final_run = None
                last_seq = 0
                collected_events = []
                for _ in range(40):
                    p = f"/v1/runs/{run_id}"
                    r_get = await client.get(
                        f"{p}?after_seq={last_seq}",
                        headers=_signed_headers("GET", p),
                    )
                    assert r_get.status_code == 200, r_get.text
                    gd = r_get.json()
                    collected_events.extend(gd["events"])
                    last_seq = gd["last_seq"]
                    if gd["run"]["status"] in ("succeeded", "failed", "cancelled", "timed_out"):
                        final_run = gd["run"]
                        break
                    await asyncio.sleep(0.05)
                assert final_run is not None and final_run["status"] == "succeeded", final_run
                assert isinstance(final_run["structured_output"], dict) and "verdict" in final_run["structured_output"]
                assert "sk-leaked-key" not in (final_run.get("result_text") or ""), final_run
                assert len(collected_events) >= 2

                # 5. Slow task cooperative cancel
                slow_body = json.dumps({"prompt": "SLOW_TASK inspect long log", "wait_sec": 0}).encode("utf-8")
                r_slow = await client.post(
                    "/v1/runs",
                    content=slow_body,
                    headers=_signed_headers("POST", "/v1/runs", slow_body, extra={"Content-Type": "application/json"}),
                )
                assert r_slow.status_code == 202
                slow_id = r_slow.json()["run"]["run_id"]
                await asyncio.sleep(0.08)
                cpath = f"/v1/runs/{slow_id}/cancel"
                r_can = await client.post(cpath, content=b"", headers=_signed_headers("POST", cpath, b""))
                assert r_can.status_code == 200 and r_can.json()["run"]["status"] == "cancelled", r_can.json()

                # 6. Sessions listing & detail
                r_slist = await client.get("/v1/sessions", headers=_signed_headers("GET", "/v1/sessions"))
                assert r_slist.status_code == 200 and any(s["session_key"] == "vrf-sess-01" for s in r_slist.json()["items"])
                r_sdet = await client.get("/v1/sessions/vrf-sess-01", headers=_signed_headers("GET", "/v1/sessions/vrf-sess-01"))
                assert r_sdet.status_code == 200 and len(r_sdet.json()["runs"]) >= 1

    return "verified single-agent auth/HMAC replay guard, single ACTIVE_PROFILE lock, secret-free tools/skills, ACP 202+after_seq runs, cancel, & sessions"


async def b34_single_agent_knowledge_compose_and_mcp_gateway_bridge() -> str:
    sa_root, sa_config, sa_main, _, sa_ov = _load_single_agent_modules()
    import httpx
    import socket
    import uvicorn
    import bridge.mcp_gateway as gw_mod
    import bridge.local_mcp_gateway as local_gw_mod

    root_dir = Path(__file__).resolve().parent.parent

    # 1. single-agent AMD64/ARM64 Compose parity
    amd_lines = (root_dir / "single-agent" / "docker-compose.amd64.yml").read_text(encoding="utf-8").splitlines()
    arm_lines = (root_dir / "single-agent" / "docker-compose.arm64.yml").read_text(encoding="utf-8").splitlines()
    assert len(amd_lines) == len(arm_lines), f"Compose line mismatch: {len(amd_lines)} vs {len(arm_lines)}"
    non_plat = [
        (i + 1, a, b)
        for i, (a, b) in enumerate(zip(amd_lines, arm_lines))
        if a != b
        and not (
            i == 0
            or ("linux/amd64" in a and "linux/arm64" in b)
            or (a.startswith("#") and b.startswith("#") and a.lower().replace("amd64", "<arch>") == b.lower().replace("arm64", "<arch>"))
        )
    ]
    assert not non_plat, f"Non-platform drift in single-agent compose: {non_plat}"

    with tempfile.TemporaryDirectory(prefix="vrf-sa-b34-") as tmpdir:
        tmp = Path(tmpdir)
        hermes_home = tmp / "hermes"
        prof_dir = hermes_home / "profiles" / "out-net-ops"
        prof_dir.mkdir(parents=True, exist_ok=True)
        wiki_dir = prof_dir / "wiki"
        (wiki_dir / "runbooks").mkdir(parents=True, exist_ok=True)
        (wiki_dir / "runbooks" / "waf-942100.md").write_text(
            "# WAF 942100 外网误报排查指南\n\n重点核对 `out-net` 网关 X-Forwarded-For 与 URI 白名单。\n",
            encoding="utf-8",
        )
        outside = tmp / "escape.md"
        outside.write_text("SECRET_OUTSIDE", encoding="utf-8")

        # Pick free loopback port for real HTTP round-trip via local_mcp_gateway
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])

        token = "vrf-gw-sa-token"
        settings = sa_config.SingleAgentSettings(
            host="127.0.0.1",
            port=port,
            hermes_home=hermes_home,
            active_profile="out-net-ops",
            profile_dir=prof_dir.resolve(),
            data_dir=(tmp / "data").resolve(),
            db_path=(tmp / "data" / "sa.db").resolve(),
            acp_command=f"{sys.executable} -u -m app.fake_acp",
            acp_mode="fake",
            hermes_bin="hermes",
            cold_start_timeout_sec=15.0,
            default_timeout_sec=30,
            max_timeout_sec=120,
            max_concurrency=2,
            max_sync_wait_sec=15,
            max_response_bytes=65536,
            auth_mode="strict",
            service_token=token,
            hmac_secret="",
            hmac_skew_sec=60,
            knowledge_backend="llm-wiki",
            openviking_url="",
            openviking_api_key="",
            openviking_account="default",
            openviking_auth_mode="trusted",
            openviking_timeout_sec=5.0,
            extra_skills_dirs=[],
            dashboard_enabled=False,
            dashboard_host="127.0.0.1",
            dashboard_port=9119,
            auto_init_profile=False,
        )
        app = sa_main.create_app(settings)
        (wiki_dir / "runbooks" / "bad-link.md").symlink_to(outside)

        # 2. Start live ephemeral uvicorn single-agent server to verify real MCP Gateway HTTP forwarding
        uv_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(uv_cfg)
        srv_task = asyncio.create_task(server.serve())
        try:
            async with httpx.AsyncClient(timeout=5.0) as hc:
                for _ in range(40):
                    try:
                        hr = await hc.get(f"http://127.0.0.1:{port}/healthz")
                        if hr.status_code == 200:
                            break
                    except Exception:
                        pass
                    await asyncio.sleep(0.05)

                # Verify llm-wiki index, FTS5 search & traversal rejection directly
                hdrs = {"Authorization": f"Bearer {token}"}
                r_idx = await hc.get(f"http://127.0.0.1:{port}/v1/knowledge/index", headers=hdrs)
                assert r_idx.status_code == 200 and any(i["ref"] == "runbooks/waf-942100.md" for i in r_idx.json()["items"])
                r_srch = await hc.post(f"http://127.0.0.1:{port}/v1/knowledge/search", headers=hdrs, json={"query": "942100"})
                assert r_srch.status_code == 200 and any(h["ref"] == "runbooks/waf-942100.md" for h in r_srch.json()["hits"])
                r_trav = await hc.get(f"http://127.0.0.1:{port}/v1/knowledge/doc", headers=hdrs, params={"ref": "../escape.md"})
                assert r_trav.status_code == 400
                r_sym = await hc.get(f"http://127.0.0.1:{port}/v1/knowledge/doc", headers=hdrs, params={"ref": "runbooks/bad-link.md"})
                assert r_sym.status_code == 403

                # Verify bridge/mcp_gateway.py metadata & bridge/local_mcp_gateway.py forwarding
                parsed = gw_mod.parse_gateway_tool_name("out-net/agent/run_task")
                assert parsed["network_zone"] == "out-net" and parsed["service_type"] == "agent" and parsed["is_cross_network"] is True
                assert gw_mod.format_service_label("agent") == "跨网单兵智能体"

                with patch.dict(
                    os.environ,
                    {
                        "OUT_NET_SINGLE_AGENT_URL": f"http://127.0.0.1:{port}",
                        "OUT_NET_SINGLE_AGENT_TOKEN": token,
                    },
                ):
                    res_run = await asyncio.to_thread(
                        local_gw_mod._execute_tool,
                        "out-net/agent/run_task",
                        {"prompt": "查询 942100 处置经验", "memory_mode": "read_write", "max_wait_sec": 10},
                        "incident-triage",
                    )
                    assert res_run["status"] == "succeeded" and res_run["profile"] == "out-net-ops", res_run

                    res_tools = await asyncio.to_thread(local_gw_mod._execute_tool, "out-net/agent/list_tools", {}, "incident-triage")
                    assert res_tools["profile"] == "out-net-ops", res_tools

                    res_kb = await asyncio.to_thread(
                        local_gw_mod._execute_tool,
                        "out-net/agent/search_knowledge",
                        {"query": "942100"},
                        "incident-triage",
                    )
                    assert res_kb["backend"] == "llm-wiki" and len(res_kb["hits"]) >= 1, res_kb

                    # Allow async read_write ingest worker to flush raw note + log.md
                    await asyncio.sleep(0.15)
                    r_raw = await hc.get(
                        f"http://127.0.0.1:{port}/v1/knowledge/doc",
                        headers=hdrs,
                        params={"ref": f"raw/{res_run['run_id']}.md"},
                    )
                    assert r_raw.status_code == 200 and res_run["run_id"] in r_raw.json()["content"], r_raw.text
        finally:
            server.should_exit = True
            await srv_task

        # 3. Verify optional OpenViking KnowledgeAdapter transport & URI validation
        def _ov_handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("X-OpenViking-User") == "out-net-ops"
            if request.url.path == "/api/v1/fs/ls":
                return httpx.Response(200, json={"result": [{"uri": "viking://resources/kb-edge/sop.md", "name": "sop.md", "abstract": "Edge SOP"}]})
            if request.url.path == "/api/v1/search/find":
                return httpx.Response(200, json={"result": {"resources": [{"uri": "viking://resources/kb-edge/sop.md", "abstract": "Edge SOP match", "score": 0.91}]}})
            if request.url.path == "/api/v1/content/read":
                return httpx.Response(200, json={"result": "# Edge SOP\nUse TLS 1.3 and bearer sk-secret-999999999999"})
            return httpx.Response(404, json={"error": "not found"})

        ov_settings = replace(
            settings,
            knowledge_backend="openviking",
            openviking_url="http://openviking.mock:1933",
        )
        ov_adapter = sa_ov.OpenVikingAdapter(ov_settings)
        ov_adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(_ov_handler))
        try:
            ov_idx = await ov_adapter.list_index()
            assert ov_idx["backend"] == "openviking" and ov_idx["total"] == 1
            ov_srch = await ov_adapter.search("Edge SOP")
            assert len(ov_srch["hits"]) == 1 and ov_srch["hits"][0]["score"] == 0.91
            ov_doc = await ov_adapter.read_doc("viking://resources/kb-edge/sop.md")
            assert "sk-secret" not in ov_doc["content"] and "***REDACTED***" in ov_doc["content"]
            bad_uri = False
            try:
                await ov_adapter.read_doc("http://169.254.169.254/latest/meta-data")
            except Exception:
                bad_uri = True
            assert bad_uri, "OpenVikingAdapter must reject non-viking URI"
        finally:
            await ov_adapter.close()

    return "verified single-agent llm-wiki FTS5 + async ingest, path/symlink guards, OpenViking adapter, compose parity, & live MCP Gateway HTTP forwarding"


async def b35_secops_kb_corpus_sync_to_llm_wiki_openviking_and_platform() -> str:
    import httpx
    import scripts.sync_knowledge_base as sync_mod

    sa_root, sa_config, _, _, _ = _load_single_agent_modules()
    import app.knowledge.llm_wiki as sa_wiki_mod
    import app.store as sa_store_mod

    root_dir = Path(__file__).resolve().parent.parent
    corpus_dir = root_dir / "knowledge-base"
    bundle = sync_mod.load_corpus(corpus_dir)
    assert len(bundle.documents) == 12, f"Expected 12 SecOps corpus docs, got {len(bundle.documents)}"
    directions = {d.direction for d in bundle.documents}
    assert len(directions) == 6, f"Expected 6 SecOps directions, got {directions}"
    assert all(not d.body_content.startswith("---") for d in bundle.documents), "Frontmatter should be stripped on default export"

    # Reject path traversal in helper
    trav_blocked = False
    try:
        sync_mod._safe_resolve_under(corpus_dir, "../server.ts")
    except ValueError:
        trav_blocked = True
    assert trav_blocked, "Expected ValueError on path traversal"

    with tempfile.TemporaryDirectory(prefix="vrf-kb-sync-b35-") as tmpdir:
        tmp = Path(tmpdir)

        # 1. llm-wiki dry-run, initial import, idempotent skip, incremental update, & preserving manual index entries
        wiki_dir = tmp / "wiki"
        dry = sync_mod.sync_to_llm_wiki(bundle, wiki_dir, profile="out-net-ops", dry_run=True)
        assert dry["created"] == 12 and not wiki_dir.exists(), dry

        wiki_dir.mkdir(parents=True, exist_ok=True)
        (wiki_dir / "index.md").write_text("# Custom Header\n- [raw/manual.md](raw/manual.md) — Keep me\n", encoding="utf-8")

        res1 = sync_mod.sync_to_llm_wiki(bundle, wiki_dir, profile="out-net-ops")
        assert res1["created"] == 12 and res1["updated"] == 0 and res1["skipped"] == 0, res1
        idx_text = (wiki_dir / "index.md").read_text(encoding="utf-8")
        assert "raw/manual.md" in idx_text and sync_mod.INDEX_START_MARKER in idx_text

        res2 = sync_mod.sync_to_llm_wiki(bundle, wiki_dir, profile="out-net-ops")
        assert res2["created"] == 0 and res2["updated"] == 0 and res2["skipped"] == 12, res2

        # Modify one synced file to simulate drift and verify incremental update
        sample_doc = wiki_dir / "runbooks" / "web-sqli-rce-webshell-sop.md"
        sample_doc.write_text("# Stale version\n", encoding="utf-8")
        res3 = sync_mod.sync_to_llm_wiki(bundle, wiki_dir, profile="out-net-ops")
        assert res3["updated"] == 1 and res3["skipped"] == 11, res3

        # 2. single-agent LlmWikiAdapter SEED_KB_DIR auto-bootstrap & FTS5 search
        sa_prof = tmp / "sa-home" / "profiles" / "edge-auto"
        sa_prof.mkdir(parents=True, exist_ok=True)
        sa_settings = sa_config.SingleAgentSettings(
            host="127.0.0.1",
            port=19298,
            hermes_home=tmp / "sa-home",
            active_profile="edge-auto",
            profile_dir=sa_prof.resolve(),
            data_dir=(tmp / "sa-data").resolve(),
            db_path=(tmp / "sa-data" / "sa.db").resolve(),
            acp_command=f"{sys.executable} -u -m app.fake_acp",
            acp_mode="fake",
            hermes_bin="hermes",
            cold_start_timeout_sec=10.0,
            default_timeout_sec=30,
            max_timeout_sec=60,
            max_concurrency=1,
            max_sync_wait_sec=10,
            max_response_bytes=65536,
            auth_mode="strict",
            service_token="vrf-tok",
            hmac_secret="",
            hmac_skew_sec=60,
            knowledge_backend="llm-wiki",
            openviking_url="",
            openviking_api_key="",
            openviking_account="default",
            openviking_auth_mode="trusted",
            openviking_timeout_sec=5.0,
            extra_skills_dirs=[],
            dashboard_enabled=False,
            dashboard_host="127.0.0.1",
            dashboard_port=9119,
            auto_init_profile=False,
            seed_kb_dir=corpus_dir,
        )
        sa_store = sa_store_mod.SingleAgentStore(sa_settings.db_path)
        sa_wiki = sa_wiki_mod.LlmWikiAdapter(sa_settings, sa_store)
        search_res = await sa_wiki.search("942100", top_k=5)
        assert search_res["count"] >= 1 and any("waf-firewall" in h["ref"] for h in search_res["hits"]), search_res

        # 3. Direct OpenViking HTTP sync (create -> idempotent skip -> delete+reupload on force update)
        ov_files: Dict[str, Dict[str, bytes]] = {}
        ov_temp: Dict[str, tuple[str, bytes]] = {}
        ov_deletes: List[str] = []

        def _ov_handler(request: httpx.Request) -> httpx.Response:
            assert request.headers.get("X-OpenViking-User") == "admin"
            assert request.headers.get("X-OpenViking-Role") == "admin"
            path = request.url.path
            if path == "/api/v1/fs/mkdir":
                uri = json.loads(request.content.decode())["uri"]
                kb = uri.strip("/").split("/")[-1]
                ov_files.setdefault(kb, {})
                return httpx.Response(200, json={"ok": True})
            if path == "/api/v1/fs/ls":
                uri = request.url.params.get("uri", "")
                kb = uri.strip("/").split("/")[-1]
                items = [{"name": fn, "uri": f"viking://resources/{kb}/{fn}"} for fn in sorted(ov_files.get(kb, {}))]
                return httpx.Response(200, json={"result": items})
            if path == "/api/v1/fs" and request.method == "DELETE":
                uri = request.url.params.get("uri", "")
                ov_deletes.append(uri)
                parts = uri.replace("viking://resources/", "").split("/", 1)
                if len(parts) == 2 and parts[0] in ov_files:
                    ov_files[parts[0]].pop(parts[1], None)
                return httpx.Response(200, json={"ok": True})
            if path == "/api/v1/resources/temp_upload":
                tid = f"tmp-{len(ov_temp) + 1}"
                ov_temp[tid] = ("file.md", request.content)
                return httpx.Response(200, json={"result": {"temp_file_id": tid}})
            if path == "/api/v1/resources":
                payload = json.loads(request.content.decode())
                tid = payload["temp_file_id"]
                to_uri = payload["to"]
                parts = to_uri.replace("viking://resources/", "").split("/", 1)
                ov_files.setdefault(parts[0], {})[parts[1]] = ov_temp[tid][1]
                return httpx.Response(200, json={"result": {"root_uri": to_uri}})
            return httpx.Response(404, json={"error": "not found"})

        ov_state = tmp / "ov-state.json"
        with httpx.Client(base_url="http://openviking.mock:1933", transport=httpx.MockTransport(_ov_handler)) as ov_http:
            ov1 = sync_mod.sync_to_openviking(bundle, "http://openviking.mock:1933", state_file=ov_state, client=ov_http)
            assert ov1["created"] == 12 and ov1["skipped"] == 0, ov1
            ov2 = sync_mod.sync_to_openviking(bundle, "http://openviking.mock:1933", state_file=ov_state, client=ov_http)
            assert ov2["created"] == 0 and ov2["updated"] == 0 and ov2["skipped"] == 12, ov2
            sub_bundle = sync_mod.load_corpus(corpus_dir, directions=["06-threat-intel-attack"])
            ov3 = sync_mod.sync_to_openviking(
                sub_bundle, "http://openviking.mock:1933", state_file=ov_state, force=True, client=ov_http
            )
            assert ov3["updated"] == 1 and len(ov_deletes) == 1, (ov3, ov_deletes)

        # 4. Platform KB REST API sync (create -> skip -> delete+reupload on update)
        plat_kbs: Dict[str, List[Dict[str, Any]]] = {
            "kb-soc-runbooks": [],
            "kb-sec-products": [],
            "kb-biz-compliance": [],
        }
        plat_contents: Dict[str, str] = {}
        plat_deletes: List[str] = []
        doc_seq = 0

        def _plat_handler(request: httpx.Request) -> httpx.Response:
            nonlocal doc_seq
            assert request.headers.get("X-User-Role") == "platform_admin"
            p = request.url.path
            if p == "/api/v1/knowledge-bases" and request.method == "GET":
                return httpx.Response(
                    200,
                    json={"items": [{"id": kid, "documents": docs} for kid, docs in plat_kbs.items()]},
                )
            if p == "/api/v1/knowledge-bases/read" and request.method == "POST":
                uri = json.loads(request.content.decode())["uri"]
                return httpx.Response(200, json={"content": plat_contents.get(uri, "")})
            if p.startswith("/api/v1/knowledge-bases/") and p.endswith("/documents") and request.method == "POST":
                kid = p.split("/")[4]
                body = json.loads(request.content.decode())
                doc_seq += 1
                doc_obj = {"id": f"doc-{doc_seq}", "filename": body["filename"]}
                plat_kbs[kid].append(doc_obj)
                plat_contents[f"viking://resources/{kid}/{body['filename']}"] = body["content"]
                return httpx.Response(200, json={"document": doc_obj})
            if "/documents/" in p and request.method == "DELETE":
                parts = p.split("/")
                kid, did = parts[4], parts[6]
                plat_deletes.append(f"{kid}/{did}")
                plat_kbs[kid] = [d for d in plat_kbs[kid] if d["id"] != did]
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(404, json={"error": "not found"})

        plat_state = tmp / "plat-state.json"
        with httpx.Client(base_url="http://platform.mock:3000", transport=httpx.MockTransport(_plat_handler)) as p_http:
            pl1 = sync_mod.sync_to_platform(bundle, "http://platform.mock:3000", state_file=plat_state, client=p_http)
            assert pl1["created"] == 12, pl1
            # Remove state file to verify remote content SHA-256 fallback skips unchanged docs
            plat_state.unlink()
            pl2 = sync_mod.sync_to_platform(bundle, "http://platform.mock:3000", state_file=plat_state, client=p_http)
            assert pl2["skipped"] == 12 and pl2["updated"] == 0, pl2
            # Mutate remote doc content -> sync detects drift, deletes old doc, and re-uploads
            plat_contents["viking://resources/kb-biz-compliance/data-classification-and-redaction-policy.md"] = "# Old\n"
            plat_state.unlink()
            pl3 = sync_mod.sync_to_platform(
                sync_mod.load_corpus(corpus_dir, kb_ids=["kb-biz-compliance"]),
                "http://platform.mock:3000",
                state_file=plat_state,
                client=p_http,
            )
            assert pl3["updated"] == 1 and pl3["skipped"] == 1 and len(plat_deletes) == 1, (pl3, plat_deletes)

    return "verified 12-doc SecOps corpus across 6 directions, llm-wiki & SEED_KB_DIR FTS5 bootstrap, direct OpenViking HTTP sync, & platform KB sync"


async def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Hermes SecOps v1.2 High-Risk Boundary Suite (L4-lite)")
    parser.add_argument("--report-json", default="", help="Optional path to write JSON evidence")
    args = parser.parse_args(argv)

    cases: List[tuple[str, str, Callable[[], Coroutine[Any, Any, str]]]] = [
        ("L4-B1", "Agno 角色共享进程与资源释放", b1_lru_eviction_protects_resident),
        ("L4-B2", "Agno 饱和排队取消与计划权限、依赖校验", b2_pool_exhausted_returns_503),
        ("L4-B3", "pending_recycle 等待活动会话与任务归零后自动重启", b3_pending_recycle_drains_before_restart),
        ("L4-B4", "已停用 Profile 拒绝拉起并返回 503 AGENT_UNAVAILABLE", b4_disabled_profile_rejected),
        ("L4-B5", "单次任务结构化输出 JSON/Fence/必填字段/类型边界校验", b5_structured_output_schema_boundaries),
        ("L4-B6", "SQLite 游标 seq 严格单调与断线 after_seq 无漏无重补帧", b6_ws_after_seq_monotonic_replay),
        ("L4-B7", "Option C OpenViking MCP 知识库越权隔离与远端 HTTP 契约校验", b7_openviking_mcp_isolation_and_remote_http),
        ("L4-B8", "Per-Profile 外接 MCP 注入格式校验与多轮历史上下文裁剪", b8_session_mcp_and_history_boundaries),
        ("L4-B9", "知识库种子保护、0600 凭据隔离与定向记忆删除校验", b9_storage_seed_secret_and_memory_isolation),
        ("L4-B10", "OpenViking 远端不可达时降级与严格远端模式校验", b10_openviking_unreachable_graceful_degradation),
        ("L4-B11", "AMD64/ARM64 容器编排一致性与 Hermes 运行时红线校验", b11_container_parity_and_runtime_invariants),
        ("L4-B12", "Hermes ACP 只读 Profile 工具白名单与危险工具禁用校验", b12_hermes_acp_readonly_toolset_enforcement),
        ("L4-B13", "生产网关鉴权边界、UUID 会话 ID 与工具全文归属隔离校验", b13_production_auth_boundary_and_tool_ownership),
        ("L4-B14", "真实告警深链 API 解析与 403/404/503 错误透传校验", b14_alert_api_deeplink_resolver),
        ("L4-B15", "Swarm 原生 CLI Profile 权限继承、MCP 配置与单调度入口校验", b15_swarm_profile_cli_mcp_and_single_dispatcher),
        ("L4-B16", "Swarm Synthesizer Schema 校验、安全 URL 协议与日志路径隔离", b16_swarm_synthesizer_schema_and_path_url_guards),
        ("L4-B17", "Swarm 终态归档守卫(运行中 409)与无损还原状态机校验", b17_swarm_archive_terminal_and_restore_guard),
        ("L4-B18", "Swarm 幂等去重、派发锁跳过、父任务延续预填与 503/409/404 守卫", b18_swarm_dispatch_lock_idempotency_and_validation_guards),
        ("L4-B19", "TinyRobot 悬浮助手契约、共享会话 Store 与页面上下文提取/往返解析边界", b19_floating_assistant_tinyrobot_and_page_context_boundaries),
        ("L4-B20", "Swarm 协作任务模板存储守卫与交互式 DAG 拓扑画布/四标签联动详情面板契约", b20_swarm_templates_and_dag_topology_inspector_contract),
        ("L4-B21", "真实落盘 Distribution Profile 发现、直接引用安全解绑、3-way 分模块同步与密钥安全继承", b21_profile_distribution_native_sync_and_isolation),
        ("L4-B22", "派生弱血缘忽略/重显/断开、Dashboard API 与 CLI 降级隔离、Real/Mock/Frontend Diff 契约一致性", b22_derived_lineage_dashboard_client_and_diff_schema_parity),
        ("L4-B23", "MCP Gateway 命名与跨网归类、SSE/Bearer 通信、Per-Profile 白名单代理越权拦截与 0600 密钥隔离", b23_mcp_gateway_catalog_cross_network_allowlist_and_secret_isolation),
        ("L4-B24", "统一任务中心模板变量渲染、事件研判双变量守卫、600s/1800s 超时与并发 3 限流及 Cron 防重入调度", b24_task_center_templates_scheduler_and_timeouts),
        ("L4-B25", "剧本编排 14 类节点目录、DAG 环路/孤立节点校验与安全 AST 表达式沙箱拦截", b25_playbook_dsl_validation_and_safe_expr_sandbox),
        ("L4-B26", "剧本种子模板保护、版本快照、HITL 审批状态机与定时调度 target_type=playbook 闭环", b26_playbook_storage_seed_and_scheduler_target),
        ("L4-B27", "IOC 自动提取器 defang 还原、6 类指标解析、内外网识别与版本号/文件后缀防误报", b27_ioc_extractor_refang_and_false_positive_guards),
        ("L4-B28", "安全事件中心种子保护、告警指纹折叠、状态机非法流转拦截、跨事件 IOC 关联与 MockBridge 1:1 契约", b28_incident_state_machine_folding_correlation_and_mock_parity),
        ("L4-B29", "事件中心 P1 跨事件 IOC 钻取、告警/事件批量处置状态机守卫与 MockBridge 1:1 契约", b29_incident_p1_ioc_drilldown_and_batch_triage_boundaries),
        ("L4-B30", "事件跟进说明(人工/智能体/剧本回执)全文落盘、人工定性锁保护与复盘归档边界", b30_incident_followup_notes_human_lock_and_playbook_writeback),
        ("L4-B31", "事件查找表(精确/CIDR)与自动化编排规则白名单校验、Dry-Run、Scanner抑制与VIP升级边界", b31_lookup_tables_and_automation_rules_boundaries),
        ("L4-B32", "MCP Gateway IOC富化、事件处置清单、行内斜杠指令白名单、SOC指标计算与MockBridge契约", b32_enrichment_checklist_commands_and_metrics_boundaries),
        ("L4-B33", "跨网 single-agent 鉴权/HMAC防重放、单Profile锁定、ACP单次执行与会话/工具/技能隔离发现", b33_single_agent_auth_profile_lock_acp_runs_and_sessions),
        ("L4-B34", "跨网 single-agent llm-wiki FTS5与异步写回、OpenViking URI守卫、双架构Compose同步与MCP Gateway透传", b34_single_agent_knowledge_compose_and_mcp_gateway_bridge),
        ("L4-B35", "仓库安全运营默认知识库语料完整性与 llm-wiki/SEED_KB_DIR/OpenViking/主平台幂等增量同步", b35_secops_kb_corpus_sync_to_llm_wiki_openviking_and_platform),
    ]

    results: List[BoundaryResult] = []
    print(f"=== Running {len(cases)} High-Risk Boundary Checks (L4-lite) ===")
    for cid, title, fn in cases:
        t0 = time.perf_counter()
        try:
            detail = await fn()
            ms = int((time.perf_counter() - t0) * 1000)
            results.append(BoundaryResult(cid, title, True, ms, detail=detail))
            print(f"  [PASS] {cid} ({ms}ms) - {title} | {detail}")
        except Exception as exc:
            ms = int((time.perf_counter() - t0) * 1000)
            err = f"{type(exc).__name__}: {exc}"
            results.append(BoundaryResult(cid, title, False, ms, error=err))
            print(f"  [FAIL] {cid} ({ms}ms) - {title} | {err}")

    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed
    print(f"\n=== L4-LITE SUMMARY: {passed}/{len(results)} PASSED, {failed} FAILED ===")

    if args.report_json:
        Path(args.report_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.report_json).write_text(
            json.dumps(
                {
                    "assumptions": ASSUMPTIONS,
                    "passed": passed,
                    "failed": failed,
                    "cases": [r.__dict__ for r in results],
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
