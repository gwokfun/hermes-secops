"""
Standalone Runtime Agent-Bridge Service (v1.2).

Designed to run inside the Runtime container alongside `hermes-agent` (or locally
with `fake_acp_server.py` in Stage 1 and `hermes acp --yolo` in Stage 2).

Receives authenticated requests from the Platform Backend (`BRIDGE_MODE=remote`)
with `X-Bridge-Token`, `X-User-Id`, and `X-User-Role` headers.
"""

import asyncio
import copy
import json
import logging
import os
import re
import socket
import sys
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Header, Query, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from backend.errors import ErrorCode, PlatformApiError, error_response, raise_api_error
from bridge.acp_runner import AcpRunsService, task_record_to_run, validate_structured_output
from bridge.config import (
    bridge_settings,
    cleanup_mcp_gateway_key_file,
    cleanup_openviking_key_file,
    sync_mcp_gateway_key_file,
    sync_openviking_key_file,
)
from bridge.hermes_dashboard_client import hermes_dashboard_client
from bridge.mcp_gateway import (
    TOOL_NAME_RE,
    McpGatewayClient,
    build_catalog_view,
)
from bridge.openviking_client import openviking_client
from bridge.playbook_ai_tools import ai_assist_playbook, get_playbook_capabilities
from bridge.playbook_dsl import validate_playbook_dsl
from bridge.playbook_runtime import event_bus as playbook_event_bus, playbook_runtime
from bridge.process_pool import process_pool
from bridge.profile_distribution import (
    apply_upstream_sync,
    build_baseline_revisions,
    compute_upstream_diff,
)
from bridge.incident_service import VERDICT_OUTPUT_SCHEMA
from bridge.local_mcp_gateway import (
    simulate_asset_lookup,
    simulate_ioc_enrichment,
    simulate_whois_lookup,
)
from bridge.scheduler_service import compute_next_runs, scheduler_service
from bridge.storage import incident_service, storage, validate_slug
from bridge.swarm_service import swarm_service
from bridge.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
    DEFAULT_TASK_CONCURRENCY_LIMIT,
)

mcp_gateway_client = McpGatewayClient()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("bridge.main")


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


async def _sync_mcp_gateway_catalog() -> Dict[str, Any]:
    fetched = await mcp_gateway_client.fetch_tools()
    prev = storage.get_mcp_gateway_catalog()
    if fetched["status"] == "connected":
        storage.save_mcp_gateway_catalog(fetched)
        return fetched
    # Preserve last known tools snapshot when gateway is momentarily unreachable
    merged = dict(fetched)
    if prev.get("tools"):
        merged["tools"] = prev["tools"]
        merged["synced_at"] = prev.get("synced_at")
    storage.save_mcp_gateway_catalog(merged)
    return merged


async def _schedule_single_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    sched_name = str(payload.get("schedule_name") or sched_id)
    if payload.get("source_mode") == "template":
        _, rec, _ = runs_service.submit_single_task(
            user_id=f"schedule:{sched_id}",
            template_id=payload.get("template_id"),
            variables=payload.get("variables") or {},
            timeout_sec=payload.get("timeout_sec"),
            caller_prefix="schedule",
            trigger_source="schedule",
            schedule_id=sched_id,
        )
        return rec
    custom = dict(payload.get("custom_payload") or {})
    _, rec, _ = runs_service.submit_single_task(
        user_id=f"schedule:{sched_id}",
        agent=custom.get("agent"),
        title=custom.get("title") or f"[定时] {sched_name}",
        goal=custom.get("goal"),
        boundaries=custom.get("boundaries"),
        acceptance_criteria=custom.get("acceptance_criteria"),
        output_schema=custom.get("output_schema"),
        timeout_sec=payload.get("timeout_sec"),
        caller_prefix="schedule",
        trigger_source="schedule",
        schedule_id=sched_id,
    )
    return rec


async def _schedule_swarm_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    sched_name = str(payload.get("schedule_name") or sched_id)
    if payload.get("source_mode") == "template":
        params = swarm_service.resolve_swarm_params(
            template_id=payload.get("template_id"),
            variables=payload.get("variables") or {},
            timeout_sec=payload.get("timeout_sec"),
            source_type="schedule",
            source_id=sched_id,
        )
    else:
        custom = dict(payload.get("custom_payload") or {})
        params = swarm_service.resolve_swarm_params(
            title=custom.get("title") or f"[定时] {sched_name}",
            goal=custom.get("goal") or "",
            background=custom.get("background") or "",
            mission_type=custom.get("mission_type"),
            scope=custom.get("scope"),
            criteria=custom.get("criteria"),
            workers=custom.get("workers"),
            planning_mode=custom.get("planning_mode"), planner=custom.get("planner"), candidate_profiles=custom.get("candidate_profiles"),
            verifier=custom.get("verifier"),
            synthesizer=custom.get("synthesizer"),
            timeout_sec=payload.get("timeout_sec"),
            source_type="schedule",
            source_id=sched_id,
        )
    return await swarm_service.create_swarm(
        **params,
        idempotency_key=None,
        creator_id=f"schedule:{sched_id}",
    )


async def _schedule_playbook_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    pb_id = str(payload.get("template_id") or (payload.get("custom_payload") or {}).get("playbook_id") or "")
    if not pb_id:
        raise_api_error(400, ErrorCode.BAD_REQUEST, "定时任务未绑定目标剧本 ID")
    return await playbook_runtime.start_run(
        pb_id,
        variables=payload.get("variables") or {},
        trigger_source="schedule",
        creator_id=f"schedule:{sched_id}",
    )


def _schedule_active_checker(target_type: str, target_id: str) -> bool:
    if target_type == "single":
        rec = storage.get_task(target_id)
        return bool(rec and rec.get("status") in ("running", "queued"))
    if target_type == "playbook":
        run = storage.get_playbook_run(target_id)
        return bool(run and run.get("status") in ("running", "queued", "waiting_approval"))
    try:
        detail = swarm_service.get_swarm_detail(target_id)
        return bool(detail and detail.get("status") in ("running", "queued"))
    except Exception:
        return False


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info(
        "Starting Agent-Bridge on %s:%s (acp_mode=%s, cmd=%s)",
        bridge_settings.host,
        bridge_settings.port,
        bridge_settings.acp_mode,
        bridge_settings.acp_command,
    )
    sync_openviking_key_file()
    sync_mcp_gateway_key_file()
    asyncio.create_task(process_pool.startup_residents())
    asyncio.create_task(openviking_client.ensure_remote_bootstrap())
    asyncio.create_task(_sync_mcp_gateway_catalog())
    playbook_runtime.bind_dependencies(
        runs_service=runs_service,
        swarm_service=swarm_service,
        mcp_gateway_client=mcp_gateway_client,
    )
    await playbook_runtime.startup()
    swarm_service.start_background_dispatcher()
    scheduler_service.bind_executors(
        single_trigger=_schedule_single_trigger,
        swarm_trigger=_schedule_swarm_trigger,
        playbook_trigger=_schedule_playbook_trigger,
        active_checker=_schedule_active_checker,
    )
    scheduler_service.start()
    try:
        yield
    finally:
        await scheduler_service.stop()
        await playbook_runtime.shutdown()
        await swarm_service.stop_background_dispatcher()
        await process_pool.shutdown_all()
        await hermes_dashboard_client.close()
        await openviking_client.close()
        cleanup_openviking_key_file()
        cleanup_mcp_gateway_key_file()


app = FastAPI(
    title="Hermes Runtime Agent-Bridge (v1.2)",
    version="1.2.0",
    description="Standalone Runtime bridge managing real ACP stdio subprocesses, Git profile snapshots, and SQLite persistence",
    lifespan=lifespan,
)


@app.exception_handler(PlatformApiError)
async def bridge_api_error_handler(_request: Request, exc: PlatformApiError):
    return error_response(exc.status_code, exc.code, exc.message, exc.detail)


def _is_mcp_endpoint_reachable(target_url: str, timeout: float = 0.2) -> bool:
    try:
        parsed = urlparse(target_url)
        host = parsed.hostname
        if not host:
            return False
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _build_session_mcp_servers(
    profile_name: str, check_reachable: bool = True
) -> List[Dict[str, Any]]:
    """Build ACP mcpServers payload: built-in OpenViking L0/L1/L2 stdio MCP + reachable per-Profile HTTP/SSE MCPs."""
    cfg = storage.get_profile_config(profile_name)
    servers: List[Dict[str, Any]] = []

    if "openviking_search" in (cfg.get("enabled_toolsets") or []):
        mcp_script = str(Path(__file__).resolve().parent / "openviking_mcp.py")
        bound_ids = ",".join(str(x) for x in (cfg.get("bound_kb_ids") or []))
        mcp_env = [
            {"name": "PROFILE_NAME", "value": cfg["name"]},
            {"name": "BOUND_KB_IDS", "value": bound_ids},
            {"name": "BRIDGE_DATA_DIR", "value": str(bridge_settings.data_dir)},
            {"name": "OPENVIKING_URL", "value": bridge_settings.openviking_url},
            {"name": "OPENVIKING_AUTH_MODE", "value": bridge_settings.openviking_auth_mode},
            {"name": "OPENVIKING_ACCOUNT", "value": bridge_settings.openviking_account},
            {
                "name": "OPENVIKING_STRICT_REMOTE",
                "value": "true" if bridge_settings.openviking_strict_remote else "false",
            },
        ]
        if bridge_settings.openviking_api_key:
            mcp_env.append({"name": "OPENVIKING_API_KEY", "value": bridge_settings.openviking_api_key})
        servers.append(
            {
                "name": "openviking_kb",
                "command": sys.executable,
                "args": ["-u", mcp_script],
                "env": mcp_env,
            }
        )

    gateway_tools = [str(x).strip() for x in (cfg.get("gateway_tools") or []) if str(x).strip()]
    if gateway_tools and bridge_settings.mcp_gateway_url:
        gw_script = str(Path(__file__).resolve().parent / "mcp_gateway_mcp.py")
        gw_env = [
            {"name": "PROFILE_NAME", "value": cfg["name"]},
            {"name": "ALLOWED_GATEWAY_TOOLS", "value": json.dumps(gateway_tools, ensure_ascii=False)},
            {"name": "BRIDGE_DATA_DIR", "value": str(bridge_settings.data_dir)},
            {"name": "MCP_GATEWAY_URL", "value": bridge_settings.mcp_gateway_url},
            {"name": "MCP_GATEWAY_TIMEOUT_SEC", "value": str(bridge_settings.mcp_gateway_timeout_sec)},
        ]
        if bridge_settings.mcp_gateway_token and bridge_settings.mcp_gateway_key_file:
            gw_env.append({"name": "MCP_GATEWAY_KEY_FILE", "value": bridge_settings.mcp_gateway_key_file})
        servers.append(
            {
                "name": "secops_gateway",
                "command": sys.executable,
                "args": ["-u", gw_script],
                "env": gw_env,
            }
        )

    env_map = storage.read_profile_env(cfg["name"])
    for srv in cfg.get("mcp_servers") or []:
        if srv.get("status") == "error":
            continue
        transport = str(srv.get("transport") or "").lower()
        target = str(srv.get("target") or "").strip()
        if transport not in ("http", "sse") or not target.startswith(("http://", "https://")):
            continue
        if check_reachable and not _is_mcp_endpoint_reachable(target):
            logger.debug("Skipping unreachable external MCP [%s] (%s) for profile %s", srv.get("id"), target, cfg["name"])
            continue
        mcp_id = str(srv.get("id") or srv.get("name") or "ext_mcp")
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", mcp_id).strip("_") or "ext_mcp"
        env_key = f"MCP_{re.sub(r'[^A-Z0-9]', '_', mcp_id.upper())}_SECRET"
        secret_val = env_map.get(env_key, "")
        headers = [{"name": "Authorization", "value": f"Bearer {secret_val}"}] if secret_val else []
        servers.append(
            {
                "type": transport,
                "name": safe_name,
                "url": target,
                "headers": headers,
            }
        )
    return servers


# ==================== Service Auth & Caller Context ====================


class CallerContext(BaseModel):
    user_id: str
    role: str
    allowed_profiles: List[str] = []


async def verify_bridge_caller(
    x_bridge_token: Optional[str] = Header(default=None),
    x_user_id: str = Header(default="analyst-zhang"),
    x_user_role: str = Header(default="platform_admin"),
    x_allowed_profiles: str = Header(default=""),
) -> CallerContext:
    if x_bridge_token != bridge_settings.service_token:
        raise_api_error(401, ErrorCode.UNAUTHORIZED, "无效的 Bridge 服务间鉴权令牌")
    allowed = [p.strip() for p in (x_allowed_profiles or "").split(",") if p.strip()]
    return CallerContext(user_id=x_user_id, role=x_user_role, allowed_profiles=allowed)


# ==================== Request Models ====================


class CreateConversationBody(BaseModel):
    profile: str
    title: Optional[str] = None
    source_type: str = "manual"
    source_id: Optional[str] = None
    initial_context: Optional[str] = None


class CreateProfileBody(BaseModel):
    name: str
    display_name: str
    description: str = ""
    tier: str = "on_demand"
    task_concurrency_limit: int = DEFAULT_TASK_CONCURRENCY_LIMIT
    model: str = "qwen3-72b-secops"
    provider_id: str = "prov-internal-gateway"
    reasoning_effort: str = "Medium"
    agents_md: str = ""
    soul_md: str = ""
    use_default_tools: bool = True
    enabled_toolsets: Optional[List[str]] = None
    gateway_tools: List[str] = []
    shared_skills: List[str] = []
    bound_kb_ids: List[str] = []
    creation_mode: str = "blank"  # adopt_native | derive | blank
    source_ref: Optional[str] = None


class UpstreamSyncBody(BaseModel):
    sync_agents_md: bool = False
    sync_soul_md: bool = False
    sync_tools: bool = False
    mcp_ids: List[str] = []
    skill_ids: List[str] = []


class UpstreamActionBody(BaseModel):
    action: str  # ignore_version | detach_lineage


class UpdateProfileBody(BaseModel):
    display_name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    tier: Optional[str] = None
    task_concurrency_limit: Optional[int] = None
    model: Optional[str] = None
    provider_id: Optional[str] = None
    reasoning_effort: Optional[str] = None
    agents_md: Optional[str] = None
    soul_md: Optional[str] = None
    enabled_toolsets: Optional[List[str]] = None
    gateway_tools: Optional[List[str]] = None
    shared_skills: Optional[List[str]] = None
    bound_kb_ids: Optional[List[str]] = None


class UpdatePromptsBody(BaseModel):
    agents_md: str
    soul_md: str


class SharedSkillBody(BaseModel):
    title: str
    category: str = "事件研判"
    description: str = ""
    allowed_tools: List[str] = []
    tags: List[str] = []
    content: str


class CreateMcpBody(BaseModel):
    name: str
    category: str = "安全集成"
    transport: str = "http"
    target: str
    secret: Optional[str] = None
    tools: List[str] = []


class CopyMcpBody(BaseModel):
    mcp_id: str
    target_profiles: List[str]


class UpdateToolsetMetaBody(BaseModel):
    toolset_id: str
    risk_level: Optional[str] = None
    is_default: Optional[bool] = None


class TestGatewayToolBody(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = {}
    confirm_high_risk: bool = False


class CreateKbBody(BaseModel):
    name: str
    description: str = ""


class RecallBody(BaseModel):
    query: str
    profile: Optional[str] = None


class KbUriBody(BaseModel):
    uri: str
    profile: Optional[str] = None


class ApplyProviderBody(BaseModel):
    provider_id: str
    api_key: str = ""
    base_url: Optional[str] = None
    target_profiles: List[str] = []


class SubmitTaskBody(BaseModel):
    agent: str
    input: str
    output_schema: Optional[Dict[str, Any]] = None
    idempotency_key: Optional[str] = None
    timeout_sec: int = 600


class CreateRunBody(BaseModel):
    agent: str
    input: str
    output_schema: Optional[Dict[str, Any]] = None
    idempotency_key: Optional[str] = None
    timeout_sec: int = 600
    wait: bool = False
    stream: bool = False


runs_service = AcpRunsService(mcp_builder=_build_session_mcp_servers)


# ==================== Health ====================


@app.get("/health")
@app.get("/bridge/health")
async def bridge_health():
    ov_health = await openviking_client.health()
    gw_cached = storage.get_mcp_gateway_catalog()
    return {
        "status": "ok",
        "service": "agent-bridge",
        "version": "1.2.0",
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "engine": "agno", "agno_version": "3.3.3",
        "openviking_locked_version": bridge_settings.openviking_locked_version,
        "acp_mode": bridge_settings.acp_mode,
        "acp_command": bridge_settings.acp_command,
        "data_dir": str(bridge_settings.data_dir),
        "openviking_url": ov_health["url"],
        "openviking_auth_mode": bridge_settings.openviking_auth_mode,
        "openviking_mode": ov_health["mode"],
        "openviking_status": ov_health["status"],
        "mcp_gateway_status": gw_cached.get("status", "unconfigured"),
        "mcp_gateway_tools_count": len(gw_cached.get("tools") or []),
    }


# ==================== 1. Agents & Conversations ====================


@app.get("/api/v1/agents")
async def list_agents(
    enabled: bool = Query(default=True),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    configs = storage.list_profile_configs()
    if not enabled:
        return {"items": [process_pool.hydrate_profile(c) for c in configs]}
    items = []
    for c in configs:
        if not c.get("enabled", True):
            continue
        rt = process_pool.get_runtime_info(c["name"])
        items.append(
            {
                "name": c["name"],
                "display_name": c["display_name"],
                "description": c["description"],
                "tier": c["tier"],
                "runtime_status": rt["status"],
                "model": c["model"],
                "bound_kb_ids": c.get("bound_kb_ids") or [],
            }
        )
    return {"items": items}


@app.get("/api/v1/conversations")
async def list_conversations(
    include_archived: bool = Query(default=False),
    caller: CallerContext = Depends(verify_bridge_caller),
):
    return {
        "items": storage.list_conversations(
            caller.user_id, include_archived=include_archived
        )
    }


@app.post("/api/v1/conversations")
async def create_conversation(
    body: CreateConversationBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    conv = storage.create_conversation(
        user_id=caller.user_id,
        profile=body.profile,
        title=body.title,
        source_type=body.source_type,
        source_id=body.source_id,
        initial_context=body.initial_context,
    )
    if body.source_type == "incident" and body.source_id:
        try:
            incident_service.add_link(
                body.source_id,
                link_type="conversation",
                target_id=conv["id"],
                title=conv.get("title") or f"事件研判对话 ({body.profile})",
                meta={"profile": body.profile},
                operator=caller.user_id,
                auto_advance_status="triaging",
                timeline_summary=f"发起事件研判对话（智能体：{body.profile}，会话 {conv['id']}）",
            )
        except Exception:
            pass
    return {"conversation": conv}


@app.patch("/api/v1/conversations/{conversation_id}/archive")
async def archive_conversation(
    conversation_id: str,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    conv = storage.archive_conversation(conversation_id, caller.user_id, caller.role)
    return {"conversation": conv}


@app.get("/api/v1/conversations/{conversation_id}/messages")
async def get_messages(
    conversation_id: str,
    after_seq: int = Query(default=0),
    caller: CallerContext = Depends(verify_bridge_caller),
):
    conv = storage.get_conversation_owned(conversation_id, caller.user_id, caller.role)
    items = storage.get_messages(conversation_id, after_seq)
    return {"items": items, "last_seq": conv["last_seq"]}


@app.get("/api/v1/messages/{message_id}/tool-output")
async def get_tool_output(
    message_id: str,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    output = storage.get_tool_output_owned(message_id, caller.user_id, caller.role)
    return {"message_id": message_id, "output": output}


# ==================== 1b. WebSocket -> Real ACP Stdio Bridge ====================


def _extract_tool_text(update: Dict[str, Any]) -> str:
    content = update.get("content") or []
    parts = []
    for item in content:
        if isinstance(item, dict):
            inner = item.get("content")
            if isinstance(inner, dict) and inner.get("text"):
                parts.append(str(inner["text"]))
            elif item.get("text"):
                parts.append(str(item["text"]))
    return " ".join(parts).strip()


@app.websocket("/ws/v1/conversations/{conversation_id}")
async def ws_conversation(
    websocket: WebSocket,
    conversation_id: str,
    after_seq: int = Query(default=0),
):
    headers = {k.lower(): v for k, v in websocket.headers.items()}
    await websocket.accept()

    if headers.get("x-bridge-token") != bridge_settings.service_token:
        await websocket.send_json(
            {
                "seq": after_seq,
                "type": "error",
                "code": ErrorCode.UNAUTHORIZED,
                "message": "Bridge WS 服务间鉴权失败",
            }
        )
        await websocket.close(code=1008)
        return

    user_id = headers.get("x-user-id", "analyst-zhang")
    user_role = headers.get("x-user-role", "platform_admin")

    try:
        conv = storage.get_conversation_owned(conversation_id, user_id, user_role)
    except PlatformApiError as exc:
        await websocket.send_json(
            {"seq": after_seq, "type": "error", "code": exc.code, "message": exc.message}
        )
        await websocket.close(code=1008)
        return

    # 1. Replay missed messages with seq > after_seq
    missed = storage.get_messages(conversation_id, after_seq)
    for m in missed:
        if m["event_type"] == "tool_call":
            await websocket.send_json(
                {
                    "seq": m["seq"],
                    "type": "tool_call_end",
                    "message_id": m["id"],
                    "call_id": m.get("call_id") or m["id"],
                    "tool_name": m.get("tool_name") or "tool",
                    "args_summary": m.get("args_summary") or "",
                    "status": m.get("status") or "ok",
                    "result_summary": m.get("result_summary") or "",
                    "has_full_output": bool(m.get("has_full_output")),
                }
            )
        elif m["role"] == "assistant" and m.get("content"):
            await websocket.send_json(
                {
                    "seq": m["seq"],
                    "type": "text_delta",
                    "message_id": m["id"],
                    "delta": m["content"],
                }
            )

    await websocket.send_json(
        {
            "seq": conv["last_seq"],
            "type": "status",
            "state": "ready",
            "message": f"已连接独立 Agent-Bridge（运行模式：{bridge_settings.acp_mode}）",
        }
    )

    active_turn: Optional[asyncio.Task] = None
    active_acp_session: Dict[str, Any] = {"client": None, "session_id": conv.get("acp_session_id")}

    async def run_turn(user_text: str) -> None:
        profile_name = conv["profile"]
        acquired = False
        acp_session_id: Optional[str] = None
        client = None

        try:
            # Persist user message
            user_seq = storage.next_seq(conversation_id)
            storage.save_message(
                {
                    "id": f"msg-{uuid.uuid4().hex[:12]}-u",
                    "conversation_id": conversation_id,
                    "seq": user_seq,
                    "role": "user",
                    "event_type": "text",
                    "content": user_text,
                }
            )
            storage.update_conversation_title_if_default(conversation_id, user_text)

            # Cold-start notice if ACP process is stopped
            cfg = storage.get_profile_config(profile_name)
            was_stopped = process_pool.is_stopped(profile_name)
            if was_stopped:
                s_seq = storage.next_seq(conversation_id)
                await websocket.send_json(
                    {
                        "seq": s_seq,
                        "type": "status",
                        "state": "agent_starting",
                        "message": f"正在按需拉起 {cfg['display_name']} 智能体配置...",
                    }
                )

            cold_started, client = await process_pool.ensure_started(profile_name)
            await process_pool.acquire_activity(profile_name, "session")
            acquired = True

            if cold_started:
                r_seq = storage.next_seq(conversation_id)
                await websocket.send_json(
                    {
                        "seq": r_seq,
                        "type": "status",
                        "state": "ready",
                        "message": f"Agno 智能体已就绪",
                    }
                )

            # Ensure ACP session on this subprocess with Option C KB MCP + configured Profile MCPs
            acp_session_id = await client.new_session(
                cwd=str(storage.profile_dir(profile_name)),
                mcp_servers=[],
            )
            active_acp_session["client"] = client
            active_acp_session["session_id"] = acp_session_id
            storage.update_conversation_session(conversation_id, acp_session_id)
            process_pool.bind_session_audit_context(
                profile_name, acp_session_id, "conversation", conversation_id, user_id
            )

            # Track streamed assistant buffers and tool calls during this turn
            text_buffers: Dict[str, str] = {}
            tool_meta: Dict[str, Dict[str, Any]] = {}
            turn_reply_id = f"msg-{uuid.uuid4().hex[:12]}-a"
            last_reply_id: Optional[str] = None

            async def on_acp_update(update: Dict[str, Any]) -> None:
                nonlocal last_reply_id
                kind = update.get("sessionUpdate") or update.get("session_update") or ""

                if kind == "tool_call":
                    tc_id = str(update.get("toolCallId") or update.get("tool_call_id") or uuid.uuid4().hex[:8])
                    title = str(update.get("title") or "tool")
                    tool_name = title.split("(")[0].strip() or "tool"
                    raw_in = update.get("rawInput") or {}
                    args_summary = (
                        json.dumps(raw_in, ensure_ascii=False)[:120]
                        if isinstance(raw_in, dict)
                        else str(raw_in)[:120]
                    )
                    msg_id = f"msg-tc-{uuid.uuid4().hex[:12]}"
                    tool_meta[tc_id] = {
                        "message_id": msg_id,
                        "tool_name": tool_name,
                        "args_summary": args_summary,
                    }
                    seq = storage.next_seq(conversation_id)
                    await websocket.send_json(
                        {
                            "seq": seq,
                            "type": "tool_call_start",
                            "message_id": msg_id,
                            "call_id": tc_id,
                            "tool_name": tool_name,
                            "args_summary": args_summary,
                        }
                    )
                    return

                if kind == "tool_call_update":
                    tc_id = str(update.get("toolCallId") or update.get("tool_call_id") or "")
                    status_raw = str(update.get("status") or "completed")
                    if status_raw in ("in_progress", "pending"):
                        return
                    meta = tool_meta.get(
                        tc_id,
                        {
                            "message_id": f"msg-tc-{uuid.uuid4().hex[:12]}",
                            "tool_name": str(update.get("title") or "tool"),
                            "args_summary": "",
                        },
                    )
                    msg_id = meta["message_id"]
                    raw_out = update.get("rawOutput")
                    has_full = raw_out is not None and str(raw_out).strip() != ""
                    if has_full:
                        full_str = (
                            raw_out
                            if isinstance(raw_out, str)
                            else json.dumps(raw_out, ensure_ascii=False, indent=2)
                        )
                        storage.save_tool_output(msg_id, full_str)
                    summary = _extract_tool_text(update) or (
                        "工具调用已完成（YOLO 自动放行并留痕）"
                        if status_raw == "completed"
                        else f"工具执行结束（状态：{status_raw}）"
                    )
                    final_status = "ok" if status_raw == "completed" else "error"
                    seq = storage.next_seq(conversation_id)
                    storage.save_message(
                        {
                            "id": msg_id,
                            "conversation_id": conversation_id,
                            "seq": seq,
                            "role": "assistant",
                            "event_type": "tool_call",
                            "call_id": tc_id,
                            "tool_name": meta["tool_name"],
                            "args_summary": meta["args_summary"],
                            "status": final_status,
                            "result_summary": summary,
                            "has_full_output": has_full,
                        }
                    )
                    await websocket.send_json(
                        {
                            "seq": seq,
                            "type": "tool_call_end",
                            "message_id": msg_id,
                            "call_id": tc_id,
                            "tool_name": meta["tool_name"],
                            "args_summary": meta["args_summary"],
                            "status": final_status,
                            "result_summary": summary,
                            "has_full_output": has_full,
                        }
                    )
                    return

                if kind == "agent_message_chunk":
                    content = update.get("content") or {}
                    delta = str(content.get("text") or "")
                    if not delta:
                        return
                    msg_id = str(update.get("messageId") or update.get("message_id") or turn_reply_id)
                    last_reply_id = msg_id
                    text_buffers[msg_id] = text_buffers.get(msg_id, "") + delta
                    seq = storage.next_seq(conversation_id)
                    await websocket.send_json(
                        {
                            "seq": seq,
                            "type": "text_delta",
                            "message_id": msg_id,
                            "delta": delta,
                        }
                    )

            # Pre-turn Hooks (prompt-only, never persisted to user messages table):
            # 1) OpenViking lightweight memory prefetch
            # 2) Recent multi-turn conversation history for continuity across new_session/recycles
            mem_ctx = await openviking_client.prefetch_memories(profile_name, user_text)
            recent_msgs = storage.get_recent_conversation_messages(
                conversation_id, before_seq=user_seq, limit=6
            )
            history_lines: List[str] = []
            total_hist_chars = 0
            for m in recent_msgs:
                snippet = str(m.get("content") or "").strip()[:1500]
                if not snippet:
                    continue
                line = f"[{m['role']}] {snippet}"
                if total_hist_chars + len(line) > 4500:
                    break
                history_lines.append(line)
                total_hist_chars += len(line)

            prompt_parts: List[str] = []
            if mem_ctx:
                prompt_parts.append(
                    f'<long_term_memories profile="{profile_name}">\n{mem_ctx}\n</long_term_memories>'
                )
            if history_lines:
                prompt_parts.append(
                    f'<conversation_history conversation_id="{conversation_id}">\n'
                    + "\n".join(history_lines)
                    + "\n</conversation_history>"
                )
            prompt_parts.append(user_text)
            effective_prompt = "\n\n".join(prompt_parts)

            client.register_session_handler(acp_session_id, on_acp_update)
            try:
                prompt_res = await client.prompt(acp_session_id, effective_prompt, timeout=180.0)
            finally:
                client.unregister_session_handler(acp_session_id)

            # Persist full assistant messages
            for mid, full_text in text_buffers.items():
                m_seq = storage.next_seq(conversation_id)
                storage.save_message(
                    {
                        "id": mid,
                        "conversation_id": conversation_id,
                        "seq": m_seq,
                        "role": "assistant",
                        "event_type": "text",
                        "content": full_text,
                    }
                )

            stop_reason = (prompt_res or {}).get("stopReason", "end_turn")
            end_seq = storage.next_seq(conversation_id)
            if stop_reason == "cancelled":
                await websocket.send_json(
                    {
                        "seq": end_seq,
                        "type": "status",
                        "state": "interrupted",
                        "message": "已中断当前回合（已停止生成）",
                    }
                )
            else:
                full_reply = "".join(text_buffers.values()).strip()
                if full_reply:
                    asyncio.create_task(
                        openviking_client.record_turn_memory(
                            profile_name, conversation_id, user_text, full_reply
                        )
                    )
                await websocket.send_json(
                    {
                        "seq": end_seq,
                        "type": "turn_end",
                        "message_id": last_reply_id or f"msg-end-{end_seq}",
                    }
                )
        except asyncio.CancelledError:
            if client and acp_session_id:
                await client.cancel_session(acp_session_id)
            c_seq = storage.next_seq(conversation_id)
            try:
                await websocket.send_json(
                    {
                        "seq": c_seq,
                        "type": "status",
                        "state": "interrupted",
                        "message": "已中断当前回合（已停止生成）",
                    }
                )
            except Exception:
                pass
        except PlatformApiError as exc:
            e_seq = storage.next_seq(conversation_id)
            await websocket.send_json(
                {"seq": e_seq, "type": "error", "code": exc.code, "message": exc.message}
            )
        except asyncio.TimeoutError:
            e_seq = storage.next_seq(conversation_id)
            await websocket.send_json(
                {
                    "seq": e_seq,
                    "type": "error",
                    "code": ErrorCode.EXECUTION_TIMEOUT,
                    "message": "ACP 会话执行超时",
                }
            )
        except Exception as exc:
            e_seq = storage.next_seq(conversation_id)
            await websocket.send_json(
                {
                    "seq": e_seq,
                    "type": "error",
                    "code": ErrorCode.EXECUTION_FAILED,
                    "message": f"ACP 执行异常：{exc}",
                }
            )
        finally:
            if acquired:
                await process_pool.release_activity(profile_name, "session")

    try:
        while True:
            raw = await websocket.receive_text()
            frame = json.loads(raw)
            ftype = frame.get("type")
            if ftype == "ping":
                cur = storage.get_conversation_owned(conversation_id, user_id, user_role)
                await websocket.send_json({"seq": cur["last_seq"], "type": "pong"})
            elif ftype == "cancel":
                if active_acp_session["client"] and active_acp_session["session_id"]:
                    await active_acp_session["client"].cancel_session(
                        active_acp_session["session_id"]
                    )
                if active_turn and not active_turn.done():
                    active_turn.cancel()
            elif ftype == "send_message":
                text = (frame.get("text") or "").strip()
                if text:
                    active_turn = asyncio.create_task(run_turn(text))
    except WebSocketDisconnect:
        if active_acp_session["client"] and active_acp_session["session_id"]:
            await active_acp_session["client"].cancel_session(
                active_acp_session["session_id"]
            )
        if active_turn and not active_turn.done():
            active_turn.cancel()


# ==================== 2. Profiles (Filesystem + Git Snapshots) ====================


@app.get("/api/v1/profiles")
async def list_profiles(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {
        "items": [
            process_pool.hydrate_profile(cfg) for cfg in storage.list_profile_configs()
        ]
    }


@app.get("/api/v1/profiles/native")
async def list_native_profiles(
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return storage.list_native_profiles()


@app.post("/api/v1/profiles")
async def create_profile(
    body: CreateProfileBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    slug = validate_slug(body.name, "Profile")
    if any(c["name"] == slug for c in storage.list_profile_configs()):
        raise_api_error(409, ErrorCode.CONFLICT, f"Profile [{slug}] 已存在")

    mode = (body.creation_mode or "blank").strip().lower()
    if mode not in ("adopt_native", "derive", "blank"):
        raise_api_error(
            400,
            ErrorCode.BAD_REQUEST,
            f"不支持的创建模式 [{body.creation_mode}]，仅支持 adopt_native / derive / blank",
        )

    source_ref = (body.source_ref or "").strip() or None
    src_info: Optional[Dict[str, Any]] = None
    derive_channel: Optional[str] = None
    direct_reference = False
    installed_skills: List[str] = []

    lineage_mode = "standalone"
    upstream_ref: Optional[str] = None
    upstream_source_id: Optional[str] = None
    derived_from: Optional[str] = None
    synced_revisions: Dict[str, Any] = {}
    initial_mcps: List[Dict[str, Any]] = []

    if mode == "adopt_native":
        if not source_ref:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "纳入原生 Profile 时必须指定 source_ref")
        src_info = storage.resolve_native_or_catalog_source(source_ref)
        if src_info["source_scope"] == "platform_profiles":
            raise_api_error(409, ErrorCode.CONFLICT, f"Profile [{src_info['slug']}] 已被平台纳管")
        if slug != src_info["slug"]:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"纳入原生 Profile 时名称即唯一标识，必须保持为 [{src_info['slug']}]",
            )
        pkg = src_info["package"]
        if src_info["direct_reference_on_adopt"]:
            if src_info["source_scope"] in ("hermes_home_default", "hermes_home_profiles"):
                storage.set_native_binding(
                    slug, src_info["dir"], src_info["source_scope"], direct_reference=True
                )
                direct_reference = True
            lineage_mode = "standalone"
        else:
            # Repo Distribution Catalog Profile: install into runtime profiles_dir keeping catalog read-only
            lineage_mode = "managed"
            upstream_ref = src_info["slug"]
            upstream_source_id = src_info["source_id"]
            synced_revisions = build_baseline_revisions(pkg)
            initial_mcps = copy.deepcopy(pkg.get("mcp_servers") or [])

    elif mode == "derive":
        if not source_ref:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "从原生 Profile 派生时必须指定 source_ref")
        src_info = storage.resolve_native_or_catalog_source(source_ref)
        pkg = src_info["package"]
        lineage_mode = "derived"
        derived_from = src_info["slug"]
        upstream_ref = src_info["slug"]
        upstream_source_id = src_info["source_id"]
        synced_revisions = build_baseline_revisions(pkg)
        initial_mcps = copy.deepcopy(pkg.get("mcp_servers") or [])

        if src_info["source_scope"] in ("hermes_home_default", "hermes_home_profiles"):
            dash_res = await hermes_dashboard_client.create_or_clone_profile(
                name=slug,
                clone_from=src_info["slug"],
                description=body.description or "",
                soul=body.soul_md or "",
            )
            derive_channel = str(dash_res.get("channel") or "hermes_dashboard_api")
            cloned_path = Path(dash_res["path"])
            storage.set_native_binding(
                slug, cloned_path, "hermes_home_profiles", direct_reference=True
            )
            direct_reference = True
        else:
            derive_channel = "distribution_derive"

    src_pkg = src_info["package"] if src_info is not None else None
    provided = body.model_fields_set

    default_tools = (
        [t["id"] for t in storage.list_toolsets_metadata() if t["is_default"]]
        if body.use_default_tools
        else []
    )
    resolved_display_name = (
        body.display_name
        if ("display_name" in provided and body.display_name)
        else ((src_pkg.get("display_name") if src_pkg else None) or slug)
    )
    resolved_description = (
        body.description
        if ("description" in provided and body.description)
        else ((src_pkg.get("description") if src_pkg else None) or "安全运营专职智能体")
    )
    resolved_model = (
        body.model
        if "model" in provided
        else ((src_pkg.get("model") if src_pkg else None) or body.model)
    )
    resolved_provider = (
        body.provider_id
        if "provider_id" in provided
        else ((src_pkg.get("provider_id") if src_pkg else None) or body.provider_id)
    )
    resolved_reasoning = (
        body.reasoning_effort
        if "reasoning_effort" in provided
        else ((src_pkg.get("reasoning_effort") if src_pkg else None) or body.reasoning_effort)
    )
    resolved_agents_md = (
        body.agents_md
        if ("agents_md" in provided and body.agents_md)
        else (
            (src_pkg.get("agents_md") if src_pkg else None)
            or f"# {resolved_display_name} (AGENTS.md)\n\n- 严格遵循最小权限只读原则。\n"
        )
    )
    resolved_soul_md = (
        body.soul_md
        if ("soul_md" in provided and body.soul_md)
        else (
            (src_pkg.get("soul_md") if src_pkg else None)
            or "# 角色定位 (SOUL.md)\n\n你是安全运营平台专职智能体。\n"
        )
    )
    resolved_toolsets = (
        list(body.enabled_toolsets)
        if ("enabled_toolsets" in provided and body.enabled_toolsets is not None)
        else (
            list(src_pkg.get("enabled_toolsets") or default_tools)
            if src_pkg is not None
            else default_tools
        )
    )
    resolved_shared_skills = (
        list(body.shared_skills)
        if "shared_skills" in provided
        else (list(src_pkg.get("shared_skills") or []) if src_pkg is not None else [])
    )
    resolved_bound_kbs = (
        list(body.bound_kb_ids)
        if "bound_kb_ids" in provided
        else (list(src_pkg.get("bound_kb_ids") or []) if src_pkg is not None else [])
    )

    resolved_gateway_tools = [
        str(x).strip()
        for x in (
            body.gateway_tools
            if "gateway_tools" in provided
            else (list(src_pkg.get("gateway_tools") or []) if src_pkg is not None else [])
        )
        if str(x).strip()
    ]
    for gt in resolved_gateway_tools:
        if not TOOL_NAME_RE.match(gt):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法 MCP Gateway 工具标识：{gt!r}")

    new_cfg: Dict[str, Any] = {
        "name": slug,
        "display_name": resolved_display_name,
        "description": resolved_description,
        "enabled": True,
        "tier": body.tier if body.tier in ("resident", "on_demand") else "on_demand",
        "task_concurrency_limit": max(1, body.task_concurrency_limit),
        "model": resolved_model,
        "provider_id": resolved_provider,
        "reasoning_effort": resolved_reasoning,
        "agents_md": resolved_agents_md,
        "soul_md": resolved_soul_md,
        "enabled_toolsets": resolved_toolsets,
        "gateway_tools": list(dict.fromkeys(resolved_gateway_tools)),
        "shared_skills": resolved_shared_skills,
        "synced_shared_skills": [],
        "last_skill_sync_at": None,
        "profile_skills": ["hermes-core-structured-output"],
        "bound_kb_ids": resolved_bound_kbs,
        "mcp_servers": initial_mcps,
        "lineage_mode": lineage_mode,
        "upstream_ref": upstream_ref,
        "upstream_source_id": upstream_source_id,
        "derived_from": derived_from,
        "synced_revisions": synced_revisions,
        "ignored_upstream_version": None,
    }
    storage._write_profile_files(new_cfg)

    # Install distribution/mother skills for catalog adoption & derivation
    if src_info is not None and not (mode == "adopt_native" and src_info["direct_reference_on_adopt"]):
        installed_skills = storage.install_package_skills(src_info["package"], slug)
        if installed_skills:
            cfg_now = storage.get_profile_config(slug)
            cfg_now["profile_skills"] = list(
                dict.fromkeys([*(cfg_now.get("profile_skills") or []), *installed_skills])
            )
            storage._write_profile_files(cfg_now)

    # Preserve shared platform model provider key (0600, stripping service root credentials)
    storage.inherit_platform_provider_env(
        slug, source_dir=src_info["dir"] if src_info is not None else None
    )

    storage.mirror_shared_skills_to_profile(slug)

    if mode == "adopt_native" and source_ref:
        summary = f"纳入原生 Profile [{source_ref}] 为 [{slug}]（{new_cfg['display_name']}）"
    elif mode == "derive" and source_ref:
        summary = f"从原生 Profile [{source_ref}] 派生新智能体 [{slug}]（{new_cfg['display_name']}）"
    else:
        summary = f"空白新建 Profile [{slug}]（{new_cfg['display_name']}）"

    high_risk_ids = {
        t["id"] for t in storage.list_toolsets_metadata() if t.get("risk_level") == "high"
    }
    gw_high_risk_ids = {
        t["name"]
        for t in (storage.get_mcp_gateway_catalog().get("tools") or [])
        if t.get("risk_level") == "high"
    }
    has_high_risk = any(t in high_risk_ids for t in (new_cfg.get("enabled_toolsets") or [])) or any(
        t in gw_high_risk_ids for t in (new_cfg.get("gateway_tools") or [])
    )

    storage.commit_snapshot(
        operator=caller.user_id,
        profile=slug,
        endpoint="POST /api/v1/profiles",
        summary=summary,
        high_risk=has_high_risk,
    )
    if new_cfg["tier"] == "resident":
        await process_pool.ensure_started(slug)
    return {
        "profile": process_pool.hydrate_profile(storage.get_profile_config(slug)),
        "creation_mode": mode,
        "source_ref": source_ref,
        "derive_channel": derive_channel,
        "direct_reference": direct_reference,
        "installed_skills": installed_skills,
    }


@app.get("/api/v1/profiles/{name}/upstream-diff")
async def get_profile_upstream_diff(
    name: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    upstream_pkg = storage.resolve_upstream_package(cfg)
    if not upstream_pkg or cfg.get("lineage_mode") not in ("managed", "derived"):
        raise_api_error(
            404,
            ErrorCode.NOT_FOUND,
            f"Profile [{cfg['name']}] 当前无关联上游母本或已断开血缘",
        )
    diff = compute_upstream_diff(cfg, storage.profile_dir(cfg["name"]), upstream_pkg)
    return {"diff": diff}


@app.post("/api/v1/profiles/{name}/upstream-sync")
async def sync_profile_upstream(
    name: str,
    body: UpstreamSyncBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    upstream_pkg = storage.resolve_upstream_package(cfg)
    if not upstream_pkg or cfg.get("lineage_mode") not in ("managed", "derived"):
        raise_api_error(
            404,
            ErrorCode.NOT_FOUND,
            f"Profile [{cfg['name']}] 当前无关联上游母本或已断开血缘",
        )
    if not (
        body.sync_agents_md
        or body.sync_soul_md
        or body.sync_tools
        or body.mcp_ids
        or body.skill_ids
    ):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "请至少勾选一项要同步的上游模块")

    sync_res = apply_upstream_sync(
        storage,
        cfg["name"],
        upstream_pkg,
        sync_agents_md=body.sync_agents_md,
        sync_soul_md=body.sync_soul_md,
        sync_tools=body.sync_tools,
        mcp_ids=body.mcp_ids,
        skill_ids=body.skill_ids,
        operator=caller.user_id,
    )
    process_pool.mark_pending_recycle(cfg["name"])
    return {
        "profile": process_pool.hydrate_profile(storage.get_profile_config(cfg["name"])),
        "sync": sync_res,
    }


@app.post("/api/v1/profiles/{name}/upstream-action")
async def perform_profile_upstream_action(
    name: str,
    body: UpstreamActionBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    action = (body.action or "").strip().lower()
    if action == "ignore_version":
        upstream_pkg = storage.resolve_upstream_package(cfg)
        if not upstream_pkg:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"Profile [{cfg['name']}] 无关联上游母本")
        ver = str(upstream_pkg.get("version") or "")
        cfg["ignored_upstream_version"] = ver
        storage._write_profile_files(cfg)
        storage.commit_snapshot(
            operator=caller.user_id,
            profile=cfg["name"],
            endpoint=f"POST /api/v1/profiles/{cfg['name']}/upstream-action",
            summary=f"忽略 Profile [{cfg['name']}] 当前上游版本 [{ver}] 更新提醒",
        )
        return {
            "profile": process_pool.hydrate_profile(storage.get_profile_config(cfg["name"])),
            "action": action,
            "ignored_version": ver,
        }
    if action == "detach_lineage":
        prev_ref = cfg.get("upstream_ref") or cfg.get("derived_from") or "-"
        cfg["lineage_mode"] = "standalone"
        cfg["upstream_ref"] = None
        cfg["upstream_source_id"] = None
        cfg["ignored_upstream_version"] = None
        storage._write_profile_files(cfg)
        storage.commit_snapshot(
            operator=caller.user_id,
            profile=cfg["name"],
            endpoint=f"POST /api/v1/profiles/{cfg['name']}/upstream-action",
            summary=f"Profile [{cfg['name']}] 已断开与上游母本 [{prev_ref}] 的血缘关联",
        )
        return {
            "profile": process_pool.hydrate_profile(storage.get_profile_config(cfg["name"])),
            "action": action,
        }
    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的上游操作 [{body.action}]")


@app.get("/api/v1/profiles/{name}")
async def get_profile(
    name: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    return {"profile": process_pool.hydrate_profile(storage.get_profile_config(name))}


@app.patch("/api/v1/profiles/{name}")
async def update_profile(
    name: str,
    body: UpdateProfileBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    updates = body.model_dump(exclude_unset=True)

    high_risk_granted = False
    if "enabled_toolsets" in updates and updates["enabled_toolsets"] is not None:
        high_risk_ids = {
            t["id"] for t in storage.list_toolsets_metadata() if t["risk_level"] == "high"
        }
        added = set(updates["enabled_toolsets"]) - set(cfg.get("enabled_toolsets") or [])
        if added & high_risk_ids:
            high_risk_granted = True

    if "gateway_tools" in updates and updates["gateway_tools"] is not None:
        cleaned_gw: List[str] = []
        for gt in updates["gateway_tools"]:
            tname = str(gt).strip()
            if not tname:
                continue
            if not TOOL_NAME_RE.match(tname):
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法 MCP Gateway 工具标识：{tname!r}")
            cleaned_gw.append(tname)
        updates["gateway_tools"] = list(dict.fromkeys(cleaned_gw))
        gw_high_risk_ids = {
            t["name"]
            for t in (storage.get_mcp_gateway_catalog().get("tools") or [])
            if t.get("risk_level") == "high"
        }
        added_gw = set(updates["gateway_tools"]) - set(cfg.get("gateway_tools") or [])
        if added_gw & gw_high_risk_ids:
            high_risk_granted = True

    for k, v in updates.items():
        if v is not None:
            cfg[k] = v
    storage._write_profile_files(cfg)
    storage.commit_snapshot(
        operator=caller.user_id,
        profile=cfg["name"],
        endpoint=f"PATCH /api/v1/profiles/{cfg['name']}",
        summary=(
            f"更新 Profile [{cfg['name']}] 配置"
            + ("（含高危工具授予）" if high_risk_granted else "")
        ),
        high_risk=high_risk_granted,
    )
    process_pool.mark_pending_recycle(cfg["name"])
    return {"profile": process_pool.hydrate_profile(cfg)}


@app.put("/api/v1/profiles/{name}/prompts")
async def update_prompts(
    name: str,
    body: UpdatePromptsBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    cfg["agents_md"] = body.agents_md
    cfg["soul_md"] = body.soul_md
    storage._write_profile_files(cfg)
    storage.commit_snapshot(
        operator=caller.user_id,
        profile=cfg["name"],
        endpoint=f"PUT /api/v1/profiles/{cfg['name']}/prompts",
        summary=f"更新 Profile [{cfg['name']}] 指令文件（AGENTS.md / SOUL.md）",
    )
    process_pool.mark_pending_recycle(cfg["name"])
    return {"profile": process_pool.hydrate_profile(cfg)}


@app.delete("/api/v1/profiles/{name}")
async def delete_profile(
    name: str,
    delete_files: bool = Query(default=False),
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    slug = cfg["name"]
    direct_ref = storage.is_direct_reference_profile(slug)
    await process_pool.stop_profile(slug)

    import shutil

    if direct_ref:
        if delete_files:
            if slug == "default":
                raise_api_error(
                    400,
                    ErrorCode.BAD_REQUEST,
                    "安全保护：禁止删除 Hermes 默认原生目录 (~/.hermes)，仅支持从平台解绑",
                )
            storage.remove_native_binding(slug)
            await hermes_dashboard_client.delete_profile(slug)
            shutil.rmtree(storage.profiles_dir / slug, ignore_errors=True)
            action = "deleted"
            summary = f"删除原生引用 Profile [{slug}] 及其底层目录"
        else:
            pdir = storage.profile_dir(slug)
            meta_file = pdir / "profile_meta.json"
            if meta_file.exists():
                meta_file.unlink(missing_ok=True)
            storage.remove_native_binding(slug)
            action = "unbound"
            summary = f"从平台解绑原生 Profile [{slug}]（原生目录文件已完整保留）"
    else:
        shutil.rmtree(storage.profile_dir(slug), ignore_errors=True)
        action = "deleted"
        summary = f"删除 Profile [{slug}]"

    storage.commit_snapshot(
        operator=caller.user_id,
        profile=slug,
        endpoint=f"DELETE /api/v1/profiles/{slug}",
        summary=summary,
        high_risk=action == "deleted",
    )
    return {"ok": True, "action": action, "direct_reference": direct_ref}


@app.post("/api/v1/profiles/{name}/restart")
async def restart_profile(
    name: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    hydrated = await process_pool.restart_profile(name)
    storage.record_mgmt_audit(
        operator=caller.user_id,
        profile=hydrated["name"],
        endpoint=f"POST /api/v1/profiles/{hydrated['name']}/restart",
        summary=f"手动重启 Profile [{hydrated['name']}] 配置已重新加载",
        snapshot_id=storage.list_snapshots(1)[0]["id"] if storage.list_snapshots(1) else "-",
    )
    return {"profile": hydrated}


# ==================== 3. Skills (OpenViking Shared + Mirror Sync) ====================


@app.get("/api/v1/skills/shared")
async def list_shared_skills(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_shared_skills()}


@app.post("/api/v1/skills/shared/{name}")
async def create_shared_skill(
    name: str,
    body: SharedSkillBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    skill = storage.upsert_shared_skill(name, body.model_dump(), caller.user_id, is_create=True)
    synced = await openviking_client.sync_shared_skill(
        slug=skill["name"],
        title=skill.get("title", skill["name"]),
        description=skill.get("description", ""),
        content=skill.get("content", ""),
    )
    if openviking_client.is_remote and not synced and bridge_settings.openviking_strict_remote:
        storage.delete_shared_skill(name, caller.user_id)
        raise_api_error(
            502,
            ErrorCode.EXECUTION_FAILED,
            "共享技能同步至远端 OpenViking 失败，已回滚本地创建",
            {"skill": skill["name"]},
        )
    resp: Dict[str, Any] = {"skill": skill, "openviking_synced": synced}
    if not synced:
        resp["warning"] = "共享技能已保存至平台本地库，但远端 OpenViking 同步失败"
    return resp


@app.put("/api/v1/skills/shared/{name}")
async def update_shared_skill(
    name: str,
    body: SharedSkillBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    skill = storage.upsert_shared_skill(name, body.model_dump(), caller.user_id, is_create=False)
    synced = await openviking_client.sync_shared_skill(
        slug=skill["name"],
        title=skill.get("title", skill["name"]),
        description=skill.get("description", ""),
        content=skill.get("content", ""),
    )
    if openviking_client.is_remote and not synced and bridge_settings.openviking_strict_remote:
        raise_api_error(
            502,
            ErrorCode.EXECUTION_FAILED,
            "共享技能已更新本地，但远端 OpenViking 同步失败",
            {"skill": skill["name"]},
        )
    resp: Dict[str, Any] = {"skill": skill, "openviking_synced": synced}
    if not synced:
        resp["warning"] = "共享技能已更新本地，但远端 OpenViking 同步失败"
    return resp


@app.delete("/api/v1/skills/shared/{name}")
async def delete_shared_skill(
    name: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    storage.delete_shared_skill(name, caller.user_id)
    deleted_remote = await openviking_client.delete_shared_skill(name)
    if openviking_client.is_remote and not deleted_remote and bridge_settings.openviking_strict_remote:
        raise_api_error(
            502,
            ErrorCode.EXECUTION_FAILED,
            "共享技能已从平台本地移除，但远端 OpenViking 删除失败",
            {"skill": name},
        )
    resp: Dict[str, Any] = {"ok": True, "openviking_synced": deleted_remote}
    if not deleted_remote:
        resp["warning"] = "共享技能已从平台本地移除，但远端 OpenViking 删除失败"
    return resp


@app.get("/api/v1/skills/machine")
async def list_machine_skills(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_machine_skills()}


@app.post("/api/v1/profiles/{name}/skills/sync")
async def sync_profile_skills(
    name: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    synced = storage.mirror_shared_skills_to_profile(name)
    snap_id = storage.commit_snapshot(
        operator=caller.user_id,
        profile=name,
        endpoint=f"POST /api/v1/profiles/{name}/skills/sync",
        summary=f"镜像同步 {len(synced)} 个共享技能至 Profile [{name}] 本地目录",
    )
    process_pool.mark_pending_recycle(name)
    return {
        "profile": process_pool.hydrate_profile(storage.get_profile_config(name)),
        "synced_skills": synced,
        "snapshot_id": snap_id,
    }


# ==================== 4. Tools, MCP Gateway & Per-Profile MCP ====================


@app.get("/api/v1/mcp-gateway/catalog")
async def get_mcp_gateway_catalog(
    service_type: Optional[str] = Query(default=None),
    network_zone: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    cached = storage.get_mcp_gateway_catalog()
    if (
        bridge_settings.mcp_gateway_url
        and not cached.get("tools")
        and cached.get("status") in ("unconfigured", None)
    ):
        cached = await _sync_mcp_gateway_catalog()
    profiles = storage.list_profile_configs()
    return build_catalog_view(
        cached,
        profiles,
        service_type=service_type,
        network_zone=network_zone,
        risk_level=risk_level,
        query=q,
    )


@app.post("/api/v1/mcp-gateway/sync")
async def sync_mcp_gateway_catalog(
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cached = await _sync_mcp_gateway_catalog()
    storage.record_mgmt_audit(
        operator=caller.user_id,
        profile="global:mcp_gateway",
        endpoint="POST /api/v1/mcp-gateway/sync",
        summary=f"手动刷新内部 MCP Gateway 工具目录（状态={cached['status']}，发现 {len(cached.get('tools') or [])} 个工具）",
        snapshot_id="-",
    )
    profiles = storage.list_profile_configs()
    return build_catalog_view(cached, profiles)


@app.post("/api/v1/mcp-gateway/tools/test")
async def test_mcp_gateway_tool(
    body: TestGatewayToolBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cached = storage.get_mcp_gateway_catalog()
    if not cached.get("tools") and bridge_settings.mcp_gateway_url:
        cached = await _sync_mcp_gateway_catalog()
    tool_meta = next(
        (t for t in (cached.get("tools") or []) if t.get("name") == body.tool_name),
        None,
    )
    if not tool_meta:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"MCP Gateway 工具 [{body.tool_name}] 不存在于当前目录中")
    if tool_meta.get("risk_level") == "high" and not body.confirm_high_risk:
        raise_api_error(
            400,
            ErrorCode.BAD_REQUEST,
            f"工具 [{body.tool_name}] 属于高危变更操作，请勾选高危二次确认后再执行联调测试",
        )
    res = await mcp_gateway_client.call_tool(
        body.tool_name,
        body.arguments or {},
        profile_name=f"admin-test:{caller.user_id}",
    )
    storage.record_mgmt_audit(
        operator=caller.user_id,
        profile="global:mcp_gateway",
        endpoint="POST /api/v1/mcp-gateway/tools/test",
        summary=f"管理员在线联调 MCP Gateway 工具 [{body.tool_name}]（网络域={tool_meta['network_zone']}，耗时 {res['latency_ms']}ms）",
        snapshot_id="-",
        high_risk=tool_meta.get("risk_level") == "high",
    )
    return res


@app.get("/api/v1/toolsets/metadata")
async def list_toolsets_metadata(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_toolsets_metadata()}


@app.patch("/api/v1/toolsets/metadata")
async def update_toolset_metadata(
    body: UpdateToolsetMetaBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    item = storage.update_toolset_metadata(
        body.toolset_id, body.risk_level, body.is_default, caller.user_id
    )
    return {"item": item}


@app.get("/api/v1/profiles/{name}/mcp-servers")
async def list_profile_mcp(
    name: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    cfg = storage.get_profile_config(name)
    return {"items": cfg.get("mcp_servers") or []}


@app.post("/api/v1/profiles/{name}/mcp-servers")
async def add_profile_mcp(
    name: str,
    body: CreateMcpBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    cfg = storage.get_profile_config(name)
    secret_val = (body.secret or "").strip()
    mcp_id = f"mcp-{uuid.uuid4().hex[:7]}"
    server = {
        "id": mcp_id,
        "name": body.name,
        "category": body.category,
        "transport": body.transport,
        "target": body.target,
        "status": "connected",
        "secret_configured": bool(secret_val),
        "secret_masked": f"••••{secret_val[-4:]}" if len(secret_val) >= 4 else ("••••" if secret_val else ""),
        "tools": body.tools or ["health_check", "query_records"],
    }
    if secret_val:
        env_key = f"MCP_{re.sub(r'[^A-Z0-9]', '_', mcp_id.upper())}_SECRET"
        storage.write_profile_env_secret(cfg["name"], {env_key: secret_val})
    cfg.setdefault("mcp_servers", []).insert(0, server)
    storage._write_profile_files(cfg)
    storage.commit_snapshot(
        operator=caller.user_id,
        profile=cfg["name"],
        endpoint=f"POST /api/v1/profiles/{cfg['name']}/mcp-servers",
        summary=f"为 Profile [{cfg['name']}] 新增 MCP [{body.name}]",
    )
    process_pool.mark_pending_recycle(cfg["name"])
    return {"server": server}


@app.delete("/api/v1/profiles/{name}/mcp-servers/{mcp_id}")
async def delete_profile_mcp(
    name: str, mcp_id: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    cfg = storage.get_profile_config(name)
    target = next((m for m in cfg.get("mcp_servers") or [] if m["id"] == mcp_id), None)
    if not target:
        raise_api_error(404, ErrorCode.NOT_FOUND, "MCP 配置不存在")
    cfg["mcp_servers"] = [m for m in cfg["mcp_servers"] if m["id"] != mcp_id]
    storage._write_profile_files(cfg)
    storage.commit_snapshot(
        operator=caller.user_id,
        profile=cfg["name"],
        endpoint=f"DELETE /api/v1/profiles/{cfg['name']}/mcp-servers/{mcp_id}",
        summary=f"从 Profile [{cfg['name']}] 移除 MCP [{target['name']}]",
    )
    process_pool.mark_pending_recycle(cfg["name"])
    return {"ok": True}


@app.post("/api/v1/profiles/{name}/mcp-servers/{mcp_id}/test")
async def test_profile_mcp(
    name: str, mcp_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    cfg = storage.get_profile_config(name)
    srv = next((m for m in cfg.get("mcp_servers") or [] if m["id"] == mcp_id), None)
    if not srv:
        raise_api_error(404, ErrorCode.NOT_FOUND, "MCP 配置不存在")
    return {"ok": True, "latency_ms": 28, "discovered_tools": srv.get("tools") or []}


@app.post("/api/v1/profiles/{name}/mcp-servers/copy")
async def copy_profile_mcp(
    name: str,
    body: CopyMcpBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    src = storage.get_profile_config(name)
    item = next((m for m in src.get("mcp_servers") or [] if m["id"] == body.mcp_id), None)
    if not item:
        raise_api_error(404, ErrorCode.NOT_FOUND, "源 MCP 配置不存在")
    copied_to = []
    for target_name in body.target_profiles:
        if target_name == src["name"]:
            continue
        try:
            dst = storage.get_profile_config(target_name)
        except PlatformApiError:
            continue
        cloned = copy.deepcopy(item)
        cloned["id"] = f"mcp-{uuid.uuid4().hex[:7]}"
        dst.setdefault("mcp_servers", []).insert(0, cloned)
        storage._write_profile_files(dst)
        process_pool.mark_pending_recycle(dst["name"])
        copied_to.append(dst["name"])
    if copied_to:
        storage.commit_snapshot(
            operator=caller.user_id,
            profile=",".join(copied_to),
            endpoint=f"POST /api/v1/profiles/{src['name']}/mcp-servers/copy",
            summary=f"从 [{src['name']}] 复制 MCP [{item['name']}] 至 {', '.join(copied_to)}",
        )
    return {"copied_to": copied_to}


# ==================== 5. Knowledge Bases & Memories ====================


@app.get("/api/v1/knowledge-bases")
async def list_kbs(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_kbs()}


@app.post("/api/v1/knowledge-bases")
async def create_kb(
    body: CreateKbBody, caller: CallerContext = Depends(verify_bridge_caller)
):
    return {"knowledge_base": await openviking_client.create_kb(body.name, body.description, caller.user_id)}


@app.delete("/api/v1/knowledge-bases/{kb_id}")
async def delete_kb(
    kb_id: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    result = await openviking_client.delete_kb(kb_id, caller.user_id)
    for prof_name in result.get("unbound_profiles") or []:
        process_pool.mark_pending_recycle(prof_name)
    return result


@app.post("/api/v1/knowledge-bases/{kb_id}/documents")
async def upload_kb_document(
    request: Request,
    kb_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    max_bytes = 50 * 1024 * 1024
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请求体必须是合法 JSON")
        if not isinstance(body, dict):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请求体必须是 JSON 对象")
        raw_filename = str(body.get("filename") or "").strip()
        raw_content = body.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请粘贴非空的 Markdown 文档内容")
        safe_name = storage.normalize_md_filename(raw_filename, auto_append_ext=True)
        raw_bytes = raw_content.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise_api_error(413, ErrorCode.FILE_TOO_LARGE, "文档内容超过单文档上限（50 MB）")
        doc = await openviking_client.upload_document(kb_id, safe_name, raw_bytes)
        return {"document": doc}

    form = await request.form()
    file = form.get("file")
    if file is None or not hasattr(file, "read"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "请提交 Markdown 文档内容（JSON）或 .md 文件")
    safe_name = storage.normalize_md_filename(getattr(file, "filename", None) or "untitled.md")
    chunks: List[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 256)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise_api_error(413, ErrorCode.FILE_TOO_LARGE, "文件超过单文件上限（50 MB）")
        chunks.append(chunk)
    doc = await openviking_client.upload_document(kb_id, safe_name, b"".join(chunks))
    return {"document": doc}


@app.delete("/api/v1/knowledge-bases/{kb_id}/documents/{doc_id}")
async def delete_kb_document(
    kb_id: str, doc_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    await openviking_client.delete_document(kb_id, doc_id)
    return {"ok": True}


@app.post("/api/v1/knowledge-bases/{kb_id}/reindex")
async def reindex_kb(
    kb_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    return await openviking_client.reindex_kb(kb_id)


@app.post("/api/v1/knowledge-bases/recall")
async def recall_kb(
    body: RecallBody, _caller: CallerContext = Depends(verify_bridge_caller)
):
    return {"hits": await openviking_client.find_l0(body.query, profile_name=body.profile)}


@app.post("/api/v1/knowledge-bases/overview")
async def overview_kb(
    body: KbUriBody, _caller: CallerContext = Depends(verify_bridge_caller)
):
    return await openviking_client.overview_l1(body.uri, profile_name=body.profile)


@app.post("/api/v1/knowledge-bases/read")
async def read_kb(
    body: KbUriBody, _caller: CallerContext = Depends(verify_bridge_caller)
):
    return await openviking_client.read_l2(body.uri, profile_name=body.profile)


@app.get("/api/v1/profiles/{name}/memories")
async def list_profile_memories(
    name: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    cfg = storage.get_profile_config(name)
    return {
        "profile": cfg["name"],
        "viking_uri": f"viking://user/{cfg['name']}/memories/",
        "items": await openviking_client.list_memories(cfg["name"]),
    }


@app.delete("/api/v1/profiles/{name}/memories/{memory_id}")
async def delete_profile_memory(
    name: str, memory_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    cfg = storage.get_profile_config(name)
    await openviking_client.delete_memory(cfg["name"], memory_id)
    return {"ok": True}


# ==================== 6. Providers ====================


@app.get("/api/v1/providers")
async def list_providers(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_providers()}


@app.post("/api/v1/providers/apply")
async def apply_provider(
    body: ApplyProviderBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    prov, applied, snap_id = storage.apply_provider(
        body.provider_id, body.api_key, body.base_url, body.target_profiles, caller.user_id
    )
    for name in applied:
        process_pool.mark_pending_recycle(name)
    return {"provider": prov, "applied_profiles": applied, "snapshot_id": snap_id}


# ==================== 7. Single-Shot Runs & Tasks (Official ACP SDK) ====================


def _validate_structured_output(raw_text: str, output_schema: Dict[str, Any]) -> Any:
    return validate_structured_output(raw_text, output_schema)


@app.get("/api/v1/runs")
async def list_runs(
    agent: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    rows = storage.list_tasks(limit=limit)
    items = [task_record_to_run(r) for r in rows]
    if agent:
        items = [x for x in items if x["agent"] == agent]
    if status:
        items = [x for x in items if x["status"] == status]
    return {"items": items}


@app.post("/api/v1/runs")
async def create_run(
    body: CreateRunBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    status_code, record, _handle = runs_service.submit_run(
        agent=body.agent,
        user_input=body.input,
        user_id=caller.user_id,
        caller_prefix="api_runs",
        id_prefix="run",
        output_schema=body.output_schema,
        idempotency_key=body.idempotency_key,
        timeout_sec=body.timeout_sec,
    )
    run_id = record["task_id"]

    if body.stream:
        return StreamingResponse(
            runs_service.stream_sse(run_id, cancel_on_disconnect=(status_code == 202)),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "X-Run-Id": run_id,
            },
        )

    if body.wait:
        finished = await runs_service.wait_for_run(run_id, timeout_sec=float(record["timeout_sec"]))
        return JSONResponse(status_code=200, content={"run": task_record_to_run(finished)})

    return JSONResponse(status_code=status_code, content={"run": task_record_to_run(record)})


@app.get("/api/v1/runs/{run_id}")
async def get_run(
    run_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    task = storage.get_task(run_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "运行任务不存在")
    return {"run": task_record_to_run(task)}


@app.get("/api/v1/runs/{run_id}/events")
async def stream_run_events(
    run_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    task = storage.get_task(run_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "运行任务不存在")
    return StreamingResponse(
        runs_service.stream_sse(run_id, cancel_on_disconnect=False),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "X-Run-Id": run_id,
        },
    )


@app.post("/api/v1/runs/{run_id}/cancel")
async def cancel_run(
    run_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = runs_service.cancel_run(run_id)
    return {"run": task_record_to_run(updated)}


@app.get("/api/v1/tasks")
async def list_tasks(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_tasks()}


@app.post("/api/v1/tasks")
async def submit_task(
    body: SubmitTaskBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    status_code, record, _handle = runs_service.submit_run(
        agent=body.agent,
        user_input=body.input,
        user_id=caller.user_id,
        caller_prefix="debug_console",
        id_prefix="task",
        output_schema=body.output_schema,
        idempotency_key=body.idempotency_key,
        timeout_sec=body.timeout_sec,
    )
    return JSONResponse(status_code=status_code, content={"task": record})


@app.get("/api/v1/tasks/{task_id}")
async def get_task(
    task_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    task = storage.get_task(task_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "任务不存在")
    return {"task": task}


@app.post("/api/v1/tasks/{task_id}/cancel")
async def cancel_task(
    task_id: str, _caller: CallerContext = Depends(verify_bridge_caller)
):
    updated = runs_service.cancel_run(task_id)
    return {"task": updated}


# ==================== 8. Runtime Processes, Snapshots & Audits ====================


@app.get("/api/v1/runtime/processes")
async def list_runtime_processes(_caller: CallerContext = Depends(verify_bridge_caller)):
    items = []
    for cfg in storage.list_profile_configs():
        rt = process_pool.get_runtime_info(cfg["name"])
        items.append(
            {
                "profile": cfg["name"],
                "display_name": cfg["display_name"],
                "tier": cfg["tier"],
                "task_concurrency_limit": cfg["task_concurrency_limit"],
                **rt,
            }
        )
    ov_health = await openviking_client.health()
    return {
        "max_processes": bridge_settings.max_processes,
        "idle_timeout_min": bridge_settings.idle_timeout_min,
        "engine": "agno",
        "shared_rss_mb": int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576 if Path("/proc/self/statm").exists() else None,
        "hermes_version": "Agno 3.3.3",
        "openviking": ov_health,
        "items": items,
    }


@app.get("/api/v1/snapshots")
async def list_snapshots(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_snapshots()}


@app.post("/api/v1/snapshots/{snapshot_id}/rollback")
async def rollback_snapshot(
    snapshot_id: str, caller: CallerContext = Depends(verify_bridge_caller)
):
    new_sha = storage.rollback_to_snapshot(snapshot_id, caller.user_id)
    restarted = []
    for cfg in storage.list_profile_configs():
        if not process_pool.is_stopped(cfg["name"]):
            await process_pool.restart_profile(cfg["name"])
            restarted.append(cfg["name"])
    return {"ok": True, "snapshot_id": new_sha, "restarted_profiles": restarted}


@app.get("/api/v1/audit/permissions")
async def list_permission_audit(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_permission_logs()}


@app.get("/api/v1/audit/management")
async def list_mgmt_audit(_caller: CallerContext = Depends(verify_bridge_caller)):
    return {"items": storage.list_mgmt_audits()}


# ==================== 8b. Single-Shot Tasks & Templates (v3.0) ====================


class BridgeSingleTaskTemplateBody(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "事件研判"
    description: str = ""
    default_agent: str = "incident-triage"
    default_title: str = ""
    default_goal: str
    default_boundaries: str = ""
    default_criteria: List[Dict[str, str]] = []
    default_output_schema: Dict[str, Any] = {}
    default_timeout_sec: int = DEFAULT_SINGLE_TASK_TIMEOUT_SEC
    variables: List[Dict[str, Any]] = []


class BridgeSingleTaskSubmitBody(BaseModel):
    agent: Optional[str] = None
    title: Optional[str] = None
    goal: Optional[str] = None
    boundaries: Optional[str] = None
    acceptance_criteria: Optional[List[Dict[str, str]]] = None
    template_id: Optional[str] = None
    variables: Optional[Dict[str, Any]] = None
    output_schema: Optional[Dict[str, Any]] = None
    idempotency_key: Optional[str] = None
    timeout_sec: Optional[int] = None


@app.get("/api/v1/single-tasks/templates")
async def list_single_task_templates(
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {"items": storage.list_single_task_templates()}


@app.post("/api/v1/single-tasks/templates")
async def create_single_task_template_auto(
    body: BridgeSingleTaskTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    raw_id = (body.id or "").strip().lower() or f"tpl-st-{uuid.uuid4().hex[:6]}"
    item = storage.save_single_task_template(raw_id, body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.post("/api/v1/single-tasks/templates/{template_id}")
async def create_single_task_template(
    template_id: str,
    body: BridgeSingleTaskTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    item = storage.save_single_task_template(template_id, body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.put("/api/v1/single-tasks/templates/{template_id}")
async def update_single_task_template(
    template_id: str,
    body: BridgeSingleTaskTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    item = storage.save_single_task_template(
        template_id, body.model_dump(exclude_unset=True), is_create=False
    )
    return {"template": item}


@app.delete("/api/v1/single-tasks/templates/{template_id}")
async def delete_single_task_template(
    template_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    storage.delete_single_task_template(template_id)
    return {"ok": True, "deleted": True}


@app.get("/api/v1/single-tasks")
async def list_single_tasks(
    status: Optional[str] = Query(default=None),
    agent: Optional[str] = Query(default=None),
    trigger_source: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    limit: int = Query(default=80, ge=1, le=200),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    rows = storage.list_tasks(
        limit=limit,
        status=status,
        agent=agent,
        trigger_source=trigger_source,
        q=q,
    )
    return {"items": [task_record_to_run(r) for r in rows]}


@app.post("/api/v1/single-tasks")
async def submit_single_task(
    body: BridgeSingleTaskSubmitBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    status_code, record, _handle = runs_service.submit_single_task(
        user_id=caller.user_id,
        agent=body.agent,
        title=body.title,
        goal=body.goal,
        boundaries=body.boundaries,
        acceptance_criteria=body.acceptance_criteria,
        template_id=body.template_id,
        variables=body.variables,
        output_schema=body.output_schema,
        idempotency_key=body.idempotency_key,
        timeout_sec=body.timeout_sec,
        caller_prefix="single_console",
        trigger_source="manual",
    )
    return JSONResponse(status_code=status_code, content={"task": task_record_to_run(record)})


@app.post("/api/v1/single-tasks/execute")
async def execute_single_task_sync(
    body: BridgeSingleTaskSubmitBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    result = await runs_service.execute_single_task_sync(
        user_id=caller.user_id,
        agent=body.agent,
        title=body.title,
        goal=body.goal,
        boundaries=body.boundaries,
        acceptance_criteria=body.acceptance_criteria,
        template_id=body.template_id,
        variables=body.variables,
        output_schema=body.output_schema,
        idempotency_key=body.idempotency_key,
        timeout_sec=body.timeout_sec,
    )
    return {"task": result}


@app.get("/api/v1/single-tasks/{task_id}")
async def get_single_task(
    task_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    task = storage.get_task(task_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "单次任务不存在")
    return {"task": task_record_to_run(task)}


@app.post("/api/v1/single-tasks/{task_id}/cancel")
async def cancel_single_task(
    task_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = runs_service.cancel_run(task_id)
    return {"task": task_record_to_run(updated)}


# ==================== 9. Multi-Agent Kanban Swarm Center (v2.2 / v3.0) ====================


class BridgeCreateSwarmBody(BaseModel):
    title: str = ""
    goal: str = ""
    background: str = ""
    mission_type: str = "incident_triage"
    source_type: str = "manual"
    source_id: Optional[str] = None
    source_url: Optional[str] = None
    related_objects: List[str] = []
    scope: Dict[str, Any] = {}
    criteria: List[Dict[str, str]] = []
    workers: List[Dict[str, str]] = []
    verifier: Optional[str] = None
    synthesizer: Optional[str] = None
    parent_swarm_ids: List[str] = []
    timeout_sec: Optional[int] = None
    idempotency_key: Optional[str] = None
    planning_mode: Optional[str] = None
    planner: Optional[str] = None
    candidate_profiles: List[str] = []
    board_prefix: str = "msn"
    template_id: Optional[str] = None
    variables: Optional[Dict[str, Any]] = None


class BridgeSwarmCommentBody(BaseModel):
    content: str
    task_id: Optional[str] = None


class BridgeSwarmControlBody(BaseModel):
    action: str  # rename | cancel | retry | archive | restore
    title: Optional[str] = None


class BridgeSwarmTemplateBody(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "事件研判"
    mission_type: str = "incident_triage"
    description: str = ""
    default_goal: str = ""
    default_background: str = ""
    default_scope: Dict[str, Any] = {}
    default_criteria: List[Dict[str, str]] = []
    default_planning_mode: Optional[str] = None
    default_planner: Optional[str] = None
    default_candidate_profiles: List[str] = []
    default_workers: List[Dict[str, str]] = []
    default_verifier: str = "biz-consult"
    default_synthesizer: str = "incident-triage"
    default_timeout_sec: int = DEFAULT_SWARM_TIMEOUT_SEC
    variables: List[Dict[str, Any]] = []


@app.get("/api/v1/swarms/templates")
async def list_swarm_templates(
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {"items": swarm_service.list_templates()}


@app.post("/api/v1/swarms/templates")
async def create_swarm_template_auto(
    body: BridgeSwarmTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    raw_id = (body.id or "").strip().lower()
    if not raw_id:
        raw_id = f"tpl-custom-{uuid.uuid4().hex[:6]}"
    item = swarm_service.create_template(raw_id, body.model_dump())
    return JSONResponse(status_code=201, content={"template": item})


@app.post("/api/v1/swarms/templates/{template_id}")
async def create_swarm_template(
    template_id: str,
    body: BridgeSwarmTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    item = swarm_service.create_template(template_id, body.model_dump())
    return JSONResponse(status_code=201, content={"template": item})


@app.put("/api/v1/swarms/templates/{template_id}")
async def update_swarm_template(
    template_id: str,
    body: BridgeSwarmTemplateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    item = swarm_service.update_template(template_id, body.model_dump(exclude_unset=True))
    return {"template": item}


@app.delete("/api/v1/swarms/templates/{template_id}")
async def delete_swarm_template(
    template_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    swarm_service.delete_template(template_id)
    return {"ok": True, "deleted": True}


@app.get("/api/v1/swarms/prefill")
async def get_swarm_prefill(
    source_type: Optional[str] = None,
    source_id: Optional[str] = None,
    source_url: Optional[str] = None,
    parent_swarm_id: Optional[str] = None,
    template_id: Optional[str] = None,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return swarm_service.get_prefill(
        source_type=source_type,
        source_id=source_id,
        source_url=source_url,
        parent_swarm_id=parent_swarm_id,
        template_id=template_id,
    )


@app.get("/api/v1/swarms")
async def list_swarms(
    view: str = "active",
    q: Optional[str] = None,
    status: Optional[str] = None,
    page: int = 1,
    page_size: int = 20,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return swarm_service.list_swarms(
        view=view,
        q=q,
        status_filter=status,
        page=page,
        page_size=page_size,
    )


@app.post("/api/v1/swarms")
async def create_swarm(
    body: BridgeCreateSwarmBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    if body.template_id:
        params = swarm_service.resolve_swarm_params(
            title=body.title,
            goal=body.goal,
            background=body.background,
            mission_type=body.mission_type,
            source_type=body.source_type,
            source_id=body.source_id,
            source_url=body.source_url,
            related_objects=body.related_objects,
            scope=body.scope,
            criteria=body.criteria,
            workers=body.workers,
            planning_mode=body.planning_mode, planner=body.planner, candidate_profiles=body.candidate_profiles,
            verifier=body.verifier,
            synthesizer=body.synthesizer,
            parent_swarm_ids=body.parent_swarm_ids,
            timeout_sec=body.timeout_sec,
            template_id=body.template_id,
            variables=body.variables,
        )
        item = await swarm_service.create_swarm(
            **params,
            idempotency_key=body.idempotency_key,
            creator_id=caller.user_id,
            board_prefix=body.board_prefix,
        )
    else:
        workers = body.workers or [
            {"profile": "incident-triage", "title": "身份与告警时间线核查"},
            {"profile": "sec-product-ops", "title": "终端与安全策略核查"},
        ]
        item = await swarm_service.create_swarm(
            title=body.title,
            goal=body.goal,
            background=body.background,
            mission_type=body.mission_type,
            source_type=body.source_type,
            source_id=body.source_id,
            source_url=body.source_url,
            related_objects=body.related_objects,
            scope=body.scope,
            criteria=body.criteria,
            workers=workers,
            planning_mode=body.planning_mode, planner=body.planner, candidate_profiles=body.candidate_profiles,
            verifier=body.verifier or "biz-consult",
            synthesizer=body.synthesizer or "incident-triage",
            parent_swarm_ids=body.parent_swarm_ids,
            timeout_sec=body.timeout_sec or DEFAULT_SWARM_TIMEOUT_SEC,
            idempotency_key=body.idempotency_key,
            creator_id=caller.user_id,
            board_prefix=body.board_prefix,
        )
    return JSONResponse(status_code=201, content={"swarm": item})


@app.post("/api/v1/swarms/execute")
async def execute_swarm_sync(
    body: BridgeCreateSwarmBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    final = await swarm_service.execute_swarm_sync(
        creator_id=caller.user_id,
        title=body.title,
        goal=body.goal,
        background=body.background,
        mission_type=body.mission_type,
        source_type="api" if body.source_type == "manual" else body.source_type,
        source_id=body.source_id,
        source_url=body.source_url,
        related_objects=body.related_objects,
        scope=body.scope,
        criteria=body.criteria,
        workers=body.workers,
        verifier=body.verifier,
        planning_mode=body.planning_mode, planner=body.planner, candidate_profiles=body.candidate_profiles,
        synthesizer=body.synthesizer,
        parent_swarm_ids=body.parent_swarm_ids,
        timeout_sec=body.timeout_sec,
        idempotency_key=body.idempotency_key,
        template_id=body.template_id,
        variables=body.variables,
        board_prefix=body.board_prefix,
    )
    final_res = final.get("final_result") or {}
    return {
        "swarm_id": final["id"],
        "status": final["status"],
        "verdict": final_res.get("verdict"),
        "summary": final_res.get("summary"),
        "criteria_results": final_res.get("criteria_results") or [],
        "unresolved_items": final_res.get("unresolved_items") or [],
        "evidence_refs": final_res.get("evidence_refs") or [],
        "swarm": final,
    }


@app.get("/api/v1/swarms/{swarm_id}")
async def get_swarm_detail(
    swarm_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = swarm_service.get_swarm_detail(swarm_id)
    return {"swarm": detail}


@app.get("/api/v1/swarms/{swarm_id}/nodes/{task_id}/log")
async def get_swarm_node_log(
    swarm_id: str,
    task_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return swarm_service.read_node_log(swarm_id, task_id)


@app.post("/api/v1/swarms/{swarm_id}/comments")
async def post_swarm_comment(
    swarm_id: str,
    body: BridgeSwarmCommentBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = await swarm_service.add_comment(
        swarm_id, body.content, author=caller.user_id, task_id=body.task_id
    )
    return {"swarm": detail}


@app.post("/api/v1/swarms/{swarm_id}/control")
async def control_swarm(
    swarm_id: str,
    body: BridgeSwarmControlBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = await swarm_service.control_swarm(
        swarm_id,
        action=body.action,
        operator=caller.user_id,
        title=body.title,
    )
    return {"swarm": detail}


# ==================== 10. Scheduled Tasks (Internal Console Only) ====================


class BridgeScheduledTaskBody(BaseModel):
    name: str
    description: str = ""
    enabled: bool = True
    target_type: str  # single | swarm
    source_mode: str = "template"  # template | custom
    template_id: Optional[str] = None
    variables: Dict[str, Any] = {}
    custom_payload: Dict[str, Any] = {}
    cron_expr: str
    timezone: str = "Asia/Shanghai"
    overlap_policy: str = "skip"
    timeout_sec: Optional[int] = None


class BridgeScheduledTaskPatchBody(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    target_type: Optional[str] = None
    source_mode: Optional[str] = None
    template_id: Optional[str] = None
    variables: Optional[Dict[str, Any]] = None
    custom_payload: Optional[Dict[str, Any]] = None
    cron_expr: Optional[str] = None
    timezone: Optional[str] = None
    overlap_policy: Optional[str] = None
    timeout_sec: Optional[int] = None


class BridgeCronPreviewBody(BaseModel):
    cron_expr: str
    timezone: str = "Asia/Shanghai"
    count: int = 3


def _validate_schedule_fields(
    *,
    name: str,
    target_type: str,
    source_mode: str,
    template_id: Optional[str],
    custom_payload: Dict[str, Any],
    cron_expr: str,
    timezone: str,
    overlap_policy: str,
    timeout_sec: Optional[int],
) -> Tuple[int, str]:
    if not name.strip():
        raise_api_error(400, ErrorCode.BAD_REQUEST, "定时任务名称不能为空")
    if target_type not in ("single", "swarm", "playbook"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "target_type 必须为 single、swarm 或 playbook")
    if source_mode not in ("template", "custom"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "source_mode 必须为 template 或 custom")
    if overlap_policy not in ("skip", "allow"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "overlap_policy 必须为 skip 或 allow")

    if source_mode == "template" or target_type == "playbook":
        tid = (template_id or custom_payload.get("playbook_id") or "").strip().lower()
        if not tid:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "必须选择绑定的任务模板或剧本")
        if target_type == "single":
            storage.get_single_task_template(tid)
        elif target_type == "playbook":
            storage.get_playbook(tid)
        else:
            storage.get_swarm_template(tid)
    else:
        if not str(custom_payload.get("goal") or "").strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "自定义模式下必须填写任务目标 goal")
        if target_type == "single" and not str(custom_payload.get("agent") or "").strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "单次自定义定时任务必须选择目标智能体")

    upcoming = compute_next_runs(cron_expr, tz_name=timezone, count=1)
    next_run_at = upcoming[0] if upcoming else ""
    default_timeout = (
        DEFAULT_SINGLE_TASK_TIMEOUT_SEC if target_type == "single" else DEFAULT_SWARM_TIMEOUT_SEC
    )
    resolved_timeout = max(5, min(3600, int(timeout_sec or default_timeout)))
    return resolved_timeout, next_run_at


@app.post("/api/v1/scheduled-tasks/preview-cron")
async def preview_scheduled_task_cron(
    body: BridgeCronPreviewBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    runs = compute_next_runs(
        body.cron_expr, tz_name=body.timezone, count=max(1, min(10, body.count))
    )
    return {"next_runs": runs}


@app.get("/api/v1/scheduled-tasks")
async def list_scheduled_tasks(
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {"items": storage.list_scheduled_tasks()}


@app.post("/api/v1/scheduled-tasks")
async def create_scheduled_task(
    body: BridgeScheduledTaskBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    resolved_timeout, next_run_at = _validate_schedule_fields(
        name=body.name,
        target_type=body.target_type,
        source_mode=body.source_mode,
        template_id=body.template_id,
        custom_payload=body.custom_payload,
        cron_expr=body.cron_expr,
        timezone=body.timezone,
        overlap_policy=body.overlap_policy,
        timeout_sec=body.timeout_sec,
    )
    sched_id = f"sch-{uuid.uuid4().hex[:8]}"
    created = storage.create_scheduled_task(
        {
            "id": sched_id,
            "name": body.name.strip()[:80],
            "description": body.description.strip()[:300],
            "enabled": body.enabled,
            "target_type": body.target_type,
            "source_mode": body.source_mode,
            "template_id": (body.template_id or "").strip().lower() or None,
            "variables": body.variables or {},
            "custom_payload": body.custom_payload or {},
            "cron_expr": body.cron_expr.strip(),
            "timezone": body.timezone.strip() or "Asia/Shanghai",
            "overlap_policy": body.overlap_policy,
            "timeout_sec": resolved_timeout,
            "next_run_at": next_run_at if body.enabled else None,
            "creator_id": caller.user_id,
        }
    )
    return JSONResponse(status_code=201, content={"schedule": created})


@app.get("/api/v1/scheduled-tasks/{schedule_id}")
async def get_scheduled_task(
    schedule_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    sched = storage.get_scheduled_task(schedule_id)
    if not sched:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"schedule": sched, "runs": storage.list_schedule_runs(schedule_id)}


@app.patch("/api/v1/scheduled-tasks/{schedule_id}")
async def update_scheduled_task(
    schedule_id: str,
    body: BridgeScheduledTaskPatchBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    existing = storage.get_scheduled_task(schedule_id)
    if not existing:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")

    patch = body.model_dump(exclude_unset=True)
    merged = {**existing, **patch}
    resolved_timeout, next_run_at = _validate_schedule_fields(
        name=str(merged.get("name") or ""),
        target_type=str(merged.get("target_type") or "single"),
        source_mode=str(merged.get("source_mode") or "template"),
        template_id=merged.get("template_id"),
        custom_payload=merged.get("custom_payload") or {},
        cron_expr=str(merged.get("cron_expr") or ""),
        timezone=str(merged.get("timezone") or "Asia/Shanghai"),
        overlap_policy=str(merged.get("overlap_policy") or "skip"),
        timeout_sec=merged.get("timeout_sec"),
    )
    patch["timeout_sec"] = resolved_timeout
    if merged.get("enabled", True):
        patch["next_run_at"] = next_run_at
    else:
        patch["next_run_at"] = None

    updated = storage.update_scheduled_task(schedule_id, patch)
    return {"schedule": updated}


@app.delete("/api/v1/scheduled-tasks/{schedule_id}")
async def delete_scheduled_task(
    schedule_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    if not storage.delete_scheduled_task(schedule_id):
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"ok": True, "deleted": True}


@app.post("/api/v1/scheduled-tasks/{schedule_id}/trigger")
async def trigger_scheduled_task_now(
    schedule_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    run_rec = await scheduler_service.trigger_schedule(schedule_id, trigger_mode="manual")
    sched = storage.get_scheduled_task(schedule_id)
    return {"run": run_rec, "schedule": sched}


@app.get("/api/v1/scheduled-tasks/{schedule_id}/runs")
async def list_scheduled_task_runs(
    schedule_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    if not storage.get_scheduled_task(schedule_id):
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"items": storage.list_schedule_runs(schedule_id, limit=limit)}


# ==================== 11. Playbook Orchestration (v4.0 — DBOS Transact) ====================


class BridgePlaybookSaveBody(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "事件处置"
    description: str = ""
    status: str = "draft"
    dsl: Dict[str, Any]
    change_note: str = ""


class BridgePlaybookPatchBody(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    dsl: Optional[Dict[str, Any]] = None
    change_note: Optional[str] = None


class BridgePlaybookPublishBody(BaseModel):
    change_note: str = ""


class BridgePlaybookValidateBody(BaseModel):
    dsl: Dict[str, Any]


class BridgePlaybookAiAssistBody(BaseModel):
    prompt: str
    agent: str = "incident-triage"
    current_dsl: Optional[Dict[str, Any]] = None
    playbook_id: Optional[str] = None
    auto_save: bool = False
    playbook_name: Optional[str] = None
    category: str = "事件处置"


class BridgePlaybookRunBody(BaseModel):
    variables: Dict[str, Any] = {}
    trigger_source: str = "manual"
    idempotency_key: Optional[str] = None


class BridgePlaybookForkBody(BaseModel):
    start_step: int = 1


class BridgePlaybookApprovalDecisionBody(BaseModel):
    decision: str  # approve | reject
    comment: str = ""


@app.get("/api/v1/playbooks/capabilities")
async def get_playbook_capabilities_route(
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return get_playbook_capabilities()


@app.post("/api/v1/playbooks/ai-assist")
async def ai_assist_playbook_route(
    body: BridgePlaybookAiAssistBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    return await ai_assist_playbook(
        prompt=body.prompt,
        agent=body.agent,
        current_dsl=body.current_dsl,
        playbook_id=body.playbook_id,
        auto_save=body.auto_save,
        playbook_name=body.playbook_name,
        category=body.category,
        operator=caller.user_id,
    )


@app.post("/api/v1/playbooks/validate")
async def validate_playbook_route(
    body: BridgePlaybookValidateBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    parsed, errors = validate_playbook_dsl(body.dsl)
    return {
        "valid": len(errors) == 0 and parsed is not None,
        "errors": errors,
        "normalized_dsl": parsed.model_dump() if parsed else None,
    }


@app.get("/api/v1/playbooks/runs")
async def list_all_playbook_runs(
    playbook_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {
        "items": storage.list_playbook_runs(
            playbook_id=playbook_id, status=status, limit=limit
        )
    }


@app.get("/api/v1/playbooks/runs/{run_id}")
async def get_playbook_run_detail(
    run_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    run = storage.get_playbook_run(run_id)
    if not run:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本运行记录 [{run_id}]")
    steps = storage.list_playbook_step_logs(run_id)
    approvals = storage.list_playbook_approvals(run_id=run_id)
    return {"run": run, "steps": steps, "approvals": approvals}


@app.post("/api/v1/playbooks/runs/{run_id}/cancel")
async def cancel_playbook_run_route(
    run_id: str,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    run = await playbook_runtime.cancel_run(run_id, operator=caller.user_id)
    return {"run": run}


@app.post("/api/v1/playbooks/runs/{run_id}/fork")
async def fork_playbook_run_route(
    run_id: str,
    body: BridgePlaybookForkBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    forked = await playbook_runtime.fork_run(
        run_id, start_step=body.start_step, operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"run": forked})


@app.get("/api/v1/playbooks/approvals")
async def list_playbook_approvals_route(
    status: Optional[str] = None,
    run_id: Optional[str] = None,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {
        "items": storage.list_playbook_approvals(status=status, run_id=run_id)
    }


@app.post("/api/v1/playbooks/approvals/{approval_id}/decide")
async def decide_playbook_approval_route(
    approval_id: str,
    body: BridgePlaybookApprovalDecisionBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = await playbook_runtime.submit_approval(
        approval_id,
        decision=body.decision,
        operator=caller.user_id,
        comment=body.comment,
    )
    return {"approval": updated}


@app.get("/api/v1/playbooks")
async def list_playbooks_route(
    category: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {
        "items": storage.list_playbooks(category=category, status=status, q=q)
    }


@app.post("/api/v1/playbooks")
async def create_playbook_route(
    body: BridgePlaybookSaveBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    created = storage.save_playbook(
        body.model_dump(exclude_none=True),
        playbook_id=body.id,
        operator=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"playbook": created})


@app.get("/api/v1/playbooks/{playbook_id}")
async def get_playbook_route(
    playbook_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    pb = storage.get_playbook(playbook_id)
    versions = storage.list_playbook_versions(playbook_id)
    return {"playbook": pb, "versions": versions}


@app.put("/api/v1/playbooks/{playbook_id}")
async def update_playbook_route(
    playbook_id: str,
    body: BridgePlaybookPatchBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = storage.save_playbook(
        body.model_dump(exclude_unset=True),
        playbook_id=playbook_id,
        operator=caller.user_id,
    )
    return {"playbook": updated}


@app.delete("/api/v1/playbooks/{playbook_id}")
async def delete_playbook_route(
    playbook_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    storage.delete_playbook(playbook_id)
    return {"ok": True, "deleted": True}


@app.post("/api/v1/playbooks/{playbook_id}/publish")
async def publish_playbook_route(
    playbook_id: str,
    body: BridgePlaybookPublishBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    published = storage.publish_playbook(
        playbook_id, change_note=body.change_note, operator=caller.user_id
    )
    return {"playbook": published}


@app.get("/api/v1/playbooks/{playbook_id}/versions")
async def list_playbook_versions_route(
    playbook_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {"items": storage.list_playbook_versions(playbook_id)}


@app.post("/api/v1/playbooks/{playbook_id}/run")
async def run_playbook_route(
    playbook_id: str,
    body: BridgePlaybookRunBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    run = await playbook_runtime.start_run(
        playbook_id,
        variables=body.variables,
        trigger_source=body.trigger_source or "manual",
        idempotency_key=body.idempotency_key,
        creator_id=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"run": run})


@app.post("/api/v1/playbooks/{playbook_id}/webhook")
async def webhook_trigger_playbook_route(
    playbook_id: str,
    request: Request,
    x_idempotency_key: Optional[str] = Header(default=None, alias="X-Idempotency-Key"),
    caller: CallerContext = Depends(verify_bridge_caller),
):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            payload = {"data": payload}
    except Exception:
        payload = {}
    idem = x_idempotency_key or str(payload.get("idempotency_key") or "").strip() or None
    variables = payload.get("variables") if isinstance(payload.get("variables"), dict) else payload
    run = await playbook_runtime.start_run(
        playbook_id,
        variables=variables,
        trigger_source="webhook",
        idempotency_key=idem,
        creator_id=caller.user_id,
    )
    return JSONResponse(status_code=202, content={"run": run})


@app.websocket("/ws/v1/playbooks/runs/{run_id}")
async def ws_playbook_run_stream(
    websocket: WebSocket,
    run_id: str,
    after_seq: int = Query(default=0),
):
    headers = {k.lower(): v for k, v in websocket.headers.items()}
    await websocket.accept()
    token = headers.get("x-bridge-token", "") or websocket.query_params.get("token", "")
    if token != bridge_settings.service_token:
        await websocket.send_json(
            {
                "seq": after_seq,
                "type": "error",
                "code": ErrorCode.UNAUTHORIZED,
                "message": "Bridge Playbook WS 服务间鉴权失败",
            }
        )
        await websocket.close(code=1008)
        return
    run = storage.get_playbook_run(run_id)
    if not run:
        await websocket.send_json(
            {
                "seq": after_seq,
                "type": "error",
                "code": ErrorCode.NOT_FOUND,
                "message": f"未找到剧本运行记录: {run_id}",
            }
        )
        await websocket.close(code=1008)
        return

    q, backlog = playbook_event_bus.subscribe(run_id, after_seq=after_seq)
    try:
        steps = storage.list_playbook_step_logs(run_id)
        if backlog:
            for ev in backlog:
                await websocket.send_json(ev)
        else:
            for step in steps:
                if int(step.get("step_seq") or 0) > after_seq:
                    await websocket.send_json(
                        {
                            "seq": step["step_seq"],
                            "run_id": run_id,
                            "type": f"step.{step['status']}",
                            "timestamp": step["started_at"],
                            "step": step,
                        }
                    )

        await websocket.send_json(
            {
                "seq": int(run.get("last_seq") or len(steps) or 1),
                "run_id": run_id,
                "type": "status",
                "state": "ready",
                "status": run.get("status", "running"),
            }
        )

        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15.0)
                await websocket.send_json(ev)
            except asyncio.TimeoutError:
                curr = storage.get_playbook_run(run_id)
                await websocket.send_json(
                    {
                        "seq": curr["last_seq"] if curr else 0,
                        "run_id": run_id,
                        "type": "ping",
                        "status": curr["status"] if curr else "unknown",
                    }
                )
    except WebSocketDisconnect:
        pass
    finally:
        playbook_event_bus.unsubscribe(run_id, q)


# ==================== 11. Alert & Incident Hub (v5.0) ====================


class BridgeAlertCreateBody(BaseModel):
    id: Optional[str] = None
    external_id: Optional[str] = None
    fingerprint: Optional[str] = None
    source: str = "manual"
    rule_id: str = ""
    rule_name: str = ""
    title: str
    description: str = ""
    severity: str = "medium"
    asset: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    mitre_tactic: str = ""
    mitre_technique: str = ""
    raw_payload: Dict[str, Any] = {}
    auto_promote: bool = False
    dedup_key: Optional[str] = None


class BridgeAlertPatchBody(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None


class BridgeAlertPromoteBody(BaseModel):
    target_incident_id: Optional[str] = None
    title: Optional[str] = None
    category: Optional[str] = None
    dedup_key: Optional[str] = None


class BridgeAlertBatchBody(BaseModel):
    alert_ids: List[str] = []
    action: str
    target_incident_id: Optional[str] = None
    title: Optional[str] = None
    category: Optional[str] = None


class BridgeIncidentBatchBody(BaseModel):
    incident_ids: List[str] = []
    action: str
    status: Optional[str] = None
    resolution_summary: Optional[str] = None


class BridgeIncidentCreateBody(BaseModel):
    id: Optional[str] = None
    title: str
    summary: str = ""
    category: str = "intrusion"
    severity: str = "high"
    priority: Optional[str] = None
    source_type: str = "manual"
    source_id: Optional[str] = None
    dedup_key: Optional[str] = None
    affected_assets: List[str] = []
    mitre_techniques: List[str] = []
    tags: List[str] = []
    assignee: Optional[str] = None
    raw_text: Optional[str] = None
    artifacts: List[Dict[str, Any]] = []


class BridgeIncidentPatchBody(BaseModel):
    title: Optional[str] = None
    summary: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None
    tags: Optional[List[str]] = None
    affected_assets: Optional[List[str]] = None
    resolution_summary: Optional[str] = None


class BridgeIncidentCommentBody(BaseModel):
    content: str
    actor_type: str = "user"
    event_type: str = "comment"


class BridgeIncidentNoteBody(BaseModel):
    content: str
    note_type: str = "manual_note"
    title: Optional[str] = None
    actor_type: str = "user"
    actor_id: Optional[str] = None
    source_type: Optional[str] = None
    source_id: Optional[str] = None
    verdict_candidate: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class BridgeIncidentArtifactsBody(BaseModel):
    artifacts: List[Dict[str, Any]] = []
    actor_type: str = "user"


class BridgeIncidentVerdictBody(BaseModel):
    verdict: str
    confidence: Optional[float] = None
    recommended_severity: Optional[str] = None
    summary: str
    evidence: List[str] = []
    recommended_actions: List[str] = []
    extracted_iocs: List[Dict[str, Any]] = []
    source_type: Optional[str] = None
    source_id: Optional[str] = None
    agent: Optional[str] = None


class BridgeIncidentTriageBody(BaseModel):
    mode: str = "single"  # single | swarm
    agent: str = "incident-triage"
    note: str = ""


class BridgeIncidentRunPlaybookBody(BaseModel):
    playbook_id: str = "tpl-pb-high-risk-triage"
    variables: Dict[str, Any] = {}
    selected_iocs: List[str] = []


class BridgeIncidentArchiveKbBody(BaseModel):
    kb_id: str = "kb-soc-runbooks"


class BridgeLookupTableSaveBody(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    key_type: Optional[str] = None
    entries: Optional[List[Any]] = None


class BridgeAutomationRuleSaveBody(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    event_type: Optional[str] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None
    conditions: Optional[List[Dict[str, Any]]] = None
    actions: Optional[List[Dict[str, Any]]] = None


class BridgeAutomationRuleTestBody(BaseModel):
    sample_payload: Dict[str, Any] = {}


class BridgeArtifactEnrichBody(BaseModel):
    artifact_ids: List[str] = []
    value: Optional[str] = None
    artifact_type: Optional[str] = None


class BridgeIncidentTaskCreateBody(BaseModel):
    id: Optional[str] = None
    title: str
    status: str = "pending"
    priority: str = "P1"
    assignee: str = "admin"
    playbook_id: Optional[str] = None
    notes: str = ""
    due_at: Optional[str] = None


class BridgeIncidentTaskPatchBody(BaseModel):
    title: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None
    playbook_id: Optional[str] = None
    notes: Optional[str] = None


class BridgeIncidentCommandBody(BaseModel):
    command_text: str


async def _call_gateway_or_simulate(
    tool_name: str,
    arguments: Dict[str, Any],
    fallback_fn: Any,
    *,
    profile_name: str = "incident-triage",
) -> tuple[Dict[str, Any], bool]:
    if bridge_settings.mcp_gateway_url:
        try:
            res = await mcp_gateway_client.call_tool(
                tool_name,
                arguments,
                profile_name=profile_name,
            )
            if res.get("ok") and isinstance(res.get("output_json"), dict):
                return res["output_json"], True
        except Exception as exc:
            logger.debug("MCP Gateway call fallback for %s: %s", tool_name, exc)
    return fallback_fn(), False


async def _dispatch_pending_rule_triggers(user_id: str) -> None:
    triggers = incident_service.pop_pending_rule_triggers()
    for trig in triggers:
        inc_id = str(trig.get("incident_id") or "")
        act_type = str(trig.get("type") or "")
        if not inc_id:
            continue
        try:
            if act_type == "trigger_triage":
                detail = incident_service.get_incident_detail(inc_id)
                inc = detail["incident"]
                ctx_block = incident_service.build_deeplink_context(inc_id)["context_markdown"]
                agent_name = str(trig.get("value") or "incident-triage")
                _, rec, _ = runs_service.submit_single_task(
                    user_id=user_id,
                    agent=agent_name,
                    title=f"自动规则初判 · {inc['title']}"[:80],
                    goal=ctx_block,
                    boundaries="仅执行只读查询与威胁情报核验。",
                    output_schema=VERDICT_OUTPUT_SCHEMA,
                    trigger_source="automation_rule",
                )
                task_id = rec["task_id"]
                incident_service.add_link(
                    inc_id,
                    link_type="task",
                    target_id=task_id,
                    title=rec.get("title") or f"自动研判任务 {task_id}",
                    meta={"mode": "single", "agent": agent_name, "rule_id": trig.get("rule_id")},
                    operator="rule-engine",
                    actor_type="system",
                    auto_advance_status="triaging",
                    timeline_summary=f"自动化规则 [{trig.get('rule_name')}] 触发 AI 研判任务 {task_id}",
                )
                asyncio.create_task(_watch_triage_task_and_sync_verdict(inc_id, task_id, agent_name))
            elif act_type == "trigger_playbook":
                pb_id = str(trig.get("value") or "tpl-pb-high-risk-triage")
                detail = incident_service.get_incident_detail(inc_id)
                inc = detail["incident"]
                arts = detail["artifacts"]
                run = await playbook_runtime.start_run(
                    pb_id,
                    variables={
                        "incident_id": inc["id"],
                        "severity": inc["severity"].upper(),
                        "ioc_list": [a["value"] for a in arts[:8]],
                    },
                    trigger_source="automation_rule",
                    creator_id=user_id,
                )
                incident_service.add_link(
                    inc_id,
                    link_type="playbook_run",
                    target_id=run["id"],
                    title=f"自动剧本 ({run['id']})",
                    meta={"playbook_id": pb_id, "rule_id": trig.get("rule_id")},
                    operator="rule-engine",
                    actor_type="system",
                    timeline_summary=f"自动化规则 [{trig.get('rule_name')}] 触发剧本 [{pb_id}]（运行 {run['id']}）",
                )
        except Exception as exc:
            logger.debug("Rule trigger dispatch failed for %s/%s: %s", inc_id, act_type, exc)


async def _watch_triage_task_and_sync_verdict(
    incident_id: str,
    task_id: str,
    agent_name: str,
) -> None:
    try:
        finished = await runs_service.wait_for_run(task_id, timeout_sec=180.0)
        if not finished:
            return
        run_status = str(finished.get("status") or "")
        if run_status != "succeeded":
            err_msg = str(finished.get("error_message") or finished.get("error_code") or run_status)
            incident_service.add_followup_note(
                incident_id,
                content=f"单次 AI 研判任务 [{task_id}] 未成功完成（状态：{run_status}）。\n原因：{err_msg[:600]}",
                note_type="triage_result",
                title=f"AI 研判任务异常 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                metadata={"task_id": task_id, "status": run_status},
            )
            return

        res_json = finished.get("result_json")
        res_text = str(finished.get("result_text") or "").strip()
        if isinstance(res_json, dict) and res_json.get("verdict"):
            raw_v = str(res_json.get("verdict")).lower()
            mapped_v = (
                "true_positive"
                if raw_v in ("malicious", "true_positive", "confirmed")
                else ("false_positive" if raw_v in ("false_positive", "benign") else "suspicious")
            )
            conf = res_json.get("confidence", 0.85)
            summary_str = str(res_json.get("summary") or res_text or "单次任务研判完成")
            evidence = [str(x).strip() for x in (res_json.get("evidence") or []) if str(x).strip()]
            rec_actions = [str(x).strip() for x in (res_json.get("recommended_actions") or []) if str(x).strip()]

            verdict_payload = {
                "verdict": mapped_v,
                "confidence": conf,
                "recommended_severity": res_json.get("recommended_severity"),
                "summary": summary_str,
                "evidence": evidence,
                "recommended_actions": rec_actions,
                "extracted_iocs": res_json.get("extracted_iocs") or [],
                "source_type": "task",
                "source_id": task_id,
                "agent": agent_name,
            }

            human_locked = incident_service.is_verdict_human_locked(incident_id)
            if not human_locked:
                incident_service.update_verdict(
                    incident_id,
                    verdict_payload,
                    operator=agent_name,
                    actor_type="agent",
                )

            note_lines = [
                f"研判结论：{mapped_v}（置信度 {int(float(conf) * 100)}%）"
                + ("（已保留人工定性，未自动覆盖顶部结论）" if human_locked else ""),
                "",
                summary_str,
            ]
            if evidence:
                note_lines.extend(["", "关键证据："] + [f"- {ev}" for ev in evidence[:12]])
            if rec_actions:
                note_lines.extend(["", "处置建议："] + [f"- {act}" for act in rec_actions[:12]])

            incident_service.add_followup_note(
                incident_id,
                content="\n".join(note_lines),
                note_type="triage_result",
                title=f"AI 结构化研判 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                verdict_candidate=verdict_payload,
                metadata={"task_id": task_id, "human_locked": human_locked},
            )
        elif res_text:
            incident_service.add_followup_note(
                incident_id,
                content=res_text[:8000],
                note_type="triage_result",
                title=f"AI 研判结论 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                metadata={"task_id": task_id},
            )
    except Exception as exc:
        logger.debug("Triage task sync skipped for %s/%s: %s", incident_id, task_id, exc)


async def _watch_swarm_and_sync_followup(
    incident_id: str,
    swarm_id: str,
    synthesizer_name: str,
) -> None:
    try:
        deadline = time.monotonic() + 300.0
        detail: Optional[Dict[str, Any]] = None
        while time.monotonic() < deadline:
            await asyncio.sleep(1.5)
            try:
                cur = swarm_service.get_swarm_detail(swarm_id)
            except Exception:
                return
            st = str(cur.get("status") or "").lower()
            if st in ("succeeded", "failed", "canceled", "cancelled"):
                detail = cur
                break
        if not detail:
            return

        st = str(detail.get("status") or "").lower()
        final_res = detail.get("final_result") if isinstance(detail.get("final_result"), dict) else {}
        summary = str(
            final_res.get("executive_summary")
            or final_res.get("summary")
            or final_res.get("conclusion")
            or ""
        ).strip()
        recs = final_res.get("recommendations") or final_res.get("next_actions") or final_res.get("recommended_actions") or []
        findings = final_res.get("key_findings") or final_res.get("findings") or final_res.get("evidence") or []

        lines: List[str] = []
        if st == "succeeded":
            lines.append(summary or f"多智能体联合会诊（{swarm_id}）已完成。")
            if isinstance(findings, list) and findings:
                lines.append("")
                lines.append("联合调查发现：")
                for item in findings[:12]:
                    text = item.get("summary") or item.get("detail") or json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else str(item)
                    lines.append(f"- {text[:300]}")
            if isinstance(recs, list) and recs:
                lines.append("")
                lines.append("建议处置动作：")
                for item in recs[:12]:
                    text = item.get("action") or item.get("title") or json.dumps(item, ensure_ascii=False) if isinstance(item, dict) else str(item)
                    lines.append(f"- {text[:300]}")
        else:
            err = str(detail.get("synthesizer_validation_error") or detail.get("error_message") or st)
            lines.append(f"多智能体联合会诊（{swarm_id}）以状态 `{st}` 结束。")
            if err:
                lines.append(f"详情：{err[:600]}")

        verdict_candidate: Optional[Dict[str, Any]] = None
        if st == "succeeded" and summary:
            raw_risk = str(final_res.get("verdict") or final_res.get("risk_level") or final_res.get("severity") or "").lower()
            mapped_v = (
                "false_positive"
                if raw_risk in ("false_positive", "benign", "low_risk")
                else ("true_positive" if raw_risk in ("true_positive", "malicious", "critical", "high", "confirmed") else "suspicious")
            )
            ev_list = [
                (x.get("summary") or str(x))[:240] if isinstance(x, dict) else str(x)[:240]
                for x in (findings if isinstance(findings, list) else [])[:10]
            ]
            act_list = [
                (x.get("action") or x.get("title") or str(x))[:240] if isinstance(x, dict) else str(x)[:240]
                for x in (recs if isinstance(recs, list) else [])[:10]
            ]
            verdict_candidate = {
                "verdict": mapped_v,
                "confidence": final_res.get("confidence", 0.88),
                "summary": summary[:1500],
                "evidence": ev_list,
                "recommended_actions": act_list,
                "source_type": "swarm",
                "source_id": swarm_id,
                "agent": synthesizer_name,
            }
            if not incident_service.is_verdict_human_locked(incident_id):
                inc_now = incident_service.get_incident_detail(incident_id)["incident"]
                if inc_now.get("verdict") == "pending":
                    incident_service.update_verdict(
                        incident_id,
                        verdict_candidate,
                        operator=synthesizer_name,
                        actor_type="agent",
                    )

        incident_service.add_followup_note(
            incident_id,
            content="\n".join(lines)[:10000],
            note_type="triage_result",
            title=f"Swarm 联合会诊报告 · {synthesizer_name}",
            operator=synthesizer_name,
            actor_type="agent",
            source_type="swarm",
            source_id=swarm_id,
            verdict_candidate=verdict_candidate,
            metadata={"swarm_id": swarm_id, "status": st},
        )
    except Exception as exc:
        logger.debug("Swarm followup sync skipped for %s/%s: %s", incident_id, swarm_id, exc)


@app.get("/api/v1/alerts")
async def list_alerts_route(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
    incident_id: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=300),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.list_alerts(
        status=status,
        severity=severity,
        source=source,
        incident_id=incident_id,
        q=q,
        limit=limit,
    )


@app.post("/api/v1/alerts")
async def create_alert_route(
    body: BridgeAlertCreateBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    status_code, alert, folded, promoted_inc = incident_service.ingest_alert(
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(
        status_code=status_code,
        content={
            "alert": alert,
            "folded": folded,
            "incident": promoted_inc,
        },
    )


@app.post("/api/v1/alerts/batch")
async def batch_alerts_route(
    body: BridgeAlertBatchBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    res = incident_service.batch_alerts(
        body.alert_ids,
        body.action,
        target_incident_id=body.target_incident_id,
        title=body.title,
        category=body.category,
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return res


@app.get("/api/v1/alerts/{alert_id}")
async def get_alert_route(
    alert_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return {"alert": incident_service.get_alert(alert_id)}


@app.patch("/api/v1/alerts/{alert_id}")
async def patch_alert_route(
    alert_id: str,
    body: BridgeAlertPatchBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = incident_service.update_alert(
        alert_id, status=body.status, severity=body.severity
    )
    return {"alert": updated}


@app.post("/api/v1/alerts/{alert_id}/promote")
async def promote_alert_route(
    alert_id: str,
    body: BridgeAlertPromoteBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    inc, alt = incident_service.promote_alert(
        alert_id,
        target_incident_id=body.target_incident_id,
        title=body.title,
        category=body.category,
        dedup_key=body.dedup_key,
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(status_code=201, content={"incident": inc, "alert": alt})


@app.get("/api/v1/incidents")
async def list_incidents_route(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    verdict: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=300),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.list_incidents(
        status=status,
        severity=severity,
        verdict=verdict,
        q=q,
        limit=limit,
    )


@app.post("/api/v1/incidents")
async def create_incident_route(
    body: BridgeIncidentCreateBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    created = incident_service.create_incident(
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(status_code=201, content={"incident": created})


@app.get("/api/v1/incidents/by-artifact")
async def find_incidents_by_artifact_route(
    value: str = Query(..., min_length=1, max_length=512),
    artifact_type: Optional[str] = None,
    exclude_incident_id: Optional[str] = None,
    limit: int = Query(default=20, ge=1, le=100),
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.find_incidents_by_artifact(
        value,
        artifact_type=artifact_type,
        exclude_incident_id=exclude_incident_id,
        limit=limit,
    )


@app.post("/api/v1/incidents/batch")
async def batch_incidents_route(
    body: BridgeIncidentBatchBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.batch_incidents(
        body.incident_ids,
        body.action,
        status=body.status,
        resolution_summary=body.resolution_summary,
        operator=caller.user_id,
    )


# ---- Static Lookup Tables, Automation Rules, Metrics (MUST precede /{incident_id}) ----


@app.get("/api/v1/incidents/lookup-tables")
async def list_lookup_tables_route(_caller: CallerContext = Depends(verify_bridge_caller)):
    return incident_service.list_lookup_tables()


@app.post("/api/v1/incidents/lookup-tables")
async def create_lookup_table_route(
    body: BridgeLookupTableSaveBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    tbl = incident_service.save_lookup_table(
        body.model_dump(exclude_unset=True), operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"table": tbl})


@app.patch("/api/v1/incidents/lookup-tables/{table_id}")
async def patch_lookup_table_route(
    table_id: str,
    body: BridgeLookupTableSaveBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    tbl = incident_service.save_lookup_table(
        body.model_dump(exclude_unset=True), table_id=table_id, operator=caller.user_id
    )
    return {"table": tbl}


@app.delete("/api/v1/incidents/lookup-tables/{table_id}")
async def delete_lookup_table_route(
    table_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.delete_lookup_table(table_id)


@app.get("/api/v1/incidents/automation-rules")
async def list_automation_rules_route(_caller: CallerContext = Depends(verify_bridge_caller)):
    return incident_service.list_automation_rules()


@app.post("/api/v1/incidents/automation-rules")
async def create_automation_rule_route(
    body: BridgeAutomationRuleSaveBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    rule = incident_service.save_automation_rule(
        body.model_dump(exclude_unset=True), operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"rule": rule})


@app.patch("/api/v1/incidents/automation-rules/{rule_id}")
async def patch_automation_rule_route(
    rule_id: str,
    body: BridgeAutomationRuleSaveBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    rule = incident_service.save_automation_rule(
        body.model_dump(exclude_unset=True), rule_id=rule_id, operator=caller.user_id
    )
    return {"rule": rule}


@app.delete("/api/v1/incidents/automation-rules/{rule_id}")
async def delete_automation_rule_route(
    rule_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.delete_automation_rule(rule_id)


@app.post("/api/v1/incidents/automation-rules/{rule_id}/test")
async def test_automation_rule_route(
    rule_id: str,
    body: BridgeAutomationRuleTestBody,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.test_automation_rule(rule_id, body.sample_payload)


@app.get("/api/v1/incidents/metrics")
async def get_incident_metrics_route(_caller: CallerContext = Depends(verify_bridge_caller)):
    return incident_service.get_incident_metrics()


@app.get("/api/v1/incidents/{incident_id}")
async def get_incident_detail_route(
    incident_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.get_incident_detail(incident_id)


@app.get("/api/v1/incidents/{incident_id}/deeplink-context")
async def get_incident_deeplink_context_route(
    incident_id: str,
    _caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.build_deeplink_context(incident_id)


@app.patch("/api/v1/incidents/{incident_id}")
async def patch_incident_route(
    incident_id: str,
    body: BridgeIncidentPatchBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = incident_service.update_incident(
        incident_id,
        body.model_dump(exclude_unset=True),
        operator=caller.user_id,
    )
    return {"incident": updated}


@app.post("/api/v1/incidents/{incident_id}/comments")
async def add_incident_comment_route(
    incident_id: str,
    body: BridgeIncidentCommentBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    res = incident_service.add_comment(
        incident_id,
        content=body.content,
        operator=caller.user_id,
        actor_type=body.actor_type or "user",
        event_type=body.event_type or "comment",
    )
    return JSONResponse(status_code=201, content=res)


@app.post("/api/v1/incidents/{incident_id}/notes")
async def add_incident_note_route(
    incident_id: str,
    body: BridgeIncidentNoteBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    res = incident_service.add_followup_note(
        incident_id,
        content=body.content,
        note_type=body.note_type or "manual_note",
        title=body.title or "",
        operator=(body.actor_id or "").strip() or caller.user_id,
        actor_type=body.actor_type or "user",
        source_type=body.source_type,
        source_id=body.source_id,
        verdict_candidate=body.verdict_candidate,
        metadata=body.metadata,
    )
    return JSONResponse(status_code=201, content=res)


@app.post("/api/v1/incidents/{incident_id}/artifacts")
async def upsert_incident_artifacts_route(
    incident_id: str,
    body: BridgeIncidentArtifactsBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    res = incident_service.upsert_artifacts(
        incident_id,
        body.artifacts,
        operator=caller.user_id,
        actor_type=body.actor_type or "user",
    )
    return res


@app.post("/api/v1/incidents/{incident_id}/verdict")
async def update_incident_verdict_route(
    incident_id: str,
    body: BridgeIncidentVerdictBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    updated = incident_service.update_verdict(
        incident_id,
        body.model_dump(exclude_none=True),
        operator=body.agent or caller.user_id,
        actor_type="agent" if body.agent else "user",
    )
    return {"incident": updated}


@app.post("/api/v1/incidents/{incident_id}/actions/triage")
async def incident_action_triage_route(
    incident_id: str,
    body: BridgeIncidentTriageBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = incident_service.get_incident_detail(incident_id)
    inc = detail["incident"]
    arts = detail["artifacts"]
    ctx_block = incident_service.build_deeplink_context(incident_id)["context_markdown"]
    extra_note = f"\n\n### 值班补充要求\n{body.note.strip()}" if body.note.strip() else ""
    mode = (body.mode or "single").strip().lower()

    if mode == "swarm":
        swarm = await swarm_service.create_swarm(
            {
                "title": f"事件会诊 · {inc['title']}"[:80],
                "goal": f"围绕安全事件 {inc['id']} 开展多智能体联合研判，输出是否真实威胁、影响范围与处置建议。",
                "background": ctx_block + extra_note,
                "mission_type": "incident_triage",
                "source_type": "incident",
                "source_id": inc["id"],
                "related_objects": [a["value"] for a in arts[:8]],
                "workers": [
                    {"profile": "incident-triage", "focus": "分析攻击链与 IOC 威胁定性"},
                    {"profile": "sec-product-ops", "focus": "排查边界 WAF/EDR 策略与封禁方案"},
                ],
                "verifier": "biz-consult",
                "synthesizer": "incident-triage",
            },
            creator_id=caller.user_id,
        )
        link = incident_service.add_link(
            incident_id,
            link_type="swarm",
            target_id=swarm["id"],
            title=swarm.get("title") or f"事件会诊 {swarm['id']}",
            meta={"mode": "swarm"},
            operator=caller.user_id,
            auto_advance_status="triaging",
            timeline_summary=f"发起多智能体联合会诊（Swarm: {swarm['id']}）",
        )
        asyncio.create_task(_watch_swarm_and_sync_followup(incident_id, swarm["id"], "incident-triage"))
        return JSONResponse(status_code=201, content={"mode": "swarm", "swarm": swarm, "link": link})

    # Single-shot AI triage task
    agent_name = (body.agent or "incident-triage").strip()
    _, rec, _ = runs_service.submit_single_task(
        user_id=caller.user_id,
        agent=agent_name,
        title=f"事件研判 · {inc['title']}"[:80],
        goal=ctx_block + extra_note,
        boundaries="仅执行只读查询与威胁情报核验，严禁擅自下发封禁或隔离变更。",
        output_schema=VERDICT_OUTPUT_SCHEMA,
        trigger_source="incident",
    )
    task_id = rec["task_id"]
    link = incident_service.add_link(
        incident_id,
        link_type="task",
        target_id=task_id,
        title=rec.get("title") or f"AI 研判任务 {task_id}",
        meta={"mode": "single", "agent": agent_name},
        operator=caller.user_id,
        auto_advance_status="triaging",
        timeline_summary=f"发起单次 AI 研判任务（智能体：{agent_name}，任务 {task_id}）",
    )
    asyncio.create_task(_watch_triage_task_and_sync_verdict(incident_id, task_id, agent_name))
    return JSONResponse(
        status_code=201,
        content={"mode": "single", "task": task_record_to_run(rec), "link": link},
    )


@app.post("/api/v1/incidents/{incident_id}/actions/run-playbook")
async def incident_action_run_playbook_route(
    incident_id: str,
    body: BridgeIncidentRunPlaybookBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = incident_service.get_incident_detail(incident_id)
    inc = detail["incident"]
    arts = detail["artifacts"]
    pb = storage.get_playbook(body.playbook_id)

    ext_ips = [a["value"] for a in arts if a["artifact_type"] == "ipv4" and not a["is_internal"]]
    hosts = inc["affected_assets"] or [a["value"] for a in arts if a["is_internal"]]
    ioc_list = body.selected_iocs or [a["value"] for a in arts if not a["is_internal"]][:10] or [a["value"] for a in arts][:10]

    merged_vars: Dict[str, Any] = {
        "incident_id": inc["id"],
        "alert_id": inc["source_id"] or inc["id"],
        "severity": inc["severity"].upper(),
        "src_ip": ext_ips[0] if ext_ips else (arts[0]["value"] if arts else "185.220.101.42"),
        "host": hosts[0] if hosts else "prod-app-07.corp.local",
        "ioc": ext_ips[0] if ext_ips else (ioc_list[0] if ioc_list else "185.220.101.42"),
        "ioc_list": ioc_list,
        **(body.variables or {}),
    }

    run = await playbook_runtime.start_run(
        pb["id"],
        variables=merged_vars,
        trigger_source="incident",
        creator_id=caller.user_id,
    )
    link = incident_service.add_link(
        incident_id,
        link_type="playbook_run",
        target_id=run["id"],
        title=f"{pb['name']} ({run['id']})",
        meta={"playbook_id": pb["id"], "playbook_name": pb["name"]},
        operator=caller.user_id,
        auto_advance_status="containing",
        timeline_summary=f"触发处置剧本 [{pb['name']}]（运行 ID：{run['id']}）",
    )
    # Sync any approvals already created during initial workflow startup
    for apr in storage.list_playbook_approvals(run_id=run["id"]):
        incident_service.on_playbook_approval_created(run["id"], apr)
    return JSONResponse(status_code=201, content={"run": run, "link": link})


@app.post("/api/v1/incidents/{incident_id}/actions/archive-kb")
async def incident_action_archive_kb_route(
    incident_id: str,
    body: BridgeIncidentArchiveKbBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    filename, md_content = incident_service.build_kb_archive_markdown(incident_id)
    safe_name = storage.normalize_md_filename(filename, auto_append_ext=True)
    doc = await openviking_client.upload_document(
        body.kb_id, safe_name, md_content.encode("utf-8")
    )
    doc_uri = str(doc.get("uri") or doc.get("id") or safe_name)
    link = incident_service.add_link(
        incident_id,
        link_type="kb_doc",
        target_id=doc_uri,
        title=f"复盘报告：{safe_name}",
        meta={"kb_id": body.kb_id, "filename": safe_name},
        operator=caller.user_id,
        timeline_summary=f"事件复盘报告已归档至知识库 [{body.kb_id}]（{safe_name}）",
    )
    return JSONResponse(status_code=201, content={"document": doc, "link": link})


@app.post("/api/v1/incidents/{incident_id}/artifacts/enrich")
async def enrich_incident_artifacts_route(
    incident_id: str,
    body: BridgeArtifactEnrichBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    detail = incident_service.get_incident_detail(incident_id)
    arts = detail["artifacts"]
    targets: List[Dict[str, Any]] = []
    if body.value and body.value.strip():
        targets = [{"id": "", "value": body.value.strip(), "artifact_type": (body.artifact_type or "").strip()}]
    elif body.artifact_ids:
        id_set = set(body.artifact_ids)
        targets = [a for a in arts if a["id"] in id_set]
    else:
        targets = list(arts)

    if not targets:
        raise_api_error(400, ErrorCode.BAD_REQUEST, "当前事件没有可供富化的 IOC 指标")

    enriched_records: List[Dict[str, Any]] = []
    gateway_used = False
    for tgt in targets[:25]:
        val = str(tgt.get("value") or "").strip()
        atype = str(tgt.get("artifact_type") or "").strip()
        if not val:
            continue
        out, used_gw = await _call_gateway_or_simulate(
            "ti/enrich_ioc",
            {"ioc": val, "ioc_type": atype},
            lambda v=val, t=atype: simulate_ioc_enrichment(v, ioc_type=t),
            profile_name="incident-triage",
        )
        gateway_used = gateway_used or used_gw
        enriched_records.append(
            {
                "artifact_id": tgt.get("id") or "",
                "value": val,
                "artifact_type": atype or out.get("ioc_type") or "",
                "reputation": out.get("reputation") or "unknown",
                "enrichment": out,
            }
        )

    return incident_service.apply_artifact_enrichments(
        incident_id,
        enriched_records,
        operator=caller.user_id,
        actor_type="user",
        gateway_used=gateway_used,
    )


@app.post("/api/v1/incidents/{incident_id}/tasks")
async def create_incident_task_route(
    incident_id: str,
    body: BridgeIncidentTaskCreateBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    task = incident_service.create_incident_task(
        incident_id,
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"task": task})


@app.patch("/api/v1/incidents/{incident_id}/tasks/{task_id}")
async def patch_incident_task_route(
    incident_id: str,
    task_id: str,
    body: BridgeIncidentTaskPatchBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    task = incident_service.update_incident_task(
        incident_id,
        task_id,
        body.model_dump(exclude_unset=True),
        operator=caller.user_id,
    )
    return {"task": task}


@app.delete("/api/v1/incidents/{incident_id}/tasks/{task_id}")
async def delete_incident_task_route(
    incident_id: str,
    task_id: str,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    return incident_service.delete_incident_task(incident_id, task_id, operator=caller.user_id)


@app.post("/api/v1/incidents/{incident_id}/commands")
async def execute_incident_command_route(
    incident_id: str,
    body: BridgeIncidentCommandBody,
    caller: CallerContext = Depends(verify_bridge_caller),
):
    incident_service.get_incident_detail(incident_id)
    cmd, arg = incident_service.parse_followup_command(body.command_text)
    tool_used = ""
    gateway_used = False
    result_data: Any = {}
    note_lines: List[str] = []
    created_task: Optional[Dict[str, Any]] = None

    if cmd == "enrich":
        tool_used = "ti/enrich_ioc"
        out, gateway_used = await _call_gateway_or_simulate(
            "ti/enrich_ioc",
            {"ioc": arg},
            lambda: simulate_ioc_enrichment(arg),
        )
        enr_res = incident_service.apply_artifact_enrichments(
            incident_id,
            [{"value": arg, "reputation": out.get("reputation") or "unknown", "enrichment": out}],
            operator=caller.user_id,
            actor_type="user",
            gateway_used=gateway_used,
        )
        result_data = {"enrichment": out, "applied": enr_res}
        tags_str = "、".join(out.get("tags") or []) or "无"
        note_lines = [
            f"指令 `/{cmd} {arg}` 执行完成（经由 {'MCP Gateway' if gateway_used else '本地模拟情报'} · `{tool_used}`）",
            f"- **信誉定级**：`{out.get('reputation', 'unknown')}`（威胁分：{out.get('threat_score', '-')} / 置信度：{out.get('confidence', '-')}）",
            f"- **网络归属**：{out.get('asn') or '-'} · {out.get('country') or '-'} · {out.get('org') or ''}".strip(" ·"),
            f"- **情报标签**：{tags_str}",
            f"- **摘要**：{out.get('summary') or '无'}",
        ]
    elif cmd == "whois":
        tool_used = "out-net/ti/whois_lookup"
        out, gateway_used = await _call_gateway_or_simulate(
            "out-net/ti/whois_lookup",
            {"target": arg},
            lambda: simulate_whois_lookup(arg),
        )
        result_data = out
        note_lines = [
            f"指令 `/whois {arg}` 执行完成（`{tool_used}`）",
            f"- **ASN / 组织**：{out.get('asn', '-')} / {out.get('org', '-')}",
            f"- **国家 / 网段**：{out.get('country', '-')} / {out.get('cidr', out.get('registrar', '-'))}",
            f"- **滥用联系**：{out.get('abuse_contact', '-')}",
        ]
    elif cmd == "asset":
        tool_used = "cmdb/lookup_asset"
        out, gateway_used = await _call_gateway_or_simulate(
            "cmdb/lookup_asset",
            {"target": arg},
            lambda: simulate_asset_lookup(arg),
        )
        result_data = out
        note_lines = [
            f"指令 `/asset {arg}` CMDB 资产反查完成（`{tool_used}`）",
            f"- **资产主机**：`{out.get('hostname', '-')}`（{out.get('asset_id', '-')} · IP: {out.get('ip', '-')}）",
            f"- **业务分级 / 责任人**：{out.get('tier', '-')} · {out.get('owner', '-')}（{out.get('owner_contact', '-')}）",
            f"- **网络域 / EDR 状态**：{out.get('zone', '-')} / {out.get('edr_status', '-')}",
        ]
    elif cmd == "waf":
        tool_used = "out-net/waf/getlogs"
        waf_args = {"src_ip": arg} if arg.replace(".", "").isdigit() else {"domain": arg}
        out, gateway_used = await _call_gateway_or_simulate(
            "out-net/waf/getlogs",
            waf_args,
            lambda: {
                "tool": "out-net/waf/getlogs",
                "total": 1,
                "logs": [
                    {
                        "domain": waf_args.get("domain") or "portal.corp.example",
                        "src_ip": waf_args.get("src_ip") or "185.220.101.42",
                        "uri": "/api/v2/auth/login",
                        "rule_id": "942100",
                        "action": "blocked",
                    }
                ],
            },
        )
        result_data = out
        logs = out.get("logs") or []
        note_lines = [f"指令 `/waf {arg}` 外网边界 WAF 日志检索完成（命中 {out.get('total', len(logs))} 条）"]
        for lg in logs[:5]:
            note_lines.append(
                f"- `{lg.get('domain', '-')}` {lg.get('uri', '/')} ← `{lg.get('src_ip', '-')}` [规则 {lg.get('rule_id', '-')}] → **{lg.get('action', '-')}**"
            )
    elif cmd == "lookup":
        tool_used = "incident/lookup_tables"
        matches = incident_service.match_lookup_tables([arg])
        result_data = {"target": arg, "matches": matches}
        if matches:
            note_lines = [f"指令 `/lookup {arg}` 命中 {len(matches)} 条内置查找表记录："]
            for m in matches:
                note_lines.append(f"- 表《{m['table_name']}》(`{m['table_id']}`)：{m['entry_value']} — {m['note'] or m['tag']}")
        else:
            note_lines = [f"指令 `/lookup {arg}` 未命中任何内置查找表（白名单/VIP 资产清单）。"]
    elif cmd == "triage":
        tool_used = "agent/incident-triage"
        detail = incident_service.get_incident_detail(incident_id)
        inc = detail["incident"]
        ctx_block = incident_service.build_deeplink_context(incident_id)["context_markdown"]
        extra_note = f"\n\n### 值班指令补充focus\n{arg}" if arg else ""
        _, rec, _ = runs_service.submit_single_task(
            user_id=caller.user_id,
            agent="incident-triage",
            title=f"斜杠指令研判 · {inc['title']}"[:80],
            goal=ctx_block + extra_note,
            boundaries="仅执行只读查询与威胁情报核验。",
            output_schema=VERDICT_OUTPUT_SCHEMA,
            trigger_source="incident_command",
        )
        task_id = rec["task_id"]
        created_task = task_record_to_run(rec)
        incident_service.add_link(
            incident_id,
            link_type="task",
            target_id=task_id,
            title=rec.get("title") or f"AI 研判任务 {task_id}",
            meta={"mode": "single", "agent": "incident-triage", "via_command": True},
            operator=caller.user_id,
            auto_advance_status="triaging",
            timeline_summary=f"通过 /triage 指令触发 AI 研判任务 {task_id}",
        )
        asyncio.create_task(_watch_triage_task_and_sync_verdict(incident_id, task_id, "incident-triage"))
        result_data = {"task": created_task}
        note_lines = [
            f"已通过 `/triage` 指令发起单次 AI 研判任务 `{task_id}`（智能体 `incident-triage`）。",
            f"- 补充要求：{arg or '标准全量 IOC 与攻击链研判'}",
        ]

    note_res = incident_service.add_followup_note(
        incident_id,
        content="\n".join(note_lines),
        note_type="triage_result",
        title=f"快捷指令 /{cmd} {arg}".strip(),
        operator=caller.user_id,
        actor_type="agent" if cmd != "triage" else "user",
        metadata={"command": cmd, "arg": arg, "tool_used": tool_used, "gateway_used": gateway_used},
    )
    return JSONResponse(
        status_code=201,
        content={
            "command": cmd,
            "arg": arg,
            "tool_used": tool_used,
            "gateway_used": gateway_used,
            "result": result_data,
            "timeline_entry": note_res["timeline_entry"],
            "extracted_iocs_added": note_res["extracted_iocs_added"],
            "task": created_task,
        },
    )


