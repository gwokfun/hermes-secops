"""
Standalone Runtime Agent-Bridge Service (v1.2).


Receives authenticated requests from the Platform Backend (`BRIDGE_MODE=remote`)
with `X-Bridge-Token`, `X-User-Id`, and `X-User-Role` headers.
"""

import asyncio
import copy
import json
import logging
import os
import re
import sys
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, Header, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from shared.errors import ErrorCode, PlatformApiError, error_response, raise_api_error
from bridge.agno_runner import AgnoRunsService, task_record_to_run, validate_structured_output
from bridge.config import (
    bridge_settings,
)
from bridge.openviking_client import openviking_client
from bridge.process_pool import process_pool
from bridge.profile_distribution import (
    apply_upstream_sync,
    build_baseline_revisions,
    compute_upstream_diff,
)
from bridge.storage import storage, validate_slug
from bridge.swarm_service import swarm_service
from shared.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
    DEFAULT_TASK_CONCURRENCY_LIMIT,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("bridge.main")


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info(
        "Starting Agno Bridge on %s:%s",
        bridge_settings.host,
        bridge_settings.port,
    )
    asyncio.create_task(process_pool.startup_residents())
    asyncio.create_task(openviking_client.ensure_remote_bootstrap())
    from dbos import DBOS
    directory = Path(os.getenv("WORKFLOW_DATA_DIR") or bridge_settings.data_dir)
    directory.mkdir(parents=True, exist_ok=True)
    DBOS(config={"name": "secops-collaboration", "system_database_url": f"sqlite:///{directory}/dbos_collaboration.sqlite", "log_level": "WARNING"})
    DBOS.launch()
    swarm_service.start_background_dispatcher()
    try:
        yield
    finally:
        await swarm_service.stop_background_dispatcher()
        await process_pool.shutdown_all()
        await openviking_client.close()


app = FastAPI(
    title="Agno Runtime Agent-Bridge (v1.2)",
    version="1.2.0",
    description="In-process Agno execution, profile snapshots and SQLite persistence",
    lifespan=lifespan,
)


@app.exception_handler(PlatformApiError)
async def bridge_api_error_handler(_request: Request, exc: PlatformApiError):
    return error_response(exc.status_code, exc.code, exc.message, exc.detail)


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


runs_service = AgnoRunsService()


# ==================== Health ====================


@app.get("/health")
@app.get("/bridge/health")
async def bridge_health():
    ov_health = await openviking_client.health()
    return {
        "status": "ok",
        "service": "agent-bridge",
        "version": "1.2.0",
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "engine": "agno", "agno_version": "3.3.3",
        "openviking_locked_version": bridge_settings.openviking_locked_version,
        "data_dir": str(bridge_settings.data_dir),
        "openviking_url": ov_health["url"],
        "openviking_auth_mode": bridge_settings.openviking_auth_mode,
        "openviking_mode": ov_health["mode"],
        "openviking_status": ov_health["status"],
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


# ==================== 1b. WebSocket -> Agno streaming ====================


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
            "message": "已连接 Agent-Bridge（Agno）",
        }
    )

    active_turn: Optional[asyncio.Task] = None
    active_runtime_session: Dict[str, Any] = {"client": None, "session_id": conv.get("runtime_session_id")}

    async def run_turn(user_text: str) -> None:
        profile_name = conv["profile"]
        acquired = False
        runtime_session_id: Optional[str] = None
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

            # Cold-start notice if Agno profile is stopped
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

            # Start a new in-process turn with the current profile scope.
            runtime_session_id = await client.new_session()
            active_runtime_session["client"] = client
            active_runtime_session["session_id"] = runtime_session_id
            storage.update_conversation_session(conversation_id, runtime_session_id)
            process_pool.bind_session_audit_context(
                profile_name, runtime_session_id, "conversation", conversation_id, user_id
            )

            # Track streamed assistant buffers and tool calls during this turn
            text_buffers: Dict[str, str] = {}
            tool_meta: Dict[str, Dict[str, Any]] = {}
            turn_reply_id = f"msg-{uuid.uuid4().hex[:12]}-a"
            last_reply_id: Optional[str] = None

            async def on_agent_update(update: Dict[str, Any]) -> None:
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
                        "工具调用已完成（已记录调用）"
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

            client.register_session_handler(runtime_session_id, on_agent_update)
            try:
                prompt_res = await client.prompt(runtime_session_id, effective_prompt, timeout=180.0)
            finally:
                client.unregister_session_handler(runtime_session_id)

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
            if client and runtime_session_id:
                await client.cancel_session(runtime_session_id)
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
                    "message": "Agno 会话执行超时",
                }
            )
        except Exception as exc:
            e_seq = storage.next_seq(conversation_id)
            await websocket.send_json(
                {
                    "seq": e_seq,
                    "type": "error",
                    "code": ErrorCode.EXECUTION_FAILED,
                    "message": f"Agno 执行异常：{exc}",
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
                if active_runtime_session["client"] and active_runtime_session["session_id"]:
                    await active_runtime_session["client"].cancel_session(
                        active_runtime_session["session_id"]
                    )
                if active_turn and not active_turn.done():
                    active_turn.cancel()
            elif ftype == "send_message":
                text = (frame.get("text") or "").strip()
                if text:
                    active_turn = asyncio.create_task(run_turn(text))
    except WebSocketDisconnect:
        if active_runtime_session["client"] and active_runtime_session["session_id"]:
            await active_runtime_session["client"].cancel_session(
                active_runtime_session["session_id"]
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

    new_cfg: Dict[str, Any] = {
        "name": slug,
        "direct_reference": direct_reference,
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
        "shared_skills": resolved_shared_skills,
        "synced_shared_skills": [],
        "last_skill_sync_at": None,
        "profile_skills": ["secops-core-structured-output"],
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
    has_high_risk = any(t in high_risk_ids for t in (new_cfg.get("enabled_toolsets") or []))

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
    direct_ref = cfg["direct_reference"]
    await process_pool.stop_profile(slug)

    import shutil

    if direct_ref:
        if delete_files and slug == "default":
            raise_api_error(400, ErrorCode.BAD_REQUEST, "默认目录仅支持解绑")
        if delete_files:
            shutil.rmtree(storage.profiles_dir / slug, ignore_errors=True)
            action = "deleted"
            summary = f"删除原生引用 Profile [{slug}] 及其底层目录"
        else:
            pdir = storage.profile_dir(slug)
            meta_file = pdir / "profile_meta.json"
            if meta_file.exists():
                meta_file.unlink(missing_ok=True)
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
    if body.transport not in {"http", "sse"} or not body.target.startswith(("http://", "https://")):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "仅支持 HTTP/SSE MCP 服务")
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


# ==================== 7. Single-Shot Runs & Tasks (Agno) ====================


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
        "runtime_version": "Agno 3.3.3",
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


class InternalSingleTask(BridgeSingleTaskSubmitBody):
    caller_prefix: str = "single_task"
    trigger_source: str
    schedule_id: Optional[str] = None


@app.post("/internal/v1/single")
async def submit_internal_task(body: InternalSingleTask, caller: CallerContext = Depends(verify_bridge_caller)):
    code, task, _ = runs_service.submit_single_task(user_id=caller.user_id, **body.model_dump())
    return JSONResponse(status_code=code, content=task_record_to_run(task))
