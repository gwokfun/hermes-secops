import json
import os
import re
import sys
from typing import Any, Dict, List, Optional
from fastapi import Depends, FastAPI, Query, Request, WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel

from backend.config import settings
from backend.errors import ErrorCode, PlatformApiError, error_response, raise_api_error
from backend.mock_bridge import mock_bridge
from backend.platform_deps import (
    CurrentUser,
    get_current_user,
    get_current_ws_user,
    require_manage_profile,
    require_platform_admin,
    resolve_deeplink_context,
)
from backend.remote_bridge import (
    proxy_rest,
    proxy_sse,
    proxy_ws_1to1,
)

from backend.lifecycle import lifespan
from backend.tools import proxy as tool_proxy
from backend.tools.profiles import profile_request
from backend.tools.policy import policy
from backend.runtime_client import gateway
from backend.scheduler.routes import router as scheduler_router
from backend.workflow.routes import router as workflow_router
from backend.secops.routes import router as secops_router
from backend.services import incident_service

app = FastAPI(
    lifespan=lifespan,
    title="SecOps Platform Backend (v1.2)",
    version="1.2.0",
    description="SecOps business and workflow service supporting BRIDGE_MODE=mock|remote & AUTH_MODE=dev|platform",
)

app.include_router(tool_proxy.router)
app.mount("/internal/mcp", tool_proxy.endpoint)

_cors_origins = list(settings.cors_allowed_origins)
_cors_regex = (
    None
    if settings.auth_mode == "platform" or _cors_origins
    else r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_origin_regex=_cors_regex,
    allow_credentials=bool(_cors_origins or _cors_regex),
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.exception_handler(PlatformApiError)
async def platform_api_error_handler(_request: Request, exc: PlatformApiError):
    return error_response(exc.status_code, exc.code, exc.message, exc.detail)


# ==================== Request Schemas ====================


class CreateConversationBody(BaseModel):
    profile: str
    title: Optional[str] = None
    source_type: str = "manual"  # manual | alert | ticket
    source_id: Optional[str] = None
    initial_context: Optional[str] = None


class CreateProfileBody(BaseModel):
    name: str
    display_name: str
    description: str = ""
    tier: str = "on_demand"  # resident | on_demand
    task_concurrency_limit: int = 3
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


class CreateSwarmBody(BaseModel):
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


class SwarmCommentBody(BaseModel):
    content: str
    task_id: Optional[str] = None


class SwarmControlBody(BaseModel):
    action: str  # rename | cancel | retry | archive | restore
    title: Optional[str] = None


class SwarmTemplateBody(BaseModel):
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
    default_timeout_sec: int = 1800
    variables: List[Dict[str, Any]] = []


class SingleTaskTemplateBody(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "事件研判"
    description: str = ""
    default_agent: str = "incident-triage"
    default_title: str = ""
    default_goal: str = ""
    default_boundaries: str = ""
    default_criteria: List[Dict[str, str]] = []
    default_output_schema: Dict[str, Any] = {}
    default_timeout_sec: int = 600
    variables: List[Dict[str, Any]] = []


class SingleTaskSubmitBody(BaseModel):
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


# ==================== Health & Platform Meta ====================


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "version": "1.2.0",
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        "bridge_mode": settings.bridge_mode,
        "auth_mode": settings.auth_mode,
        "bridge_base_url": settings.bridge_base_url if settings.bridge_mode == "remote" else "in-memory-mock",
        "agno_locked_version": "3.3.3",
        "openviking_locked_version": settings.openviking_locked_version,
    }


@app.get("/api/v1/me")
async def get_me(user: CurrentUser = Depends(get_current_user)):
    return {
        "user": user.model_dump(),
        "bridge_mode": settings.bridge_mode,
        "auth_mode": settings.auth_mode,
        "max_upload_mb": settings.max_upload_mb,
    }


# ==================== 1. Workbench Agents & Conversations ====================


@app.get("/api/v1/agents")
async def list_agents(
    request: Request,
    enabled: bool = Query(default=True),
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await profile_request(request, "/api/v1/agents", user)
    agents = mock_bridge.list_enabled_agents() if enabled else mock_bridge.list_profiles()
    return {"items": agents}


@app.get("/api/v1/conversations")
async def list_conversations(
    request: Request,
    include_archived: bool = Query(default=False),
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/conversations", user)
    return {"items": mock_bridge.list_conversations(user, include_archived=include_archived)}


@app.post("/api/v1/conversations")
async def create_conversation(
    request: Request,
    body: CreateConversationBody,
    user: CurrentUser = Depends(get_current_user),
):
    # Platform backend resolves alert/ticket deep-link context from platform MySQL before forwarding
    title = body.title
    initial_context = body.initial_context
    if body.source_type in ("alert", "ticket", "incident") and body.source_id and not initial_context:
        resolved = await resolve_deeplink_context(body.source_type, body.source_id, user)
        title = title or resolved["title"]
        initial_context = resolved["context_markdown"]

    if settings.bridge_mode == "remote":
        response = await proxy_rest(
            request,
            "/api/v1/conversations",
            user,
            override_json={
                "profile": body.profile,
                "title": title,
                "source_type": body.source_type,
                "source_id": body.source_id,
                "initial_context": initial_context,
            },
        )

        if response.status_code >= 300:
            return response
        conv = json.loads(response.body)["conversation"]
    else:
        conv = mock_bridge.create_conversation(
            user=user, profile_name=body.profile, title=title, source_type=body.source_type,
            source_id=body.source_id, initial_context=initial_context,
        )
        response = {"conversation": conv}

    if body.source_type == "incident" and body.source_id:
        try:
            incident_service.add_link(
                body.source_id,
                link_type="conversation",
                target_id=conv["id"],
                title=conv.get("title") or f"事件研判对话 ({body.profile})",
                meta={"profile": body.profile},
                operator=user.user_id,
                auto_advance_status="triaging",
                timeline_summary=f"发起事件研判对话（智能体：{body.profile}，会话 {conv['id']}）",
            )
        except Exception:
            pass
    return response


@app.patch("/api/v1/conversations/{conversation_id}/archive")
async def archive_conversation(
    request: Request,
    conversation_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/conversations/{conversation_id}/archive", user)
    conv = mock_bridge.get_conversation_owned(conversation_id, user)
    conv["archived"] = True
    return {"conversation": conv}


@app.get("/api/v1/conversations/{conversation_id}/messages")
async def get_conversation_messages(
    request: Request,
    conversation_id: str,
    after_seq: int = Query(default=0),
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/conversations/{conversation_id}/messages", user)
    items = mock_bridge.get_messages(conversation_id, after_seq, user)
    conv = mock_bridge.get_conversation_owned(conversation_id, user)
    return {"items": items, "last_seq": conv["last_seq"]}


@app.get("/api/v1/messages/{message_id}/tool-output")
async def get_tool_output(
    request: Request,
    message_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/messages/{message_id}/tool-output", user)
    output = mock_bridge.tool_full_outputs.get(message_id)
    if output is None:
        raise_api_error(404, ErrorCode.NOT_FOUND, "未找到该工具调用的全文结果")
    return {"message_id": message_id, "output": output}


# ==================== 1b. WebSocket 1:1 Passthrough ====================


@app.websocket("/ws/v1/conversations/{conversation_id}")
async def conversation_ws(
    websocket: WebSocket,
    conversation_id: str,
    after_seq: int = Query(default=0),
):
    try:
        user = await get_current_ws_user(websocket)
    except PlatformApiError as exc:
        await websocket.accept()
        await websocket.send_json(
            {"seq": after_seq, "type": "error", "code": exc.code, "message": exc.message}
        )
        await websocket.close(code=1008)
        return

    if settings.bridge_mode == "remote":
        await proxy_ws_1to1(websocket, conversation_id, after_seq, user)
    else:
        await mock_bridge.handle_mock_ws(websocket, conversation_id, after_seq, user)


# ==================== 2. Profiles (1 Agent = 1 Profile) ====================


@app.get("/api/v1/profiles")
async def list_profiles(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await profile_request(request, "/api/v1/profiles", user)
    return {"items": mock_bridge.list_profiles()}


@app.get("/api/v1/profiles/native")
async def list_native_profiles(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/profiles/native", user)
    return mock_bridge.list_native_profiles()


@app.post("/api/v1/profiles")
async def create_profile(
    request: Request,
    body: CreateProfileBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await profile_request(request, "/api/v1/profiles", user, body)
    profile = mock_bridge.create_profile(body.model_dump(), user)
    return {
        "profile": profile,
        "creation_mode": body.creation_mode,
        "source_ref": body.source_ref,
        "derive_channel": "mock",
        "direct_reference": False,
        "installed_skills": [],
    }


@app.get("/api/v1/profiles/{name}/upstream-diff")
async def get_profile_upstream_diff(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}/upstream-diff", user)
    return {"diff": mock_bridge.get_profile_upstream_diff(name)}


@app.post("/api/v1/profiles/{name}/upstream-sync")
async def sync_profile_upstream(
    request: Request,
    name: str,
    body: UpstreamSyncBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}/upstream-sync", user)
    return mock_bridge.sync_profile_upstream(name, body.model_dump(), user)


@app.post("/api/v1/profiles/{name}/upstream-action")
async def perform_profile_upstream_action(
    request: Request,
    name: str,
    body: UpstreamActionBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}/upstream-action", user)
    return mock_bridge.perform_profile_upstream_action(name, body.action, user)


@app.get("/api/v1/profiles/{name}")
async def get_profile(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}", user)
    return {"profile": mock_bridge.get_profile(name)}


@app.patch("/api/v1/profiles/{name}")
async def update_profile(
    request: Request,
    name: str,
    body: UpdateProfileBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}", user, body)
    profile = mock_bridge.update_profile(name, body.model_dump(exclude_unset=True), user)
    return {"profile": profile}


@app.put("/api/v1/profiles/{name}/prompts")
async def update_prompts(
    request: Request,
    name: str,
    body: UpdatePromptsBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}/prompts", user)
    profile = mock_bridge.update_profile(name, body.model_dump(), user)
    return {"profile": profile}


@app.delete("/api/v1/profiles/{name}")
async def delete_profile(
    request: Request,
    name: str,
    delete_files: bool = Query(default=False),
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}", user)
    mock_bridge.delete_profile(name, user)
    return {"ok": True, "action": "deleted" if delete_files else "deleted", "direct_reference": False}


@app.post("/api/v1/profiles/{name}/restart")
async def restart_profile(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await profile_request(request, f"/api/v1/profiles/{name}/restart", user)
    profile = mock_bridge.restart_profile(name, user)
    return {"profile": profile}


# ==================== 3. Skills (OpenViking Shared + Machine/Profile) ====================


@app.get("/api/v1/skills/shared")
async def list_shared_skills(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/skills/shared", user)
    return {"items": mock_bridge.shared_skills}


@app.post("/api/v1/skills/shared/{name}")
async def create_shared_skill(
    request: Request,
    name: str,
    body: SharedSkillBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/skills/shared/{name}", user)
    skill = mock_bridge.create_or_update_shared_skill(name, body.model_dump(), user, is_create=True)
    return {"skill": skill}


@app.put("/api/v1/skills/shared/{name}")
async def update_shared_skill(
    request: Request,
    name: str,
    body: SharedSkillBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/skills/shared/{name}", user)
    skill = mock_bridge.create_or_update_shared_skill(name, body.model_dump(), user, is_create=False)
    return {"skill": skill}


@app.delete("/api/v1/skills/shared/{name}")
async def delete_shared_skill(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/skills/shared/{name}", user)
    mock_bridge.delete_shared_skill(name, user)
    return {"ok": True}


@app.get("/api/v1/skills/machine")
async def list_machine_skills(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/skills/machine", user)
    return {"items": mock_bridge.machine_skills}


@app.post("/api/v1/profiles/{name}/skills/sync")
async def sync_profile_skills(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/skills/sync", user)
    return mock_bridge.sync_profile_skills(name, user)


# ==================== 4. Tools, MCP Gateway & Per-Profile MCP ====================


@app.get("/api/v1/mcp-gateway/catalog")
async def get_mcp_gateway_catalog(
    request: Request,
    service_type: Optional[str] = Query(default=None),
    network_zone: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        await policy().bootstrap()
        return policy().view(service_type=service_type, network_zone=network_zone, risk_level=risk_level, query=q)
    return mock_bridge.get_mcp_gateway_catalog(
        service_type=service_type,
        network_zone=network_zone,
        risk_level=risk_level,
        query=q,
    )


@app.post("/api/v1/mcp-gateway/sync")
async def sync_mcp_gateway_catalog(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    if user.role not in ("platform_admin", "agent_admin"):
        raise_api_error(403, ErrorCode.FORBIDDEN, "仅管理员可执行内部 MCP Gateway 目录刷新同步")
    if settings.bridge_mode == "remote":
        await policy().sync()
        policy().audit(user.user_id,"global","","","sync")
        return policy().view()
    return mock_bridge.sync_mcp_gateway_catalog(user)


class GatewayAgentSwitch(BaseModel):
    tool_name: str
    enabled: bool


@app.patch("/api/v1/mcp-gateway/tools/agent-access")
async def set_gateway_agent_access(body: GatewayAgentSwitch, user: CurrentUser = Depends(get_current_user)):
    require_platform_admin(user)
    if settings.bridge_mode != "remote":
        raise_api_error(400, ErrorCode.BAD_REQUEST, "离线模拟模式未启用网关代理")
    policy().toggle(body.tool_name, body.enabled, user.user_id)
    return policy().view()


@app.post("/api/v1/mcp-gateway/tools/test")
async def test_mcp_gateway_tool(
    request: Request,
    body: TestGatewayToolBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        tool = next((t for t in policy().catalog()["tools"] if t["name"] == body.tool_name),None)
        if not tool:
            raise_api_error(404, ErrorCode.NOT_FOUND, "工具不存在")
        if tool["risk_level"] == "high" and not body.confirm_high_risk:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请确认高风险工具操作")
        result = await gateway.call_tool(body.tool_name,body.arguments,profile_name=f"admin-test:{user.user_id}")
        policy().audit(user.user_id,"admin-test","",body.tool_name,"ok" if result["ok"] else "error",result["latency_ms"])
        return result
    return mock_bridge.test_mcp_gateway_tool(
        body.tool_name, body.arguments, body.confirm_high_risk, user
    )


@app.get("/api/v1/toolsets/metadata")
async def list_toolset_metadata(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/toolsets/metadata", user)
    return {"items": mock_bridge.toolsets_metadata}


@app.patch("/api/v1/toolsets/metadata")
async def update_toolset_metadata(
    request: Request,
    body: UpdateToolsetMetaBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/toolsets/metadata", user)
    item = mock_bridge.update_toolset_metadata(
        body.toolset_id, body.model_dump(exclude_unset=True), user
    )
    return {"item": item}


@app.get("/api/v1/profiles/{name}/mcp-servers")
async def list_profile_mcp(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/mcp-servers", user)
    p = mock_bridge.get_profile(name)
    return {"items": p["mcp_servers"]}


@app.post("/api/v1/profiles/{name}/mcp-servers")
async def add_profile_mcp(
    request: Request,
    name: str,
    body: CreateMcpBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/mcp-servers", user)
    server = mock_bridge.add_mcp_server(name, body.model_dump(), user)
    return {"server": server}


@app.delete("/api/v1/profiles/{name}/mcp-servers/{mcp_id}")
async def delete_profile_mcp(
    request: Request,
    name: str,
    mcp_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/mcp-servers/{mcp_id}", user)
    mock_bridge.delete_mcp_server(name, mcp_id, user)
    return {"ok": True}


@app.post("/api/v1/profiles/{name}/mcp-servers/{mcp_id}/test")
async def test_profile_mcp(
    request: Request,
    name: str,
    mcp_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/mcp-servers/{mcp_id}/test", user)
    p = mock_bridge.get_profile(name)
    srv = next((m for m in p["mcp_servers"] if m["id"] == mcp_id), None)
    if not srv:
        raise_api_error(404, ErrorCode.NOT_FOUND, "MCP 配置不存在")
    return {
        "ok": True,
        "latency_ms": 42,
        "discovered_tools": srv["tools"],
    }


@app.post("/api/v1/profiles/{name}/mcp-servers/copy")
async def copy_profile_mcp(
    request: Request,
    name: str,
    body: CopyMcpBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/mcp-servers/copy", user)
    return mock_bridge.copy_mcp_server(name, body.mcp_id, body.target_profiles, user)


# ==================== 5. OpenViking Knowledge Bases & Per-Agent Memory ====================


@app.get("/api/v1/knowledge-bases")
async def list_kbs(request: Request, user: CurrentUser = Depends(get_current_user)):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/knowledge-bases", user)
    return {"items": mock_bridge.knowledge_bases}


@app.post("/api/v1/knowledge-bases")
async def create_kb(
    request: Request,
    body: CreateKbBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/knowledge-bases", user)
    return {"knowledge_base": mock_bridge.create_kb(body.model_dump(), user)}


@app.delete("/api/v1/knowledge-bases/{kb_id}")
async def delete_kb(
    request: Request,
    kb_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/knowledge-bases/{kb_id}", user)
    return mock_bridge.delete_kb(kb_id, user)


@app.post("/api/v1/knowledge-bases/{kb_id}/documents")
async def upload_kb_document(
    request: Request,
    kb_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/knowledge-bases/{kb_id}/documents", user)

    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请求体必须是合法 JSON")
        raw_filename = str((body or {}).get("filename") or "").strip()
        raw_content = (body or {}).get("content")
        if not raw_filename:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请填写 Markdown 文档名称")
        if not isinstance(raw_content, str) or not raw_content.strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请粘贴非空的 Markdown 文档内容")
        stem, ext = os.path.splitext(os.path.basename(raw_filename))
        if not ext:
            safe_name = f"{os.path.basename(raw_filename)}.md"
        elif ext.lower() != ".md" or not stem.strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "现阶段仅支持 Markdown (.md) 文档")
        else:
            safe_name = os.path.basename(raw_filename)
        total = len(raw_content.encode("utf-8"))
        if total > settings.max_upload_bytes:
            raise_api_error(
                413,
                ErrorCode.FILE_TOO_LARGE,
                f"文档超过单文档上限（{settings.max_upload_mb} MB）",
            )
        doc = mock_bridge.add_kb_document(kb_id, safe_name, total, user)
        return {"document": doc}

    form = await request.form()
    file = form.get("file")
    if file is None or not hasattr(file, "read"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "请提交 Markdown 文档内容（JSON）或 .md 文件")
    fname = getattr(file, "filename", None) or "untitled.md"
    if not fname.lower().endswith(".md"):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "现阶段仅支持 Markdown (.md) 文档")

    # Stream-read in chunks to enforce MAX_UPLOAD_MB without loading oversized files
    total = 0
    while True:
        chunk = await file.read(1024 * 256)
        if not chunk:
            break
        total += len(chunk)
        if total > settings.max_upload_bytes:
            raise_api_error(
                413,
                ErrorCode.FILE_TOO_LARGE,
                f"文件超过单文件上传上限（{settings.max_upload_mb} MB）",
            )
    doc = mock_bridge.add_kb_document(kb_id, fname, total, user)
    return {"document": doc}


@app.delete("/api/v1/knowledge-bases/{kb_id}/documents/{doc_id}")
async def delete_kb_document(
    request: Request,
    kb_id: str,
    doc_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/knowledge-bases/{kb_id}/documents/{doc_id}", user)
    mock_bridge.delete_kb_document(kb_id, doc_id)
    return {"ok": True}


@app.post("/api/v1/knowledge-bases/{kb_id}/reindex")
async def reindex_kb(
    request: Request, kb_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/knowledge-bases/{kb_id}/reindex", user)
    return {"ok": True, "kb_id": kb_id, "message": "OpenViking 已触发增量重索引"}


@app.post("/api/v1/knowledge-bases/recall")
async def recall_kb(
    request: Request,
    body: RecallBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/knowledge-bases/recall", user)
    return {"hits": mock_bridge.recall_kb(body.query, body.profile)}


@app.post("/api/v1/knowledge-bases/overview")
async def overview_kb(
    request: Request,
    body: KbUriBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/knowledge-bases/overview", user)
    return mock_bridge.overview_kb(body.uri, body.profile)


@app.post("/api/v1/knowledge-bases/read")
async def read_kb(
    request: Request,
    body: KbUriBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/knowledge-bases/read", user)
    return mock_bridge.read_kb(body.uri, body.profile)


@app.get("/api/v1/profiles/{name}/memories")
async def list_profile_memories(
    request: Request, name: str, user: CurrentUser = Depends(get_current_user)
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/memories", user)
    mock_bridge.get_profile(name)
    return {
        "profile": name,
        "viking_uri": f"viking://user/{name}/memories/",
        "items": mock_bridge.agent_memories.get(name, []),
    }


@app.delete("/api/v1/profiles/{name}/memories/{memory_id}")
async def delete_profile_memory(
    request: Request,
    name: str,
    memory_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    require_manage_profile(user, name)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/profiles/{name}/memories/{memory_id}", user)
    items = mock_bridge.agent_memories.get(name, [])
    mock_bridge.agent_memories[name] = [m for m in items if m["id"] != memory_id]
    return {"ok": True}


# ==================== 6. Models & Write-Only Providers ====================


@app.get("/api/v1/providers")
async def list_providers(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/providers", user)
    return {"items": mock_bridge.providers}


@app.post("/api/v1/providers/apply")
async def apply_provider(
    request: Request,
    body: ApplyProviderBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/providers/apply", user)
    return mock_bridge.apply_provider_secret(
        body.provider_id, body.api_key, body.base_url, body.target_profiles, user
    )


# ==================== 7. Single-Shot Runs & Tasks (Agno) ====================


def _mock_task_to_run(task: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "run_id": task["task_id"],
        "runtime_protocol": "agno",
        **task,
    }


@app.get("/api/v1/runs")
async def list_runs(
    request: Request,
    agent: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/runs", user)
    items = [_mock_task_to_run(x) for x in mock_bridge.tasks.values()]
    items.sort(key=lambda x: x["created_at"], reverse=True)
    if agent:
        items = [x for x in items if x["agent"] == agent]
    if status:
        items = [x for x in items if x["status"] == status]
    return {"items": items[:limit]}


@app.post("/api/v1/runs")
async def create_run(
    request: Request,
    body: CreateRunBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    clamped_timeout = min(1800, max(5, int(body.timeout_sec)))
    if settings.bridge_mode == "remote":
        if body.stream:
            return await proxy_sse(
                request,
                "/api/v1/runs",
                user,
                override_json=body.model_dump(),
                timeout_sec=float(clamped_timeout + 30),
            )
        return await proxy_rest(
            request,
            "/api/v1/runs",
            user,
            override_json=body.model_dump(),
            timeout_sec=float(clamped_timeout + 30) if body.wait else 120.0,
        )

    status_code, task = mock_bridge.submit_task(body.model_dump(), user)
    run_obj = _mock_task_to_run(task)
    if body.stream:
        async def _mock_sse():
            yield f"id: 1\nevent: run.started\ndata: {json.dumps({'seq': 1, 'event': 'run.started', 'run_id': run_obj['run_id'], 'agent': run_obj['agent']}, ensure_ascii=False)}\n\n"
            yield f"id: 2\nevent: run.completed\ndata: {json.dumps({'seq': 2, 'event': 'run.completed', 'run_id': run_obj['run_id'], 'run': run_obj}, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _mock_sse(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Run-Id": run_obj["run_id"]},
        )
    return JSONResponse(status_code=200 if body.wait else status_code, content={"run": run_obj})


@app.get("/api/v1/runs/{run_id}")
async def get_run(
    request: Request, run_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/runs/{run_id}", user)
    task = mock_bridge.tasks.get(run_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "运行任务不存在")
    return {"run": _mock_task_to_run(task)}


@app.get("/api/v1/runs/{run_id}/events")
async def stream_run_events(
    request: Request, run_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_sse(request, f"/api/v1/runs/{run_id}/events", user)
    task = mock_bridge.tasks.get(run_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "运行任务不存在")
    run_obj = _mock_task_to_run(task)

    async def _mock_sse():
        yield f"id: 1\nevent: run.completed\ndata: {json.dumps({'seq': 1, 'event': 'run.completed', 'run_id': run_id, 'run': run_obj}, ensure_ascii=False)}\n\n"

    return StreamingResponse(
        _mock_sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Run-Id": run_id},
    )


@app.post("/api/v1/runs/{run_id}/cancel")
async def cancel_run(
    request: Request, run_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/runs/{run_id}/cancel", user)
    return {"run": _mock_task_to_run(mock_bridge.cancel_task(run_id))}


@app.get("/api/v1/tasks")
async def list_tasks(request: Request, user: CurrentUser = Depends(get_current_user)):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/tasks", user)
    items = list(mock_bridge.tasks.values())
    items.sort(key=lambda x: x["created_at"], reverse=True)
    return {"items": items}


@app.post("/api/v1/tasks")
async def submit_task(
    request: Request,
    body: SubmitTaskBody,
    user: CurrentUser = Depends(get_current_user),
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/tasks", user)
    status_code, task = mock_bridge.submit_task(body.model_dump(), user)
    return JSONResponse(status_code=status_code, content={"task": task})


@app.get("/api/v1/tasks/{task_id}")
async def get_task(
    request: Request, task_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/tasks/{task_id}", user)
    task = mock_bridge.tasks.get(task_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "任务不存在")
    return {"task": task}


@app.post("/api/v1/tasks/{task_id}/cancel")
async def cancel_task(
    request: Request, task_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/tasks/{task_id}/cancel", user)
    return {"task": mock_bridge.cancel_task(task_id)}


# ==================== 8. Runtime Processes, Snapshots & Audits ====================


@app.get("/api/v1/runtime/processes")
async def list_runtime_processes(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/runtime/processes", user)
    items = [
        {
            "profile": p["name"],
            "display_name": p["display_name"],
            "tier": p["tier"],
            "task_concurrency_limit": p["task_concurrency_limit"],
            **p["runtime"],
        }
        for p in mock_bridge.profiles.values()
    ]
    return {
        "max_processes": mock_bridge.max_processes,
        "idle_timeout_min": mock_bridge.idle_timeout_min,
        "runtime_version": "Agno 3.3.3",
        "openviking": {
            "mode": "mock",
            "status": "mock",
            "url": "in-memory-mock",
            "version": settings.openviking_locked_version,
        },
        "items": items,
    }


@app.get("/api/v1/snapshots")
async def list_snapshots(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/snapshots", user)
    return {"items": mock_bridge.snapshots}


@app.post("/api/v1/snapshots/{snapshot_id}/rollback")
async def rollback_snapshot(
    request: Request, snapshot_id: str, user: CurrentUser = Depends(get_current_user)
):
    require_platform_admin(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/snapshots/{snapshot_id}/rollback", user)
    return mock_bridge.rollback_snapshot(snapshot_id, user)


@app.get("/api/v1/audit/permissions")
async def list_permission_audit(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/audit/permissions", user)
    return {"items": mock_bridge.permission_logs}


@app.get("/api/v1/audit/management")
async def list_mgmt_audit(
    request: Request, user: CurrentUser = Depends(get_current_user)
):
    require_manage_profile(user)
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/audit/management", user)
    return {"items": mock_bridge.mgmt_audits}


# ==================== 9. Multi-Agent Kanban Swarm Center (v2.2) ====================


@app.get("/api/v1/swarms/templates")
async def list_swarm_templates(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/swarms/templates", user)
    return {"items": mock_bridge.list_swarm_templates()}


@app.post("/api/v1/swarms/templates")
async def create_swarm_template_auto(
    request: Request,
    body: SwarmTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/swarms/templates", user)
    item = mock_bridge.save_swarm_template(body.id or "", body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.post("/api/v1/swarms/templates/{template_id}")
async def create_swarm_template(
    request: Request,
    template_id: str,
    body: SwarmTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/templates/{template_id}", user)
    item = mock_bridge.save_swarm_template(template_id, body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.put("/api/v1/swarms/templates/{template_id}")
async def update_swarm_template(
    request: Request,
    template_id: str,
    body: SwarmTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/templates/{template_id}", user)
    item = mock_bridge.save_swarm_template(template_id, body.model_dump(exclude_unset=True), is_create=False)
    return {"template": item}


@app.delete("/api/v1/swarms/templates/{template_id}")
async def delete_swarm_template(
    request: Request,
    template_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/templates/{template_id}", user)
    mock_bridge.delete_swarm_template(template_id)
    return {"ok": True, "deleted": True}


@app.get("/api/v1/swarms/prefill")
async def get_swarm_prefill(
    request: Request,
    source_type: Optional[str] = None,
    source_id: Optional[str] = None,
    source_url: Optional[str] = None,
    parent_swarm_id: Optional[str] = None,
    template_id: Optional[str] = None,
    user: CurrentUser = Depends(get_current_user),
):
    alert_ctx: Optional[Dict[str, str]] = None
    if source_type == "alert" and source_id:
        alert_ctx = await resolve_deeplink_context("alert", source_id, user=user)

    if settings.bridge_mode == "remote":
        res = await proxy_rest(request, "/api/v1/swarms/prefill", user)
        if res.status_code != 200:
            return res
        data = json.loads(res.body.decode("utf-8"))
    else:
        tpl = mock_bridge.get_swarm_template(template_id or "tpl-incident-triage")
        raw_scope = tpl.get("default_scope") or {}
        data = {
            "template_id": tpl["id"],
            "template": tpl,
            "title": "",
            "goal": tpl.get("default_goal", "") if template_id else "",
            "background": tpl.get("default_background", "") if template_id else "",
            "source_type": source_type or "manual",
            "source_id": source_id or "",
            "source_url": source_url or "",
            "related_objects": list(raw_scope.get("targets") or []),
            "parent_swarm_ids": [parent_swarm_id] if parent_swarm_id else [],
            "criteria": [dict(c) for c in (tpl.get("default_criteria") or [])],
            "scope": {
                "tenant": str(raw_scope.get("tenant") or "default"),
                "targets": list(raw_scope.get("targets") or []),
                "time_window": str(raw_scope.get("time_window") or "近 24 小时"),
                "constraints_note": str(raw_scope.get("constraints_note") or "") if template_id else "",
            },
        }

    if alert_ctx and source_id:
        tpl_obj = data.get("template") or {}
        tpl_name = tpl_obj.get("name") or "事件协作研判"
        data["title"] = alert_ctx.get("title") or (
            f"{tpl_name} · {source_id}" if template_id else f"事件协作研判 · {source_id}"
        )
        alert_bg = alert_ctx.get("context_markdown") or data.get("background", "")
        tpl_bg = (tpl_obj.get("default_background") or "").strip() if template_id else ""
        data["background"] = (
            f"{alert_bg}\n\n{tpl_bg}" if (tpl_bg and tpl_bg not in alert_bg) else alert_bg
        )
        data["goal"] = (
            f"【{tpl_name}】针对告警 {source_id}：{tpl_obj['default_goal']}"
            if (template_id and tpl_obj.get("default_goal"))
            else f"研判告警 {source_id} 是否涉及账号或主机失陷，确认受影响对象并给出证据引用与缺口说明。"
        )
        objs = [source_id]
        for m in re.findall(r"`([a-zA-Z0-9._:-]{4,64})`", alert_bg):
            if m not in objs and len(objs) < 8:
                objs.append(m)
        tpl_scope = tpl_obj.get("default_scope") if isinstance(tpl_obj, dict) else None
        for t_obj in (tpl_scope.get("targets") if isinstance(tpl_scope, dict) else []) or []:
            if t_obj and t_obj not in objs and len(objs) < 8:
                objs.append(t_obj)
        data["related_objects"] = objs
        if isinstance(data.get("scope"), dict):
            data["scope"]["targets"] = objs
    return data


@app.get("/api/v1/swarms")
async def list_swarms(
    request: Request,
    view: str = "active",
    q: Optional[str] = None,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/swarms", user)
    return mock_bridge.list_mock_swarms(view=view, q=q)


@app.post("/api/v1/swarms")
async def create_swarm(
    request: Request,
    body: CreateSwarmBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/swarms", user)
    item = mock_bridge.create_mock_swarm(body.model_dump(), user, status="completed")
    return JSONResponse(status_code=201, content={"swarm": item})


@app.post("/api/v1/swarms/execute")
async def execute_swarm_sync(
    request: Request,
    body: CreateSwarmBody,
    user: CurrentUser = Depends(get_current_user),
):
    clamped = min(3600, max(60, int(body.timeout_sec or 1800)))
    wait_budget = float(clamped + 630)
    if settings.bridge_mode == "remote":
        return await proxy_rest(
            request,
            "/api/v1/swarms/execute",
            user,
            timeout_sec=wait_budget,
        )
    return await mock_bridge.execute_swarm_sync(body.model_dump(), user)


@app.get("/api/v1/swarms/{swarm_id}")
async def get_swarm_detail(
    request: Request,
    swarm_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/{swarm_id}", user)
    detail = mock_bridge.swarms.get(swarm_id)
    if not detail:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
    return {"swarm": detail}


@app.get("/api/v1/swarms/{swarm_id}/nodes/{task_id}/log")
async def get_swarm_node_log(
    request: Request,
    swarm_id: str,
    task_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(
            request, f"/api/v1/swarms/{swarm_id}/nodes/{task_id}/log", user
        )
    raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到节点日志 [{task_id}]")


@app.post("/api/v1/swarms/{swarm_id}/comments")
async def post_swarm_comment(
    request: Request,
    swarm_id: str,
    body: SwarmCommentBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/{swarm_id}/comments", user)
    detail = mock_bridge.swarms.get(swarm_id)
    if not detail:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
    detail.setdefault("timeline", []).append(
        {"ts": "now", "kind": "comment", "actor": user.user_id, "message": body.content}
    )
    return {"swarm": detail}


@app.post("/api/v1/swarms/{swarm_id}/control")
async def control_swarm(
    request: Request,
    swarm_id: str,
    body: SwarmControlBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/swarms/{swarm_id}/control", user)
    detail = mock_bridge.swarms.get(swarm_id)
    if not detail:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
    if body.action == "rename" and body.title:
        detail["title"] = body.title.strip()
    elif body.action == "cancel":
        detail["status"] = "cancelled"
    elif body.action == "archive":
        detail["archived_at"] = "now"
    elif body.action == "restore":
        detail["archived_at"] = None
    return {"swarm": detail}


# ==================== 10. Single-Shot Task Center & Sync API (v3.0) ====================


@app.get("/api/v1/single-tasks/templates")
async def list_single_task_templates(
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/single-tasks/templates", user)
    return {"items": mock_bridge.list_single_task_templates()}


@app.post("/api/v1/single-tasks/templates")
async def create_single_task_template_auto(
    request: Request,
    body: SingleTaskTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/single-tasks/templates", user)
    item = mock_bridge.save_single_task_template(body.id or "", body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.post("/api/v1/single-tasks/templates/{template_id}")
async def create_single_task_template(
    request: Request,
    template_id: str,
    body: SingleTaskTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/single-tasks/templates/{template_id}", user)
    item = mock_bridge.save_single_task_template(template_id, body.model_dump(), is_create=True)
    return JSONResponse(status_code=201, content={"template": item})


@app.put("/api/v1/single-tasks/templates/{template_id}")
async def update_single_task_template(
    request: Request,
    template_id: str,
    body: SingleTaskTemplateBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/single-tasks/templates/{template_id}", user)
    item = mock_bridge.save_single_task_template(
        template_id, body.model_dump(exclude_unset=True), is_create=False
    )
    return {"template": item}


@app.delete("/api/v1/single-tasks/templates/{template_id}")
async def delete_single_task_template(
    request: Request,
    template_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/single-tasks/templates/{template_id}", user)
    mock_bridge.delete_single_task_template(template_id)
    return {"ok": True, "deleted": True}


@app.get("/api/v1/single-tasks")
async def list_single_tasks(
    request: Request,
    status: Optional[str] = None,
    agent: Optional[str] = None,
    trigger_source: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=80, ge=1, le=200),
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/single-tasks", user)
    items = [
        _mock_task_to_run(t)
        for t in mock_bridge.list_single_tasks(
            status=status, agent=agent, trigger_source=trigger_source, q=q, limit=limit
        )
    ]
    return {"items": items}


@app.post("/api/v1/single-tasks")
async def submit_single_task(
    request: Request,
    body: SingleTaskSubmitBody,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, "/api/v1/single-tasks", user)
    status_code, task = mock_bridge.submit_single_task(body.model_dump(), user, trigger_source="manual")
    return JSONResponse(status_code=status_code, content={"task": _mock_task_to_run(task)})


@app.post("/api/v1/single-tasks/execute")
async def execute_single_task_sync(
    request: Request,
    body: SingleTaskSubmitBody,
    user: CurrentUser = Depends(get_current_user),
):
    clamped = min(3600, max(5, int(body.timeout_sec or 600)))
    wait_budget = float(clamped + 630)
    if settings.bridge_mode == "remote":
        return await proxy_rest(
            request,
            "/api/v1/single-tasks/execute",
            user,
            timeout_sec=wait_budget,
        )
    task = await mock_bridge.execute_single_task_sync(body.model_dump(), user)
    return {"task": _mock_task_to_run(task)}


@app.get("/api/v1/single-tasks/{task_id}")
async def get_single_task(
    request: Request,
    task_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/single-tasks/{task_id}", user)
    task = mock_bridge.tasks.get(task_id)
    if not task:
        raise_api_error(404, ErrorCode.NOT_FOUND, "单次任务不存在")
    return {"task": _mock_task_to_run(task)}


@app.post("/api/v1/single-tasks/{task_id}/cancel")
async def cancel_single_task(
    request: Request,
    task_id: str,
    user: CurrentUser = Depends(get_current_user),
):
    if settings.bridge_mode == "remote":
        return await proxy_rest(request, f"/api/v1/single-tasks/{task_id}/cancel", user)
    return {"task": _mock_task_to_run(mock_bridge.cancel_task(task_id))}



app.include_router(scheduler_router)
app.include_router(workflow_router)
app.include_router(secops_router)
