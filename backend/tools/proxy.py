"""Stateless Streamable HTTP endpoint. Each invocation requires a live run capability."""

import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import APIRouter, Header, HTTPException
from jsonschema import validate
from mcp import types
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from pydantic import BaseModel, Field
from starlette.requests import Request
from starlette.responses import JSONResponse

from backend.config import settings
from backend.runtime_client import gateway
from backend.tools.policy import alias, policy

router = APIRouter()


@dataclass(frozen=True)
class Run:
    profile: str
    run_id: str
    version: int
    expires: float


# Single Backend process. Restart invalidates outstanding capabilities.
runs: dict[str, Run] = {}


class Issue(BaseModel):
    external_hosts: dict[str, str] = Field(default_factory=dict)
    profile: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")


@router.post("/internal/mcp-token")
async def issue(body: Issue, x_bridge_token: str = Header(default="")):
    expected = settings.bridge_service_token
    if not expected or not secrets.compare_digest(expected, x_bridge_token):
        raise HTTPException(401)
    if settings.auth_mode == "platform" and expected in (
        "dev-bridge-token",
        "REPLACE_WITH_INTERNAL_BRIDGE_TOKEN",
    ):
        raise HTTPException(503, "请配置独立的服务间密钥")
    upstream = (
        (urlsplit(gateway.cfg.mcp_gateway_url).hostname or "").rstrip(".").lower()
    )
    blocked = [
        name
        for name, host in body.external_hosts.items()
        if upstream and host.lower().rstrip(".") == upstream
    ]
    store = policy()
    await store.bootstrap()
    names, version, enabled = store.grants(body.profile)
    now = time.monotonic()
    for key, run in list(runs.items()):
        if run.expires <= now:
            runs.pop(key, None)
    if not enabled or not names or not store.catalog()["tools"]:
        return {"token": None, "blocked": blocked}
    token = secrets.token_urlsafe(32)
    runs[token] = Run(body.profile, uuid4().hex, version, now + 900)
    return {"token": token, "blocked": blocked}


@router.delete("/internal/mcp-token")
async def release(authorization: str = Header(default="")):
    runs.pop(authorization.removeprefix("Bearer "), None)
    return {"ok": True}


def available(run):
    store = policy()
    names, version, enabled = store.grants(run.profile)
    if not enabled or version != run.version or time.monotonic() >= run.expires:
        return {}
    allowed = set(names) - store.disabled()
    result = {}
    for t in store.catalog()["tools"]:
        if t["name"] in allowed:
            key = alias(t["name"])
            if key in result:
                raise ValueError("工具别名冲突")
            result[key] = t
    return result


async def list_tools(ctx, params):
    return types.ListToolsResult(
        tools=[
            types.Tool(
                name=name,
                description=t.get("description") or t["name"],
                inputSchema=t["input_schema"],
            )
            for name, t in available(ctx.request.state.run).items()
        ]
    )


def result(text, failed):
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)], isError=failed
    )


async def call_tool(ctx, params):
    run = ctx.request.state.run
    start = time.monotonic()
    decision = "denied"
    name = params.name[:128]
    try:
        tool = available(run).get(params.name)
        if not tool:
            return result("工具不可用或授权已变更", True)
        name = tool["name"]
        args = params.arguments or {}
        decision = "invalid_arguments"
        validate(args, tool["input_schema"])
        decision = "error"
        response = await gateway.call_tool(name, args, profile_name=run.profile)
        decision = "ok" if response["ok"] else "error"
        return result(response["output_text"], not response["ok"])
    except Exception:
        return result(
            "工具参数无效" if decision == "invalid_arguments" else "网关调用失败", True
        )
    finally:
        policy().audit(
            "agent",
            run.profile,
            run.run_id,
            name,
            decision,
            int((time.monotonic() - start) * 1000),
        )


manager = StreamableHTTPSessionManager(
    Server("secops", on_list_tools=list_tools, on_call_tool=call_tool),
    stateless=True,
    json_response=True,
)


async def endpoint(scope, receive, send):
    request = Request(scope)
    auth = request.headers.get("authorization", "")
    run = runs.get(auth[7:]) if auth.startswith("Bearer ") else None
    if not run or run.expires <= time.monotonic():
        return await JSONResponse({"error": "unauthorized"}, status_code=401)(
            scope, receive, send
        )
    request.state.run = run
    await manager.handle_request(scope, receive, send)
