import asyncio
import inspect
from typing import AsyncIterator, Dict, Optional
import httpx
import websockets
from fastapi import Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse

from backend.config import settings
from backend.errors import ErrorCode, raise_api_error
from backend.platform_deps import CurrentUser, build_bridge_headers

_WS_CONNECT_PARAMS = inspect.signature(websockets.connect).parameters
_WS_HEADERS_KWARG = (
    "additional_headers"
    if "additional_headers" in _WS_CONNECT_PARAMS
    else "extra_headers"
)


async def _bounded_request_stream(
    request: Request, max_bytes: int
) -> AsyncIterator[bytes]:
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise_api_error(
                413,
                ErrorCode.FILE_TOO_LARGE,
                f"上传文件超过平台单文件上限（{settings.max_upload_mb} MB）",
                {"max_upload_mb": settings.max_upload_mb},
            )
        yield chunk


async def proxy_rest(
    request: Request,
    path: str,
    user: CurrentUser,
    override_json: Optional[Dict] = None,
    timeout_sec: float = 120.0,
) -> Response:
    """
    Transparent REST proxy to Runtime container agent-bridge (v1.2 §3.1).
    Streams multipart/form-data without buffering entire uploads in memory.
    """
    url = f"{settings.bridge_base_url}{path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"

    headers = build_bridge_headers(user)
    content_type = request.headers.get("content-type", "")
    is_multipart = content_type.lower().startswith("multipart/form-data")

    if content_type:
        headers["Content-Type"] = content_type

    method = request.method.upper()
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_sec, connect=10.0)) as client:
            if override_json is not None:
                headers["Content-Type"] = "application/json"
                upstream = await client.request(
                    method, url, headers=headers, json=override_json
                )
            elif is_multipart:
                # Stream raw multipart body with strict size cap
                upstream = await client.request(
                    method,
                    url,
                    headers=headers,
                    content=_bounded_request_stream(request, settings.max_upload_bytes),
                )
            elif method in ("GET", "HEAD", "DELETE"):
                upstream = await client.request(method, url, headers=headers)
            else:
                body = await request.body()
                upstream = await client.request(method, url, headers=headers, content=body)
    except httpx.ConnectError as exc:
        raise_api_error(
            502,
            ErrorCode.BRIDGE_UNREACHABLE,
            "无法连接 Runtime 容器内的 agent-bridge 服务",
            {"bridge_base_url": settings.bridge_base_url, "error": str(exc)},
        )
    except httpx.TimeoutException as exc:
        raise_api_error(
            504,
            ErrorCode.EXECUTION_TIMEOUT,
            "请求 agent-bridge 超时",
            {"error": str(exc)},
        )

    resp_headers: Dict[str, str] = {}
    if "content-type" in upstream.headers:
        resp_headers["content-type"] = upstream.headers["content-type"]
    return Response(
        content=upstream.content,
        status_code=upstream.status_code,
        headers=resp_headers,
    )


async def proxy_sse(
    request: Request,
    path: str,
    user: CurrentUser,
    override_json: Optional[Dict] = None,
    timeout_sec: float = 630.0,
) -> Response:
    """
    Transparent Server-Sent Events (SSE) streaming proxy to agent-bridge.
    Propagates error status codes cleanly before streaming starts and forwards
    SSE chunks incrementally without buffering.
    """
    url = f"{settings.bridge_base_url}{path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"

    headers = build_bridge_headers(user)
    method = request.method.upper()
    body_bytes: Optional[bytes] = None
    if override_json is not None:
        headers["Content-Type"] = "application/json"
    elif method not in ("GET", "HEAD", "DELETE"):
        content_type = request.headers.get("content-type", "")
        if content_type:
            headers["Content-Type"] = content_type
        body_bytes = await request.body()

    client = httpx.AsyncClient(timeout=httpx.Timeout(timeout_sec, connect=10.0, read=timeout_sec))
    try:
        req = client.build_request(
            method,
            url,
            headers=headers,
            json=override_json if override_json is not None else None,
            content=body_bytes if override_json is None else None,
        )
        upstream = await client.send(req, stream=True)
    except httpx.ConnectError as exc:
        await client.aclose()
        raise_api_error(
            502,
            ErrorCode.BRIDGE_UNREACHABLE,
            "无法连接 Runtime 容器内的 agent-bridge 服务",
            {"bridge_base_url": settings.bridge_base_url, "error": str(exc)},
        )
    except httpx.TimeoutException as exc:
        await client.aclose()
        raise_api_error(
            504,
            ErrorCode.EXECUTION_TIMEOUT,
            "请求 agent-bridge SSE 流超时",
            {"error": str(exc)},
        )

    if upstream.status_code >= 400:
        content = await upstream.aread()
        resp_headers: Dict[str, str] = {}
        if "content-type" in upstream.headers:
            resp_headers["content-type"] = upstream.headers["content-type"]
        status_code = upstream.status_code
        await upstream.aclose()
        await client.aclose()
        return Response(content=content, status_code=status_code, headers=resp_headers)

    passthrough_headers = {
        "Cache-Control": "no-cache",
        "X-Accel-Buffering": "no",
    }
    if "x-run-id" in upstream.headers:
        passthrough_headers["X-Run-Id"] = upstream.headers["x-run-id"]

    async def _gen() -> AsyncIterator[bytes]:
        try:
            async for chunk in upstream.aiter_bytes():
                if chunk:
                    yield chunk
        finally:
            await upstream.aclose()
            await client.aclose()

    return StreamingResponse(
        _gen(),
        status_code=upstream.status_code,
        media_type=upstream.headers.get("content-type", "text/event-stream"),
        headers=passthrough_headers,
    )


async def proxy_ws_1to1(
    client_ws: WebSocket,
    conversation_id: str,
    after_seq: int,
    user: CurrentUser,
) -> None:
    """
    v1.2 §3.3 1:1 WebSocket transparent passthrough to agent-bridge.
    Platform backend terminates auth & forwards frames without inspecting event payloads.
    """
    await client_ws.accept()
    target_url = (
        f"{settings.bridge_ws_base_url}/ws/v1/conversations/{conversation_id}"
        f"?after_seq={after_seq}"
    )
    bridge_headers = build_bridge_headers(user)
    ws_kwargs = {
        _WS_HEADERS_KWARG: bridge_headers,
        "ping_interval": 20,
        "ping_timeout": 20,
    }

    try:
        async with websockets.connect(
            target_url,
            **ws_kwargs,
        ) as bridge_ws:
            async def client_to_bridge() -> None:
                try:
                    while True:
                        data = await client_ws.receive_text()
                        await bridge_ws.send(data)
                except WebSocketDisconnect:
                    await bridge_ws.close()

            async def bridge_to_client() -> None:
                try:
                    async for message in bridge_ws:
                        if isinstance(message, bytes):
                            await client_ws.send_bytes(message)
                        else:
                            await client_ws.send_text(message)
                except Exception:
                    pass

            done, pending = await asyncio.wait(
                [
                    asyncio.create_task(client_to_bridge()),
                    asyncio.create_task(bridge_to_client()),
                ],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
    except Exception as exc:
        try:
            await client_ws.send_json(
                {
                    "seq": after_seq,
                    "type": "error",
                    "code": ErrorCode.BRIDGE_UNREACHABLE,
                    "message": f"无法建立到 Runtime agent-bridge 的 WebSocket 连接: {exc}",
                }
            )
            await client_ws.close(code=1011)
        except Exception:
            pass
