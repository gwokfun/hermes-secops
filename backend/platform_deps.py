import hmac
import json
from typing import Any, Dict, List, Optional
from urllib.parse import quote
import httpx
from fastapi import Request, WebSocket
from pydantic import BaseModel

from backend.config import settings
from backend.errors import PlatformApiError, ErrorCode, raise_api_error


class CurrentUser(BaseModel):
    user_id: str
    username: str
    role: str  # "platform_admin" | "agent_admin" | "readonly"
    allowed_profiles: List[str] = []


def _parse_user_from_headers(headers: Dict[str, str]) -> CurrentUser:
    lower = {k.lower(): v for k, v in headers.items()}

    if settings.auth_mode == "dev":
        user_id = lower.get("x-dev-user-id", "analyst-zhang")
        username = lower.get("x-dev-username", "张明（安全运营值班）")
        role = lower.get("x-dev-role", "platform_admin")
        if role not in ("platform_admin", "agent_admin", "readonly"):
            role = "platform_admin"
        allowed_raw = lower.get("x-dev-allowed-profiles", "")
        allowed = [p.strip() for p in allowed_raw.split(",") if p.strip()]
        return CurrentUser(
            user_id=user_id,
            username=username,
            role=role,
            allowed_profiles=allowed,
        )

    # AUTH_MODE == "platform": fail-closed when gateway secret is unconfigured
    if not settings.gateway_shared_secret:
        raise_api_error(
            401,
            ErrorCode.UNAUTHORIZED,
            "生产鉴权模式未配置平台网关共享密钥（PLATFORM_GATEWAY_SECRET）",
        )
    provided_secret = (lower.get("x-platform-gateway-secret") or "").strip()
    if not provided_secret or not hmac.compare_digest(
        provided_secret, settings.gateway_shared_secret
    ):
        raise_api_error(
            401,
            ErrorCode.UNAUTHORIZED,
            "请求未通过受信平台网关鉴权边界",
        )

    user_id = (lower.get("x-platform-user-id") or lower.get("x-user-id") or "").strip()
    if not user_id:
        raise_api_error(
            401,
            ErrorCode.UNAUTHORIZED,
            "未检测到平台登录态，请先登录安全运营平台",
        )
    username = (lower.get("x-platform-username") or user_id).strip()
    role = (lower.get("x-platform-role") or "readonly").strip().lower()
    if role not in ("platform_admin", "agent_admin", "readonly"):
        role = "readonly"
    allowed_raw = lower.get("x-platform-allowed-profiles", "")
    allowed = [p.strip() for p in allowed_raw.split(",") if p.strip()]
    return CurrentUser(
        user_id=user_id,
        username=username,
        role=role,
        allowed_profiles=allowed,
    )


async def get_current_user(request: Request) -> CurrentUser:
    """Thin authentication abstraction (v1.2 §3.1)."""
    return _parse_user_from_headers(dict(request.headers))


async def get_current_ws_user(websocket: WebSocket) -> CurrentUser:
    """Thin WebSocket authentication abstraction (v1.2 §3.1)."""
    headers = dict(websocket.headers)
    if settings.auth_mode == "dev" and "x-dev-user-id" not in {k.lower() for k in headers}:
        q_user = websocket.query_params.get("dev_user")
        if q_user:
            headers["x-dev-user-id"] = q_user
    return _parse_user_from_headers(headers)


def require_manage_profile(user: CurrentUser, profile_name: Optional[str] = None) -> None:
    if user.role == "platform_admin":
        return
    if user.role == "agent_admin":
        if profile_name and profile_name in user.allowed_profiles:
            return
        if not profile_name and len(user.allowed_profiles) > 0:
            return
    raise_api_error(
        403,
        ErrorCode.FORBIDDEN,
        "当前账号无权执行管理变更操作（需要平台管理员或授权的 Agent 管理员角色）",
        {"role": user.role, "profile": profile_name},
    )


def require_platform_admin(user: CurrentUser) -> None:
    if user.role != "platform_admin":
        raise_api_error(
            403,
            ErrorCode.FORBIDDEN,
            "仅平台管理员可执行该操作",
            {"role": user.role},
        )


def build_bridge_headers(user: CurrentUser) -> Dict[str, str]:
    """Service-to-service headers injected by platform backend when forwarding to agent-bridge."""
    return {
        "X-Bridge-Token": settings.bridge_service_token,
        "X-User-Id": user.user_id,
        "X-User-Role": user.role,
        "X-Allowed-Profiles": ",".join(user.allowed_profiles),
    }


def _format_alert_markdown(source_id: str, payload: Dict[str, Any]) -> Dict[str, str]:
    alert = payload.get("alert") if isinstance(payload.get("alert"), dict) else (
        payload.get("data") if isinstance(payload.get("data"), dict) else payload
    )
    alert_id = str(alert.get("id") or alert.get("alert_id") or source_id)
    title_text = str(alert.get("title") or alert.get("rule_name") or alert.get("name") or "").strip()
    severity = str(alert.get("severity") or alert.get("level") or "未知").strip()
    asset = str(
        alert.get("asset")
        or alert.get("host")
        or alert.get("hostname")
        or alert.get("src_ip")
        or ""
    ).strip()
    src_ip = str(alert.get("src_ip") or "").strip()
    dst_ip = str(alert.get("dst_ip") or alert.get("target") or "").strip()
    occurred_at = str(alert.get("occurred_at") or alert.get("created_at") or alert.get("timestamp") or "").strip()
    summary = str(alert.get("summary") or alert.get("description") or "").strip()

    lines = [f"### 关联告警上下文（{alert_id}）"]
    if title_text:
        lines.append(f"- **告警标题/规则**：{title_text}")
    lines.append(f"- **告警级别**：{severity}")
    if occurred_at:
        lines.append(f"- **触发时间**：{occurred_at}")
    if asset:
        lines.append(f"- **受影响资产**：`{asset}`")
    if src_ip and src_ip != asset:
        lines.append(f"- **源地址**：`{src_ip}`")
    if dst_ip:
        lines.append(f"- **目的地址/外联目标**：`{dst_ip}`")
    if summary:
        lines.append(f"- **事件摘要**：{summary}")

    extra_keys = [
        k
        for k in ("process", "command_line", "ioc", "iocs", "tags", "status")
        if alert.get(k) not in (None, "", [], {})
    ]
    for k in extra_keys:
        val = alert[k]
        rendered = json.dumps(val, ensure_ascii=False) if isinstance(val, (dict, list)) else str(val)
        lines.append(f"- **{k}**：{rendered[:400]}")

    lines.append("- **请协助**：结合授权知识库与告警字段输出只读研判结论与核查建议（只查不处置）。")
    return {
        "title": f"告警研判 · {title_text or alert_id}"[:60],
        "context_markdown": "\n".join(lines),
    }


async def resolve_deeplink_context(
    source_type: str,
    source_id: str,
    user: Optional[CurrentUser] = None,
) -> Dict[str, str]:
    """
    Resolve alert/ticket deep-link context from platform Alert API (or dev fallback when unconfigured in dev mode).
    In AUTH_MODE=platform, never fabricates mock alert data when the alert cannot be fetched.
    """
    if source_type == "alert":
        if settings.alert_api_url:
            encoded_id = quote(source_id, safe="")
            if "{alert_id}" in settings.alert_api_url:
                url = settings.alert_api_url.replace("{alert_id}", encoded_id)
            else:
                url = f"{settings.alert_api_url.rstrip('/')}/{encoded_id}"

            req_headers: Dict[str, str] = {"Accept": "application/json"}
            if settings.alert_api_token:
                req_headers["Authorization"] = f"Bearer {settings.alert_api_token}"
            if user:
                req_headers["X-Platform-User-Id"] = user.user_id
                req_headers["X-Platform-Role"] = user.role

            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    res = await client.get(url, headers=req_headers)
            except (httpx.ConnectError, httpx.TimeoutException, httpx.HTTPError) as exc:
                raise_api_error(
                    502,
                    ErrorCode.BRIDGE_UNREACHABLE,
                    f"无法连接平台告警接口读取告警 [{source_id}]",
                    {"source_id": source_id, "error": str(exc)},
                )

            if res.status_code in (401, 403):
                raise_api_error(
                    403,
                    ErrorCode.FORBIDDEN,
                    f"当前账号无权读取告警 [{source_id}]",
                    {"source_id": source_id},
                )
            if res.status_code == 404:
                raise_api_error(
                    404,
                    ErrorCode.NOT_FOUND,
                    f"未找到告警 [{source_id}]，请核对告警编号",
                    {"source_id": source_id},
                )
            if res.status_code >= 400:
                raise_api_error(
                    502,
                    ErrorCode.EXECUTION_FAILED,
                    f"读取平台告警 [{source_id}] 失败（上游 HTTP {res.status_code}）",
                    {"source_id": source_id, "upstream_status": res.status_code},
                )

            try:
                payload = res.json()
            except ValueError:
                raise_api_error(
                    502,
                    ErrorCode.EXECUTION_FAILED,
                    f"平台告警接口返回非 JSON 响应，无法解析告警 [{source_id}]",
                )
            if not isinstance(payload, dict):
                raise_api_error(
                    502,
                    ErrorCode.EXECUTION_FAILED,
                    f"平台告警接口返回格式异常，无法解析告警 [{source_id}]",
                )
            return _format_alert_markdown(source_id, payload)

        if settings.auth_mode == "platform":
            raise_api_error(
                503,
                ErrorCode.AGENT_UNAVAILABLE,
                f"平台告警接口尚未配置（ALERT_API_URL），无法读取告警 [{source_id}]",
                {"source_id": source_id},
            )

        return {
            "title": f"告警研判 · {source_id}",
            "context_markdown": (
                f"### 关联告警上下文（{source_id}）\n"
                f"- **告警级别**：高危（P1）\n"
                f"- **触发规则**：EDR 检测到异常 PowerShell 编码执行并外连未知境外 IP\n"
                f"- **受影响资产**：`prod-app-07.corp.local`（10.20.14.88，业务核心区）\n"
                f"- **外连目标**：`185.220.101.42:443`（首次出现，近 15 分钟建立 14 次连接）\n"
                f"- **请协助**：结合 SIEM 日志、资产画像与威胁情报库输出研判结论与处置建议（只查不处置）。"
            ),
        }

    if source_type == "ticket":
        if settings.auth_mode == "platform":
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                "一期暂未接入工单深链，请从告警入口发起研判会话",
                {"source_type": source_type, "source_id": source_id},
            )
        return {
            "title": f"工单协助 · {source_id}",
            "context_markdown": (
                f"### 关联安全工单上下文（{source_id}）\n"
                f"- **工单类型**：WAF 误报核查与防护策略咨询\n"
                f"- **涉及产品**：边界 WAF 集群（华东一区）\n"
                f"- **现象描述**：财务结算接口 `/api/v2/settlement/export` 触发规则 `942100 (SQLi)` 拦截\n"
                f"- **请协助**：查询产品运维手册与规则配置，评估是否属于业务误报并给出精准加白建议。"
            ),
        }
    if source_type == "incident":
        from backend.services import incident_service
        try:
            return incident_service.build_deeplink_context(source_id)
        except PlatformApiError:
            pass
        return {
            "title": f"事件研判 · {source_id}"[:60],
            "context_markdown": f"### 关联安全事件上下文（{source_id}）\n- 请围绕安全事件 `{source_id}` 开展研判分析并输出处置建议。",
        }

    return {
        "title": f"深链会话 · {source_id}",
        "context_markdown": f"来源对象：`{source_type}:{source_id}`，请基于该对象开展安全分析。",
    }
