"""
Internal MCP Gateway Client, Tool Name Parser & Catalog Service.

Connects exclusively to the server-configured `MCP_GATEWAY_URL` via standard
MCP Streamable HTTP JSON-RPC 2.0 (`initialize` / `tools/list` / `tools/call`),
normalizes tool identifiers (`<service>/<func>` and cross-network
`<network_zone>/<service>/<func>` such as `out-net/waf/getlogs`), caches the
discovered catalog in SQLite, and provides safe admin-only smoke invocation.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

from shared.errors import ErrorCode, raise_api_error


@dataclass(frozen=True)
class GatewaySettings:
    mcp_gateway_url: str = os.getenv("MCP_GATEWAY_URL", "").strip()
    mcp_gateway_token: str = os.getenv("MCP_GATEWAY_TOKEN", "").strip()
    mcp_gateway_timeout_sec: float = max(2, float(os.getenv("MCP_GATEWAY_TIMEOUT_SEC","15")))

logger = logging.getLogger("secops.shared.mcp_gateway")

TOOL_NAME_RE = re.compile(r"^(?!out-net/agent/)[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$")

SERVICE_TYPE_META: Dict[str, Dict[str, str]] = {
    "waf": {
        "label": "WAF 应用防火墙",
        "description": "Web 应用防火墙规则核查、拦截日志与跨网边界防护日志查询",
    },
    "siem": {
        "label": "SIEM 告警与日志",
        "description": "安全事件检索、告警时间线关联与网络流会话分析",
    },
    "edr": {
        "label": "EDR 终端检测响应",
        "description": "终端进程树取证、网络连接核查与主机应急隔离能力",
    },
    "cmdb": {
        "label": "CMDB 资产台账",
        "description": "主机/IP 资产归属、安全域定位与业务上下游依赖查询",
    },
    "ti": {
        "label": "威胁情报",
        "description": "IP/域名/样本哈希信誉核验与跨网被动 DNS 解析检索",
    },
    "fw": {
        "label": "边界防火墙",
        "description": "边界及 DMZ 防火墙 NAT 会话与访问控制策略只读查询",
    },
    "vuln": {
        "label": "漏洞与暴露面",
        "description": "资产 CVE 漏洞清单、风险评级与暴露端口核查",
    },
    "soar": {
        "label": "SOAR 编排处置",
        "description": "安全剧本状态查询与受控审批处置动作",
    },
    "dns": {
        "label": "DNS 与域名解析",
        "description": "内外部域名解析日志与异常 DNS 隧道核查",
    },
    "iam": {
        "label": "身份与访问管理",
        "description": "账号登录日志、权限组与特权会话核查",
    },
    "incident": {
        "label": "安全事件中心",
        "description": "原生安全事件与告警读写、IOC 证据沉淀及研判结论（Verdict）回写",
    },
    "general": {
        "label": "通用平台工具",
        "description": "未归入特定安全产品分类的通用 MCP 工具",
    },
}

NETWORK_ZONE_LABELS: Dict[str, str] = {
    "intranet": "本网平台",
    "out-net": "跨网 · 外网 (out-net)",
    "dmz": "跨网 · DMZ (dmz)",
    "cloud": "跨网 · 云上VPC (cloud)",
    "branch": "跨网 · 分支机构 (branch)",
}

_HIGH_RISK_TOKENS = (
    "block",
    "ban",
    "isolate",
    "quarantine",
    "delete",
    "remove",
    "drop",
    "kill",
    "terminate",
    "disable",
    "shutdown",
    "exec",
    "execute",
    "patch",
    "modify",
    "update",
    "write",
    "apply",
    "reset",
)
_MEDIUM_RISK_TOKENS = ("create", "submit", "ticket", "notify", "trigger", "sync", "tag")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def format_service_label(service_type: str) -> str:
    key = (service_type or "general").strip().lower()
    if key in SERVICE_TYPE_META:
        return SERVICE_TYPE_META[key]["label"]
    return f"{key.upper()} 安全服务"


def format_service_desc(service_type: str) -> str:
    key = (service_type or "general").strip().lower()
    if key in SERVICE_TYPE_META:
        return SERVICE_TYPE_META[key]["description"]
    return f"由内部 MCP Gateway 暴露的 {key} 类服务工具"


def format_network_label(zone: str) -> str:
    key = (zone or "intranet").strip().lower()
    if key in NETWORK_ZONE_LABELS:
        return NETWORK_ZONE_LABELS[key]
    return f"跨网 · {zone}"


def mask_gateway_endpoint(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path or "/mcp"
        scheme = parsed.scheme or "http"
        return f"{scheme}://{host}{port}{path}" if host else ""
    except Exception:
        return ""


def parse_gateway_tool_name(raw_name: str) -> Dict[str, Any]:
    """
    Parse canonical Gateway tool names:
      - `<service>/<func>` (e.g. `siem/search_alerts`) -> intranet, service_type=`siem`, function_name=`search_alerts`
      - `<zone>/<service>/<func...>` (e.g. `out-net/waf/getlogs`) -> cross-network zone=`out-net`, service_type=`waf`, function_name=`getlogs`
      - `<func>` fallback -> intranet, service_type=`general`, function_name=`<func>`
    """
    name = (raw_name or "").strip().strip("/")
    parts = [p.strip() for p in name.split("/") if p.strip()]
    if len(parts) >= 3:
        network_zone = parts[0].lower()
        service_type = parts[1].lower()
        function_name = "/".join(parts[2:])
        is_cross_network = network_zone not in ("intranet", "local", "internal", "in-net")
    elif len(parts) == 2:
        network_zone = "intranet"
        service_type = parts[0].lower()
        function_name = parts[1]
        is_cross_network = False
    else:
        network_zone = "intranet"
        service_type = "general"
        function_name = parts[0] if parts else name
        is_cross_network = False

    route_path = (
        f"平台内网 → MCP Gateway → {network_zone} → {service_type}"
        if is_cross_network
        else f"平台内网 → MCP Gateway → {service_type}"
    )
    return {
        "name": name,
        "network_zone": network_zone,
        "network_label": format_network_label(network_zone),
        "is_cross_network": is_cross_network,
        "route_path": route_path,
        "service_type": service_type,
        "service_label": format_service_label(service_type),
        "function_name": function_name,
    }


def infer_tool_risk(raw_tool: Dict[str, Any], function_name: str) -> Tuple[str, bool]:
    annotations = raw_tool.get("annotations") or {}
    if isinstance(annotations, dict):
        explicit = str(annotations.get("riskLevel") or annotations.get("risk_level") or "").strip().lower()
        if explicit in ("low", "medium", "high"):
            ro = bool(annotations.get("readOnlyHint", explicit == "low"))
            return explicit, ro
        if annotations.get("destructiveHint") is True:
            return "high", False
        if annotations.get("readOnlyHint") is True:
            return "low", True

    fname_low = (function_name or "").lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", fname_low) if t]
    if any(tok in _HIGH_RISK_TOKENS for tok in tokens) or any(
        fname_low.startswith(pref) for pref in ("block", "isolate", "delete", "update", "modify", "ban", "drop")
    ):
        return "high", False
    if any(tok in _MEDIUM_RISK_TOKENS for tok in tokens):
        return "medium", False
    return "low", True


def normalize_gateway_tool(raw_tool: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    raw_name = str(raw_tool.get("name") or "").strip()
    if not raw_name or not TOOL_NAME_RE.match(raw_name):
        return None
    parsed = parse_gateway_tool_name(raw_name)
    risk_level, read_only = infer_tool_risk(raw_tool, parsed["function_name"])
    input_schema = raw_tool.get("inputSchema") or raw_tool.get("input_schema") or {
        "type": "object",
        "properties": {},
        "required": [],
    }
    if not isinstance(input_schema, dict):
        input_schema = {"type": "object", "properties": {}, "required": []}
    return {
        **parsed,
        "title": str(raw_tool.get("title") or parsed["name"]),
        "description": str(raw_tool.get("description") or "").strip(),
        "input_schema": input_schema,
        "risk_level": risk_level,
        "read_only": read_only,
    }


def _parse_mcp_http_response(resp: httpx.Response) -> Dict[str, Any]:
    ctype = (resp.headers.get("content-type") or "").lower()
    text = resp.text or ""
    if "text/event-stream" in ctype:
        last_json: Optional[Dict[str, Any]] = None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped.startswith("data:"):
                continue
            payload = stripped[5:].strip()
            if not payload or payload == "[DONE]":
                continue
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    last_json = parsed
            except Exception:
                continue
        if last_json is not None:
            return last_json
        raise ValueError("Empty SSE payload from MCP Gateway")
    data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Non-object JSON-RPC response from MCP Gateway")
    return data


class McpGatewayClient:
    """Async MCP Streamable HTTP client bound strictly to env-configured MCP_GATEWAY_URL."""

    def __init__(self, settings: Optional[GatewaySettings] = None) -> None:
        self._settings = settings

    @property
    def cfg(self) -> GatewaySettings:
        return self._settings or GatewaySettings()

    def _headers(self, session_id: Optional[str] = None, profile_name: Optional[str] = None) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.cfg.mcp_gateway_token:
            headers["Authorization"] = f"Bearer {self.cfg.mcp_gateway_token}"
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        if profile_name:
            headers["X-SecOps-Profile"] = profile_name
        return headers

    def _source_mode(self) -> str:
        url = self.cfg.mcp_gateway_url
        if not url:
            return "unconfigured"
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in ("127.0.0.1", "localhost") and (parsed.port or 0) == 19100:
            return "local_dev_gateway"
        return "remote_gateway"

    async def _rpc_session(
        self,
        client: httpx.AsyncClient,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        profile_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        url = self.cfg.mcp_gateway_url
        if not url:
            raise_api_error(503, ErrorCode.BRIDGE_UNREACHABLE, "内部 MCP Gateway 地址（MCP_GATEWAY_URL）未配置")

        # 1. MCP initialize handshake
        init_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "secops-bridge", "version": "1.2.0"},
            },
        }
        r_init = await client.post(url, headers=self._headers(profile_name=profile_name), json=init_payload)
        if r_init.status_code in (401, 403):
            raise_api_error(502, ErrorCode.UNAUTHORIZED, f"内部 MCP Gateway 鉴权失败 (HTTP {r_init.status_code})")
        if r_init.status_code >= 400:
            raise_api_error(502, ErrorCode.BRIDGE_UNREACHABLE, f"内部 MCP Gateway 初始化失败 (HTTP {r_init.status_code})")
        session_id = r_init.headers.get("mcp-session-id") or r_init.headers.get("Mcp-Session-Id")

        # 2. Target JSON-RPC call
        req_payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": method,
            "params": params or {},
        }
        r_call = await client.post(
            url,
            headers=self._headers(session_id=session_id, profile_name=profile_name),
            json=req_payload,
        )
        if r_call.status_code in (401, 403):
            raise_api_error(502, ErrorCode.UNAUTHORIZED, f"内部 MCP Gateway 鉴权失败 (HTTP {r_call.status_code})")
        if r_call.status_code >= 400:
            raise_api_error(502, ErrorCode.BRIDGE_UNREACHABLE, f"内部 MCP Gateway 调用失败 (HTTP {r_call.status_code})")

        rpc = _parse_mcp_http_response(r_call)
        if "error" in rpc and rpc["error"]:
            err_msg = str((rpc["error"] or {}).get("message") or rpc["error"])
            raise_api_error(502, ErrorCode.EXECUTION_FAILED, f"MCP Gateway 返回错误：{err_msg}")
        return rpc.get("result") or {}

    async def fetch_tools(self) -> Dict[str, Any]:
        url = self.cfg.mcp_gateway_url
        source_mode = self._source_mode()
        display_endpoint = mask_gateway_endpoint(url)
        if not url:
            return {
                "status": "unconfigured",
                "source_mode": "unconfigured",
                "display_endpoint": "",
                "synced_at": None,
                "latency_ms": None,
                "error": "未配置环境变量 MCP_GATEWAY_URL",
                "tools": [],
            }

        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self.cfg.mcp_gateway_timeout_sec) as client:
                result = await self._rpc_session(client, "tools/list", {})
            latency_ms = int((time.perf_counter() - t0) * 1000)
            raw_tools = result.get("tools") or []
            normalized: List[Dict[str, Any]] = []
            seen: set[str] = set()
            for item in raw_tools:
                if not isinstance(item, dict):
                    continue
                norm = normalize_gateway_tool(item)
                if norm and norm["name"] not in seen:
                    seen.add(norm["name"])
                    normalized.append(norm)
            normalized.sort(key=lambda t: (t["service_type"], t["is_cross_network"], t["name"]))
            return {
                "status": "connected",
                "source_mode": source_mode,
                "display_endpoint": display_endpoint,
                "synced_at": _now_iso(),
                "latency_ms": latency_ms,
                "error": None,
                "tools": normalized,
            }
        except Exception as exc:
            latency_ms = int((time.perf_counter() - t0) * 1000)
            logger.warning("Failed to fetch tools/list from MCP Gateway (%s): %s", display_endpoint, exc)
            return {
                "status": "degraded",
                "source_mode": source_mode,
                "display_endpoint": display_endpoint,
                "synced_at": None,
                "latency_ms": latency_ms,
                "error": str(exc),
                "tools": [],
            }

    async def call_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        *,
        profile_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not tool_name or not TOOL_NAME_RE.match(tool_name):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法工具名称：{tool_name!r}")
        if not isinstance(arguments, dict):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "工具调用参数必须为 JSON 对象")

        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(timeout=self.cfg.mcp_gateway_timeout_sec) as client:
                result = await self._rpc_session(
                    client,
                    "tools/call",
                    {"name": tool_name, "arguments": arguments},
                    profile_name=profile_name,
                )
        except Exception as exc:
            if hasattr(exc, "status_code"):
                raise
            raise_api_error(502, ErrorCode.BRIDGE_UNREACHABLE, f"调用内部 MCP Gateway 失败：{exc}")

        latency_ms = int((time.perf_counter() - t0) * 1000)
        is_error = bool(result.get("isError", False))
        content_blocks = result.get("content") or []
        text_parts: List[str] = []
        for blk in content_blocks:
            if isinstance(blk, dict) and blk.get("type") == "text":
                text_parts.append(str(blk.get("text") or ""))
            elif isinstance(blk, dict):
                text_parts.append(json.dumps(blk, ensure_ascii=False))
        raw_output = "\n".join(text_parts).strip() or json.dumps(result, ensure_ascii=False)
        parsed_output: Any = None
        try:
            parsed_output = json.loads(raw_output)
        except Exception:
            parsed_output = None

        return {
            "ok": not is_error,
            "tool_name": tool_name,
            "latency_ms": latency_ms,
            "is_error": is_error,
            "output_text": raw_output,
            "output_json": parsed_output,
        }


def build_catalog_view(
    cached: Dict[str, Any],
    profiles: List[Dict[str, Any]],
    *,
    service_type: Optional[str] = None,
    network_zone: Optional[str] = None,
    risk_level: Optional[str] = None,
    query: Optional[str] = None,
) -> Dict[str, Any]:
    """Assemble full or filtered catalog payload with service-type & network-zone summaries."""
    all_tools: List[Dict[str, Any]] = list(cached.get("tools") or [])

    # Reverse index: tool_name -> list of authorized profile slugs
    auth_map: Dict[str, List[str]] = {}
    for p in profiles:
        pname = str(p.get("name") or "")
        for tname in p.get("gateway_tools") or []:
            auth_map.setdefault(str(tname), []).append(pname)

    enriched_all: List[Dict[str, Any]] = []
    for t in all_tools:
        item = dict(t)
        item["authorized_profiles"] = sorted(set(auth_map.get(item["name"], [])))
        enriched_all.append(item)

    # Full summaries (unfiltered so sidebar/tabs always show complete counts)
    service_acc: Dict[str, Dict[str, Any]] = {}
    zone_acc: Dict[str, Dict[str, Any]] = {}
    for t in enriched_all:
        stype = t["service_type"]
        if stype not in service_acc:
            service_acc[stype] = {
                "service_type": stype,
                "label": t.get("service_label") or format_service_label(stype),
                "description": format_service_desc(stype),
                "total_count": 0,
                "intranet_count": 0,
                "cross_network_count": 0,
                "network_zones": set(),
            }
        service_acc[stype]["total_count"] += 1
        if t["is_cross_network"]:
            service_acc[stype]["cross_network_count"] += 1
        else:
            service_acc[stype]["intranet_count"] += 1
        service_acc[stype]["network_zones"].add(t["network_zone"])

        nz = t["network_zone"]
        if nz not in zone_acc:
            zone_acc[nz] = {
                "network_zone": nz,
                "label": t.get("network_label") or format_network_label(nz),
                "is_cross_network": bool(t["is_cross_network"]),
                "count": 0,
            }
        zone_acc[nz]["count"] += 1

    services_list = []
    for stype in sorted(service_acc.keys()):
        row = dict(service_acc[stype])
        row["network_zones"] = sorted(row["network_zones"])
        services_list.append(row)

    zones_list = sorted(
        zone_acc.values(),
        key=lambda z: (z["is_cross_network"], z["network_zone"]),
    )

    # Apply optional filters
    filtered = enriched_all
    if service_type and service_type.strip().lower() != "all":
        st_f = service_type.strip().lower()
        filtered = [t for t in filtered if t["service_type"] == st_f]
    if network_zone and network_zone.strip().lower() != "all":
        nz_f = network_zone.strip().lower()
        if nz_f == "cross_network":
            filtered = [t for t in filtered if t["is_cross_network"]]
        else:
            filtered = [t for t in filtered if t["network_zone"] == nz_f]
    if risk_level and risk_level.strip().lower() != "all":
        rl_f = risk_level.strip().lower()
        filtered = [t for t in filtered if t["risk_level"] == rl_f]
    if query and query.strip():
        q = query.strip().lower()
        filtered = [
            t
            for t in filtered
            if q in t["name"].lower()
            or q in t["service_type"].lower()
            or q in t["service_label"].lower()
            or q in t["function_name"].lower()
            or q in t["description"].lower()
            or q in t["network_zone"].lower()
        ]

    cross_total = sum(1 for t in enriched_all if t["is_cross_network"])
    return {
        "gateway": {
            "status": cached.get("status") or "unconfigured",
            "source_mode": cached.get("source_mode") or "unconfigured",
            "display_endpoint": cached.get("display_endpoint") or "",
            "synced_at": cached.get("synced_at"),
            "latency_ms": cached.get("latency_ms"),
            "error": cached.get("error"),
            "config_mode": "env_readonly",
        },
        "summary": {
            "total_tools": len(enriched_all),
            "filtered_tools": len(filtered),
            "service_type_count": len(services_list),
            "intranet_tools": len(enriched_all) - cross_total,
            "cross_network_tools": cross_total,
            "network_zone_count": len(zones_list),
        },
        "services": services_list,
        "network_zones": zones_list,
        "tools": filtered,
    }
