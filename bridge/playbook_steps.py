"""
Atomic Step Executors for DBOS Playbook Orchestration.

Every I/O or non-deterministic operation executes inside a bounded executor invoked by
`@DBOS.step()` in `playbook_runtime.py`:
- `execute_http_step`: async HTTP call with secret_ref lookup & SSRF metadata guard.
- `execute_mcp_step`: invokes platform MCP Gateway tools directly.
- `execute_script_step`: runs lightweight Python data transform in isolated subprocess.
- `execute_agent_single_step`: reuses `AgnoRunsService`.
- `execute_agent_swarm_step`: reuses `SwarmService`.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import sys
import time
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

import httpx

from bridge.playbook_dsl import render_template_value

logger = logging.getLogger("bridge.playbook_steps")

_ALWAYS_BLOCKED_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
}


def _allow_private_http() -> bool:
    return os.getenv("PLAYBOOK_ALLOW_PRIVATE_HTTP", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _validate_http_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"HTTP 节点仅允许 http/https 协议，当前为：{parsed.scheme or 'empty'}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("HTTP URL 缺少主机名")
    if host in _ALWAYS_BLOCKED_HOSTS:
        raise ValueError(f"安全策略禁止访问云元数据地址：{host}")
    if not _allow_private_http():
        try:
            resolved = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
            for item in resolved:
                ip_str = item[4][0]
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
                    raise ValueError(f"安全策略禁止访问内网/回环地址：{host} ({ip_str})")
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError(f"无法解析目标主机 {host}: {exc}") from exc


async def execute_http_step(config: Dict[str, Any], ctx: Dict[str, Any]) -> Dict[str, Any]:
    method = str(config.get("method") or "GET").strip().upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
        raise ValueError(f"不支持的 HTTP 方法：{method}")

    url = str(render_template_value(config.get("url") or "", ctx)).strip()
    _validate_http_url(url)

    headers_raw = render_template_value(config.get("headers") or {}, ctx)
    headers: Dict[str, str] = (
        {str(k): str(v) for k, v in headers_raw.items()}
        if isinstance(headers_raw, dict)
        else {}
    )
    secret_ref = str(config.get("secret_ref") or "").strip()
    if secret_ref:
        if not re.match(r"^[A-Z0-9_]{2,64}$", secret_ref):
            raise ValueError(f"secret_ref [{secret_ref}] 格式不合法（仅允许大写字母、数字、下划线）")
        secret_val = os.getenv(secret_ref, "")
        if secret_val:
            secret_header = str(config.get("secret_header") or "Authorization").strip() or "Authorization"
            secret_prefix = str(config.get("secret_prefix") if config.get("secret_prefix") is not None else "Bearer ")
            headers[secret_header] = f"{secret_prefix}{secret_val}"

    body = render_template_value(config.get("body"), ctx)
    timeout_sec = max(1.0, min(120.0, float(config.get("timeout_sec") or 15)))
    retries = max(0, min(5, int(config.get("retries") or 0)))

    last_err: Optional[Exception] = None
    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(timeout_sec, connect=5.0)) as client:
                req_kwargs: Dict[str, Any] = {"headers": headers}
                if method in ("POST", "PUT", "PATCH") and body is not None:
                    if isinstance(body, (dict, list)):
                        req_kwargs["json"] = body
                    else:
                        req_kwargs["content"] = str(body)
                resp = await client.request(method, url, **req_kwargs)
            parsed_json: Any = None
            try:
                parsed_json = resp.json()
            except Exception:
                parsed_json = None
            result = {
                "status_code": resp.status_code,
                "ok": 200 <= resp.status_code < 400,
                "json": parsed_json,
                "text": resp.text[:4000],
            }
            if resp.status_code >= 500 and attempt < retries:
                last_err = RuntimeError(f"HTTP {resp.status_code}")
                await asyncio.sleep(min(2.0 ** attempt, 5.0))
                continue
            return result
        except Exception as exc:
            last_err = exc
            if attempt < retries:
                await asyncio.sleep(min(2.0 ** attempt, 5.0))
                continue
            raise
    raise last_err or RuntimeError("HTTP 请求失败")


async def execute_mcp_step(
    config: Dict[str, Any],
    ctx: Dict[str, Any],
    *,
    mcp_gateway_client: Any,
) -> Dict[str, Any]:
    tool_name = str(config.get("tool_name") or "").strip()
    if not tool_name:
        raise ValueError("MCP 节点未配置 tool_name")
    args_raw = render_template_value(config.get("arguments") or {}, ctx)
    arguments = args_raw if isinstance(args_raw, dict) else {}
    res = await mcp_gateway_client.call_tool(tool_name, arguments)
    if res.get("is_error") and not config.get("ignore_error", False):
        raise RuntimeError(f"MCP 工具 [{tool_name}] 返回错误：{res.get('output_text') or res}")
    return {
        "ok": bool(res.get("ok")),
        "tool_name": tool_name,
        "latency_ms": res.get("latency_ms"),
        "output_json": res.get("output_json"),
        "output_text": str(res.get("output_text") or "")[:4000],
    }


_SCRIPT_RUNNER_BOOTSTRAP = """
import json, math, re, sys, datetime
payload = json.loads(sys.stdin.read() or "{}")
ctx = payload.get("ctx") or {}
inputs = payload.get("inputs") or {}
code = payload.get("code") or ""
ns = {"ctx": ctx, "inputs": inputs, "json": json, "re": re, "math": math, "datetime": datetime, "res": None}
exec(compile(code, "<playbook_script>", "exec"), {"__builtins__": {
    "len": len, "str": str, "int": int, "float": float, "bool": bool,
    "list": list, "dict": dict, "set": set, "tuple": tuple,
    "min": min, "max": max, "sum": sum, "sorted": sorted, "any": any, "all": all,
    "enumerate": enumerate, "zip": zip, "range": range, "isinstance": isinstance,
    "round": round, "abs": abs,
}}, ns)
out = ns.get("res")
sys.stdout.write(json.dumps({"result": out}, ensure_ascii=False, default=str))
"""


async def execute_script_step(config: Dict[str, Any], ctx: Dict[str, Any]) -> Any:
    code = str(config.get("code") or "").strip()
    if not code:
        raise ValueError("脚本节点未配置 Python 代码")
    timeout_sec = max(1.0, min(30.0, float(config.get("timeout_sec") or 10)))

    payload = json.dumps(
        {"ctx": ctx, "inputs": ctx.get("inputs") or {}, "code": code},
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")

    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONUNBUFFERED": "1",
    }
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-I",
        "-c",
        _SCRIPT_RUNNER_BOOTSTRAP,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=clean_env,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(input=payload), timeout=timeout_sec)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"受控脚本执行超时（>{timeout_sec}s）")

    if proc.returncode != 0:
        err_msg = stderr_b.decode("utf-8", errors="replace").strip()[-800:]
        raise RuntimeError(f"受控脚本执行失败：{err_msg or f'exit {proc.returncode}'}")

    raw_out = stdout_b.decode("utf-8", errors="replace").strip()
    if not raw_out:
        return {}
    parsed = json.loads(raw_out)
    return parsed.get("result")


async def execute_agent_single_step(
    config: Dict[str, Any],
    ctx: Dict[str, Any],
    *,
    run_id: str,
    runs_service: Any,
    register_active: Optional[Callable[[str, str], None]] = None,
    clear_active: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    rendered_cfg = render_template_value(config, ctx)
    profile = str(rendered_cfg.get("profile") or "").strip() or None
    template_id = str(rendered_cfg.get("template_id") or "").strip() or None
    variables = rendered_cfg.get("variables") if isinstance(rendered_cfg.get("variables"), dict) else {}
    variables_str = {str(k): str(v) for k, v in variables.items()}
    timeout_sec = max(10, min(3600, int(rendered_cfg.get("timeout_sec") or 600)))

    output_schema = rendered_cfg.get("output_schema")
    if not isinstance(output_schema, dict) or not output_schema:
        if rendered_cfg.get("structured_output"):
            output_schema = {
                "type": "object",
                "required": ["verdict", "confidence", "summary"],
            }
        else:
            output_schema = None

    title = str(rendered_cfg.get("title") or "").strip() or None
    goal = str(
        rendered_cfg.get("goal")
        or rendered_cfg.get("prompt_template")
        or ""
    ).strip() or None
    boundaries = str(rendered_cfg.get("boundaries") or "").strip() or None
    acceptance_criteria = rendered_cfg.get("acceptance_criteria")
    if not isinstance(acceptance_criteria, list):
        acceptance_criteria = None

    started = time.perf_counter()
    _, rec, _ = runs_service.submit_single_task(
        user_id=f"playbook:{run_id}",
        agent=profile,
        title=title,
        goal=goal,
        boundaries=boundaries,
        acceptance_criteria=acceptance_criteria,
        template_id=template_id,
        variables=variables_str,
        output_schema=output_schema,
        idempotency_key=f"pb-{run_id}-{rendered_cfg.get('_step_key') or time.time_ns()}",
        timeout_sec=timeout_sec,
        caller_prefix="playbook",
        trigger_source="playbook",
    )
    task_id = rec["task_id"]
    if register_active:
        register_active("single", task_id)
    try:
        task_obj = await runs_service.wait_for_run(task_id, timeout_sec=float(timeout_sec + 30))
    finally:
        if clear_active:
            clear_active()

    status = str(task_obj.get("status") or "")
    if status != "succeeded":
        raise RuntimeError(
            f"单智能体任务 [{task_id}] 未成功 ({status}): {task_obj.get('error_message') or '未知错误'}"
        )

    result_json = task_obj.get("result_json")
    result_text = str(task_obj.get("result_text") or "")
    out: Dict[str, Any] = {
        "task_id": task_id,
        "agent": task_obj.get("agent"),
        "status": status,
        "result_text": result_text,
        "duration_ms": int((time.perf_counter() - started) * 1000),
    }
    if isinstance(result_json, dict):
        out.update(result_json)
        out["result_json"] = result_json
    elif result_text:
        try:
            cleaned = result_text.strip()
            fence = re.match(r"^```(?:json)?\s*\n(.*?)\n```\s*$", cleaned, re.DOTALL | re.IGNORECASE)
            if fence:
                cleaned = fence.group(1).strip()
            parsed = json.loads(cleaned)
            if isinstance(parsed, dict):
                out.update(parsed)
                out["result_json"] = parsed
        except Exception:
            pass
    return out


async def execute_agent_swarm_step(
    config: Dict[str, Any],
    ctx: Dict[str, Any],
    *,
    run_id: str,
    swarm_service: Any,
    register_active: Optional[Callable[[str, str], None]] = None,
    clear_active: Optional[Callable[[], None]] = None,
) -> Dict[str, Any]:
    rendered_cfg = render_template_value(config, ctx)
    template_id = str(rendered_cfg.get("template_id") or "").strip() or None
    variables = rendered_cfg.get("variables") if isinstance(rendered_cfg.get("variables"), dict) else {}
    variables_str = {str(k): str(v) for k, v in variables.items()}
    timeout_sec = max(60, min(3600, int(rendered_cfg.get("timeout_sec") or 1800)))

    params = swarm_service.resolve_swarm_params(
        template_id=template_id,
        variables=variables_str,
        title=str(rendered_cfg.get("title") or "").strip() or None,
        goal=str(rendered_cfg.get("goal") or "").strip() or None,
        background=str(rendered_cfg.get("background") or "").strip() or None,
        mission_type=str(rendered_cfg.get("mission_type") or "").strip() or None,
        workers=rendered_cfg.get("workers") if isinstance(rendered_cfg.get("workers"), list) else None,
        verifier=str(rendered_cfg.get("verifier") or "").strip() or None,
        synthesizer=str(rendered_cfg.get("synthesizer") or "").strip() or None,
        timeout_sec=timeout_sec,
        source_type="playbook",
        source_id=run_id,
    )
    created = await swarm_service.create_swarm(
        **params,
        idempotency_key=f"pb-swm-{run_id}-{rendered_cfg.get('_step_key') or time.time_ns()}",
        creator_id=f"playbook:{run_id}",
    )
    swarm_id = created["id"]
    if register_active:
        register_active("swarm", swarm_id)
    try:
        final = await swarm_service.wait_for_swarm(swarm_id, timeout_sec=timeout_sec + 30)
    finally:
        if clear_active:
            clear_active()

    status = str(final.get("status") or "")
    if status != "completed":
        raise RuntimeError(
            f"协作任务 [{swarm_id}] 未完成 ({status}): {final.get('failure_reason') or '未知错误'}"
        )
    final_res = final.get("final_result") or {}
    return {
        "swarm_id": swarm_id,
        "status": status,
        "verdict": final_res.get("verdict"),
        "summary": final_res.get("summary"),
        "criteria_results": final_res.get("criteria_results") or [],
        "unresolved_items": final_res.get("unresolved_items") or [],
        "evidence_refs": final_res.get("evidence_refs") or [],
    }
