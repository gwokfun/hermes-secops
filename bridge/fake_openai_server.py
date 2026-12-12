"""
Stage 2 Zero-Cost Local OpenAI-Compatible Mock LLM Server.

Allows testing REAL `hermes --yolo acp` locally or in Docker without an API key
or token spend by pointing `OPENAI_BASE_URL=http://127.0.0.1:18999/v1`.

Supports:
- GET  /health
- GET  /v1/models
- POST /v1/chat/completions (both `stream=true` SSE and `stream=false` JSON)
- Structured JSON responses when `[STRUCTURED_OUTPUT_SCHEMA]` is present in prompt
- Intentionally malformed non-JSON output when `[sim:bad_json]` is present
"""

import asyncio
import json
import re
import time
import uuid
from typing import Any, Dict, List

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

app = FastAPI(title="Stage 2 Fake OpenAI-Compatible LLM Server")


def _extract_last_user_prompt(messages: List[Dict[str, Any]]) -> str:
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content", "")
            if isinstance(content, str):
                return content
            if isinstance(content, list):
                return " ".join(
                    str(part.get("text", ""))
                    for part in content
                    if isinstance(part, dict)
                )
    return ""


def _build_reply_text(model: str, user_text: str) -> str:
    match = re.search(r"<!-- criteria_spec (.*?) -->", user_text)
    if match:
        criteria = json.loads(match[1])
        if "可用执行者 " in user_text:
            profiles = json.loads(user_text.split("可用执行者 ")[1].splitlines()[0])
            return json.dumps({"nodes":[dict(id=str(i),profile=p,title="核对资料 "+p,depends_on=[],
                                criteria=[c["id"] for c in criteria]) for i,p in enumerate(list(profiles)[:2])]},ensure_ascii=False)
        if "本节点职责 汇总报告" in user_text:
            if "[sim:bad_swarm_json]" in user_text and "RETRY_SYNTHESIZER" not in user_text:
                return "invalid report"
            return _build_swarm_synthesizer_result(user_text)
    if "[sim:bad_json]" in user_text or "[simulate_schema_error]" in user_text:
        return "非结构化文本回复：当前模拟模型未返回合法 JSON 格式（用于触发 SCHEMA_PARSE_FAILED 校验）。"

    if "[STRUCTURED_OUTPUT_SCHEMA]" in user_text:
        schema: Dict[str, Any] = {}
        match = re.search(r"(\{.*\})\s*$", user_text, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(1))
                if isinstance(parsed, dict):
                    schema = parsed
            except json.JSONDecodeError:
                schema = {}

        base_question = user_text.split("[STRUCTURED_OUTPUT_SCHEMA]")[0].strip()
        defaults: Dict[str, Any] = {
            "verdict": "malicious_c2_suspected",
            "confidence": 0.92,
            "summary": f"基于只读研判分析，针对请求“{base_question[:80]}”判定存在高置信度异常外联风险，建议封禁目标 IP 并核查父进程链。",
            "severity": "high",
            "iocs": ["185.220.101.42:443", "prod-app-07", "powershell.exe"],
            "suggested_action": "仅执行只读取证：导出异常 PowerShell 父进程树与网络连接快照，交由值班人员审批后在边界防火墙封禁 185.220.101.42。",
            "recommended_actions": [
                "核查异常外联进程父子链与命令行参数",
                "在出口防火墙临时封禁可疑远端 IP",
                "留存主机内存与网络连接快照用于溯源",
            ],
            "model": model,
        }
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        keys_to_fill: List[str] = [str(k) for k in required]
        if not keys_to_fill and isinstance(schema.get("properties"), dict):
            keys_to_fill = [str(k) for k in schema["properties"].keys()]
        if not keys_to_fill and schema:
            keys_to_fill = [
                str(k)
                for k in schema.keys()
                if k not in ("type", "required", "properties", "additionalProperties", "$schema", "title", "description")
            ]

        payload: Dict[str, Any] = {}
        for k in keys_to_fill:
            payload[k] = defaults.get(k, f"auto_value_{k}")
        if not payload:
            payload = {
                "verdict": defaults["verdict"],
                "confidence": defaults["confidence"],
                "summary": defaults["summary"],
            }
        return json.dumps(payload, ensure_ascii=False)

    return (
        f"### Agno 离线联调回复\n\n"
        f"- **命中模型**：`{model}`（本地零费用 Fake OpenAI 端点）\n"
        f"- **收到提问**：`{user_text[:100]}`\n"
        f"- **联调结论**：Agno 运行时已完成请求路由、Profile 加载与流式输出验证。\n"
    )


@app.get("/health")
async def health():
    return {"status": "ok", "service": "fake-openai-stage2"}


@app.get("/v1/models")
async def list_models():
    now = int(time.time())
    return {
        "object": "list",
        "data": [
            {"id": "qwen3-72b-secops", "object": "model", "created": now, "owned_by": "local-stage2"},
            {"id": "deepseek-r1-secops", "object": "model", "created": now, "owned_by": "local-stage2"},
        ],
    }


def _find_tool_name(tools: List[Dict[str, Any]], target: str) -> str:
    for item in tools or []:
        fn = item.get("function") if isinstance(item, dict) else None
        name = str((fn or {}).get("name") or "")
        if name == target or name.endswith(f"_{target}") or target in name:
            return name
    return ""


def _find_kb_tool_name(tools: List[Dict[str, Any]], target: str = "kb_find") -> str:
    return _find_tool_name(tools, target)


def _extract_all_user_text(messages: List[Dict[str, Any]]) -> str:
    parts: List[str] = []
    for msg in messages:
        if msg.get("role") in ("user", "system"):
            c = msg.get("content", "")
            if isinstance(c, str):
                parts.append(c)
            elif isinstance(c, list):
                parts.append(" ".join(str(p.get("text", "")) for p in c if isinstance(p, dict)))
    return "\n".join(parts)


def _tool_calls_made(messages: List[Dict[str, Any]]) -> List[str]:
    names: List[str] = []
    for msg in messages:
        if msg.get("role") == "assistant":
            for tc in msg.get("tool_calls") or []:
                fn = (tc.get("function") or {}) if isinstance(tc, dict) else {}
                if fn.get("name"):
                    names.append(str(fn["name"]))
    return names


def _build_tool_call_response(
    *,
    comp_id: str,
    created: int,
    model: str,
    stream: bool,
    call_id: str,
    tool_name: str,
    tool_args: str,
):
    if not stream:
        return JSONResponse(
            {
                "id": comp_id,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": call_id,
                                    "type": "function",
                                    "function": {"name": tool_name, "arguments": tool_args},
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
            }
        )

    async def tool_sse_gen():
        yield (
            "data: "
            + json.dumps(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": call_id,
                                        "type": "function",
                                        "function": {"name": tool_name, "arguments": ""},
                                    }
                                ],
                            },
                            "finish_reason": None,
                        }
                    ],
                },
                ensure_ascii=False,
            )
            + "\n\n"
        )
        yield (
            "data: "
            + json.dumps(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": tool_args}}
                                ]
                            },
                            "finish_reason": None,
                        }
                    ],
                },
                ensure_ascii=False,
            )
            + "\n\n"
        )
        yield (
            "data: "
            + json.dumps(
                {
                    "id": comp_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                },
                ensure_ascii=False,
            )
            + "\n\n"
        )
        yield "data: [DONE]\n\n"

    return StreamingResponse(tool_sse_gen(), media_type="text/event-stream")


def _build_swarm_synthesizer_result(all_text: str) -> str:
    criteria: List[Dict[str, Any]] = []
    m = re.search(r"<!--\s*criteria_spec\s*(\[.*?\])\s*-->", all_text, re.DOTALL)
    if m:
        try:
            raw = json.loads(m.group(1))
            if isinstance(raw, list):
                for idx, item in enumerate(raw):
                    cid = str(item.get("id") or f"c{idx + 1}")
                    title = str(item.get("title") or f"验收项 {idx + 1}")
                    if idx == 1:
                        criteria.append(
                            {
                                "id": cid,
                                "title": title,
                                "status": "insufficient_evidence",
                                "evidence_refs": ["kb:viking://resources/kb-soc-runbooks/"],
                                "gap_note": "终端 EDR 近 24 小时登录日志未接入，暂无法确认目标终端历史会话",
                            }
                        )
                    else:
                        criteria.append(
                            {
                                "id": cid,
                                "title": title,
                                "status": "satisfied",
                                "evidence_refs": [
                                    "kb:viking://resources/kb-soc-runbooks/",
                                    "tool:openviking_kb.kb_find",
                                ],
                                "gap_note": "",
                            }
                        )
        except Exception:
            criteria = []

    if not criteria:
        criteria = [
            {
                "id": "c1",
                "title": "核对身份系统中的登录与 MFA 记录",
                "status": "satisfied",
                "evidence_refs": ["kb:viking://resources/kb-soc-runbooks/"],
                "gap_note": "",
            },
            {
                "id": "c2",
                "title": "对照终端或 VPN 记录确认涉及的设备与账号",
                "status": "insufficient_evidence",
                "evidence_refs": ["tool:openviking_kb.kb_find"],
                "gap_note": "缺少终端 VPN 会话原始日志，建议值班分析师补充接入",
            },
            {
                "id": "c3",
                "title": "给出结论、原始证据引用与未确认事项",
                "status": "satisfied",
                "evidence_refs": ["kb:viking://resources/kb-soc-runbooks/"],
                "gap_note": "",
            },
        ]

    payload = {
        "verdict": "suspicious",
        "summary": "经双只读智能体并行查证与合规复核，判定该告警存在异常登录与外联特征；身份与告警知识库证据已命中，但终端 VPN 侧存在日志缺口，建议优先人工复核 MFA 与终端会话。",
        "criteria_results": criteria,
        "unresolved_items": ["待补充终端 EDR/VPN 近 24 小时原始会话日志以确认是否存在横向移动"],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


@app.post("/v1/chat/completions")
async def chat_completions(request: Request):
    body = await request.json()
    model = body.get("model", "qwen3-72b-secops")
    stream = bool(body.get("stream", False))
    messages = body.get("messages") or []
    tools = body.get("tools") or []
    user_text = _extract_last_user_prompt(messages)
    all_text = _extract_all_user_text(messages)

    if "[simulate_timeout]" in user_text:
        await asyncio.sleep(12.0)

    comp_id = f"chatcmpl-{uuid.uuid4().hex[:12]}"
    created = int(time.time())
    last_msg = messages[-1] if messages else {}
    kb_find_tool = _find_kb_tool_name(tools, "kb_find")
    kanban_complete_tool = _find_tool_name(tools, "kanban_complete")
    called_tools = _tool_calls_made(messages)

    # Native Hermes Kanban Swarm worker flow (when kanban_complete tool is exposed by gateway)
    if kanban_complete_tool and (
        "## Swarm protocol" in all_text
        or "HERMES_KANBAN" in all_text
        or "Synthesize swarm outputs" in all_text
        or "Verify swarm outputs" in all_text
        or "RETRY_SYNTHESIZER" in all_text
    ):
        if "[sim:swarm_slow]" in all_text and not called_tools:
            await asyncio.sleep(15.0)

        is_synthesizer = (
            "Synthesize swarm outputs" in all_text
            or "Synthesize the verified worker outputs" in all_text
            or "RETRY_SYNTHESIZER" in all_text
        )
        is_verifier = "Verify swarm outputs" in all_text and not is_synthesizer

        # Step 1: On worker turns, invoke real OpenViking MCP kb_find first when available
        if (
            kb_find_tool
            and not is_synthesizer
            and not is_verifier
            and not any(t == kb_find_tool for t in called_tools)
        ):
            return _build_tool_call_response(
                comp_id=comp_id,
                created=created,
                model=model,
                stream=stream,
                call_id=f"call_swarm_kb_{uuid.uuid4().hex[:6]}",
                tool_name=kb_find_tool,
                tool_args=json.dumps({"query": "powershell c2", "limit": 2}, ensure_ascii=False),
            )

        # Step 2: Complete the Kanban card via native kanban_complete
        if not any(t == kanban_complete_tool for t in called_tools):
            if is_synthesizer:
                if "[sim:bad_swarm_json]" in all_text and "RETRY_SYNTHESIZER" not in all_text:
                    result_str = "非结构化汇总文本：本次模拟未按 JSON Schema 输出（用于验证无效 done 重试路径）。"
                    summary_str = "非结构化输出（待校验拦截）"
                else:
                    result_str = _build_swarm_synthesizer_result(all_text)
                    summary_str = "已完成结构化综合研判与逐条验收核对"
            elif is_verifier:
                result_str = (
                    "复核结论：已交叉核对两路只读 Worker 产出与 OpenViking 知识库检索证据；"
                    "身份登录证据充分，终端侧日志存在数据缺口，请在最终汇总中如实标注 insufficient_evidence。"
                )
                summary_str = "Verifier 已完成证据复核与缺口确认"
            else:
                raw_tool_out = str(last_msg.get("content") or "") if last_msg.get("role") == "tool" else ""
                uris = re.findall(r"viking://[^\s\"'<>\\]+", raw_tool_out)
                uri_note = f"命中知识库 URI：{', '.join(uris[:3])}" if uris else "已核对知识库基线与运行手册"
                result_str = (
                    f"只读核查完成（已调用 {kb_find_tool or '只读上下文'}）。{uri_note}。"
                )
                summary_str = "只读 Worker 查证完成并提交证据摘要"

            complete_args = json.dumps(
                {"result": result_str, "summary": summary_str},
                ensure_ascii=False,
            )
            return _build_tool_call_response(
                comp_id=comp_id,
                created=created,
                model=model,
                stream=stream,
                call_id=f"call_swarm_done_{uuid.uuid4().hex[:6]}",
                tool_name=kanban_complete_tool,
                tool_args=complete_args,
            )

        # Step 3: After kanban_complete succeeded, end turn cleanly
        reply_text = "已完成当前 Kanban 协作任务卡片并提交结果。"
        if not stream:
            return JSONResponse(
                {
                    "id": comp_id,
                    "object": "chat.completion",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": reply_text},
                            "finish_reason": "stop",
                        }
                    ],
                }
            )

        async def done_sse():
            yield (
                "data: "
                + json.dumps(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{"index": 0, "delta": {"content": reply_text}, "finish_reason": None}],
                    },
                    ensure_ascii=False,
                )
                + "\n\n"
            )
            yield (
                "data: "
                + json.dumps(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    },
                    ensure_ascii=False,
                )
                + "\n\n"
            )
            yield "data: [DONE]\n\n"

        return StreamingResponse(done_sse(), media_type="text/event-stream")

    # Turn 1 of [kb_probe]: trigger real Hermes ACP -> MCP stdio tool call (kb_find)
    if "[skill_probe]" in user_text and not called_tools and _find_tool_name(tools, "get_skill_instructions"):
        return _build_tool_call_response(comp_id=comp_id,created=created,model=model,stream=stream,
            call_id=f"call_skill_{uuid.uuid4().hex[:8]}",tool_name="get_skill_instructions",
            tool_args=json.dumps({"skill_name":"alert-timeline-correlator"}))
    worker = "本节点职责 " in user_text and "本节点职责 汇总报告" not in user_text and "本节点职责 交叉核验" not in user_text
    if worker and "[sim:swarm_slow]" in user_text and not called_tools:
        await asyncio.sleep(15)
    if (worker or "[kb_probe]" in user_text) and last_msg.get("role") != "tool" and kb_find_tool:
        tool_args = json.dumps({"query": "powershell c2", "limit": 3}, ensure_ascii=False)
        if not stream:
            return JSONResponse(
                {
                    "id": comp_id,
                    "object": "chat.completion",
                    "created": created,
                    "model": model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_kb_probe_1",
                                        "type": "function",
                                        "function": {"name": kb_find_tool, "arguments": tool_args},
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
            )

        async def tool_sse_gen():
            yield (
                "data: "
                + json.dumps(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_kb_probe_1",
                                            "type": "function",
                                            "function": {"name": kb_find_tool, "arguments": ""},
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    },
                    ensure_ascii=False,
                )
                + "\n\n"
            )
            yield (
                "data: "
                + json.dumps(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "function": {"arguments": tool_args},
                                        }
                                    ]
                                },
                                "finish_reason": None,
                            }
                        ],
                    },
                    ensure_ascii=False,
                )
                + "\n\n"
            )
            yield (
                "data: "
                + json.dumps(
                    {
                        "id": comp_id,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    },
                    ensure_ascii=False,
                )
                + "\n\n"
            )
            yield "data: [DONE]\n\n"

        return StreamingResponse(tool_sse_gen(), media_type="text/event-stream")

    # Turn 2 after MCP tool execution: summarize real kb_find result returned by openviking_mcp.py
    if last_msg.get("role") == "tool":
        tool_out = str(last_msg.get("content") or "")
        reply_text = (
            f"### Agno 工具调用结果\n\n"
            f"- **模型**：`{model}`（已完成 `{called_tools[-1] if called_tools else "tool"}` 工具调用回合）\n"
            f"- **工具返回片段**：\n```json\n{tool_out[:900]}\n```\n"
        )
    else:
        reply_text = _build_reply_text(model, user_text)

    if not stream:
        return JSONResponse(
            {
                "id": comp_id,
                "object": "chat.completion",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply_text},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 32, "completion_tokens": 64, "total_tokens": 96},
            }
        )

    async def sse_gen():
        chunks = [reply_text[i : i + 28] for i in range(0, len(reply_text), 28)]
        for piece in chunks:
            frame = {
                "id": comp_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
            }
            yield f"data: {json.dumps(frame, ensure_ascii=False)}\n\n"
            await asyncio.sleep(0.06)
        end_frame = {
            "id": comp_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }
        yield f"data: {json.dumps(end_frame, ensure_ascii=False)}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(sse_gen(), media_type="text/event-stream")
