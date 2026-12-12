"""In-process Agno execution with one isolated agent per turn."""

import asyncio
import json
import os
import re
import uuid
from contextlib import AsyncExitStack

from agno.agent import Agent
from agno.models.openai import OpenAIChat
from agno.skills import LocalSkills

from bridge.storage import storage
from bridge.config import bridge_settings
from bridge.openviking_client import openviking_client
from bridge.mcp_gateway import McpGatewayClient

LIMIT = max(1, int(os.getenv("AGNO_CONCURRENCY", "3")))
slots = asyncio.Semaphore(LIMIT)
profile_slots = {}
gateway = McpGatewayClient()


def skills_for(name, cfg):
    root = storage.profile_dir(name) / "skills"
    result = {}
    if root.is_dir() and not root.is_symlink():
        for path in sorted(root.iterdir()):
            source = path / "SKILL.md"
            if path.is_symlink() or source.is_symlink() or not source.is_file():
                continue
            for skill in LocalSkills(str(path), validate=False).load():
                if skill.name in result:
                    raise ValueError("重复的技能名称")
                result[skill.name] = (skill.description, skill.instructions, False)
    catalog = bridge_settings.profiles_catalog_dir
    if (
        catalog
        and cfg.get("upstream_source_id") == f"catalog:{name}"
        and name in {"incident-triage", "sec-product-ops", "biz-consult"}
    ):
        seed = catalog / name / "skills"
        if seed.is_dir() and not any(p.is_symlink() for p in seed.rglob("*")):
            for skill in LocalSkills(str(seed)).load():
                result.setdefault(
                    skill.name, (skill.description, skill.instructions, False)
                )
    for s in storage.list_shared_skills():
        if s["name"] in cfg.get("shared_skills", []):
            if s["name"] in result:
                raise ValueError("共享技能与本地技能重名")
            result[s["name"]] = (s.get("description"), s.get("content"), True)
    return result


def build_tools(name, cfg):
    skills = skills_for(name, cfg)
    tools = []

    def current():
        live = storage.get_profile_config(name)
        if not live.get("enabled", True):
            raise PermissionError("角色已停用")
        return live

    def check_kb():
        live = current()
        if (
            "openviking_search" not in live.get("enabled_toolsets", [])
            or not live.get("bound_kb_ids")
            or live["bound_kb_ids"] != cfg.get("bound_kb_ids")
        ):
            raise PermissionError("知识库授权已变更")

    async def kb_find(query: str, kb_id: str | None = None, limit: int = 6):
        """检索当前角色绑定的知识库，返回文档 URI。"""
        check_kb()
        return await openviking_client.find_l0(
            query, name, kb_id, min(max(limit, 1), 20)
        )

    async def kb_overview(uri: str):
        """按已授权 URI 获取知识概览。"""
        check_kb()
        return await openviking_client.overview_l1(uri, name)

    async def kb_read(uri: str):
        """按已授权 URI 读取原文。"""
        check_kb()
        return await openviking_client.read_l2(uri, name)

    async def get_skill_instructions(skill_name: str):
        """按名称读取当前角色可用的技能正文。"""
        live = current()
        if (
            skill_name not in skills
            or skills_for(name, live).get(skill_name) != skills[skill_name]
        ):
            raise PermissionError("技能不可用")
        return skills[skill_name][1]

    async def call_gateway(tool_name: str, arguments: dict):
        """按授权目录中的完整名称和参数调用网关工具。"""
        if tool_name not in cfg.get(
            "gateway_tools", []
        ) or tool_name not in current().get("gateway_tools", []):
            raise PermissionError("工具未授权")
        from jsonschema import validate
        catalog = storage.get_mcp_gateway_catalog().get("tools", [])
        item = next((t for t in catalog if t["name"] == tool_name), None)
        if not item:
            raise PermissionError("工具不在服务目录中")
        validate(arguments, item.get("input_schema", {}))
        return await gateway.call_tool(tool_name, arguments, profile_name=name)

    instructions = [cfg.get("soul_md", ""), cfg.get("agents_md", "")]
    if skills:
        tools.append(get_skill_instructions)
        instructions.append(
            "匹配技能时使用 get_skill_instructions 加载正文。可用技能\n"
            + "\n".join(f"{k} - {v[0]}" for k, v in skills.items())
        )
    if "openviking_search" in cfg.get("enabled_toolsets", []) and cfg.get(
        "bound_kb_ids"
    ):
        tools.extend([kb_find, kb_overview, kb_read])
    if cfg.get("gateway_tools"):
        tools.append(call_gateway)
        catalog = storage.get_mcp_gateway_catalog().get("tools", [])
        selected = [t for t in catalog if t.get("name") in cfg["gateway_tools"]]
        instructions.append(
            "call_gateway 可用工具及参数 "
            + json.dumps(selected or cfg["gateway_tools"], ensure_ascii=False)
        )
    return tools, instructions


async def execute(name, prompt, emit=None, planning=False):
    cfg = storage.get_profile_config(name)
    key = (name, cfg.get("task_concurrency_limit") or 3)
    sem = profile_slots.setdefault(key, asyncio.Semaphore(max(1, key[1])))
    async with sem, slots, AsyncExitStack() as stack:
        cfg = storage.get_profile_config(name)
        if not cfg.get("enabled", True):
            raise PermissionError("角色已停用")
        env = storage.read_profile_env(name)
        model = OpenAIChat(
            id=cfg["model"],
            base_url=env.get("OPENAI_BASE_URL")
            or os.getenv("OPENAI_BASE_URL", "http://127.0.0.1:18999/v1"),
            api_key=env.get("OPENAI_API_KEY") or os.getenv("OPENAI_API_KEY") or "local",
        )
        tools, instructions = (
            ([], ["仅按给定范围规划，不执行任务。"])
            if planning
            else build_tools(name, cfg)
        )
        for srv in [] if planning else cfg.get("mcp_servers", []):
            if not srv.get("tools") or srv.get("status") == "error" or srv.get("transport") not in (
                "http",
                "sse",
            ):
                continue
            ident = re.sub("[^A-Z0-9]", "_", srv["id"].upper())
            secret = env.get(f"MCP_{ident}_SECRET")
            if srv.get("secret_configured") and not secret:
                continue
            from agno.tools.mcp import MCPTools

            mcp = MCPTools(
                url=srv["target"],
                include_tools=srv["tools"],
                tool_name_prefix="mcp_" + ident.lower(),
                transport="sse" if srv["transport"] == "sse" else "streamable-http",
                headers={"Authorization": f"Bearer {secret}"} if secret else {},
            )
            try:
                tools.append(await stack.enter_async_context(mcp))
            except Exception:
                instructions.append("外部 MCP 不可用 " + srv["id"])
        agent = Agent(
            name=name,
            model=model,
            tools=tools,
            instructions=instructions,
            telemetry=False,
            tool_call_limit=15,
        )
        stack.push_async_callback(model.get_async_client().close)
        chunks = []
        async for event in agent.arun(prompt, stream=True, stream_events=True):
            if event.event == "RunContent" and isinstance(event.content, str):
                chunks.append(event.content)
                if emit:
                    await emit(
                        dict(
                            sessionUpdate="agent_message_chunk",
                            content={"text": event.content},
                        )
                    )
            elif (
                event.event in ("ToolCallStarted", "ToolCallCompleted", "ToolCallError")
                and emit
            ):
                tool = event.tool
                first = event.event == "ToolCallStarted"
                await emit(
                    dict(
                        sessionUpdate="tool_call" if first else "tool_call_update",
                        toolCallId=tool.tool_call_id,
                        title=tool.tool_name,
                        rawInput={},
                        status="failed" if tool.tool_call_error else "completed",
                        content=[{"content": {"text": str(tool.result or "")[:8000]}}],
                    )
                )
            elif event.event in ("RunError", "RunCancelled"):
                raise RuntimeError("模型未能完成本次运行")
        if not chunks:
            raise RuntimeError("模型没有返回文本")
        return "".join(chunks)


class AgnoClient:
    """Adapt turn events to the existing Bridge session interface."""

    pid = None
    memory_rss_mb = 0

    def __init__(self, profile_name, audit, contexts):
        self.name = profile_name
        self.audit = audit
        self.contexts = contexts
        self.handlers = {}
        self.pending = {}
        self.is_alive = True

    async def new_session(self):
        return uuid.uuid4().hex

    def register_session_handler(self, sid, handler):
        self.handlers[sid] = handler

    def unregister_session_handler(self, sid):
        self.handlers.pop(sid, None)
        self.contexts.pop(sid, None)

    async def close_session(self, sid):
        self.unregister_session_handler(sid)

    async def cancel_session(self, sid):
        task = self.pending.get(sid)
        if task:
            task.cancel()

    async def prompt(self, sid, text, timeout, output_schema=None):
        async def emit(update):
            if update["sessionUpdate"] == "tool_call":
                await self.audit(sid, {"toolCall": update})
            await self.handlers[sid](update)

        self.pending[sid] = asyncio.create_task(execute(self.name, text, emit))
        try:
            await asyncio.wait_for(self.pending[sid], timeout)
            return {"stopReason": "end_turn"}
        finally:
            self.pending.pop(sid, None)

    async def stop(self):
        self.is_alive = False
        for task in self.pending.values():
            task.cancel()
