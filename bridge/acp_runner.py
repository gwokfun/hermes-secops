"""Run lifecycle and SSE event adapter for Agno."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Tuple

from backend.errors import ErrorCode, PlatformApiError, raise_api_error
from bridge.agno_runtime import AgnoClient
from bridge.config import bridge_settings
from bridge.openviking_client import openviking_client
from bridge.process_pool import process_pool
from bridge.storage import storage
from bridge.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    compose_single_task_prompt,
    evaluate_criteria_results,
    render_single_pass,
    resolve_template_variables,
)

logger = logging.getLogger("bridge.acp_runner")


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def validate_structured_output(raw_text: str, output_schema: Dict[str, Any]) -> Any:
    """Strip optional markdown JSON fences and enforce schema type + required keys."""
    candidate = raw_text.strip()
    fence_match = re.match(
        r"^```(?:json)?\s*\n(.*?)\n```\s*$", candidate, re.DOTALL | re.IGNORECASE
    )
    if fence_match:
        candidate = fence_match.group(1).strip()
    parsed = json.loads(candidate)
    expected_type = output_schema.get("type")
    if expected_type == "object" and not isinstance(parsed, dict):
        raise ValueError(f"期望 JSON 对象(object)，实际得到 {type(parsed).__name__}")
    if expected_type == "array" and not isinstance(parsed, list):
        raise ValueError(f"期望 JSON 数组(array)，实际得到 {type(parsed).__name__}")
    required_fields = output_schema.get("required") or []
    if isinstance(parsed, dict) and isinstance(required_fields, list):
        missing = [k for k in required_fields if k not in parsed]
        if missing:
            raise ValueError(f"缺少 Schema 必填字段：{', '.join(str(k) for k in missing)}")
    return parsed


@dataclass(frozen=True)
class RunEvent:
    event: str  # run.started | tool.call | tool.result | message.delta | run.completed | run.failed | run.cancelled
    data: Dict[str, Any] = field(default_factory=dict)
    seq: int = 0
    ts: str = field(default_factory=_now_iso)

    def to_sse(self) -> str:
        envelope = {
            "seq": self.seq,
            "event": self.event,
            "ts": self.ts,
            **self.data,
        }
        return f"id: {self.seq}\nevent: {self.event}\ndata: {json.dumps(envelope, ensure_ascii=False)}\n\n"


@dataclass
class RunExecutionResult:
    session_id: str
    text: str
    stop_reason: str = "end_turn"
    tool_calls: List[Dict[str, Any]] = field(default_factory=list)


def _normalize_acp_update(update: Dict[str, Any]) -> Optional[Tuple[str, Dict[str, Any]]]:
    """Translate raw ACP `session/update` camelCase payload into a clean RunEvent tuple."""
    kind = str(update.get("sessionUpdate") or update.get("session_update") or "")
    if kind == "agent_message_chunk":
        content = update.get("content") or {}
        text = str(content.get("text") or "")
        if not text:
            return None
        return "message.delta", {"delta": text}
    if kind == "agent_thought_chunk":
        content = update.get("content") or {}
        text = str(content.get("text") or "")
        if not text:
            return None
        return "thought.delta", {"delta": text}
    if kind == "tool_call":
        return "tool.call", {
            "tool_call_id": str(update.get("toolCallId") or ""),
            "title": str(update.get("title") or "tool"),
            "status": str(update.get("status") or "in_progress"),
            "raw_input": update.get("rawInput"),
        }
    if kind == "tool_call_update":
        status = str(update.get("status") or "completed")
        summary = ""
        for item in update.get("content") or []:
            if isinstance(item, dict):
                inner = item.get("content")
                if isinstance(inner, dict) and inner.get("text"):
                    summary = str(inner["text"])
                    break
        return "tool.result", {
            "tool_call_id": str(update.get("toolCallId") or ""),
            "title": str(update.get("title") or "tool"),
            "status": status,
            "summary": summary[:400],
        }
    return None


class AcpSession:
    """Layer 2: Scoped ACP session handle with Queue-backed streaming & guaranteed teardown."""

    def __init__(
        self,
        client: AgnoClient,
        session_id: str,
        queue: asyncio.Queue[Optional[Tuple[str, Dict[str, Any]]]],
    ) -> None:
        self._client = client
        self.session_id = session_id
        self._queue = queue

    @classmethod
    @asynccontextmanager
    async def open(
        cls,
        client: AgnoClient,
        *,
        cwd: str,
        mcp_servers: Optional[List[Dict[str, Any]]] = None,
        mode_id: str = "dont_ask",
        on_opened: Optional[Callable[[str], None]] = None,
    ) -> AsyncIterator["AcpSession"]:
        session_id = await client.new_session(
            cwd=cwd,
            mcp_servers=mcp_servers or [],
            mode_id=mode_id,
        )
        if on_opened:
            on_opened(session_id)

        queue: asyncio.Queue[Optional[Tuple[str, Dict[str, Any]]]] = asyncio.Queue()

        async def _on_update(update: Dict[str, Any]) -> None:
            normalized = _normalize_acp_update(update)
            if normalized is not None:
                await queue.put(normalized)

        client.register_session_handler(session_id, _on_update)
        session = cls(client=client, session_id=session_id, queue=queue)
        try:
            yield session
        finally:
            client.unregister_session_handler(session_id)
            await client.close_session(session_id)

    async def cancel(self) -> None:
        await self._client.cancel_session(self.session_id)

    async def stream(
        self,
        prompt_text: str,
        *,
        timeout: float = 180.0,
        output_schema: Optional[Dict[str, Any]] = None,
    ) -> AsyncIterator[Tuple[str, Dict[str, Any]]]:
        """Yield normalized `(event_name, data)` tuples; auto-cancel on timeout or abort."""

        async def _drive_prompt() -> Dict[str, Any]:
            try:
                return await self._client.prompt(
                    self.session_id,
                    prompt_text,
                    timeout=timeout,
                    output_schema=output_schema or None,
                )
            except (asyncio.TimeoutError, asyncio.CancelledError):
                await self.cancel()
                raise
            finally:
                await self._queue.put(None)

        driver = asyncio.create_task(_drive_prompt())
        try:
            while True:
                item = await self._queue.get()
                if item is None:
                    break
                yield item
            prompt_res = await driver
            stop_reason = str(prompt_res.get("stopReason") or prompt_res.get("stop_reason") or "end_turn")
            yield "prompt.done", {"stop_reason": stop_reason}
        except BaseException:
            if not driver.done():
                driver.cancel()
                await self.cancel()
                try:
                    await driver
                except BaseException:
                    pass
            raise


class _RunEventHub:
    """In-memory pub/sub buffer for live + replay SSE subscriptions of a single run."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.history: List[RunEvent] = []
        self._subscribers: List[asyncio.Queue[Optional[RunEvent]]] = []
        self._seq = 0
        self.closed = False

    def publish(self, event: str, data: Dict[str, Any]) -> RunEvent:
        self._seq += 1
        ev = RunEvent(event=event, data={"run_id": self.run_id, **data}, seq=self._seq)
        self.history.append(ev)
        for q in list(self._subscribers):
            q.put_nowait(ev)
        return ev

    def finish(self) -> None:
        if self.closed:
            return
        self.closed = True
        for q in list(self._subscribers):
            q.put_nowait(None)
        self._subscribers.clear()

    async def subscribe(self) -> AsyncIterator[RunEvent]:
        q: asyncio.Queue[Optional[RunEvent]] = asyncio.Queue()
        snapshot = list(self.history)
        if not self.closed:
            self._subscribers.append(q)
        try:
            for ev in snapshot:
                yield ev
            if self.closed:
                return
            while True:
                ev = await q.get()
                if ev is None:
                    break
                yield ev
        finally:
            if q in self._subscribers:
                self._subscribers.remove(q)


def task_record_to_run(task: Dict[str, Any]) -> Dict[str, Any]:
    """Project SQLite task record to canonical `/api/v1/runs` and `/api/v1/single-tasks` representation."""
    return {
        "run_id": task["task_id"],
        "task_id": task["task_id"],
        "idempotency_key": task["idempotency_key"],
        "agent": task["agent"],
        "caller": task["caller"],
        "title": task.get("title") or "",
        "goal": task.get("goal") or task["input"],
        "boundaries": task.get("boundaries") or "",
        "acceptance_criteria": task.get("acceptance_criteria") or [],
        "criteria_results": task.get("criteria_results") or [],
        "template_id": task.get("template_id"),
        "variables": task.get("variables") or {},
        "trigger_source": task.get("trigger_source") or "manual",
        "schedule_id": task.get("schedule_id"),
        "duration_ms": task.get("duration_ms"),
        "input": task["input"],
        "output_schema": task.get("output_schema") or {},
        "timeout_sec": task["timeout_sec"],
        "status": task["status"],
        "queue_position": task.get("queue_position", 0),
        "result_text": task.get("result_text"),
        "result_json": task.get("result_json"),
        "error_code": task.get("error_code"),
        "error_message": task.get("error_message"),
        "created_at": task["created_at"],
        "finished_at": task.get("finished_at"),
        "deduplicated": bool(task.get("deduplicated", False)),
        "runtime_protocol": "agno",
    }


class AcpRunsService:
    """Layer 3: Concurrency-controlled, persistent single-shot Runs facade over ACP SDK."""

    def __init__(
        self,
        mcp_builder: Callable[[str], List[Dict[str, Any]]],
    ) -> None:
        self._mcp_builder = mcp_builder
        self._handles: Dict[str, asyncio.Task] = {}
        self._hubs: Dict[str, _RunEventHub] = {}
        self._sems: Dict[str, Tuple[int, asyncio.Semaphore]] = {}
        self._in_flight_per_agent: Dict[str, int] = {}

    def _get_semaphore(self, agent_name: str, limit: int) -> asyncio.Semaphore:
        safe_limit = max(1, int(limit))
        existing = self._sems.get(agent_name)
        if existing is None or existing[0] != safe_limit:
            sem = asyncio.Semaphore(safe_limit)
            self._sems[agent_name] = (safe_limit, sem)
            return sem
        return existing[1]

    def _cleanup_old_hubs(self, max_keep: int = 128) -> None:
        if len(self._hubs) <= max_keep:
            return
        closed_ids = [rid for rid, hub in self._hubs.items() if hub.closed]
        for rid in closed_ids[: len(self._hubs) - max_keep]:
            self._hubs.pop(rid, None)

    def submit_run(
        self,
        *,
        agent: str,
        user_input: str,
        user_id: str,
        caller_prefix: str = "api_runs",
        id_prefix: str = "run",
        output_schema: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        timeout_sec: int = DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
        title: str = "",
        goal: str = "",
        boundaries: str = "",
        acceptance_criteria: Optional[List[Dict[str, str]]] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        trigger_source: str = "manual",
        schedule_id: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any], Optional[asyncio.Task]]:
        if not (user_input or "").strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "input 不能为空")

        idem_key = (idempotency_key or "").strip()
        if idem_key:
            existing = storage.get_task_by_idempotency(idem_key)
            if existing:
                return 200, existing, self._handles.get(existing["task_id"])

        cfg = storage.get_profile_config(agent)
        if not cfg.get("enabled", True):
            raise_api_error(503, ErrorCode.AGENT_UNAVAILABLE, f"智能体 [{agent}] 已停用")

        agent_name = cfg["name"]
        limit = max(
            1,
            int(
                cfg.get("task_concurrency_limit")
                or bridge_settings.single_task_default_concurrency
            ),
        )
        in_flight = self._in_flight_per_agent.get(agent_name, 0)
        queued = in_flight >= limit
        queue_pos = (in_flight - limit + 1) if queued else 0

        run_id = f"{id_prefix}-{int(time.time() * 1000) % 10000000}-{uuid.uuid4().hex[:4]}"
        clamped_timeout = min(3600, max(5, int(timeout_sec or bridge_settings.single_task_default_timeout_sec)))
        clean_goal = (goal or user_input).strip()
        clean_title = (title or "").strip()[:120] or (
            clean_goal.splitlines()[0][:60] if clean_goal else f"单次任务 · {agent_name}"
        )
        record = {
            "task_id": run_id,
            "idempotency_key": idem_key or f"auto-{run_id}",
            "agent": agent_name,
            "caller": f"{caller_prefix}:{user_id}",
            "title": clean_title,
            "goal": clean_goal,
            "boundaries": (boundaries or "").strip(),
            "acceptance_criteria": acceptance_criteria or [],
            "criteria_results": [],
            "template_id": (template_id or "").strip() or None,
            "variables": variables or {},
            "trigger_source": trigger_source or "manual",
            "schedule_id": (schedule_id or "").strip() or None,
            "duration_ms": None,
            "input": user_input,
            "output_schema": output_schema or {},
            "timeout_sec": clamped_timeout,
            "status": "queued" if queued else "running",
            "queue_position": queue_pos,
            "result_text": None,
            "result_json": None,
            "error_code": None,
            "error_message": None,
            "created_at": _now_iso(),
            "finished_at": None,
            "deduplicated": False,
        }
        storage.insert_task(record)

        self._cleanup_old_hubs()
        hub = _RunEventHub(run_id)
        self._hubs[run_id] = hub

        target_type = "run" if id_prefix == "run" else "task"
        handle = asyncio.create_task(
            self._execute_run(
                run_id=run_id,
                user_id=user_id,
                concurrency_limit=limit,
                target_type=target_type,
                hub=hub,
            )
        )
        self._handles[run_id] = handle
        return 202, record, handle

    def prepare_single_task_spec(
        self,
        *,
        agent: Optional[str] = None,
        title: Optional[str] = None,
        goal: Optional[str] = None,
        boundaries: Optional[str] = None,
        acceptance_criteria: Optional[List[Dict[str, Any]]] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        output_schema: Optional[Dict[str, Any]] = None,
        timeout_sec: Optional[int] = None,
        trigger_source: str = "manual",
    ) -> Dict[str, Any]:
        """Resolve template + variables or direct form fields into an executable single-shot spec."""
        tid = (template_id or "").strip().lower() or None
        resolved_vars: Dict[str, str] = {}
        tpl: Optional[Dict[str, Any]] = None

        if tid:
            tpl = storage.get_single_task_template(tid)
            resolved_vars = resolve_template_variables(
                tpl.get("variables") or [],
                variables,
                expand_macros=(trigger_source == "schedule"),
                template_id=tid,
            )

        final_agent = (agent or (tpl.get("default_agent") if tpl else "") or "").strip()
        if not final_agent:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "agent（目标智能体）为必填项")

        raw_goal = goal if (goal is not None and goal.strip()) else (tpl.get("default_goal") if tpl else "")
        final_goal = render_single_pass(str(raw_goal or "").strip(), resolved_vars).strip()
        if not final_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "goal（任务目标）为必填项")

        raw_title = (
            title
            if (title is not None and title.strip())
            else (tpl.get("default_title") if tpl else "")
        )
        final_title = render_single_pass(str(raw_title or "").strip(), resolved_vars).strip()

        raw_boundaries = (
            boundaries
            if boundaries is not None
            else (tpl.get("default_boundaries") if tpl else "")
        )
        final_boundaries = render_single_pass(str(raw_boundaries or "").strip(), resolved_vars).strip()

        source_criteria = (
            acceptance_criteria
            if acceptance_criteria is not None
            else (tpl.get("default_criteria") if tpl else [])
        )
        final_criteria: List[Dict[str, str]] = []
        for idx, item in enumerate(source_criteria or []):
            if not isinstance(item, dict):
                continue
            ctitle = render_single_pass(str(item.get("title") or "").strip(), resolved_vars).strip()
            if ctitle:
                cid = str(item.get("id") or f"c{idx + 1}").strip()[:16] or f"c{idx + 1}"
                final_criteria.append({"id": cid, "title": ctitle})

        final_schema = (
            output_schema
            if (isinstance(output_schema, dict) and output_schema)
            else (dict(tpl.get("default_output_schema") or {}) if tpl else {})
        )
        final_timeout = int(
            timeout_sec
            if timeout_sec is not None
            else (
                tpl.get("default_timeout_sec")
                if tpl and tpl.get("default_timeout_sec")
                else bridge_settings.single_task_default_timeout_sec
            )
        )
        final_timeout = min(3600, max(5, final_timeout))

        prompt = compose_single_task_prompt(
            goal=final_goal,
            boundaries=final_boundaries,
            acceptance_criteria=final_criteria,
        )
        return {
            "agent": final_agent,
            "title": final_title,
            "goal": final_goal,
            "boundaries": final_boundaries,
            "acceptance_criteria": final_criteria,
            "template_id": tid,
            "variables": resolved_vars,
            "output_schema": final_schema,
            "timeout_sec": final_timeout,
            "prompt": prompt,
        }

    def submit_single_task(
        self,
        *,
        user_id: str,
        agent: Optional[str] = None,
        title: Optional[str] = None,
        goal: Optional[str] = None,
        boundaries: Optional[str] = None,
        acceptance_criteria: Optional[List[Dict[str, Any]]] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        output_schema: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        timeout_sec: Optional[int] = None,
        caller_prefix: str = "single_task",
        trigger_source: str = "manual",
        schedule_id: Optional[str] = None,
    ) -> Tuple[int, Dict[str, Any], Optional[asyncio.Task]]:
        spec = self.prepare_single_task_spec(
            agent=agent,
            title=title,
            goal=goal,
            boundaries=boundaries,
            acceptance_criteria=acceptance_criteria,
            template_id=template_id,
            variables=variables,
            output_schema=output_schema,
            timeout_sec=timeout_sec,
            trigger_source=trigger_source,
        )
        return self.submit_run(
            agent=spec["agent"],
            user_input=spec["prompt"],
            user_id=user_id,
            caller_prefix=caller_prefix,
            id_prefix="st",
            output_schema=spec["output_schema"],
            idempotency_key=idempotency_key,
            timeout_sec=spec["timeout_sec"],
            title=spec["title"],
            goal=spec["goal"],
            boundaries=spec["boundaries"],
            acceptance_criteria=spec["acceptance_criteria"],
            template_id=spec["template_id"],
            variables=spec["variables"],
            trigger_source=trigger_source,
            schedule_id=schedule_id,
        )

    async def execute_single_task_sync(
        self,
        *,
        user_id: str,
        agent: Optional[str] = None,
        title: Optional[str] = None,
        goal: Optional[str] = None,
        boundaries: Optional[str] = None,
        acceptance_criteria: Optional[List[Dict[str, Any]]] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        output_schema: Optional[Dict[str, Any]] = None,
        idempotency_key: Optional[str] = None,
        timeout_sec: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Submit a single-shot task and synchronously wait for its terminal result."""
        _, record, _ = self.submit_single_task(
            user_id=user_id,
            agent=agent,
            title=title,
            goal=goal,
            boundaries=boundaries,
            acceptance_criteria=acceptance_criteria,
            template_id=template_id,
            variables=variables,
            output_schema=output_schema,
            idempotency_key=idempotency_key,
            timeout_sec=timeout_sec,
            caller_prefix="api_single_sync",
            trigger_source="api",
        )
        task_id = record["task_id"]
        # Wait long enough for queued tasks ahead in the semaphore FIFO plus execution timeout
        wait_budget = float(record["timeout_sec"]) + 600.0
        final = await self.wait_for_run(task_id, timeout_sec=wait_budget)
        if final["status"] == "failed":
            err_code = final.get("error_code") or ErrorCode.EXECUTION_FAILED
            if err_code == ErrorCode.EXECUTION_TIMEOUT:
                raise_api_error(
                    504,
                    ErrorCode.EXECUTION_TIMEOUT,
                    final.get("error_message") or "单次任务执行超时",
                    {"task_id": task_id, "task": task_record_to_run(final)},
                )
            if err_code == ErrorCode.SCHEMA_PARSE_FAILED:
                raise_api_error(
                    422,
                    ErrorCode.SCHEMA_PARSE_FAILED,
                    final.get("error_message") or "结构化输出校验失败",
                    {"task_id": task_id, "task": task_record_to_run(final)},
                )
            raise_api_error(
                502,
                err_code,
                final.get("error_message") or "单次任务执行失败",
                {"task_id": task_id, "task": task_record_to_run(final)},
            )
        if final["status"] == "cancelled":
            raise_api_error(
                409,
                ErrorCode.CONFLICT,
                final.get("error_message") or "单次任务已被取消",
                {"task_id": task_id, "task": task_record_to_run(final)},
            )
        return task_record_to_run(final)

    async def _execute_run(
        self,
        *,
        run_id: str,
        user_id: str,
        concurrency_limit: int,
        target_type: str,
        hub: _RunEventHub,
    ) -> None:
        task = storage.get_task(run_id)
        if not task:
            hub.finish()
            return

        agent_name = task["agent"]
        sem = self._get_semaphore(agent_name, concurrency_limit)
        self._in_flight_per_agent[agent_name] = self._in_flight_per_agent.get(agent_name, 0) + 1
        acquired_activity = False
        started_monotonic: Optional[float] = None

        try:
            async with sem:
                started_monotonic = time.monotonic()
                fresh = storage.get_task(run_id)
                if not fresh or fresh["status"] == "cancelled":
                    hub.publish("run.cancelled", {"status": "cancelled", "message": "任务在排队期间已取消"})
                    return
                if fresh["status"] == "queued":
                    storage.update_task(run_id, status="running", queue_position=0)

                _, client = await process_pool.ensure_started(agent_name)
                await process_pool.acquire_activity(agent_name, "task")
                acquired_activity = True

                output_schema = task.get("output_schema") or {}
                prompt_text = task["input"]
                if output_schema:
                    schema_json = json.dumps(output_schema, ensure_ascii=False)
                    prompt_text = (
                        f"{prompt_text}\n\n"
                        "[STRUCTURED_OUTPUT_SCHEMA]\n"
                        "请严格仅输出符合以下 JSON Schema 的合法 JSON，不要附带额外解释或 Markdown 围栏：\n"
                        f"{schema_json}"
                    )

                collected_chunks: List[str] = []
                stop_reason = "end_turn"

                def _on_opened(sid: str) -> None:
                    process_pool.bind_session_audit_context(
                        agent_name, sid, target_type, run_id, user_id
                    )
                    hub.publish(
                        "run.started",
                        {
                            "agent": agent_name,
                            "session_id": sid,
                            "status": "running",
                            "runtime_protocol": "agno",
                        },
                    )

                async with AcpSession.open(
                    client,
                    cwd=str(storage.profile_dir(agent_name)),
                    mcp_servers=[],
                    mode_id="dont_ask",
                    on_opened=_on_opened,
                ) as session:
                    async for ev_name, ev_data in session.stream(
                        prompt_text,
                        timeout=float(task["timeout_sec"]),
                        output_schema=output_schema or None,
                    ):
                        if ev_name == "message.delta":
                            collected_chunks.append(str(ev_data.get("delta") or ""))
                            hub.publish(ev_name, ev_data)
                        elif ev_name == "prompt.done":
                            stop_reason = str(ev_data.get("stop_reason") or "end_turn")
                        else:
                            hub.publish(ev_name, ev_data)

                raw_text = "".join(collected_chunks).strip()
                duration_ms = (
                    max(1, int((time.monotonic() - started_monotonic) * 1000))
                    if started_monotonic is not None
                    else None
                )
                acceptance_criteria = task.get("acceptance_criteria") or []
                if output_schema:
                    try:
                        parsed = validate_structured_output(raw_text, output_schema)
                        criteria_results = evaluate_criteria_results(
                            raw_text,
                            parsed if isinstance(parsed, dict) else None,
                            acceptance_criteria,
                        )
                        updated = storage.update_task(
                            run_id,
                            status="succeeded",
                            result_text=raw_text,
                            result_json=parsed,
                            duration_ms=duration_ms,
                            criteria_results=criteria_results,
                            finished_at=_now_iso(),
                        )
                        hub.publish(
                            "run.completed",
                            {
                                "status": "succeeded",
                                "stop_reason": stop_reason,
                                "result_text": raw_text,
                                "result_json": parsed,
                                "run": task_record_to_run(updated) if updated else None,
                            },
                        )
                    except (json.JSONDecodeError, ValueError) as exc:
                        msg = f"智能体输出未通过 JSON Schema 校验：{exc}"
                        criteria_results = evaluate_criteria_results(raw_text, None, acceptance_criteria)
                        updated = storage.update_task(
                            run_id,
                            status="failed",
                            result_text=raw_text,
                            duration_ms=duration_ms,
                            criteria_results=criteria_results,
                            error_code=ErrorCode.SCHEMA_PARSE_FAILED,
                            error_message=msg,
                            finished_at=_now_iso(),
                        )
                        hub.publish(
                            "run.failed",
                            {
                                "status": "failed",
                                "error_code": ErrorCode.SCHEMA_PARSE_FAILED,
                                "error_message": msg,
                                "result_text": raw_text,
                                "run": task_record_to_run(updated) if updated else None,
                            },
                        )
                else:
                    criteria_results = evaluate_criteria_results(raw_text, None, acceptance_criteria)
                    updated = storage.update_task(
                        run_id,
                        status="succeeded",
                        result_text=raw_text,
                        duration_ms=duration_ms,
                        criteria_results=criteria_results,
                        finished_at=_now_iso(),
                    )
                    hub.publish(
                        "run.completed",
                        {
                            "status": "succeeded",
                            "stop_reason": stop_reason,
                            "result_text": raw_text,
                            "run": task_record_to_run(updated) if updated else None,
                        },
                    )
        except asyncio.CancelledError:
            duration_ms = (
                max(1, int((time.monotonic() - started_monotonic) * 1000))
                if started_monotonic is not None
                else None
            )
            updated = storage.update_task(
                run_id,
                status="cancelled",
                duration_ms=duration_ms,
                error_code="CANCELLED",
                error_message="任务已被调用方取消",
                finished_at=_now_iso(),
            )
            hub.publish(
                "run.cancelled",
                {
                    "status": "cancelled",
                    "error_code": "CANCELLED",
                    "error_message": "任务已被调用方取消",
                    "run": task_record_to_run(updated) if updated else None,
                },
            )
        except asyncio.TimeoutError:
            duration_ms = (
                max(1, int((time.monotonic() - started_monotonic) * 1000))
                if started_monotonic is not None
                else None
            )
            msg = f"单次任务执行超时（>{task['timeout_sec']}s）"
            updated = storage.update_task(
                run_id,
                status="failed",
                duration_ms=duration_ms,
                error_code=ErrorCode.EXECUTION_TIMEOUT,
                error_message=msg,
                finished_at=_now_iso(),
            )
            hub.publish(
                "run.failed",
                {
                    "status": "failed",
                    "error_code": ErrorCode.EXECUTION_TIMEOUT,
                    "error_message": msg,
                    "run": task_record_to_run(updated) if updated else None,
                },
            )
        except PlatformApiError as exc:
            duration_ms = (
                max(1, int((time.monotonic() - started_monotonic) * 1000))
                if started_monotonic is not None
                else None
            )
            updated = storage.update_task(
                run_id,
                status="failed",
                duration_ms=duration_ms,
                error_code=exc.code,
                error_message=exc.message,
                finished_at=_now_iso(),
            )
            hub.publish(
                "run.failed",
                {
                    "status": "failed",
                    "error_code": exc.code,
                    "error_message": exc.message,
                    "run": task_record_to_run(updated) if updated else None,
                },
            )
        except Exception as exc:
            duration_ms = (
                max(1, int((time.monotonic() - started_monotonic) * 1000))
                if started_monotonic is not None
                else None
            )
            msg = f"单次任务执行失败：{exc}"
            updated = storage.update_task(
                run_id,
                status="failed",
                duration_ms=duration_ms,
                error_code=ErrorCode.EXECUTION_FAILED,
                error_message=msg,
                finished_at=_now_iso(),
            )
            hub.publish(
                "run.failed",
                {
                    "status": "failed",
                    "error_code": ErrorCode.EXECUTION_FAILED,
                    "error_message": msg,
                    "run": task_record_to_run(updated) if updated else None,
                },
            )
        finally:
            self._handles.pop(run_id, None)
            self._in_flight_per_agent[agent_name] = max(
                0, self._in_flight_per_agent.get(agent_name, 1) - 1
            )
            hub.finish()
            if acquired_activity:
                await process_pool.release_activity(agent_name, "task")

    async def wait_for_run(self, run_id: str, timeout_sec: Optional[float] = None) -> Dict[str, Any]:
        handle = self._handles.get(run_id)
        if handle and not handle.done():
            wait_budget = float(timeout_sec) + 15.0 if timeout_sec else None
            try:
                await asyncio.wait_for(asyncio.shield(handle), timeout=wait_budget)
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                pass
        fresh = storage.get_task(run_id)
        if not fresh:
            raise_api_error(404, ErrorCode.NOT_FOUND, "任务不存在")
        return fresh

    def cancel_run(self, run_id: str) -> Dict[str, Any]:
        task = storage.get_task(run_id)
        if not task:
            raise_api_error(404, ErrorCode.NOT_FOUND, "任务不存在")
        handle = self._handles.get(run_id)
        if handle and not handle.done():
            handle.cancel()
        updated = storage.update_task(
            run_id,
            status="cancelled",
            error_code="CANCELLED",
            error_message="任务已被人工取消",
            finished_at=_now_iso(),
        )
        return updated or task

    async def stream_sse(
        self,
        run_id: str,
        *,
        cancel_on_disconnect: bool = False,
    ) -> AsyncIterator[str]:
        """Yield SSE frames for a run; optionally cancel the run if the SSE consumer disconnects."""
        hub = self._hubs.get(run_id)
        if hub is not None:
            try:
                async for ev in hub.subscribe():
                    yield ev.to_sse()
            except asyncio.CancelledError:
                if cancel_on_disconnect:
                    handle = self._handles.get(run_id)
                    if handle and not handle.done():
                        handle.cancel()
                raise
            return

        # Completed historical run (or reloaded after restart): emit single terminal event
        task = storage.get_task(run_id)
        if not task:
            err_ev = RunEvent(
                event="run.failed",
                seq=1,
                data={
                    "run_id": run_id,
                    "error_code": ErrorCode.NOT_FOUND,
                    "error_message": "任务不存在",
                },
            )
            yield err_ev.to_sse()
            return

        run_obj = task_record_to_run(task)
        status = task["status"]
        if status == "succeeded":
            ev_name = "run.completed"
        elif status == "cancelled":
            ev_name = "run.cancelled"
        else:
            ev_name = "run.failed"
        terminal = RunEvent(
            event=ev_name,
            seq=1,
            data={
                "run_id": run_id,
                "status": status,
                "result_text": task.get("result_text"),
                "result_json": task.get("result_json"),
                "error_code": task.get("error_code"),
                "error_message": task.get("error_message"),
                "run": run_obj,
            },
        )
        yield terminal.to_sse()
