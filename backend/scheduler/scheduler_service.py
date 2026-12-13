"""
Lightweight Scheduled Task Engine (v3.0 — Demo Scheduler).

Supports standard 5-field Cron expressions (`minute hour day month weekday`),
timezone-aware next-run calculation (default `Asia/Shanghai`), overlap guard
(`skip` vs `allow`), time macro evaluation (`{{today}}`, `{{yesterday}}`,
`{{run_time}}`, `{{week_start}}`), and dispatching to either Single-Shot Tasks
Multi-Agent Swarm Tasks, or Playbooks.

Note: Console-only internal scheduler; not exposed as an external third-party API.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo

from backend.errors import ErrorCode, raise_api_error
from backend.services import storage
from shared.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
    expand_time_macros_in_text,
    expand_time_macros_in_vars,
)

logger = logging.getLogger("backend.scheduler")


def _parse_cron_field(
    raw: str, min_val: int, max_val: int, field_name: str, *, normalize_dow: bool = False
) -> Set[int]:
    token = (raw or "").strip()
    if not token:
        raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron 表达式 {field_name} 字段为空")

    values: Set[int] = set()
    for part in token.split(","):
        part = part.strip()
        if not part:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron 表达式 {field_name} 字段包含空项")
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            if not step_str.isdigit() or int(step_str) <= 0:
                raise_api_error(
                    400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 步长非法：{part}"
                )
            step = int(step_str)
        else:
            base = part

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            s_str, e_str = base.split("-", 1)
            if not (s_str.isdigit() and e_str.isdigit()):
                raise_api_error(
                    400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 区间非法：{part}"
                )
            start, end = int(s_str), int(e_str)
            if start > end:
                raise_api_error(
                    400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 起始值大于结束值：{part}"
                )
        else:
            if not base.isdigit():
                raise_api_error(
                    400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 数值非法：{part}"
                )
            start = int(base)
            end = max_val if "/" in part else start

        upper_bound = 7 if normalize_dow else max_val
        if start < min_val or end > upper_bound:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"Cron {field_name} 取值越界（允许 {min_val}-{upper_bound}）：{part}",
            )
        for v in range(start, end + 1, step):
            values.add(0 if (normalize_dow and v == 7) else v)

    if not values:
        raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 未匹配任何有效值")
    return values


def parse_cron_expr(expr: str) -> Tuple[Set[int], Set[int], Set[int], Set[int], Set[int], bool, bool]:
    """
    Parse a standard 5-field Cron expression: `minute hour day_of_month month day_of_week`.
    Returns `(minutes, hours, doms, months, dows, dom_wild, dow_wild)`.
    """
    parts = (expr or "").strip().split()
    if len(parts) != 5:
        raise_api_error(
            400,
            ErrorCode.BAD_REQUEST,
            "Cron 表达式必须为 5 段格式：分 时 日 月 周（例如：0 9 * * *）",
        )
    minutes = _parse_cron_field(parts[0], 0, 59, "分钟")
    hours = _parse_cron_field(parts[1], 0, 23, "小时")
    doms = _parse_cron_field(parts[2], 1, 31, "日期")
    months = _parse_cron_field(parts[3], 1, 12, "月份")
    dows = _parse_cron_field(parts[4], 0, 6, "星期", normalize_dow=True)
    dom_wild = parts[2].strip() == "*"
    dow_wild = parts[4].strip() == "*"
    return minutes, hours, doms, months, dows, dom_wild, dow_wild


def _resolve_tz(tz_name: str) -> ZoneInfo:
    try:
        return ZoneInfo((tz_name or "Asia/Shanghai").strip() or "Asia/Shanghai")
    except Exception:
        return ZoneInfo("Asia/Shanghai")


def compute_next_runs(
    expr: str,
    *,
    tz_name: str = "Asia/Shanghai",
    count: int = 3,
    after: Optional[datetime] = None,
) -> List[str]:
    """Compute next `count` trigger timestamps (`YYYY-MM-DD HH:MM:SS`) in the configured timezone."""
    minutes, hours, doms, months, dows, dom_wild, dow_wild = parse_cron_expr(expr)
    tz = _resolve_tz(tz_name)
    base = after.astimezone(tz) if after and after.tzinfo else (after.replace(tzinfo=tz) if after else datetime.now(tz))
    cursor = base.replace(second=0, microsecond=0) + timedelta(minutes=1)
    end_limit = cursor + timedelta(days=366 * 2)

    results: List[str] = []
    # Fast-forward search jumping across non-matching months/days/hours
    while cursor <= end_limit and len(results) < count:
        if cursor.month not in months:
            next_month = cursor.month + 1
            next_year = cursor.year + (1 if next_month > 12 else 0)
            next_month = 1 if next_month > 12 else next_month
            cursor = cursor.replace(year=next_year, month=next_month, day=1, hour=0, minute=0)
            continue

        # Standard Cron DOM / DOW matching semantics:
        # Python weekday(): Monday=0..Sunday=6 -> Cron Sunday=0, Monday=1..Saturday=6
        cron_dow = (cursor.weekday() + 1) % 7
        dom_match = cursor.day in doms
        dow_match = cron_dow in dows
        if dom_wild and dow_wild:
            day_ok = True
        elif dom_wild:
            day_ok = dow_match
        elif dow_wild:
            day_ok = dom_match
        else:
            day_ok = dom_match or dow_match

        if not day_ok:
            cursor = (cursor + timedelta(days=1)).replace(hour=0, minute=0)
            continue

        if cursor.hour not in hours:
            cursor = (cursor + timedelta(hours=1)).replace(minute=0)
            continue

        if cursor.minute not in minutes:
            cursor = cursor + timedelta(minutes=1)
            continue

        results.append(cursor.strftime("%Y-%m-%d %H:%M:%S"))
        cursor = cursor + timedelta(minutes=1)

    return results


def _now_in_tz(tz_name: str = "Asia/Shanghai") -> datetime:
    return datetime.now(_resolve_tz(tz_name))


SingleTriggerFn = Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]
SwarmTriggerFn = Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]
PlaybookTriggerFn = Callable[[Dict[str, Any]], Awaitable[Dict[str, Any]]]
ActiveCheckFn = Callable[[str, str], bool | Awaitable[bool]]


class TaskSchedulerService:
    def __init__(self) -> None:
        self._loop_task: Optional[asyncio.Task] = None
        self._stopping = False
        self._single_trigger: Optional[SingleTriggerFn] = None
        self._swarm_trigger: Optional[SwarmTriggerFn] = None
        self._playbook_trigger: Optional[PlaybookTriggerFn] = None
        self._active_checker: Optional[ActiveCheckFn] = None

    def bind_executors(
        self,
        *,
        single_trigger: SingleTriggerFn,
        swarm_trigger: SwarmTriggerFn,
        active_checker: ActiveCheckFn,
        playbook_trigger: Optional[PlaybookTriggerFn] = None,
    ) -> None:
        self._single_trigger = single_trigger
        self._swarm_trigger = swarm_trigger
        self._playbook_trigger = playbook_trigger
        self._active_checker = active_checker

    def start(self) -> None:
        if self._loop_task and not self._loop_task.done():
            return
        self._stopping = False
        self._loop_task = asyncio.create_task(self._tick_loop())
        logger.info("TaskSchedulerService background loop started (15s tick)")

    async def stop(self) -> None:
        self._stopping = True
        if self._loop_task and not self._loop_task.done():
            self._loop_task.cancel()
            try:
                await self._loop_task
            except asyncio.CancelledError:
                pass
        self._loop_task = None

    async def _tick_loop(self) -> None:
        while not self._stopping:
            try:
                await self.poll_due_schedules()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("Scheduler tick error: %s", exc)
            await asyncio.sleep(15.0)

    async def poll_due_schedules(self) -> int:
        triggered = 0
        schedules = storage.list_scheduled_tasks()
        for sched in schedules:
            if not sched.get("enabled"):
                continue
            tz_name = sched.get("timezone") or "Asia/Shanghai"
            now_dt = _now_in_tz(tz_name)
            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            next_run = sched.get("next_run_at")
            if not next_run:
                upcoming = compute_next_runs(sched["cron_expr"], tz_name=tz_name, count=1, after=now_dt)
                storage.update_scheduled_task_runtime(
                    sched["id"], next_run_at=upcoming[0] if upcoming else None
                )
                continue
            if next_run <= now_str:
                await self.trigger_schedule(sched["id"], trigger_mode="scheduled")
                triggered += 1
        return triggered

    async def trigger_schedule(
        self,
        schedule_id: str,
        *,
        trigger_mode: str = "manual",
    ) -> Dict[str, Any]:
        sched = storage.get_scheduled_task(schedule_id)
        if not sched:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")

        tz_name = sched.get("timezone") or "Asia/Shanghai"
        now_dt = _now_in_tz(tz_name)
        now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
        next_run_at = sched.get("next_run_at")
        if trigger_mode == "scheduled":
            upcoming = compute_next_runs(sched["cron_expr"], tz_name=tz_name, count=1, after=now_dt)
            next_run_at = upcoming[0] if upcoming else None

        run_id = f"srun-{uuid.uuid4().hex[:10]}"
        target_type = sched["target_type"]

        # Overlap guard (only for scheduled ticks or if overlap_policy == 'skip' on scheduled)
        if (
            trigger_mode == "scheduled"
            and sched.get("overlap_policy") == "skip"
            and sched.get("last_target_id")
            and self._active_checker
            and await _check_active(self._active_checker, target_type, sched["last_target_id"])
        ):
            run_rec = {
                "id": run_id,
                "schedule_id": sched["id"],
                "trigger_mode": trigger_mode,
                "status": "skipped",
                "target_type": target_type,
                "target_id": sched["last_target_id"],
                "rendered_variables": {},
                "error_message": f"上次任务 [{sched['last_target_id']}] 仍在运行中，已按防重入策略跳过本次触发",
                "triggered_at": now_str,
            }
            storage.insert_schedule_run(run_rec)
            storage.update_scheduled_task_runtime(
                sched["id"],
                next_run_at=next_run_at,
                last_run_at=now_str,
                last_status="skipped",
            )
            return run_rec

        rendered_vars = expand_time_macros_in_vars(
            sched.get("variables") or {}, now=now_dt, tz_name=tz_name
        )

        # Build dispatch payload
        payload: Dict[str, Any] = {
            "schedule_id": sched["id"],
            "schedule_name": sched["name"],
            "source_mode": sched["source_mode"],
            "template_id": sched.get("template_id"),
            "variables": rendered_vars,
            "timeout_sec": sched.get("timeout_sec")
            or (
                DEFAULT_SINGLE_TASK_TIMEOUT_SEC
                if target_type == "single"
                else DEFAULT_SWARM_TIMEOUT_SEC
            ),
            "trigger_source": "schedule",
        }
        if sched["source_mode"] == "custom":
            custom = dict(sched.get("custom_payload") or {})
            for text_key in ("title", "goal", "boundaries", "background"):
                if isinstance(custom.get(text_key), str):
                    custom[text_key] = expand_time_macros_in_text(
                        custom[text_key], now=now_dt, tz_name=tz_name
                    )
            payload["custom_payload"] = custom

        try:
            if target_type == "single":
                if not self._single_trigger:
                    raise RuntimeError("单次任务执行器未绑定")
                result = await self._single_trigger(payload)
                target_id = str(result.get("task_id") or "")
            elif target_type == "playbook":
                if not self._playbook_trigger:
                    raise RuntimeError("剧本编排执行器未绑定")
                result = await self._playbook_trigger(payload)
                target_id = str(result.get("id") or result.get("run_id") or "")
            else:
                if not self._swarm_trigger:
                    raise RuntimeError("协作任务执行器未绑定")
                result = await self._swarm_trigger(payload)
                target_id = str(result.get("id") or result.get("swarm_id") or "")

            run_rec = {
                "id": run_id,
                "schedule_id": sched["id"],
                "trigger_mode": trigger_mode,
                "status": "triggered",
                "target_type": target_type,
                "target_id": target_id,
                "rendered_variables": rendered_vars,
                "error_message": None,
                "triggered_at": now_str,
            }
            storage.insert_schedule_run(run_rec)
            storage.update_scheduled_task_runtime(
                sched["id"],
                next_run_at=next_run_at,
                last_run_at=now_str,
                last_status="triggered",
                last_target_id=target_id,
            )
            return run_rec
        except Exception as exc:
            err_msg = getattr(exc, "message", None) or str(exc)
            run_rec = {
                "id": run_id,
                "schedule_id": sched["id"],
                "trigger_mode": trigger_mode,
                "status": "failed",
                "target_type": target_type,
                "target_id": None,
                "rendered_variables": rendered_vars,
                "error_message": err_msg,
                "triggered_at": now_str,
            }
            storage.insert_schedule_run(run_rec)
            storage.update_scheduled_task_runtime(
                sched["id"],
                next_run_at=next_run_at,
                last_run_at=now_str,
                last_status="failed",
            )
            if trigger_mode == "manual":
                raise
            return run_rec


scheduler_service = TaskSchedulerService()


async def _check_active(check, *args):
    result = check(*args)
    return await result if inspect.isawaitable(result) else result
