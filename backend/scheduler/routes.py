import logging
import uuid
from typing import Any, Dict, Optional, Tuple

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from backend.errors import ErrorCode, raise_api_error
from backend.platform_deps import CurrentUser, get_current_user
from backend.runtime_client import runtime_client
from backend.scheduler.scheduler_service import compute_next_runs, scheduler_service
from backend.services import storage
from shared.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
)

logger = logging.getLogger(__name__)
router = APIRouter()

# ==================== 10. Scheduled Tasks (Internal Console Only) ====================


class ScheduledTaskBody(BaseModel):
    name: str
    description: str = ""
    enabled: bool = True
    target_type: str  # single | swarm
    source_mode: str = "template"  # template | custom
    template_id: Optional[str] = None
    variables: Dict[str, Any] = {}
    custom_payload: Dict[str, Any] = {}
    cron_expr: str
    timezone: str = "Asia/Shanghai"
    overlap_policy: str = "skip"
    timeout_sec: Optional[int] = None


class ScheduledTaskPatchBody(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    enabled: Optional[bool] = None
    target_type: Optional[str] = None
    source_mode: Optional[str] = None
    template_id: Optional[str] = None
    variables: Optional[Dict[str, Any]] = None
    custom_payload: Optional[Dict[str, Any]] = None
    cron_expr: Optional[str] = None
    timezone: Optional[str] = None
    overlap_policy: Optional[str] = None
    timeout_sec: Optional[int] = None


class CronPreviewBody(BaseModel):
    cron_expr: str
    timezone: str = "Asia/Shanghai"
    count: int = 3


async def _validate_schedule_fields(
    *,
    name: str,
    target_type: str,
    source_mode: str,
    template_id: Optional[str],
    custom_payload: Dict[str, Any],
    cron_expr: str,
    timezone: str,
    overlap_policy: str,
    timeout_sec: Optional[int],
) -> Tuple[int, str]:
    if not name.strip():
        raise_api_error(400, ErrorCode.BAD_REQUEST, "定时任务名称不能为空")
    if target_type not in ("single", "swarm", "playbook"):
        raise_api_error(
            400, ErrorCode.BAD_REQUEST, "target_type 必须为 single、swarm 或 playbook"
        )
    if source_mode not in ("template", "custom"):
        raise_api_error(
            400, ErrorCode.BAD_REQUEST, "source_mode 必须为 template 或 custom"
        )
    if overlap_policy not in ("skip", "allow"):
        raise_api_error(
            400, ErrorCode.BAD_REQUEST, "overlap_policy 必须为 skip 或 allow"
        )

    if source_mode == "template" or target_type == "playbook":
        tid = (template_id or custom_payload.get("playbook_id") or "").strip().lower()
        if not tid:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "必须选择绑定的任务模板或剧本")
        if target_type == "single":
            await runtime_client.check_template("single", tid)
        elif target_type == "playbook":
            storage.get_playbook(tid)
        else:
            await runtime_client.check_template("swarm", tid)
    else:
        if not str(custom_payload.get("goal") or "").strip():
            raise_api_error(
                400, ErrorCode.BAD_REQUEST, "自定义模式下必须填写任务目标 goal"
            )
        if (
            target_type == "single"
            and not str(custom_payload.get("agent") or "").strip()
        ):
            raise_api_error(
                400, ErrorCode.BAD_REQUEST, "单次自定义定时任务必须选择目标智能体"
            )

    upcoming = compute_next_runs(cron_expr, tz_name=timezone, count=1)
    next_run_at = upcoming[0] if upcoming else ""
    default_timeout = (
        DEFAULT_SINGLE_TASK_TIMEOUT_SEC
        if target_type == "single"
        else DEFAULT_SWARM_TIMEOUT_SEC
    )
    resolved_timeout = max(5, min(3600, int(timeout_sec or default_timeout)))
    return resolved_timeout, next_run_at


@router.post("/api/v1/scheduled-tasks/preview-cron")
async def preview_scheduled_task_cron(
    body: CronPreviewBody,
    _caller: CurrentUser = Depends(get_current_user),
):
    runs = compute_next_runs(
        body.cron_expr, tz_name=body.timezone, count=max(1, min(10, body.count))
    )
    return {"next_runs": runs}


@router.get("/api/v1/scheduled-tasks")
async def list_scheduled_tasks(
    _caller: CurrentUser = Depends(get_current_user),
):
    return {"items": storage.list_scheduled_tasks()}


@router.post("/api/v1/scheduled-tasks")
async def create_scheduled_task(
    body: ScheduledTaskBody,
    caller: CurrentUser = Depends(get_current_user),
):
    resolved_timeout, next_run_at = await _validate_schedule_fields(
        name=body.name,
        target_type=body.target_type,
        source_mode=body.source_mode,
        template_id=body.template_id,
        custom_payload=body.custom_payload,
        cron_expr=body.cron_expr,
        timezone=body.timezone,
        overlap_policy=body.overlap_policy,
        timeout_sec=body.timeout_sec,
    )
    sched_id = f"sch-{uuid.uuid4().hex[:8]}"
    created = storage.create_scheduled_task(
        {
            "id": sched_id,
            "name": body.name.strip()[:80],
            "description": body.description.strip()[:300],
            "enabled": body.enabled,
            "target_type": body.target_type,
            "source_mode": body.source_mode,
            "template_id": (body.template_id or "").strip().lower() or None,
            "variables": body.variables or {},
            "custom_payload": body.custom_payload or {},
            "cron_expr": body.cron_expr.strip(),
            "timezone": body.timezone.strip() or "Asia/Shanghai",
            "overlap_policy": body.overlap_policy,
            "timeout_sec": resolved_timeout,
            "next_run_at": next_run_at if body.enabled else None,
            "creator_id": caller.user_id,
        }
    )
    return JSONResponse(status_code=201, content={"schedule": created})


@router.get("/api/v1/scheduled-tasks/{schedule_id}")
async def get_scheduled_task(
    schedule_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    sched = storage.get_scheduled_task(schedule_id)
    if not sched:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"schedule": sched, "runs": storage.list_schedule_runs(schedule_id)}


@router.patch("/api/v1/scheduled-tasks/{schedule_id}")
async def update_scheduled_task(
    schedule_id: str,
    body: ScheduledTaskPatchBody,
    _caller: CurrentUser = Depends(get_current_user),
):
    existing = storage.get_scheduled_task(schedule_id)
    if not existing:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")

    patch = body.model_dump(exclude_unset=True)
    merged = {**existing, **patch}
    resolved_timeout, next_run_at = await _validate_schedule_fields(
        name=str(merged.get("name") or ""),
        target_type=str(merged.get("target_type") or "single"),
        source_mode=str(merged.get("source_mode") or "template"),
        template_id=merged.get("template_id"),
        custom_payload=merged.get("custom_payload") or {},
        cron_expr=str(merged.get("cron_expr") or ""),
        timezone=str(merged.get("timezone") or "Asia/Shanghai"),
        overlap_policy=str(merged.get("overlap_policy") or "skip"),
        timeout_sec=merged.get("timeout_sec"),
    )
    patch["timeout_sec"] = resolved_timeout
    if merged.get("enabled", True):
        patch["next_run_at"] = next_run_at
    else:
        patch["next_run_at"] = None

    updated = storage.update_scheduled_task(schedule_id, patch)
    return {"schedule": updated}


@router.delete("/api/v1/scheduled-tasks/{schedule_id}")
async def delete_scheduled_task(
    schedule_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    if not storage.delete_scheduled_task(schedule_id):
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"ok": True, "deleted": True}


@router.post("/api/v1/scheduled-tasks/{schedule_id}/trigger")
async def trigger_scheduled_task_now(
    schedule_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    run_rec = await scheduler_service.trigger_schedule(
        schedule_id, trigger_mode="manual"
    )
    sched = storage.get_scheduled_task(schedule_id)
    return {"run": run_rec, "schedule": sched}


@router.get("/api/v1/scheduled-tasks/{schedule_id}/runs")
async def list_scheduled_task_runs(
    schedule_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    _caller: CurrentUser = Depends(get_current_user),
):
    if not storage.get_scheduled_task(schedule_id):
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
    return {"items": storage.list_schedule_runs(schedule_id, limit=limit)}
