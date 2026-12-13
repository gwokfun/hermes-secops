from contextlib import asynccontextmanager
from typing import Any, Dict

from backend.tools.proxy import manager
from backend.tools.policy import policy
from backend.config import settings
from backend.errors import ErrorCode, PlatformApiError, raise_api_error
from backend.runtime_client import gateway, runtime_client
from backend.scheduler.scheduler_service import scheduler_service
from backend.services import storage
from backend.workflow.playbook_runtime import playbook_runtime


async def _schedule_single_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    sched_name = str(payload.get("schedule_name") or sched_id)
    if payload.get("source_mode") == "template":
        rec = await runtime_client.submit_single_task(
            user_id=f"schedule:{sched_id}",
            template_id=payload.get("template_id"),
            variables=payload.get("variables") or {},
            timeout_sec=payload.get("timeout_sec"),
            caller_prefix="schedule",
            trigger_source="schedule",
            schedule_id=sched_id,
        )
        return rec
    custom = dict(payload.get("custom_payload") or {})
    rec = await runtime_client.submit_single_task(
        user_id=f"schedule:{sched_id}",
        agent=custom.get("agent"),
        title=custom.get("title") or f"[定时] {sched_name}",
        goal=custom.get("goal"),
        boundaries=custom.get("boundaries"),
        acceptance_criteria=custom.get("acceptance_criteria"),
        output_schema=custom.get("output_schema"),
        timeout_sec=payload.get("timeout_sec"),
        caller_prefix="schedule",
        trigger_source="schedule",
        schedule_id=sched_id,
    )
    return rec


async def _schedule_swarm_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    sched_name = str(payload.get("schedule_name") or sched_id)
    if payload.get("source_mode") == "template":
        params = dict(
            template_id=payload.get("template_id"),
            variables=payload.get("variables") or {},
            timeout_sec=payload.get("timeout_sec"),
            source_type="schedule",
            source_id=sched_id,
        )
    else:
        custom = dict(payload.get("custom_payload") or {})
        params = dict(
            title=custom.get("title") or f"[定时] {sched_name}",
            goal=custom.get("goal") or "",
            background=custom.get("background") or "",
            mission_type=custom.get("mission_type"),
            scope=custom.get("scope"),
            criteria=custom.get("criteria"),
            workers=custom.get("workers"),
            planning_mode=custom.get("planning_mode"),
            planner=custom.get("planner"),
            candidate_profiles=custom.get("candidate_profiles"),
            verifier=custom.get("verifier"),
            synthesizer=custom.get("synthesizer"),
            timeout_sec=payload.get("timeout_sec"),
            source_type="schedule",
            source_id=sched_id,
        )
    return await runtime_client.create_swarm(
        **params,
        idempotency_key=None,
        creator_id=f"schedule:{sched_id}",
    )


async def _schedule_playbook_trigger(payload: Dict[str, Any]) -> Dict[str, Any]:
    sched_id = str(payload["schedule_id"])
    pb_id = str(
        payload.get("template_id")
        or (payload.get("custom_payload") or {}).get("playbook_id")
        or ""
    )
    if not pb_id:
        raise_api_error(400, ErrorCode.BAD_REQUEST, "定时任务未绑定目标剧本 ID")
    return await playbook_runtime.start_run(
        pb_id,
        variables=payload.get("variables") or {},
        trigger_source="schedule",
        creator_id=f"schedule:{sched_id}",
    )


async def _schedule_active_checker(target_type: str, target_id: str) -> bool:
    if target_type == "playbook":
        run = storage.get_playbook_run(target_id)
        return bool(
            run and run.get("status") in ("running", "queued", "waiting_approval")
        )
    try:
        fetch = (
            runtime_client.get_task
            if target_type == "single"
            else runtime_client.get_swarm_detail
        )
        record = await fetch(target_id)
        return record.get("status") in ("running", "queued")
    except PlatformApiError as exc:
        # If status cannot be checked, avoid dispatching a duplicate.
        return exc.status_code != 404


@asynccontextmanager
async def lifespan(app):
    async with manager.run():
        if settings.bridge_mode == "remote":
            await policy().sync()
            try:
                await policy().bootstrap()
            except PlatformApiError:
                # Bridge may start later. Retry on the first authenticated request.
                pass
        async with workflows(app):
            yield


@asynccontextmanager
async def workflows(app):
    playbook_runtime.bind_dependencies(
        runs_service=runtime_client,
        swarm_service=runtime_client,
        mcp_gateway_client=gateway,
    )
    await playbook_runtime.startup()
    scheduler_service.bind_executors(
        single_trigger=_schedule_single_trigger,
        swarm_trigger=_schedule_swarm_trigger,
        playbook_trigger=_schedule_playbook_trigger,
        active_checker=_schedule_active_checker,
    )
    scheduler_service.start()
    try:
        yield
    finally:
        await scheduler_service.stop()
        await playbook_runtime.shutdown()
