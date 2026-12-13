import asyncio
import logging
from typing import Any, Dict, Optional

from fastapi import (
    APIRouter,
    Depends,
    Header,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from backend.errors import ErrorCode, PlatformApiError, raise_api_error
from backend.platform_deps import (
    CurrentUser,
    get_current_user,
    get_current_ws_user,
    require_manage_profile,
)
from backend.services import storage
from backend.workflow.playbook_ai_tools import (
    ai_assist_playbook,
    get_playbook_capabilities,
)
from backend.workflow.playbook_dsl import validate_playbook_dsl
from backend.workflow.playbook_runtime import event_bus as playbook_event_bus
from backend.workflow.playbook_runtime import playbook_runtime

logger = logging.getLogger(__name__)
router = APIRouter()


def workflow_user(request: Request, user: CurrentUser = Depends(get_current_user)):
    if (
        request.method != "GET"
        and request.url.path.rstrip("/") != "/api/v1/playbooks/validate"
    ):
        require_manage_profile(user)
    return user


# ==================== 11. Playbook Orchestration (v4.0 — DBOS Transact) ====================


class PlaybookSaveBody(BaseModel):
    id: Optional[str] = None
    name: str
    category: str = "事件处置"
    description: str = ""
    status: str = "draft"
    dsl: Dict[str, Any]
    change_note: str = ""


class PlaybookPatchBody(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    dsl: Optional[Dict[str, Any]] = None
    change_note: Optional[str] = None


class PlaybookPublishBody(BaseModel):
    change_note: str = ""


class PlaybookValidateBody(BaseModel):
    dsl: Dict[str, Any]


class PlaybookAiAssistBody(BaseModel):
    prompt: str
    agent: str = "incident-triage"
    current_dsl: Optional[Dict[str, Any]] = None
    playbook_id: Optional[str] = None
    auto_save: bool = False
    playbook_name: Optional[str] = None
    category: str = "事件处置"


class PlaybookRunBody(BaseModel):
    variables: Dict[str, Any] = {}
    trigger_source: str = "manual"
    idempotency_key: Optional[str] = None


class PlaybookForkBody(BaseModel):
    start_step: int = 1


class PlaybookApprovalDecisionBody(BaseModel):
    decision: str  # approve | reject
    comment: str = ""


@router.get("/api/v1/playbooks/capabilities")
async def get_playbook_capabilities_route(
    _caller: CurrentUser = Depends(workflow_user),
):
    return await get_playbook_capabilities()


@router.post("/api/v1/playbooks/ai-assist")
async def ai_assist_playbook_route(
    body: PlaybookAiAssistBody,
    caller: CurrentUser = Depends(workflow_user),
):
    return await ai_assist_playbook(
        prompt=body.prompt,
        agent=body.agent,
        current_dsl=body.current_dsl,
        playbook_id=body.playbook_id,
        auto_save=body.auto_save,
        playbook_name=body.playbook_name,
        category=body.category,
        operator=caller.user_id,
    )


@router.post("/api/v1/playbooks/validate")
async def validate_playbook_route(
    body: PlaybookValidateBody,
    _caller: CurrentUser = Depends(workflow_user),
):
    parsed, errors = validate_playbook_dsl(body.dsl)
    return {
        "valid": len(errors) == 0 and parsed is not None,
        "errors": errors,
        "normalized_dsl": parsed.model_dump() if parsed else None,
    }


@router.get("/api/v1/playbooks/runs")
async def list_all_playbook_runs(
    playbook_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = Query(default=50, ge=1, le=200),
    _caller: CurrentUser = Depends(workflow_user),
):
    return {
        "items": storage.list_playbook_runs(
            playbook_id=playbook_id, status=status, limit=limit
        )
    }


@router.get("/api/v1/playbooks/runs/{run_id}")
async def get_playbook_run_detail(
    run_id: str,
    _caller: CurrentUser = Depends(workflow_user),
):
    run = storage.get_playbook_run(run_id)
    if not run:
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本运行记录 [{run_id}]")
    steps = storage.list_playbook_step_logs(run_id)
    approvals = storage.list_playbook_approvals(run_id=run_id)
    return {"run": run, "steps": steps, "approvals": approvals}


@router.post("/api/v1/playbooks/runs/{run_id}/cancel")
async def cancel_playbook_run_route(
    run_id: str,
    caller: CurrentUser = Depends(workflow_user),
):
    run = await playbook_runtime.cancel_run(run_id, operator=caller.user_id)
    return {"run": run}


@router.post("/api/v1/playbooks/runs/{run_id}/fork")
async def fork_playbook_run_route(
    run_id: str,
    body: PlaybookForkBody,
    caller: CurrentUser = Depends(workflow_user),
):
    forked = await playbook_runtime.fork_run(
        run_id, start_step=body.start_step, operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"run": forked})


@router.get("/api/v1/playbooks/approvals")
async def list_playbook_approvals_route(
    status: Optional[str] = None,
    run_id: Optional[str] = None,
    _caller: CurrentUser = Depends(workflow_user),
):
    return {"items": storage.list_playbook_approvals(status=status, run_id=run_id)}


@router.post("/api/v1/playbooks/approvals/{approval_id}/decide")
async def decide_playbook_approval_route(
    approval_id: str,
    body: PlaybookApprovalDecisionBody,
    caller: CurrentUser = Depends(workflow_user),
):
    updated = await playbook_runtime.submit_approval(
        approval_id,
        decision=body.decision,
        operator=caller.user_id,
        comment=body.comment,
    )
    return {"approval": updated}


@router.get("/api/v1/playbooks")
async def list_playbooks_route(
    category: Optional[str] = None,
    status: Optional[str] = None,
    q: Optional[str] = None,
    _caller: CurrentUser = Depends(workflow_user),
):
    return {"items": storage.list_playbooks(category=category, status=status, q=q)}


@router.post("/api/v1/playbooks")
async def create_playbook_route(
    body: PlaybookSaveBody,
    caller: CurrentUser = Depends(workflow_user),
):
    created = storage.save_playbook(
        body.model_dump(exclude_none=True),
        playbook_id=body.id,
        operator=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"playbook": created})


@router.get("/api/v1/playbooks/{playbook_id}")
async def get_playbook_route(
    playbook_id: str,
    _caller: CurrentUser = Depends(workflow_user),
):
    pb = storage.get_playbook(playbook_id)
    versions = storage.list_playbook_versions(playbook_id)
    return {"playbook": pb, "versions": versions}


@router.put("/api/v1/playbooks/{playbook_id}")
async def update_playbook_route(
    playbook_id: str,
    body: PlaybookPatchBody,
    caller: CurrentUser = Depends(workflow_user),
):
    updated = storage.save_playbook(
        body.model_dump(exclude_unset=True),
        playbook_id=playbook_id,
        operator=caller.user_id,
    )
    return {"playbook": updated}


@router.delete("/api/v1/playbooks/{playbook_id}")
async def delete_playbook_route(
    playbook_id: str,
    _caller: CurrentUser = Depends(workflow_user),
):
    storage.delete_playbook(playbook_id)
    return {"ok": True, "deleted": True}


@router.post("/api/v1/playbooks/{playbook_id}/publish")
async def publish_playbook_route(
    playbook_id: str,
    body: PlaybookPublishBody,
    caller: CurrentUser = Depends(workflow_user),
):
    published = storage.publish_playbook(
        playbook_id, change_note=body.change_note, operator=caller.user_id
    )
    return {"playbook": published}


@router.get("/api/v1/playbooks/{playbook_id}/versions")
async def list_playbook_versions_route(
    playbook_id: str,
    _caller: CurrentUser = Depends(workflow_user),
):
    return {"items": storage.list_playbook_versions(playbook_id)}


@router.post("/api/v1/playbooks/{playbook_id}/run")
async def run_playbook_route(
    playbook_id: str,
    body: PlaybookRunBody,
    caller: CurrentUser = Depends(workflow_user),
):
    run = await playbook_runtime.start_run(
        playbook_id,
        variables=body.variables,
        trigger_source=body.trigger_source or "manual",
        idempotency_key=body.idempotency_key,
        creator_id=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"run": run})


@router.post("/api/v1/playbooks/{playbook_id}/webhook")
async def webhook_trigger_playbook_route(
    playbook_id: str,
    request: Request,
    x_idempotency_key: Optional[str] = Header(default=None, alias="X-Idempotency-Key"),
    caller: CurrentUser = Depends(workflow_user),
):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            payload = {"data": payload}
    except Exception:
        payload = {}
    idem = (
        x_idempotency_key or str(payload.get("idempotency_key") or "").strip() or None
    )
    variables = (
        payload.get("variables")
        if isinstance(payload.get("variables"), dict)
        else payload
    )
    run = await playbook_runtime.start_run(
        playbook_id,
        variables=variables,
        trigger_source="webhook",
        idempotency_key=idem,
        creator_id=caller.user_id,
    )
    return JSONResponse(status_code=202, content={"run": run})


@router.websocket("/ws/v1/playbooks/runs/{run_id}")
async def ws_playbook_run_stream(
    websocket: WebSocket,
    run_id: str,
    after_seq: int = Query(default=0),
):
    try:
        await get_current_ws_user(websocket)
    except PlatformApiError:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    run = storage.get_playbook_run(run_id)
    if not run:
        await websocket.send_json(
            {
                "seq": after_seq,
                "type": "error",
                "code": ErrorCode.NOT_FOUND,
                "message": f"未找到剧本运行记录: {run_id}",
            }
        )
        await websocket.close(code=1008)
        return

    q, backlog = playbook_event_bus.subscribe(run_id, after_seq=after_seq)
    try:
        steps = storage.list_playbook_step_logs(run_id)
        if backlog:
            for ev in backlog:
                await websocket.send_json(ev)
        else:
            for step in steps:
                if int(step.get("step_seq") or 0) > after_seq:
                    await websocket.send_json(
                        {
                            "seq": step["step_seq"],
                            "run_id": run_id,
                            "type": f"step.{step['status']}",
                            "timestamp": step["started_at"],
                            "step": step,
                        }
                    )

        await websocket.send_json(
            {
                "seq": int(run.get("last_seq") or len(steps) or 1),
                "run_id": run_id,
                "type": "status",
                "state": "ready",
                "status": run.get("status", "running"),
            }
        )

        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15.0)
                await websocket.send_json(ev)
            except asyncio.TimeoutError:
                curr = storage.get_playbook_run(run_id)
                await websocket.send_json(
                    {
                        "seq": curr["last_seq"] if curr else 0,
                        "run_id": run_id,
                        "type": "ping",
                        "status": curr["status"] if curr else "unknown",
                    }
                )
    except WebSocketDisconnect:
        pass
    finally:
        playbook_event_bus.unsubscribe(run_id, q)
