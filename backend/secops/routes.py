import asyncio
import json
import logging
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from backend.errors import ErrorCode, raise_api_error
from backend.platform_deps import CurrentUser, get_current_user
from backend.runtime_client import gateway, runtime_client
from backend.secops.incident_service import VERDICT_OUTPUT_SCHEMA
from backend.secops.local_mcp_gateway import (
    simulate_asset_lookup,
    simulate_ioc_enrichment,
    simulate_whois_lookup,
)
from backend.services import incident_service, storage
from backend.workflow.playbook_runtime import playbook_runtime

logger = logging.getLogger(__name__)
router = APIRouter()

# ==================== 11. Alert & Incident Hub (v5.0) ====================


class AlertCreateBody(BaseModel):
    id: Optional[str] = None
    external_id: Optional[str] = None
    fingerprint: Optional[str] = None
    source: str = "manual"
    rule_id: str = ""
    rule_name: str = ""
    title: str
    description: str = ""
    severity: str = "medium"
    asset: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    mitre_tactic: str = ""
    mitre_technique: str = ""
    raw_payload: Dict[str, Any] = {}
    auto_promote: bool = False
    dedup_key: Optional[str] = None


class AlertPatchBody(BaseModel):
    status: Optional[str] = None
    severity: Optional[str] = None


class AlertPromoteBody(BaseModel):
    target_incident_id: Optional[str] = None
    title: Optional[str] = None
    category: Optional[str] = None
    dedup_key: Optional[str] = None


class AlertBatchBody(BaseModel):
    alert_ids: List[str] = []
    action: str
    target_incident_id: Optional[str] = None
    title: Optional[str] = None
    category: Optional[str] = None


class IncidentBatchBody(BaseModel):
    incident_ids: List[str] = []
    action: str
    status: Optional[str] = None
    resolution_summary: Optional[str] = None


class IncidentCreateBody(BaseModel):
    id: Optional[str] = None
    title: str
    summary: str = ""
    category: str = "intrusion"
    severity: str = "high"
    priority: Optional[str] = None
    source_type: str = "manual"
    source_id: Optional[str] = None
    dedup_key: Optional[str] = None
    affected_assets: List[str] = []
    mitre_techniques: List[str] = []
    tags: List[str] = []
    assignee: Optional[str] = None
    raw_text: Optional[str] = None
    artifacts: List[Dict[str, Any]] = []


class IncidentPatchBody(BaseModel):
    title: Optional[str] = None
    summary: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None
    tags: Optional[List[str]] = None
    affected_assets: Optional[List[str]] = None
    resolution_summary: Optional[str] = None


class IncidentCommentBody(BaseModel):
    content: str
    actor_type: str = "user"
    event_type: str = "comment"


class IncidentNoteBody(BaseModel):
    content: str
    note_type: str = "manual_note"
    title: Optional[str] = None
    actor_type: str = "user"
    actor_id: Optional[str] = None
    source_type: Optional[str] = None
    source_id: Optional[str] = None
    verdict_candidate: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None


class IncidentArtifactsBody(BaseModel):
    artifacts: List[Dict[str, Any]] = []
    actor_type: str = "user"


class IncidentVerdictBody(BaseModel):
    verdict: str
    confidence: Optional[float] = None
    recommended_severity: Optional[str] = None
    summary: str
    evidence: List[str] = []
    recommended_actions: List[str] = []
    extracted_iocs: List[Dict[str, Any]] = []
    source_type: Optional[str] = None
    source_id: Optional[str] = None
    agent: Optional[str] = None


class IncidentTriageBody(BaseModel):
    mode: str = "single"  # single | swarm
    agent: str = "incident-triage"
    note: str = ""


class IncidentRunPlaybookBody(BaseModel):
    playbook_id: str = "tpl-pb-high-risk-triage"
    variables: Dict[str, Any] = {}
    selected_iocs: List[str] = []


class IncidentArchiveKbBody(BaseModel):
    kb_id: str = "kb-soc-runbooks"


class LookupTableSaveBody(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    key_type: Optional[str] = None
    entries: Optional[List[Any]] = None


class AutomationRuleSaveBody(BaseModel):
    id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    event_type: Optional[str] = None
    enabled: Optional[bool] = None
    priority: Optional[int] = None
    conditions: Optional[List[Dict[str, Any]]] = None
    actions: Optional[List[Dict[str, Any]]] = None


class AutomationRuleTestBody(BaseModel):
    sample_payload: Dict[str, Any] = {}


class ArtifactEnrichBody(BaseModel):
    artifact_ids: List[str] = []
    value: Optional[str] = None
    artifact_type: Optional[str] = None


class IncidentTaskCreateBody(BaseModel):
    id: Optional[str] = None
    title: str
    status: str = "pending"
    priority: str = "P1"
    assignee: str = "admin"
    playbook_id: Optional[str] = None
    notes: str = ""
    due_at: Optional[str] = None


class IncidentTaskPatchBody(BaseModel):
    title: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str] = None
    assignee: Optional[str] = None
    playbook_id: Optional[str] = None
    notes: Optional[str] = None


class IncidentCommandBody(BaseModel):
    command_text: str


async def _call_gateway_or_simulate(
    tool_name: str,
    arguments: Dict[str, Any],
    fallback_fn: Any,
    *,
    profile_name: str = "incident-triage",
) -> tuple[Dict[str, Any], bool]:
    if gateway.cfg.mcp_gateway_url:
        try:
            res = await gateway.call_tool(
                tool_name,
                arguments,
                profile_name=profile_name,
            )
            if res.get("ok") and isinstance(res.get("output_json"), dict):
                return res["output_json"], True
        except Exception as exc:
            logger.debug("MCP Gateway call fallback for %s: %s", tool_name, exc)
    return fallback_fn(), False


async def _dispatch_pending_rule_triggers(user_id: str) -> None:
    triggers = incident_service.pop_pending_rule_triggers()
    for trig in triggers:
        inc_id = str(trig.get("incident_id") or "")
        act_type = str(trig.get("type") or "")
        if not inc_id:
            continue
        try:
            if act_type == "trigger_triage":
                detail = incident_service.get_incident_detail(inc_id)
                inc = detail["incident"]
                ctx_block = incident_service.build_deeplink_context(inc_id)[
                    "context_markdown"
                ]
                agent_name = str(trig.get("value") or "incident-triage")
                rec = await runtime_client.submit_single_task(
                    user_id=user_id,
                    agent=agent_name,
                    title=f"自动规则初判 · {inc['title']}"[:80],
                    goal=ctx_block,
                    boundaries="仅执行只读查询与威胁情报核验。",
                    output_schema=VERDICT_OUTPUT_SCHEMA,
                    trigger_source="automation_rule",
                )
                task_id = rec["task_id"]
                incident_service.add_link(
                    inc_id,
                    link_type="task",
                    target_id=task_id,
                    title=rec.get("title") or f"自动研判任务 {task_id}",
                    meta={
                        "mode": "single",
                        "agent": agent_name,
                        "rule_id": trig.get("rule_id"),
                    },
                    operator="rule-engine",
                    actor_type="system",
                    auto_advance_status="triaging",
                    timeline_summary=f"自动化规则 [{trig.get('rule_name')}] 触发 AI 研判任务 {task_id}",
                )
                asyncio.create_task(
                    _watch_triage_task_and_sync_verdict(inc_id, task_id, agent_name)
                )
            elif act_type == "trigger_playbook":
                pb_id = str(trig.get("value") or "tpl-pb-high-risk-triage")
                detail = incident_service.get_incident_detail(inc_id)
                inc = detail["incident"]
                arts = detail["artifacts"]
                run = await playbook_runtime.start_run(
                    pb_id,
                    variables={
                        "incident_id": inc["id"],
                        "severity": inc["severity"].upper(),
                        "ioc_list": [a["value"] for a in arts[:8]],
                    },
                    trigger_source="automation_rule",
                    creator_id=user_id,
                )
                incident_service.add_link(
                    inc_id,
                    link_type="playbook_run",
                    target_id=run["id"],
                    title=f"自动剧本 ({run['id']})",
                    meta={"playbook_id": pb_id, "rule_id": trig.get("rule_id")},
                    operator="rule-engine",
                    actor_type="system",
                    timeline_summary=f"自动化规则 [{trig.get('rule_name')}] 触发剧本 [{pb_id}]（运行 {run['id']}）",
                )
        except Exception as exc:
            logger.debug(
                "Rule trigger dispatch failed for %s/%s: %s", inc_id, act_type, exc
            )


async def _watch_triage_task_and_sync_verdict(
    incident_id: str,
    task_id: str,
    agent_name: str,
) -> None:
    try:
        finished = await runtime_client.wait_for_run(task_id, timeout_sec=180.0)
        if not finished:
            return
        run_status = str(finished.get("status") or "")
        if run_status != "succeeded":
            err_msg = str(
                finished.get("error_message")
                or finished.get("error_code")
                or run_status
            )
            incident_service.add_followup_note(
                incident_id,
                content=f"单次 AI 研判任务 [{task_id}] 未成功完成（状态：{run_status}）。\n原因：{err_msg[:600]}",
                note_type="triage_result",
                title=f"AI 研判任务异常 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                metadata={"task_id": task_id, "status": run_status},
            )
            return

        res_json = finished.get("result_json")
        res_text = str(finished.get("result_text") or "").strip()
        if isinstance(res_json, dict) and res_json.get("verdict"):
            raw_v = str(res_json.get("verdict")).lower()
            mapped_v = (
                "true_positive"
                if raw_v in ("malicious", "true_positive", "confirmed")
                else (
                    "false_positive"
                    if raw_v in ("false_positive", "benign")
                    else "suspicious"
                )
            )
            conf = res_json.get("confidence", 0.85)
            summary_str = str(res_json.get("summary") or res_text or "单次任务研判完成")
            evidence = [
                str(x).strip()
                for x in (res_json.get("evidence") or [])
                if str(x).strip()
            ]
            rec_actions = [
                str(x).strip()
                for x in (res_json.get("recommended_actions") or [])
                if str(x).strip()
            ]

            verdict_payload = {
                "verdict": mapped_v,
                "confidence": conf,
                "recommended_severity": res_json.get("recommended_severity"),
                "summary": summary_str,
                "evidence": evidence,
                "recommended_actions": rec_actions,
                "extracted_iocs": res_json.get("extracted_iocs") or [],
                "source_type": "task",
                "source_id": task_id,
                "agent": agent_name,
            }

            human_locked = incident_service.is_verdict_human_locked(incident_id)
            if not human_locked:
                incident_service.update_verdict(
                    incident_id,
                    verdict_payload,
                    operator=agent_name,
                    actor_type="agent",
                )

            note_lines = [
                f"研判结论：{mapped_v}（置信度 {int(float(conf) * 100)}%）"
                + ("（已保留人工定性，未自动覆盖顶部结论）" if human_locked else ""),
                "",
                summary_str,
            ]
            if evidence:
                note_lines.extend(
                    ["", "关键证据："] + [f"- {ev}" for ev in evidence[:12]]
                )
            if rec_actions:
                note_lines.extend(
                    ["", "处置建议："] + [f"- {act}" for act in rec_actions[:12]]
                )

            incident_service.add_followup_note(
                incident_id,
                content="\n".join(note_lines),
                note_type="triage_result",
                title=f"AI 结构化研判 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                verdict_candidate=verdict_payload,
                metadata={"task_id": task_id, "human_locked": human_locked},
            )
        elif res_text:
            incident_service.add_followup_note(
                incident_id,
                content=res_text[:8000],
                note_type="triage_result",
                title=f"AI 研判结论 · {agent_name}",
                operator=agent_name,
                actor_type="agent",
                source_type="task",
                source_id=task_id,
                metadata={"task_id": task_id},
            )
    except Exception as exc:
        logger.debug(
            "Triage task sync skipped for %s/%s: %s", incident_id, task_id, exc
        )


async def _watch_swarm_and_sync_followup(
    incident_id: str,
    swarm_id: str,
    synthesizer_name: str,
) -> None:
    try:
        deadline = time.monotonic() + 300.0
        detail: Optional[Dict[str, Any]] = None
        while time.monotonic() < deadline:
            await asyncio.sleep(1.5)
            try:
                cur = await runtime_client.get_swarm_detail(swarm_id)
            except Exception:
                return
            st = str(cur.get("status") or "").lower()
            if st in ("succeeded", "failed", "canceled", "cancelled"):
                detail = cur
                break
        if not detail:
            return

        st = str(detail.get("status") or "").lower()
        final_res = (
            detail.get("final_result")
            if isinstance(detail.get("final_result"), dict)
            else {}
        )
        summary = str(
            final_res.get("executive_summary")
            or final_res.get("summary")
            or final_res.get("conclusion")
            or ""
        ).strip()
        recs = (
            final_res.get("recommendations")
            or final_res.get("next_actions")
            or final_res.get("recommended_actions")
            or []
        )
        findings = (
            final_res.get("key_findings")
            or final_res.get("findings")
            or final_res.get("evidence")
            or []
        )

        lines: List[str] = []
        if st == "succeeded":
            lines.append(summary or f"多智能体联合会诊（{swarm_id}）已完成。")
            if isinstance(findings, list) and findings:
                lines.append("")
                lines.append("联合调查发现：")
                for item in findings[:12]:
                    text = (
                        item.get("summary")
                        or item.get("detail")
                        or json.dumps(item, ensure_ascii=False)
                        if isinstance(item, dict)
                        else str(item)
                    )
                    lines.append(f"- {text[:300]}")
            if isinstance(recs, list) and recs:
                lines.append("")
                lines.append("建议处置动作：")
                for item in recs[:12]:
                    text = (
                        item.get("action")
                        or item.get("title")
                        or json.dumps(item, ensure_ascii=False)
                        if isinstance(item, dict)
                        else str(item)
                    )
                    lines.append(f"- {text[:300]}")
        else:
            err = str(
                detail.get("synthesizer_validation_error")
                or detail.get("error_message")
                or st
            )
            lines.append(f"多智能体联合会诊（{swarm_id}）以状态 `{st}` 结束。")
            if err:
                lines.append(f"详情：{err[:600]}")

        verdict_candidate: Optional[Dict[str, Any]] = None
        if st == "succeeded" and summary:
            raw_risk = str(
                final_res.get("verdict")
                or final_res.get("risk_level")
                or final_res.get("severity")
                or ""
            ).lower()
            mapped_v = (
                "false_positive"
                if raw_risk in ("false_positive", "benign", "low_risk")
                else (
                    "true_positive"
                    if raw_risk
                    in ("true_positive", "malicious", "critical", "high", "confirmed")
                    else "suspicious"
                )
            )
            ev_list = [
                (x.get("summary") or str(x))[:240]
                if isinstance(x, dict)
                else str(x)[:240]
                for x in (findings if isinstance(findings, list) else [])[:10]
            ]
            act_list = [
                (x.get("action") or x.get("title") or str(x))[:240]
                if isinstance(x, dict)
                else str(x)[:240]
                for x in (recs if isinstance(recs, list) else [])[:10]
            ]
            verdict_candidate = {
                "verdict": mapped_v,
                "confidence": final_res.get("confidence", 0.88),
                "summary": summary[:1500],
                "evidence": ev_list,
                "recommended_actions": act_list,
                "source_type": "swarm",
                "source_id": swarm_id,
                "agent": synthesizer_name,
            }
            if not incident_service.is_verdict_human_locked(incident_id):
                inc_now = incident_service.get_incident_detail(incident_id)["incident"]
                if inc_now.get("verdict") == "pending":
                    incident_service.update_verdict(
                        incident_id,
                        verdict_candidate,
                        operator=synthesizer_name,
                        actor_type="agent",
                    )

        incident_service.add_followup_note(
            incident_id,
            content="\n".join(lines)[:10000],
            note_type="triage_result",
            title=f"Swarm 联合会诊报告 · {synthesizer_name}",
            operator=synthesizer_name,
            actor_type="agent",
            source_type="swarm",
            source_id=swarm_id,
            verdict_candidate=verdict_candidate,
            metadata={"swarm_id": swarm_id, "status": st},
        )
    except Exception as exc:
        logger.debug(
            "Swarm followup sync skipped for %s/%s: %s", incident_id, swarm_id, exc
        )


@router.get("/api/v1/alerts")
async def list_alerts_route(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
    incident_id: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=300),
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.list_alerts(
        status=status,
        severity=severity,
        source=source,
        incident_id=incident_id,
        q=q,
        limit=limit,
    )


@router.post("/api/v1/alerts")
async def create_alert_route(
    body: AlertCreateBody,
    caller: CurrentUser = Depends(get_current_user),
):
    status_code, alert, folded, promoted_inc = incident_service.ingest_alert(
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(
        status_code=status_code,
        content={
            "alert": alert,
            "folded": folded,
            "incident": promoted_inc,
        },
    )


@router.post("/api/v1/alerts/batch")
async def batch_alerts_route(
    body: AlertBatchBody,
    caller: CurrentUser = Depends(get_current_user),
):
    res = incident_service.batch_alerts(
        body.alert_ids,
        body.action,
        target_incident_id=body.target_incident_id,
        title=body.title,
        category=body.category,
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return res


@router.get("/api/v1/alerts/{alert_id}")
async def get_alert_route(
    alert_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    return {"alert": incident_service.get_alert(alert_id)}


@router.patch("/api/v1/alerts/{alert_id}")
async def patch_alert_route(
    alert_id: str,
    body: AlertPatchBody,
    _caller: CurrentUser = Depends(get_current_user),
):
    updated = incident_service.update_alert(
        alert_id, status=body.status, severity=body.severity
    )
    return {"alert": updated}


@router.post("/api/v1/alerts/{alert_id}/promote")
async def promote_alert_route(
    alert_id: str,
    body: AlertPromoteBody,
    caller: CurrentUser = Depends(get_current_user),
):
    inc, alt = incident_service.promote_alert(
        alert_id,
        target_incident_id=body.target_incident_id,
        title=body.title,
        category=body.category,
        dedup_key=body.dedup_key,
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(status_code=201, content={"incident": inc, "alert": alt})


@router.get("/api/v1/incidents")
async def list_incidents_route(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    verdict: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=300),
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.list_incidents(
        status=status,
        severity=severity,
        verdict=verdict,
        q=q,
        limit=limit,
    )


@router.post("/api/v1/incidents")
async def create_incident_route(
    body: IncidentCreateBody,
    caller: CurrentUser = Depends(get_current_user),
):
    created = incident_service.create_incident(
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    await _dispatch_pending_rule_triggers(caller.user_id)
    return JSONResponse(status_code=201, content={"incident": created})


@router.get("/api/v1/incidents/by-artifact")
async def find_incidents_by_artifact_route(
    value: str = Query(..., min_length=1, max_length=512),
    artifact_type: Optional[str] = None,
    exclude_incident_id: Optional[str] = None,
    limit: int = Query(default=20, ge=1, le=100),
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.find_incidents_by_artifact(
        value,
        artifact_type=artifact_type,
        exclude_incident_id=exclude_incident_id,
        limit=limit,
    )


@router.post("/api/v1/incidents/batch")
async def batch_incidents_route(
    body: IncidentBatchBody,
    caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.batch_incidents(
        body.incident_ids,
        body.action,
        status=body.status,
        resolution_summary=body.resolution_summary,
        operator=caller.user_id,
    )


# ---- Static Lookup Tables, Automation Rules, Metrics (MUST precede /{incident_id}) ----


@router.get("/api/v1/incidents/lookup-tables")
async def list_lookup_tables_route(_caller: CurrentUser = Depends(get_current_user)):
    return incident_service.list_lookup_tables()


@router.post("/api/v1/incidents/lookup-tables")
async def create_lookup_table_route(
    body: LookupTableSaveBody,
    caller: CurrentUser = Depends(get_current_user),
):
    tbl = incident_service.save_lookup_table(
        body.model_dump(exclude_unset=True), operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"table": tbl})


@router.patch("/api/v1/incidents/lookup-tables/{table_id}")
async def patch_lookup_table_route(
    table_id: str,
    body: LookupTableSaveBody,
    caller: CurrentUser = Depends(get_current_user),
):
    tbl = incident_service.save_lookup_table(
        body.model_dump(exclude_unset=True), table_id=table_id, operator=caller.user_id
    )
    return {"table": tbl}


@router.delete("/api/v1/incidents/lookup-tables/{table_id}")
async def delete_lookup_table_route(
    table_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.delete_lookup_table(table_id)


@router.get("/api/v1/incidents/automation-rules")
async def list_automation_rules_route(_caller: CurrentUser = Depends(get_current_user)):
    return incident_service.list_automation_rules()


@router.post("/api/v1/incidents/automation-rules")
async def create_automation_rule_route(
    body: AutomationRuleSaveBody,
    caller: CurrentUser = Depends(get_current_user),
):
    rule = incident_service.save_automation_rule(
        body.model_dump(exclude_unset=True), operator=caller.user_id
    )
    return JSONResponse(status_code=201, content={"rule": rule})


@router.patch("/api/v1/incidents/automation-rules/{rule_id}")
async def patch_automation_rule_route(
    rule_id: str,
    body: AutomationRuleSaveBody,
    caller: CurrentUser = Depends(get_current_user),
):
    rule = incident_service.save_automation_rule(
        body.model_dump(exclude_unset=True), rule_id=rule_id, operator=caller.user_id
    )
    return {"rule": rule}


@router.delete("/api/v1/incidents/automation-rules/{rule_id}")
async def delete_automation_rule_route(
    rule_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.delete_automation_rule(rule_id)


@router.post("/api/v1/incidents/automation-rules/{rule_id}/test")
async def test_automation_rule_route(
    rule_id: str,
    body: AutomationRuleTestBody,
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.test_automation_rule(rule_id, body.sample_payload)


@router.get("/api/v1/incidents/metrics")
async def get_incident_metrics_route(_caller: CurrentUser = Depends(get_current_user)):
    return incident_service.get_incident_metrics()


@router.get("/api/v1/incidents/{incident_id}")
async def get_incident_detail_route(
    incident_id: str,
    _caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.get_incident_detail(incident_id)


@router.patch("/api/v1/incidents/{incident_id}")
async def patch_incident_route(
    incident_id: str,
    body: IncidentPatchBody,
    caller: CurrentUser = Depends(get_current_user),
):
    updated = incident_service.update_incident(
        incident_id,
        body.model_dump(exclude_unset=True),
        operator=caller.user_id,
    )
    return {"incident": updated}


@router.post("/api/v1/incidents/{incident_id}/comments")
async def add_incident_comment_route(
    incident_id: str,
    body: IncidentCommentBody,
    caller: CurrentUser = Depends(get_current_user),
):
    res = incident_service.add_comment(
        incident_id,
        content=body.content,
        operator=caller.user_id,
        actor_type=body.actor_type or "user",
        event_type=body.event_type or "comment",
    )
    return JSONResponse(status_code=201, content=res)


@router.post("/api/v1/incidents/{incident_id}/notes")
async def add_incident_note_route(
    incident_id: str,
    body: IncidentNoteBody,
    caller: CurrentUser = Depends(get_current_user),
):
    res = incident_service.add_followup_note(
        incident_id,
        content=body.content,
        note_type=body.note_type or "manual_note",
        title=body.title or "",
        operator=(body.actor_id or "").strip() or caller.user_id,
        actor_type=body.actor_type or "user",
        source_type=body.source_type,
        source_id=body.source_id,
        verdict_candidate=body.verdict_candidate,
        metadata=body.metadata,
    )
    return JSONResponse(status_code=201, content=res)


@router.post("/api/v1/incidents/{incident_id}/artifacts")
async def upsert_incident_artifacts_route(
    incident_id: str,
    body: IncidentArtifactsBody,
    caller: CurrentUser = Depends(get_current_user),
):
    res = incident_service.upsert_artifacts(
        incident_id,
        body.artifacts,
        operator=caller.user_id,
        actor_type=body.actor_type or "user",
    )
    return res


@router.post("/api/v1/incidents/{incident_id}/verdict")
async def update_incident_verdict_route(
    incident_id: str,
    body: IncidentVerdictBody,
    caller: CurrentUser = Depends(get_current_user),
):
    updated = incident_service.update_verdict(
        incident_id,
        body.model_dump(exclude_none=True),
        operator=body.agent or caller.user_id,
        actor_type="agent" if body.agent else "user",
    )
    return {"incident": updated}


@router.post("/api/v1/incidents/{incident_id}/actions/triage")
async def incident_action_triage_route(
    incident_id: str,
    body: IncidentTriageBody,
    caller: CurrentUser = Depends(get_current_user),
):
    detail = incident_service.get_incident_detail(incident_id)
    inc = detail["incident"]
    arts = detail["artifacts"]
    ctx_block = incident_service.build_deeplink_context(incident_id)["context_markdown"]
    extra_note = (
        f"\n\n### 值班补充要求\n{body.note.strip()}" if body.note.strip() else ""
    )
    mode = (body.mode or "single").strip().lower()

    if mode == "swarm":
        swarm = await runtime_client.create_swarm(
            {
                "title": f"事件会诊 · {inc['title']}"[:80],
                "goal": f"围绕安全事件 {inc['id']} 开展多智能体联合研判，输出是否真实威胁、影响范围与处置建议。",
                "background": ctx_block + extra_note,
                "mission_type": "incident_triage",
                "source_type": "incident",
                "source_id": inc["id"],
                "related_objects": [a["value"] for a in arts[:8]],
                "workers": [
                    {
                        "profile": "incident-triage",
                        "title": "分析攻击链与 IOC 威胁定性",
                    },
                    {
                        "profile": "sec-product-ops",
                        "title": "排查边界 WAF/EDR 策略与封禁方案",
                    },
                ],
                "verifier": "biz-consult",
                "synthesizer": "incident-triage",
            },
            creator_id=caller.user_id,
        )
        link = incident_service.add_link(
            incident_id,
            link_type="swarm",
            target_id=swarm["id"],
            title=swarm.get("title") or f"事件会诊 {swarm['id']}",
            meta={"mode": "swarm"},
            operator=caller.user_id,
            auto_advance_status="triaging",
            timeline_summary=f"发起多智能体联合会诊（Swarm: {swarm['id']}）",
        )
        asyncio.create_task(
            _watch_swarm_and_sync_followup(incident_id, swarm["id"], "incident-triage")
        )
        return JSONResponse(
            status_code=201, content={"mode": "swarm", "swarm": swarm, "link": link}
        )

    # Single-shot AI triage task
    agent_name = (body.agent or "incident-triage").strip()
    rec = await runtime_client.submit_single_task(
        user_id=caller.user_id,
        agent=agent_name,
        title=f"事件研判 · {inc['title']}"[:80],
        goal=ctx_block + extra_note,
        boundaries="仅执行只读查询与威胁情报核验，严禁擅自下发封禁或隔离变更。",
        output_schema=VERDICT_OUTPUT_SCHEMA,
        trigger_source="incident",
    )
    task_id = rec["task_id"]
    link = incident_service.add_link(
        incident_id,
        link_type="task",
        target_id=task_id,
        title=rec.get("title") or f"AI 研判任务 {task_id}",
        meta={"mode": "single", "agent": agent_name},
        operator=caller.user_id,
        auto_advance_status="triaging",
        timeline_summary=f"发起单次 AI 研判任务（智能体：{agent_name}，任务 {task_id}）",
    )
    asyncio.create_task(
        _watch_triage_task_and_sync_verdict(incident_id, task_id, agent_name)
    )
    return JSONResponse(
        status_code=201,
        content={"mode": "single", "task": rec, "link": link},
    )


@router.post("/api/v1/incidents/{incident_id}/actions/run-playbook")
async def incident_action_run_playbook_route(
    incident_id: str,
    body: IncidentRunPlaybookBody,
    caller: CurrentUser = Depends(get_current_user),
):
    detail = incident_service.get_incident_detail(incident_id)
    inc = detail["incident"]
    arts = detail["artifacts"]
    pb = storage.get_playbook(body.playbook_id)

    ext_ips = [
        a["value"]
        for a in arts
        if a["artifact_type"] == "ipv4" and not a["is_internal"]
    ]
    hosts = inc["affected_assets"] or [a["value"] for a in arts if a["is_internal"]]
    ioc_list = (
        body.selected_iocs
        or [a["value"] for a in arts if not a["is_internal"]][:10]
        or [a["value"] for a in arts][:10]
    )

    merged_vars: Dict[str, Any] = {
        "incident_id": inc["id"],
        "alert_id": inc["source_id"] or inc["id"],
        "severity": inc["severity"].upper(),
        "src_ip": ext_ips[0]
        if ext_ips
        else (arts[0]["value"] if arts else "185.220.101.42"),
        "host": hosts[0] if hosts else "prod-app-07.corp.local",
        "ioc": ext_ips[0]
        if ext_ips
        else (ioc_list[0] if ioc_list else "185.220.101.42"),
        "ioc_list": ioc_list,
        **(body.variables or {}),
    }

    run = await playbook_runtime.start_run(
        pb["id"],
        variables=merged_vars,
        trigger_source="incident",
        creator_id=caller.user_id,
    )
    link = incident_service.add_link(
        incident_id,
        link_type="playbook_run",
        target_id=run["id"],
        title=f"{pb['name']} ({run['id']})",
        meta={"playbook_id": pb["id"], "playbook_name": pb["name"]},
        operator=caller.user_id,
        auto_advance_status="containing",
        timeline_summary=f"触发处置剧本 [{pb['name']}]（运行 ID：{run['id']}）",
    )
    # Sync any approvals already created during initial workflow startup
    for apr in storage.list_playbook_approvals(run_id=run["id"]):
        incident_service.on_playbook_approval_created(run["id"], apr)
    return JSONResponse(status_code=201, content={"run": run, "link": link})


@router.post("/api/v1/incidents/{incident_id}/actions/archive-kb")
async def incident_action_archive_kb_route(
    incident_id: str,
    body: IncidentArchiveKbBody,
    caller: CurrentUser = Depends(get_current_user),
):
    filename, md_content = incident_service.build_kb_archive_markdown(incident_id)
    safe_name = filename
    doc = await runtime_client.upload_document(
        body.kb_id, safe_name, md_content.encode("utf-8")
    )
    doc_uri = str(doc.get("uri") or doc.get("id") or safe_name)
    link = incident_service.add_link(
        incident_id,
        link_type="kb_doc",
        target_id=doc_uri,
        title=f"复盘报告：{safe_name}",
        meta={"kb_id": body.kb_id, "filename": safe_name},
        operator=caller.user_id,
        timeline_summary=f"事件复盘报告已归档至知识库 [{body.kb_id}]（{safe_name}）",
    )
    return JSONResponse(status_code=201, content={"document": doc, "link": link})


@router.post("/api/v1/incidents/{incident_id}/artifacts/enrich")
async def enrich_incident_artifacts_route(
    incident_id: str,
    body: ArtifactEnrichBody,
    caller: CurrentUser = Depends(get_current_user),
):
    detail = incident_service.get_incident_detail(incident_id)
    arts = detail["artifacts"]
    targets: List[Dict[str, Any]] = []
    if body.value and body.value.strip():
        targets = [
            {
                "id": "",
                "value": body.value.strip(),
                "artifact_type": (body.artifact_type or "").strip(),
            }
        ]
    elif body.artifact_ids:
        id_set = set(body.artifact_ids)
        targets = [a for a in arts if a["id"] in id_set]
    else:
        targets = list(arts)

    if not targets:
        raise_api_error(400, ErrorCode.BAD_REQUEST, "当前事件没有可供富化的 IOC 指标")

    enriched_records: List[Dict[str, Any]] = []
    gateway_used = False
    for tgt in targets[:25]:
        val = str(tgt.get("value") or "").strip()
        atype = str(tgt.get("artifact_type") or "").strip()
        if not val:
            continue
        out, used_gw = await _call_gateway_or_simulate(
            "ti/enrich_ioc",
            {"ioc": val, "ioc_type": atype},
            lambda v=val, t=atype: simulate_ioc_enrichment(v, ioc_type=t),
            profile_name="incident-triage",
        )
        gateway_used = gateway_used or used_gw
        enriched_records.append(
            {
                "artifact_id": tgt.get("id") or "",
                "value": val,
                "artifact_type": atype or out.get("ioc_type") or "",
                "reputation": out.get("reputation") or "unknown",
                "enrichment": out,
            }
        )

    return incident_service.apply_artifact_enrichments(
        incident_id,
        enriched_records,
        operator=caller.user_id,
        actor_type="user",
        gateway_used=gateway_used,
    )


@router.post("/api/v1/incidents/{incident_id}/tasks")
async def create_incident_task_route(
    incident_id: str,
    body: IncidentTaskCreateBody,
    caller: CurrentUser = Depends(get_current_user),
):
    task = incident_service.create_incident_task(
        incident_id,
        body.model_dump(exclude_none=True),
        operator=caller.user_id,
    )
    return JSONResponse(status_code=201, content={"task": task})


@router.patch("/api/v1/incidents/{incident_id}/tasks/{task_id}")
async def patch_incident_task_route(
    incident_id: str,
    task_id: str,
    body: IncidentTaskPatchBody,
    caller: CurrentUser = Depends(get_current_user),
):
    task = incident_service.update_incident_task(
        incident_id,
        task_id,
        body.model_dump(exclude_unset=True),
        operator=caller.user_id,
    )
    return {"task": task}


@router.delete("/api/v1/incidents/{incident_id}/tasks/{task_id}")
async def delete_incident_task_route(
    incident_id: str,
    task_id: str,
    caller: CurrentUser = Depends(get_current_user),
):
    return incident_service.delete_incident_task(
        incident_id, task_id, operator=caller.user_id
    )


@router.post("/api/v1/incidents/{incident_id}/commands")
async def execute_incident_command_route(
    incident_id: str,
    body: IncidentCommandBody,
    caller: CurrentUser = Depends(get_current_user),
):
    incident_service.get_incident_detail(incident_id)
    cmd, arg = incident_service.parse_followup_command(body.command_text)
    tool_used = ""
    gateway_used = False
    result_data: Any = {}
    note_lines: List[str] = []
    created_task: Optional[Dict[str, Any]] = None

    if cmd == "enrich":
        tool_used = "ti/enrich_ioc"
        out, gateway_used = await _call_gateway_or_simulate(
            "ti/enrich_ioc",
            {"ioc": arg},
            lambda: simulate_ioc_enrichment(arg),
        )
        enr_res = incident_service.apply_artifact_enrichments(
            incident_id,
            [
                {
                    "value": arg,
                    "reputation": out.get("reputation") or "unknown",
                    "enrichment": out,
                }
            ],
            operator=caller.user_id,
            actor_type="user",
            gateway_used=gateway_used,
        )
        result_data = {"enrichment": out, "applied": enr_res}
        tags_str = "、".join(out.get("tags") or []) or "无"
        note_lines = [
            f"指令 `/{cmd} {arg}` 执行完成（经由 {'MCP Gateway' if gateway_used else '本地模拟情报'} · `{tool_used}`）",
            f"- **信誉定级**：`{out.get('reputation', 'unknown')}`（威胁分：{out.get('threat_score', '-')} / 置信度：{out.get('confidence', '-')}）",
            f"- **网络归属**：{out.get('asn') or '-'} · {out.get('country') or '-'} · {out.get('org') or ''}".strip(
                " ·"
            ),
            f"- **情报标签**：{tags_str}",
            f"- **摘要**：{out.get('summary') or '无'}",
        ]
    elif cmd == "whois":
        tool_used = "out-net/ti/whois_lookup"
        out, gateway_used = await _call_gateway_or_simulate(
            "out-net/ti/whois_lookup",
            {"target": arg},
            lambda: simulate_whois_lookup(arg),
        )
        result_data = out
        note_lines = [
            f"指令 `/whois {arg}` 执行完成（`{tool_used}`）",
            f"- **ASN / 组织**：{out.get('asn', '-')} / {out.get('org', '-')}",
            f"- **国家 / 网段**：{out.get('country', '-')} / {out.get('cidr', out.get('registrar', '-'))}",
            f"- **滥用联系**：{out.get('abuse_contact', '-')}",
        ]
    elif cmd == "asset":
        tool_used = "cmdb/lookup_asset"
        out, gateway_used = await _call_gateway_or_simulate(
            "cmdb/lookup_asset",
            {"target": arg},
            lambda: simulate_asset_lookup(arg),
        )
        result_data = out
        note_lines = [
            f"指令 `/asset {arg}` CMDB 资产反查完成（`{tool_used}`）",
            f"- **资产主机**：`{out.get('hostname', '-')}`（{out.get('asset_id', '-')} · IP: {out.get('ip', '-')}）",
            f"- **业务分级 / 责任人**：{out.get('tier', '-')} · {out.get('owner', '-')}（{out.get('owner_contact', '-')}）",
            f"- **网络域 / EDR 状态**：{out.get('zone', '-')} / {out.get('edr_status', '-')}",
        ]
    elif cmd == "waf":
        tool_used = "out-net/waf/getlogs"
        waf_args = (
            {"src_ip": arg} if arg.replace(".", "").isdigit() else {"domain": arg}
        )
        out, gateway_used = await _call_gateway_or_simulate(
            "out-net/waf/getlogs",
            waf_args,
            lambda: {
                "tool": "out-net/waf/getlogs",
                "total": 1,
                "logs": [
                    {
                        "domain": waf_args.get("domain") or "portal.corp.example",
                        "src_ip": waf_args.get("src_ip") or "185.220.101.42",
                        "uri": "/api/v2/auth/login",
                        "rule_id": "942100",
                        "action": "blocked",
                    }
                ],
            },
        )
        result_data = out
        logs = out.get("logs") or []
        note_lines = [
            f"指令 `/waf {arg}` 外网边界 WAF 日志检索完成（命中 {out.get('total', len(logs))} 条）"
        ]
        for lg in logs[:5]:
            note_lines.append(
                f"- `{lg.get('domain', '-')}` {lg.get('uri', '/')} ← `{lg.get('src_ip', '-')}` [规则 {lg.get('rule_id', '-')}] → **{lg.get('action', '-')}**"
            )
    elif cmd == "lookup":
        tool_used = "incident/lookup_tables"
        matches = incident_service.match_lookup_tables([arg])
        result_data = {"target": arg, "matches": matches}
        if matches:
            note_lines = [
                f"指令 `/lookup {arg}` 命中 {len(matches)} 条内置查找表记录："
            ]
            for m in matches:
                note_lines.append(
                    f"- 表《{m['table_name']}》(`{m['table_id']}`)：{m['entry_value']} — {m['note'] or m['tag']}"
                )
        else:
            note_lines = [
                f"指令 `/lookup {arg}` 未命中任何内置查找表（白名单/VIP 资产清单）。"
            ]
    elif cmd == "triage":
        tool_used = "agent/incident-triage"
        detail = incident_service.get_incident_detail(incident_id)
        inc = detail["incident"]
        ctx_block = incident_service.build_deeplink_context(incident_id)[
            "context_markdown"
        ]
        extra_note = f"\n\n### 值班指令补充focus\n{arg}" if arg else ""
        rec = await runtime_client.submit_single_task(
            user_id=caller.user_id,
            agent="incident-triage",
            title=f"斜杠指令研判 · {inc['title']}"[:80],
            goal=ctx_block + extra_note,
            boundaries="仅执行只读查询与威胁情报核验。",
            output_schema=VERDICT_OUTPUT_SCHEMA,
            trigger_source="incident_command",
        )
        task_id = rec["task_id"]
        created_task = rec
        incident_service.add_link(
            incident_id,
            link_type="task",
            target_id=task_id,
            title=rec.get("title") or f"AI 研判任务 {task_id}",
            meta={"mode": "single", "agent": "incident-triage", "via_command": True},
            operator=caller.user_id,
            auto_advance_status="triaging",
            timeline_summary=f"通过 /triage 指令触发 AI 研判任务 {task_id}",
        )
        asyncio.create_task(
            _watch_triage_task_and_sync_verdict(incident_id, task_id, "incident-triage")
        )
        result_data = {"task": created_task}
        note_lines = [
            f"已通过 `/triage` 指令发起单次 AI 研判任务 `{task_id}`（智能体 `incident-triage`）。",
            f"- 补充要求：{arg or '标准全量 IOC 与攻击链研判'}",
        ]

    note_res = incident_service.add_followup_note(
        incident_id,
        content="\n".join(note_lines),
        note_type="triage_result",
        title=f"快捷指令 /{cmd} {arg}".strip(),
        operator=caller.user_id,
        actor_type="agent" if cmd != "triage" else "user",
        metadata={
            "command": cmd,
            "arg": arg,
            "tool_used": tool_used,
            "gateway_used": gateway_used,
        },
    )
    return JSONResponse(
        status_code=201,
        content={
            "command": cmd,
            "arg": arg,
            "tool_used": tool_used,
            "gateway_used": gateway_used,
            "result": result_data,
            "timeline_entry": note_res["timeline_entry"],
            "extracted_iocs_added": note_res["extracted_iocs_added"],
            "task": created_task,
        },
    )
