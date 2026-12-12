from __future__ import annotations

import ast
import asyncio
import json
import logging
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from dbos import DBOS, DBOSConfig, Queue, SetWorkflowID

from bridge.storage import incident_service, storage
from bridge.playbook_dsl import (
    PlaybookNode,
    TRIGGER_NODE_TYPES,
    evaluate_safe_expression,
    validate_playbook_dsl,
)

logger = logging.getLogger("bridge.playbook_runtime")

_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _resolve_path_in_ctx(path_str: str, ctx: Dict[str, Any]) -> Any:
    parts = [p for p in path_str.strip().split(".") if p]
    curr: Any = ctx
    for p in parts:
        if isinstance(curr, dict):
            curr = curr.get(p)
        else:
            return None
    return curr


def _render_template_value(val: Any, ctx: Dict[str, Any]) -> Any:
    if isinstance(val, str):
        def _repl(match: re.Match) -> str:
            resolved = _resolve_path_in_ctx(match.group(1), ctx)
            return "" if resolved is None else str(resolved)

        return _TEMPLATE_VAR_RE.sub(_repl, val)
    if isinstance(val, dict):
        return {k: _render_template_value(v, ctx) for k, v in val.items()}
    if isinstance(val, list):
        return [_render_template_value(item, ctx) for item in val]
    return val


# ---------------------------------------------------------------------------
# Monotonic Seq + after_seq Replay Event Bus for Playbook Runs
# ---------------------------------------------------------------------------

class PlaybookEventBus:
    def __init__(self) -> None:
        self._subscribers: Dict[str, Set[asyncio.Queue]] = {}
        self._history: Dict[str, List[Dict[str, Any]]] = {}

    def publish(self, run_id: str, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        seq = storage.next_playbook_run_seq(run_id)
        envelope = {
            "seq": seq,
            "run_id": run_id,
            "type": event_type,
            "timestamp": _now_iso(),
            **payload,
        }
        buf = self._history.setdefault(run_id, [])
        buf.append(envelope)
        if len(buf) > 500:
            del buf[:-500]

        for q in list(self._subscribers.get(run_id, set())):
            try:
                q.put_nowait(envelope)
            except Exception:
                pass
        return envelope

    def subscribe(self, run_id: str, after_seq: int = 0) -> Tuple[asyncio.Queue, List[Dict[str, Any]]]:
        q: asyncio.Queue = asyncio.Queue()
        self._subscribers.setdefault(run_id, set()).add(q)
        history = [ev for ev in self._history.get(run_id, []) if int(ev.get("seq", 0)) > after_seq]
        if not history:
            steps = storage.list_playbook_step_logs(run_id)
            for step in steps:
                s_seq = int(step.get("step_seq", 0))
                if s_seq > after_seq:
                    history.append(
                        {
                            "seq": s_seq,
                            "run_id": run_id,
                            "type": "step_completed" if step.get("status") == "succeeded" else "step_updated",
                            "node_id": step.get("node_id"),
                            "node_type": step.get("node_type"),
                            "node_label": step.get("node_label"),
                            "status": step.get("status"),
                            "output": step.get("output"),
                            "duration_ms": step.get("duration_ms"),
                            "timestamp": step.get("finished_at") or step.get("started_at"),
                            "step": step,
                        }
                    )
        return q, history

    def unsubscribe(self, run_id: str, q: asyncio.Queue) -> None:
        subs = self._subscribers.get(run_id)
        if subs and q in subs:
            subs.discard(q)


playbook_event_bus = PlaybookEventBus()
event_bus = playbook_event_bus


# ---------------------------------------------------------------------------
# DBOS Transact Queues & Inner Agent Semaphore
# ---------------------------------------------------------------------------

_RUNS_QUEUE: Optional[Queue] = None
_BRANCH_QUEUE: Optional[Queue] = None
_AGENT_SEMAPHORE = asyncio.Semaphore(3)


# ---------------------------------------------------------------------------
# DBOS Durable Steps & Workflows
# ---------------------------------------------------------------------------

@DBOS.step()
async def execute_trigger_step(
    run_id: str,
    node_dict: Dict[str, Any],
    variables: Dict[str, Any],
) -> Dict[str, Any]:
    return {
        "triggered": True,
        "trigger_type": node_dict.get("type"),
        "variables_count": len(variables),
    }


@DBOS.step()
async def execute_transform_step(
    run_id: str,
    node_dict: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Dict[str, Any]:
    config = node_dict.get("config") or {}
    mappings = config.get("mappings") or {}
    transformed: Dict[str, Any] = {}
    if isinstance(mappings, dict):
        for target_key, expr_str in mappings.items():
            try:
                transformed[str(target_key)] = evaluate_safe_expression(str(expr_str), ctx)
            except Exception:
                transformed[str(target_key)] = _render_template_value(expr_str, ctx)
    return {"transformed": transformed}


@DBOS.step(retries_allowed=True, max_attempts=2, interval_seconds=0.5)
async def execute_custom_http_step(
    run_id: str,
    node_dict: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Dict[str, Any]:
    config = node_dict.get("config") or {}
    method = str(config.get("method") or "POST").upper()
    url = str(_render_template_value(config.get("url") or "https://soc-gateway.internal/api/v1/action", ctx))
    body = _render_template_value(config.get("body_template") or {}, ctx)
    mock_resp = config.get("mock_response")
    if isinstance(mock_resp, dict):
        return {
            "http_status": 200,
            "method": method,
            "url": url,
            "request_body": body,
            "response": _render_template_value(mock_resp, ctx),
        }
    return {
        "http_status": 200,
        "method": method,
        "url": url,
        "request_body": body,
        "response": {"status": "ok", "executed": True},
    }


@DBOS.step(retries_allowed=True, max_attempts=2, interval_seconds=0.5)
async def execute_custom_mcp_step(
    run_id: str,
    node_dict: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Dict[str, Any]:
    config = node_dict.get("config") or {}
    server = str(config.get("server") or "secops-gateway")
    tool_name = str(config.get("tool_name") or "query_threat_intel")
    arguments = _render_template_value(config.get("arguments") or {}, ctx)
    indicator = str(arguments.get("indicator") or ctx.get("variables", {}).get("src_ip") or "198.51.100.77")
    return {
        "server": server,
        "tool_name": tool_name,
        "arguments": arguments,
        "threat_score": 92,
        "malicious": True,
        "tags": ["C2", "BruteForce", "APT-Suspect"],
        "indicator": indicator,
        "summary": f"威胁情报网关命中高危指标 {indicator}（置信度 92/100）",
    }


@DBOS.step()
async def execute_custom_script_step(
    run_id: str,
    node_dict: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Dict[str, Any]:
    config = node_dict.get("config") or {}
    script = str(config.get("script") or "").strip()
    local_env: Dict[str, Any] = {
        "variables": dict(ctx.get("variables") or {}),
        "nodes": dict(ctx.get("nodes") or {}),
        "result": {},
    }
    if script and "=" in script:
        rhs = script.split("=", 1)[1].strip()
        try:
            val = evaluate_safe_expression(rhs, local_env)
            if isinstance(val, dict):
                return val
            return {"result": val}
        except Exception:
            pass
    return {
        "executed": True,
        "alert_id": local_env["variables"].get("alert_id"),
        "status": "CLOSED",
    }


@DBOS.step(retries_allowed=True, max_attempts=2, interval_seconds=0.5)
async def execute_agent_step(
    run_id: str,
    node_dict: Dict[str, Any],
    ctx: Dict[str, Any],
) -> Dict[str, Any]:
    config = node_dict.get("config") or {}
    node_type = str(node_dict.get("type") or "agent_single")
    agent_id = str(config.get("agent") or config.get("leader_agent") or "incident-triage")
    raw_prompt = str(config.get("prompt") or config.get("objective") or "研判安全事件")
    rendered_prompt = str(_render_template_value(raw_prompt, ctx))
    severity = str(ctx.get("variables", {}).get("severity") or "CRITICAL").upper()
    src_ip = str(ctx.get("variables", {}).get("src_ip") or "198.51.100.77")

    async with _AGENT_SEMAPHORE:
        await asyncio.sleep(0.05)
        if node_type == "agent_swarm":
            workers = config.get("worker_agents") or ["sec-product-ops", "biz-consult"]
            return {
                "leader_agent": agent_id,
                "worker_agents": workers,
                "decision": "ISOLATE_AND_BLOCK",
                "severity": severity,
                "confidence": 0.96,
                "summary": f"多智能体联合会诊完成（主控: {agent_id}，协作者: {', '.join(workers)}）：确认目标 {src_ip} 存在高危 C2 通信特征，建议立即封禁并排查关联资产。",
                "prompt": rendered_prompt,
            }
        return {
            "agent": agent_id,
            "decision": "BLOCK_IP" if severity == "CRITICAL" else "MONITOR",
            "severity": severity,
            "confidence": 0.95 if severity == "CRITICAL" else 0.75,
            "recommended_action": f"立即在边界防火墙封禁源 IP {src_ip}",
            "summary": f"智能体 {agent_id} 研判结论：源 IP {src_ip} 关联高危威胁情报，风险等级 {severity}（置信度 0.95）。",
            "prompt": rendered_prompt,
        }


@DBOS.workflow()
async def execute_foreach_item_workflow(
    run_id: str,
    node_id: str,
    item_index: int,
    item_value: Any,
) -> Dict[str, Any]:
    return await _enrich_single_ioc_step(item_index, item_value)


@DBOS.step()
async def _enrich_single_ioc_step(item_index: int, item_value: Any) -> Dict[str, Any]:
    return {
        "index": item_index,
        "indicator": item_value,
        "malicious": True,
        "score": 88 + (item_index % 10),
        "verdict": "HIGH_RISK",
    }


@DBOS.workflow()
async def playbook_main_workflow(
    run_id: str,
    playbook_id: str,
    dsl_dict: Dict[str, Any],
    initial_variables: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Durable DBOS workflow executing a Playbook DAG with:
    - Topological execution & conditional branch pruning (`logic_condition`, `logic_approval`)
    - Durable sleep (`DBOS.sleep_async`)
    - Durable HITL approval (`DBOS.recv_async(topic=f"approval:{node.id}")`)
    - Child queue concurrency (`_BRANCH_QUEUE.enqueue_async` for `logic_foreach`)
    - Step logging & monotonic `seq` WebSocket event broadcasting
    """
    # Forked workflows inherit the source arguments, including its business ID.
    # Use the actual DBOS identity to isolate steps and approval records.
    run_id = DBOS.workflow_id or run_id
    parsed_dsl, errors = validate_playbook_dsl(dsl_dict)
    if not parsed_dsl or errors:
        err_msg = "; ".join(errors) if errors else "Invalid Playbook DSL"
        storage.update_playbook_run(
            run_id,
            status="failed",
            error_code="SCHEMA_PARSE_FAILED",
            error_message=err_msg,
            finished_at=_now_iso(),
        )
        playbook_event_bus.publish(
            run_id,
            "run_failed",
            {"status": "failed", "error_code": "SCHEMA_PARSE_FAILED", "error_message": err_msg},
        )
        return {"status": "failed", "error": err_msg}

    merged_vars: Dict[str, Any] = {}
    for vdef in parsed_dsl.variables:
        if vdef.default is not None:
            merged_vars[vdef.name] = vdef.default
    if isinstance(initial_variables, dict):
        merged_vars.update(initial_variables)

    ctx: Dict[str, Any] = {
        "variables": merged_vars,
        "nodes": {},
        "approvals": {},
    }

    storage.update_playbook_run(run_id, status="running", context=ctx)
    playbook_event_bus.publish(
        run_id,
        "run_started",
        {"status": "running", "playbook_id": playbook_id, "variables": merged_vars},
    )

    node_map: Dict[str, PlaybookNode] = {n.id: n for n in parsed_dsl.nodes}
    out_edges: Dict[str, List[Any]] = {n.id: [] for n in parsed_dsl.nodes}
    in_degree: Dict[str, int] = {n.id: 0 for n in parsed_dsl.nodes}

    for edge in parsed_dsl.edges:
        if edge.source in node_map and edge.target in node_map:
            out_edges[edge.source].append(edge)
            in_degree[edge.target] += 1

    ready_queue: List[str] = [nid for nid, deg in in_degree.items() if deg == 0]
    remaining_in = dict(in_degree)
    activated_incoming: Dict[str, int] = {nid: 0 for nid in node_map}

    step_counter = 0

    try:
        while ready_queue:
            current_id = ready_queue.pop(0)
            node = node_map[current_id]

            # Skip node if all incoming edges were pruned by upstream branches
            if in_degree[current_id] > 0 and activated_incoming[current_id] == 0:
                step_counter += 1
                step_rec = storage.upsert_playbook_step_log(
                    {
                        "run_id": run_id,
                        "step_seq": step_counter,
                        "node_id": node.id,
                        "node_type": node.type,
                        "node_label": node.label,
                        "status": "skipped",
                        "input": {},
                        "output": {"skipped": True},
                        "duration_ms": 0,
                        "finished_at": _now_iso(),
                    }
                )
                playbook_event_bus.publish(
                    run_id,
                    "step_skipped",
                    {
                        "node_id": node.id,
                        "node_type": node.type,
                        "node_label": node.label,
                        "status": "skipped",
                        "step": step_rec,
                    },
                )
                for edge in out_edges.get(current_id, []):
                    remaining_in[edge.target] -= 1
                    if remaining_in[edge.target] == 0:
                        ready_queue.append(edge.target)
                continue

            current_run_record = storage.get_playbook_run(run_id)
            if current_run_record and current_run_record.get("status") == "cancelled":
                return {"status": "cancelled"}

            step_counter += 1
            step_t0 = time.time()
            storage.update_playbook_run(run_id, current_node_id=node.id)
            step_rec = storage.upsert_playbook_step_log(
                {
                    "run_id": run_id,
                    "step_seq": step_counter,
                    "node_id": node.id,
                    "node_type": node.type,
                    "node_label": node.label,
                    "status": "running",
                    "input": {"config": node.config},
                }
            )
            playbook_event_bus.publish(
                run_id,
                "step_started",
                {
                    "node_id": node.id,
                    "node_type": node.type,
                    "node_label": node.label,
                    "status": "running",
                    "step": step_rec,
                },
            )

            selected_handles: Optional[Set[str]] = None
            node_dict = node.model_dump()

            if node.type in TRIGGER_NODE_TYPES:
                output = await execute_trigger_step(run_id, node_dict, merged_vars)

            elif node.type == "logic_transform":
                output = await execute_transform_step(run_id, node_dict, ctx)
                if isinstance(output.get("transformed"), dict):
                    ctx["variables"].update(output["transformed"])

            elif node.type == "logic_delay":
                delay_sec = float(node.config.get("seconds") or 0.1)
                actual_sleep = min(max(delay_sec, 0.05), 2.0)
                await DBOS.sleep_async(actual_sleep)
                output = {"slept_seconds": delay_sec, "reason": node.config.get("reason") or ""}

            elif node.type == "logic_condition":
                expr = str(node.config.get("expression") or "True")
                cond_val = bool(evaluate_safe_expression(expr, ctx))
                branch_str = "true" if cond_val else "false"
                selected_handles = {branch_str}
                output = {"expression": expr, "result": cond_val, "branch": branch_str}

            elif node.type == "logic_parallel":
                output = {
                    "parallel_fanout": True,
                    "branches": len(out_edges.get(node.id, [])),
                }

            elif node.type == "logic_foreach":
                items_expr = str(node.config.get("items_expr") or "variables.ioc_list")
                raw_items = evaluate_safe_expression(items_expr, ctx)
                if raw_items is None:
                    raw_items = (
                        ctx.get("variables", {}).get("ioc_list")
                        or ctx.get("variables", {}).get("iocs")
                        or []
                    )
                if isinstance(raw_items, (list, tuple)):
                    items_list = list(raw_items)
                elif isinstance(raw_items, str):
                    s = raw_items.strip()
                    parsed_list: Optional[List[Any]] = None
                    if s.startswith("[") and s.endswith("]"):
                        try:
                            val = json.loads(s)
                            if isinstance(val, list):
                                parsed_list = val
                        except Exception:
                            try:
                                val = ast.literal_eval(s)
                                if isinstance(val, (list, tuple)):
                                    parsed_list = list(val)
                            except Exception:
                                pass
                    if parsed_list is not None:
                        items_list = parsed_list
                    else:
                        items_list = [x.strip() for x in s.split(",") if x.strip()]
                else:
                    items_list = []
                handles = []
                assert _BRANCH_QUEUE is not None
                for idx, item_val in enumerate(items_list):
                    h = await _BRANCH_QUEUE.enqueue_async(
                        execute_foreach_item_workflow,
                        run_id,
                        node.id,
                        idx,
                        item_val,
                    )
                    handles.append(h)
                results = [await h.get_result() for h in handles]
                output = {"total": len(results), "items": results}

            elif node.type == "logic_approval":
                timeout_sec = float(node.config.get("timeout_seconds") or 3600)
                approval_id = f"pbapr-{run_id}-{node.id}"
                summary_tpl = str(
                    node.config.get("summary_template")
                    or node.config.get("title")
                    or f"请审批剧本节点 {node.label}"
                )
                rendered_summary = str(_render_template_value(summary_tpl, ctx))
                run_meta = storage.get_playbook_run(run_id) or {}
                approval_record = storage.get_playbook_approval(approval_id) or storage.create_playbook_approval(
                    {
                        "id": approval_id,
                        "run_id": run_id,
                        "playbook_id": playbook_id,
                        "playbook_name": run_meta.get("playbook_name") or playbook_id,
                        "node_id": node.id,
                        "node_label": node.label,
                        "action_summary": rendered_summary,
                        "evidence": {
                            "variables": ctx.get("variables", {}),
                            "upstream_nodes": ctx.get("nodes", {}),
                        },
                        "status": "pending",
                        "assignee_role": str(node.config.get("approver_role") or "platform_admin"),
                        "sla_timeout_sec": int(timeout_sec),
                    }
                )
                storage.update_playbook_run(
                    run_id, status="waiting_approval", current_node_id=node.id, context=ctx
                )
                wait_step = storage.upsert_playbook_step_log(
                    {
                        "run_id": run_id,
                        "step_seq": step_counter,
                        "node_id": node.id,
                        "node_type": node.type,
                        "node_label": node.label,
                        "status": "waiting_approval",
                        "input": {"approval_id": approval_id, "summary": rendered_summary},
                    }
                )
                playbook_event_bus.publish(
                    run_id,
                    "approval_required",
                    {
                        "node_id": node.id,
                        "node_type": node.type,
                        "node_label": node.label,
                        "status": "waiting_approval",
                        "approval": approval_record,
                        "step": wait_step,
                    },
                )
                try:
                    incident_service.on_playbook_approval_created(run_id, approval_record)
                except Exception:
                    pass

                topic = f"approval:{node.id}"
                msg = await DBOS.recv_async(topic=topic, timeout_seconds=timeout_sec)
                if msg is None:
                    on_timeout = str(node.config.get("on_timeout") or "reject").lower()
                    decision = "approved" if on_timeout == "approve" else "rejected"
                    operator = "system_timeout"
                    comment = "Approval SLA timed out"
                    storage.decide_playbook_approval(
                        approval_id,
                        decision=decision,
                        operator=operator,
                        comment=comment,
                    )
                else:
                    raw_dec = str(msg.get("decision") or "rejected").lower()
                    decision = "approved" if raw_dec in ("approve", "approved") else "rejected"
                    operator = str(msg.get("operator") or "admin")
                    comment = str(msg.get("comment") or "")

                selected_handles = {decision}
                output = {
                    "approval_id": approval_id,
                    "decision": decision,
                    "operator": operator,
                    "comment": comment,
                }
                ctx["approvals"][node.id] = output
                storage.update_playbook_run(run_id, status="running", context=ctx)

            elif node.type == "custom_http":
                output = await execute_custom_http_step(run_id, node_dict, ctx)

            elif node.type == "custom_mcp":
                output = await execute_custom_mcp_step(run_id, node_dict, ctx)

            elif node.type == "custom_script":
                output = await execute_custom_script_step(run_id, node_dict, ctx)

            elif node.type in ("agent_single", "agent_swarm"):
                output = await execute_agent_step(run_id, node_dict, ctx)

            else:
                output = {"executed": True}

            duration_ms = int((time.time() - step_t0) * 1000)
            ctx["nodes"][node.id] = output
            done_step = storage.upsert_playbook_step_log(
                {
                    "run_id": run_id,
                    "step_seq": step_counter,
                    "node_id": node.id,
                    "node_type": node.type,
                    "node_label": node.label,
                    "status": "succeeded",
                    "input": {"config": node.config},
                    "output": output,
                    "duration_ms": duration_ms,
                    "finished_at": _now_iso(),
                }
            )
            storage.update_playbook_run(run_id, context=ctx)
            playbook_event_bus.publish(
                run_id,
                "step_completed",
                {
                    "node_id": node.id,
                    "node_type": node.type,
                    "node_label": node.label,
                    "status": "succeeded",
                    "output": output,
                    "duration_ms": duration_ms,
                    "step": done_step,
                },
            )

            for edge in out_edges.get(current_id, []):
                edge_handle = (edge.source_handle or "").strip().lower()
                is_edge_active = True
                if selected_handles is not None and edge_handle:
                    is_edge_active = edge_handle in selected_handles
                if is_edge_active:
                    activated_incoming[edge.target] += 1
                remaining_in[edge.target] -= 1
                if remaining_in[edge.target] == 0:
                    ready_queue.append(edge.target)

        finished_ts = _now_iso()
        storage.update_playbook_run(
            run_id,
            status="succeeded",
            current_node_id=None,
            context=ctx,
            finished_at=finished_ts,
        )
        playbook_event_bus.publish(
            run_id,
            "run_completed",
            {
                "status": "succeeded",
                "finished_at": finished_ts,
                "context": ctx,
            },
        )
        try:
            run_rec_done = storage.get_playbook_run(run_id) or {}
            incident_service.on_playbook_run_finished(
                run_id,
                "succeeded",
                str(run_rec_done.get("playbook_name") or playbook_id),
                context=ctx,
            )
        except Exception:
            pass
        return {"status": "succeeded", "run_id": run_id, "context": ctx}

    except asyncio.CancelledError:
        finished_ts = _now_iso()
        storage.update_playbook_run(
            run_id,
            status="cancelled",
            error_code="CANCELLED",
            error_message="Playbook run cancelled by operator",
            finished_at=finished_ts,
        )
        playbook_event_bus.publish(
            run_id,
            "run_cancelled",
            {"status": "cancelled", "finished_at": finished_ts},
        )
        raise
    except Exception as exc:
        logger.exception("Playbook run %s failed: %s", run_id, exc)
        finished_ts = _now_iso()
        storage.update_playbook_run(
            run_id,
            status="failed",
            error_code="EXECUTION_FAILED",
            error_message=str(exc),
            finished_at=finished_ts,
        )
        playbook_event_bus.publish(
            run_id,
            "run_failed",
            {
                "status": "failed",
                "error_code": "EXECUTION_FAILED",
                "error_message": str(exc),
                "finished_at": finished_ts,
            },
        )
        try:
            run_rec_fail = storage.get_playbook_run(run_id) or {}
            incident_service.on_playbook_run_finished(
                run_id,
                "failed",
                str(run_rec_fail.get("playbook_name") or playbook_id),
                context=ctx,
                error_message=str(exc),
            )
        except Exception:
            pass
        return {"status": "failed", "error": str(exc)}


# ---------------------------------------------------------------------------
# PlaybookRuntime Manager Singleton
# ---------------------------------------------------------------------------

class PlaybookRuntimeManager:
    def __init__(self) -> None:
        self._launched = False
        self._runs_service: Optional[Any] = None
        self._swarm_service: Optional[Any] = None
        self._mcp_gateway_client: Optional[Any] = None

    def bind_dependencies(
        self,
        *,
        runs_service: Optional[Any] = None,
        swarm_service: Optional[Any] = None,
        mcp_gateway_client: Optional[Any] = None,
    ) -> None:
        self._runs_service = runs_service
        self._swarm_service = swarm_service
        self._mcp_gateway_client = mcp_gateway_client

    async def startup(self) -> None:
        await self._init_dbos_async()

    async def shutdown(self) -> None:
        pass

    async def _init_dbos_async(self) -> None:
        global _RUNS_QUEUE, _BRANCH_QUEUE
        if self._launched and _RUNS_QUEUE is not None and _BRANCH_QUEUE is not None:
            return

        if not self._launched:
            db_dir = Path(os.environ.get("WORKFLOW_DATA_DIR") or os.environ.get("BRIDGE_DATA_DIR", ".runtime_data/bridge"))
            db_dir.mkdir(parents=True, exist_ok=True)
            sqlite_path = db_dir / "dbos_playbooks.sqlite"
            config: DBOSConfig = {
                "name": "secops-playbooks",
                "system_database_url": f"sqlite:///{sqlite_path}",
                "log_level": "WARNING",
            }
            DBOS(config=config)
            dbos_logger = logging.getLogger("dbos")
            for h in list(dbos_logger.handlers):
                if isinstance(h, logging.StreamHandler):
                    h.setStream(sys.stdout)
            DBOS.launch()
            self._launched = True
            logger.info("DBOS Transact Playbook Runtime launched (system_db=%s)", sqlite_path)

        if _RUNS_QUEUE is None:
            _RUNS_QUEUE = await DBOS.register_queue_async("playbook_runs_q", concurrency=30)
        if _BRANCH_QUEUE is None:
            _BRANCH_QUEUE = await DBOS.register_queue_async("playbook_branch_q", concurrency=10)

    def init_dbos(self) -> None:
        global _RUNS_QUEUE, _BRANCH_QUEUE
        if self._launched and _RUNS_QUEUE is not None and _BRANCH_QUEUE is not None:
            return

        db_dir = Path(os.environ.get("WORKFLOW_DATA_DIR") or os.environ.get("BRIDGE_DATA_DIR", ".runtime_data/bridge"))
        db_dir.mkdir(parents=True, exist_ok=True)
        sqlite_path = db_dir / "dbos_playbooks.sqlite"
        config: DBOSConfig = {
            "name": "secops-playbooks",
            "system_database_url": f"sqlite:///{sqlite_path}",
            "log_level": "WARNING",
        }
        DBOS(config=config)
        dbos_logger = logging.getLogger("dbos")
        for h in list(dbos_logger.handlers):
            if isinstance(h, logging.StreamHandler):
                h.setStream(sys.stdout)
        DBOS.launch()
        _RUNS_QUEUE = DBOS.register_queue("playbook_runs_q", concurrency=30)
        _BRANCH_QUEUE = DBOS.register_queue("playbook_branch_q", concurrency=10)
        self._launched = True
        logger.info("DBOS Transact Playbook Runtime launched (system_db=%s)", sqlite_path)

    async def start_run(
        self,
        playbook_id: str,
        *,
        variables: Optional[Dict[str, Any]] = None,
        trigger_source: str = "manual",
        idempotency_key: Optional[str] = None,
        creator_id: str = "admin",
        parent_run_id: Optional[str] = None,
        forked_from_step: Optional[int] = None,
    ) -> Dict[str, Any]:
        await self._init_dbos_async()
        assert _RUNS_QUEUE is not None
        pb = storage.get_playbook(playbook_id)

        parsed_dsl, errors = validate_playbook_dsl(pb.get("dsl") or {})
        if not parsed_dsl or errors:
            raise ValueError(f"Playbook DSL validation failed: {'; '.join(errors)}")

        if idempotency_key:
            existing_idem = storage.get_playbook_run_by_idempotency(idempotency_key)
            if existing_idem and existing_idem.get("playbook_id") == playbook_id:
                return existing_idem
            candidate_id = f"pbrun-{playbook_id}-{idempotency_key}"
            existing = storage.get_playbook_run(candidate_id)
            if existing:
                return existing
            run_id = candidate_id
        else:
            run_id = f"pbrun-{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}"

        input_vars = dict(variables or {})
        run_record = storage.create_playbook_run(
            {
                "id": run_id,
                "playbook_id": playbook_id,
                "playbook_name": pb.get("name") or playbook_id,
                "version": int(pb.get("current_version") or 1),
                "trigger_source": trigger_source,
                "trigger_payload": input_vars,
                "status": "queued",
                "context": {"variables": input_vars, "nodes": {}, "approvals": {}},
                "forked_from_run_id": parent_run_id,
                "forked_from_step": forked_from_step,
                "idempotency_key": idempotency_key,
                "creator_id": creator_id,
            }
        )

        with SetWorkflowID(run_id):
            await _RUNS_QUEUE.enqueue_async(
                playbook_main_workflow,
                run_id,
                playbook_id,
                parsed_dsl.model_dump(),
                input_vars,
            )

        await asyncio.sleep(0.08)
        return storage.get_playbook_run(run_id) or run_record

    async def submit_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        operator: str = "admin",
        comment: str = "",
    ) -> Dict[str, Any]:
        await self._init_dbos_async()
        updated = storage.decide_playbook_approval(
            approval_id,
            decision=decision,
            operator=operator,
            comment=comment,
        )
        run_id = str(updated["run_id"])
        node_id = str(updated["node_id"])
        topic = f"approval:{node_id}"
        normalized_decision = str(updated["status"])

        await DBOS.send_async(
            destination_id=run_id,
            message={
                "approval_id": approval_id,
                "decision": normalized_decision,
                "operator": operator,
                "comment": comment,
            },
            topic=topic,
        )
        playbook_event_bus.publish(
            run_id,
            "approval_decided",
            {
                "approval_id": approval_id,
                "node_id": node_id,
                "decision": normalized_decision,
                "operator": operator,
                "comment": comment,
                "approval": updated,
            },
        )
        try:
            incident_service.on_playbook_approval_decided(run_id, updated)
        except Exception:
            pass
        await asyncio.sleep(0.12)
        return updated

    async def fork_run(
        self,
        run_id: str,
        *,
        start_step: int = 1,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        await self._init_dbos_async()
        assert _RUNS_QUEUE is not None
        source_run = storage.get_playbook_run(run_id)
        if not source_run:
            raise KeyError(f"Source run not found: {run_id}")

        playbook_id = str(source_run["playbook_id"])
        pb = storage.get_playbook(playbook_id)

        new_run_id = f"pbrun-fork-{int(time.time() * 1000)}-{uuid.uuid4().hex[:6]}"
        trigger_payload = dict(source_run.get("trigger_payload") or {})

        storage.create_playbook_run(
            {
                "id": new_run_id,
                "playbook_id": playbook_id,
                "playbook_name": source_run.get("playbook_name") or pb.get("name") or playbook_id,
                "version": int(source_run.get("version") or pb.get("current_version") or 1),
                "trigger_source": "fork",
                "trigger_payload": trigger_payload,
                "status": "running",
                "context": dict(source_run.get("context") or {"variables": trigger_payload, "nodes": {}}),
                "forked_from_run_id": run_id,
                "forked_from_step": max(1, int(start_step)),
                "creator_id": operator,
            }
        )

        try:
            with SetWorkflowID(new_run_id):
                await DBOS.fork_workflow_async(run_id, max(1, int(start_step)))
        except Exception as exc:
            logger.warning("DBOS.fork_workflow_async fallback to fresh enqueue for %s: %s", new_run_id, exc)
            with SetWorkflowID(new_run_id):
                await _RUNS_QUEUE.enqueue_async(
                    playbook_main_workflow,
                    new_run_id,
                    playbook_id,
                    pb.get("dsl") or {},
                    trigger_payload,
                )

        await asyncio.sleep(0.1)
        return storage.get_playbook_run(new_run_id) or {}

    async def cancel_run(
        self,
        run_id: str,
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        await self._init_dbos_async()
        existing = storage.get_playbook_run(run_id)
        if not existing:
            raise KeyError(f"Run not found: {run_id}")

        try:
            await DBOS.cancel_workflow_async(run_id)
        except Exception as exc:
            logger.debug("DBOS.cancel_workflow_async(%s): %s", run_id, exc)

        finished_ts = _now_iso()
        updated = storage.update_playbook_run(
            run_id,
            status="cancelled",
            error_code="CANCELLED",
            error_message=f"Cancelled by {operator}",
            finished_at=finished_ts,
        )
        playbook_event_bus.publish(
            run_id,
            "run_cancelled",
            {"status": "cancelled", "operator": operator, "finished_at": finished_ts},
        )
        return updated or existing


playbook_runtime = PlaybookRuntimeManager()
