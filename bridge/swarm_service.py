"""Agno collaboration with read-only support for historical Kanban boards."""
from __future__ import annotations

import asyncio
from bridge import agno_workflow as wf
import json
import logging
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import time
import uuid
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.errors import ErrorCode, raise_api_error
from bridge.config import bridge_settings
from bridge.storage import SLUG_RE, storage, validate_slug
from bridge.task_templates import (
    DEFAULT_SWARM_TIMEOUT_SEC,
    render_single_pass,
    resolve_template_variables,
)

logger = logging.getLogger("bridge.swarm_service")

TASK_ID_RE = re.compile(r"^t_[a-zA-Z0-9_-]{4,32}$")
VALID_VERDICTS = frozenset({"compromised", "benign", "suspicious", "inconclusive"})
VALID_CRITERIA_STATUSES = frozenset({"satisfied", "unsatisfied", "insufficient_evidence"})
TERMINAL_ARCHIVE_STATES = frozenset({"completed", "failed", "cancelled"})

DEFAULT_INCIDENT_TEMPLATE: Dict[str, Any] = {
    "mission_type": "incident_triage",
    "label": "事件研判",
    "description": "由多智能体直接沿用各自已配置 Profile 权限并行查证身份/告警时间线与终端/安全产品策略，经合规复核后输出带证据引用的逐项验收研判报告。",
    "default_workers": [
        {"profile": "incident-triage", "title": "身份与告警时间线核查"},
        {"profile": "sec-product-ops", "title": "终端与安全策略核查"},
    ],
    "default_verifier": "biz-consult",
    "default_synthesizer": "incident-triage",
    "default_timeout_sec": DEFAULT_SWARM_TIMEOUT_SEC,
    "default_criteria": [
        {"id": "c1", "title": "核对身份系统中的登录与 MFA 记录"},
        {"id": "c2", "title": "对照终端或 VPN 记录确认涉及的设备与账号"},
        {"id": "c3", "title": "给出结论、原始证据引用与未确认事项"},
    ],
}


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _ts_to_iso(ts: Any) -> Optional[str]:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def _pid_alive(pid: Optional[int]) -> bool:
    if not pid or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _extract_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    text = (raw_text or "").strip()
    if not text:
        return None
    # 1. Direct JSON
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    # 2. Fenced ```json ... ```
    for m in re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL | re.IGNORECASE):
        try:
            parsed = json.loads(m.group(1))
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    # 3. Last balanced outer braces fallback
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None


def validate_synthesizer_result(raw_text: str) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Strictly validate Synthesizer structured output per v2.2 §4.2.
    Plain-prose fallback is forbidden; valid `insufficient_evidence` entries are accepted.
    """
    parsed = _extract_json_object(raw_text)
    if parsed is None:
        return False, None, "未检测到合法 JSON 对象"

    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in VALID_VERDICTS:
        return False, None, f"verdict 非法（需为 {sorted(VALID_VERDICTS)} 之一）"

    summary = str(parsed.get("summary") or "").strip()
    if not summary:
        return False, None, "缺少非空 summary 结论摘要"

    raw_criteria = parsed.get("criteria_results")
    if not isinstance(raw_criteria, list) or len(raw_criteria) == 0:
        return False, None, "缺少非空 criteria_results 逐项验收数组"

    normalized_criteria: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_criteria):
        if not isinstance(item, dict):
            return False, None, f"criteria_results[{idx}] 不是对象"
        cid = str(item.get("id") or f"c{idx + 1}").strip()
        title = str(item.get("title") or "").strip()
        status = str(item.get("status") or "").strip().lower()
        if not title:
            return False, None, f"criteria_results[{idx}] 缺少 title"
        if status not in VALID_CRITERIA_STATUSES:
            return (
                False,
                None,
                f"criteria_results[{idx}].status 非法（需为 {sorted(VALID_CRITERIA_STATUSES)}）",
            )
        refs = item.get("evidence_refs")
        if refs is None:
            refs = []
        if not isinstance(refs, list):
            return False, None, f"criteria_results[{idx}].evidence_refs 必须为数组"
        gap_note = str(item.get("gap_note") or "").strip()
        normalized_criteria.append(
            {
                "id": cid,
                "title": title,
                "status": status,
                "evidence_refs": [str(r) for r in refs if str(r).strip()],
                "gap_note": gap_note,
            }
        )

    unresolved = parsed.get("unresolved_items")
    if unresolved is None:
        unresolved = []
    if not isinstance(unresolved, list):
        return False, None, "unresolved_items 必须为字符串数组"

    raw_top_refs = parsed.get("evidence_refs")
    if raw_top_refs is not None and not isinstance(raw_top_refs, list):
        return False, None, "evidence_refs 必须为字符串数组"
    agg_refs: List[str] = []
    for ref in (raw_top_refs or []):
        s = str(ref).strip()
        if s and s not in agg_refs:
            agg_refs.append(s)
    for crit in normalized_criteria:
        for ref in crit["evidence_refs"]:
            if ref not in agg_refs:
                agg_refs.append(ref)

    normalized = {
        "verdict": verdict,
        "summary": summary,
        "criteria_results": normalized_criteria,
        "unresolved_items": [str(x).strip() for x in unresolved if str(x).strip()],
        "evidence_refs": agg_refs,
    }
    return True, normalized, ""


def _validate_source_url(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    cleaned = url.strip()
    if not cleaned:
        return None
    if (
        cleaned.startswith("http://")
        or cleaned.startswith("https://")
        or (cleaned.startswith("/") and not cleaned.startswith("//"))
    ):
        return cleaned
    raise_api_error(
        400,
        ErrorCode.BAD_REQUEST,
        "来源链接协议不合法，仅允许 http://、https:// 或站内相对路径",
    )


class SwarmService:
    def __init__(self) -> None:
        self._board_locks: Dict[str, asyncio.Lock] = {}
        self._dispatch_task: Optional[asyncio.Task] = None
        self._stopping = False
        self._sync_sem: Optional[Tuple[int, asyncio.Semaphore]] = None

    def _get_sync_semaphore(self) -> asyncio.Semaphore:
        limit = max(1, int(bridge_settings.swarm_default_concurrency))
        if self._sync_sem is None or self._sync_sem[0] != limit:
            self._sync_sem = (limit, asyncio.Semaphore(limit))
        return self._sync_sem[1]

    def _lock_for(self, board_slug: str) -> asyncio.Lock:
        if board_slug not in self._board_locks:
            self._board_locks[board_slug] = asyncio.Lock()
        return self._board_locks[board_slug]

    @property
    def boards_root(self) -> Path:
        return (bridge_settings.data_dir / "kanban" / "boards").resolve()

    def _board_dir(self, board_slug: str) -> Path:
        slug = validate_slug(board_slug, "协作任务标识")
        root = self.boards_root
        candidate = (root / slug).resolve()
        if not str(candidate).startswith(str(root) + os.sep):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "非法的协作任务看板路径")
        return candidate

    def _kanban_db_path(self, board_slug: str) -> Path:
        return self._board_dir(board_slug) / "kanban.db"

    def _read_board_snapshot_sync(self, board_slug: str) -> Dict[str, Any]:
        current = wf.load(board_slug)
        if current:
            return current
        db_path = self._kanban_db_path(board_slug)
        if not db_path.exists():
            return {"tasks": [], "links": [], "comments": [], "runs": [], "events": []}
        uri = f"{db_path.as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
            conn.row_factory = sqlite3.Row
            tasks = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM tasks ORDER BY created_at ASC, id ASC"
                ).fetchall()
            ]
            links = [
                dict(r)
                for r in conn.execute("SELECT parent_id, child_id FROM task_links").fetchall()
            ]
            comments = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, task_id, author, body, created_at FROM task_comments ORDER BY id ASC"
                ).fetchall()
            ]
            runs = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, task_id, profile, status, worker_pid, max_runtime_seconds, "
                    "last_heartbeat_at, started_at, ended_at, outcome, summary, metadata, error "
                    "FROM task_runs ORDER BY id ASC"
                ).fetchall()
            ]
            events = [
                dict(r)
                for r in conn.execute(
                    "SELECT id, task_id, run_id, kind, payload, created_at "
                    "FROM task_events ORDER BY id DESC LIMIT 100"
                ).fetchall()
            ]
        return {
            "tasks": tasks,
            "links": links,
            "comments": comments,
            "runs": runs,
            "events": list(reversed(events)),
        }

    # ==================== Status & Criteria Aggregation ====================

    def _classify_roles(
        self,
        index_row: Dict[str, Any],
        tasks: List[Dict[str, Any]],
        links: List[Dict[str, Any]],
    ) -> Dict[str, str]:
        root_id = index_row["root_task_id"]
        verifier_id = index_row["verifier_task_id"]
        synth_id = index_row["synthesizer_task_id"]
        children_of_verifier = {
            l["child_id"] for l in links if l["parent_id"] == verifier_id
        }
        roles: Dict[str, str] = {}
        for t in tasks:
            tid = t["id"]
            if tid == root_id:
                roles[tid] = "root"
            elif tid == verifier_id:
                roles[tid] = "verifier"
            elif tid == synth_id or tid in children_of_verifier:
                roles[tid] = "synthesizer"
            else:
                roles[tid] = "worker"
        return roles

    def _get_card_effective_result(
        self, task: Dict[str, Any], card_runs: List[Dict[str, Any]]
    ) -> str:
        raw = str(task.get("result") or "").strip()
        if raw:
            return raw
        for run in reversed(card_runs):
            if run.get("summary"):
                return str(run["summary"]).strip()
        return ""

    def _build_swarm_view(
        self,
        index_row: Dict[str, Any],
        snapshot: Dict[str, Any],
        *,
        include_detail: bool = False,
    ) -> Dict[str, Any]:
        tasks = snapshot.get("tasks") or []
        links = snapshot.get("links") or []
        comments = snapshot.get("comments") or []
        runs = snapshot.get("runs") or []
        events = snapshot.get("events") or []

        roles = self._classify_roles(index_row, tasks, links)
        runs_by_task: Dict[str, List[Dict[str, Any]]] = {}
        for r in runs:
            runs_by_task.setdefault(r["task_id"], []).append(r)

        tasks_by_id = {t["id"]: t for t in tasks}
        synth_id = index_row["synthesizer_task_id"]
        synth_card = tasks_by_id.get(synth_id)

        # Validate Synthesizer output when Synthesizer is done
        synth_valid = False
        synth_parsed: Optional[Dict[str, Any]] = None
        synth_err = ""
        if synth_card and synth_card.get("status") == "done":
            raw_res = self._get_card_effective_result(synth_card, runs_by_task.get(synth_id, []))
            synth_valid, synth_parsed, synth_err = validate_synthesizer_result(raw_res)
            if synth_card.get("invalid_report"):
                synth_valid, synth_parsed, synth_err = False, None, "汇总未通过格式或验收项校验"

        # Inspect worker PIDs & failure/timeout signals
        active_pids: List[int] = []
        blocked_reasons: List[str] = []
        failed_cards: List[str] = []
        running_count = 0
        done_workers = 0
        worker_total = 0

        for t in tasks:
            tid = t["id"]
            role = roles.get(tid, "worker")
            st = str(t.get("status") or "")
            if role == "worker":
                worker_total += 1
                if st == "done":
                    done_workers += 1
            if st == "running":
                running_count += 1
                pid = t.get("worker_pid")
                if pid and _pid_alive(int(pid)):
                    active_pids.append(int(pid))
                for r in runs_by_task.get(tid, []):
                    if r.get("status") == "running" and r.get("worker_pid"):
                        rpid = int(r["worker_pid"])
                        if _pid_alive(rpid) and rpid not in active_pids:
                            active_pids.append(rpid)
            if st == "blocked":
                failed_cards.append(tid)
                last_err = str(t.get("last_failure_error") or "").strip()
                if last_err:
                    blocked_reasons.append(f"{t.get('title')}: {last_err}")
                else:
                    blocked_reasons.append(f"{t.get('title')} 已阻塞")
            elif int(t.get("consecutive_failures") or 0) >= 3 and st != "done":
                failed_cards.append(tid)
                blocked_reasons.append(
                    f"{t.get('title')} 连续失败 {t.get('consecutive_failures')} 次"
                )

        # Derive single authoritative status per v2.2 §4.3
        failure_reason = ""
        queue_reason = ""
        invalid_synthesizer_done = False

        if index_row.get("archived_at"):
            derived_status = "archived"
        elif index_row.get("cancelled_at"):
            derived_status = "cancelled"
        elif synth_card and synth_card.get("status") == "done":
            if synth_valid:
                derived_status = "completed"
            else:
                derived_status = "failed"
                invalid_synthesizer_done = True
                failure_reason = f"汇总节点已完成，但结构化结果未通过 Schema 校验：{synth_err}"
        elif failed_cards and not (snapshot.get("generation") and running_count):
            derived_status = "failed"
            failure_reason = "；".join(blocked_reasons[:3]) or "存在阻塞或失败的执行节点"
        elif running_count > 0 or done_workers > 0 or (snapshot.get("generation") and tasks[0]["status"]=="done"):
            derived_status = "running"
        else:
            derived_status = "queued"
            queue_reason = "等待原生调度器领取并拉起并行 Worker"

        # Compute criteria progress
        criteria_spec = index_row.get("criteria_spec") or []
        criteria_results = (synth_parsed or {}).get("criteria_results") or []
        total_criteria = len(criteria_results) if criteria_results else len(criteria_spec)
        satisfied_count = sum(1 for c in criteria_results if c.get("status") == "satisfied")
        insufficient_count = sum(
            1 for c in criteria_results if c.get("status") == "insufficient_evidence"
        )
        unsatisfied_count = sum(
            1 for c in criteria_results if c.get("status") == "unsatisfied"
        )

        # Last activity timestamp
        latest_ts = 0
        for ev in events:
            latest_ts = max(latest_ts, int(ev.get("created_at") or 0))
        for cm in comments:
            latest_ts = max(latest_ts, int(cm.get("created_at") or 0))
        last_activity_at = _ts_to_iso(latest_ts) if latest_ts else index_row["updated_at"]

        base_view: Dict[str, Any] = {
            "id": index_row["id"],
            "title": index_row["title"],
            "mission_type": index_row["mission_type"],
            "source_type": index_row["source_type"],
            "source_id": index_row["source_id"],
            "source_url": index_row["source_url"],
            "related_objects": index_row["related_objects"],
            "original_goal": index_row["original_goal"],
            "planning_mode": ("auto" if snapshot.get("planner") else "fixed") if "generation" in snapshot else "legacy",
            "planner": snapshot.get("planner"),
            "status": derived_status,
            "queue_reason": queue_reason,
            "failure_reason": failure_reason,
            "invalid_synthesizer_done": invalid_synthesizer_done,
            "running_workers": running_count,
            "worker_total": worker_total,
            "criteria_progress": {
                "total": total_criteria,
                "satisfied": satisfied_count,
                "insufficient": insufficient_count,
                "unsatisfied": unsatisfied_count,
            },
            "profiles": index_row["profiles"],
            "creator_id": index_row["creator_id"],
            "cancelled_at": index_row["cancelled_at"],
            "archived_at": index_row["archived_at"],
            "created_at": index_row["created_at"],
            "updated_at": index_row["updated_at"],
            "last_activity_at": last_activity_at,
        }

        if not include_detail:
            return base_view

        # Build detailed nodes, profile permissions snapshot, comments & final result
        logs_dir = self._board_dir(index_row["id"]) / "logs"
        nodes: List[Dict[str, Any]] = []
        for t in tasks:
            tid = t["id"]
            t_runs = runs_by_task.get(tid, [])
            log_file = logs_dir / f"{tid}.log"
            nodes.append(
                {
                    "task_id": tid,
                    "role": roles.get(tid, "worker"),
                    "is_current_synthesizer": tid == synth_id,
                    "title": t.get("title") or "",
                    "assignee": t.get("assignee") or "default",
                    "status": t.get("status") or "todo",
                    "result": self._get_card_effective_result(t, t_runs),
                    "consecutive_failures": int(t.get("consecutive_failures") or 0),
                    "last_failure_error": t.get("last_failure_error"),
                    "started_at": _ts_to_iso(t.get("started_at")),
                    "completed_at": _ts_to_iso(t.get("completed_at")),
                    "has_log": log_file.exists() or bool(t_runs),
                    "runs": [
                        {
                            "id": r["id"],
                            "profile": r.get("profile") or t.get("assignee") or "",
                            "status": r.get("status") or "",
                            "outcome": r.get("outcome") or "",
                            "summary": r.get("summary") or "",
                            "error": r.get("error") or "",
                            "started_at": _ts_to_iso(r.get("started_at")),
                            "ended_at": _ts_to_iso(r.get("ended_at")),
                        }
                        for r in t_runs
                    ],
                }
            )

        # Read-only tool permission snapshot for involved Profiles (separated from Agent prompt instructions)
        profile_permissions: List[Dict[str, Any]] = []
        for pname in index_row["profiles"]:
            try:
                pcfg = storage.get_profile_config(pname)
                profile_permissions.append(
                    {
                        "name": pcfg["name"],
                        "display_name": pcfg.get("display_name") or pcfg["name"],
                        "enabled_toolsets": pcfg.get("enabled_toolsets") or [],
                        "bound_kb_ids": pcfg.get("bound_kb_ids") or [],
                        "mcp_names": [
                            str(m.get("name") or m.get("id"))
                            for m in (pcfg.get("mcp_servers") or [])
                            if m.get("status") != "error"
                        ],
                        "read_only": not any(
                            x in (pcfg.get("enabled_toolsets") or [])
                            for x in ("terminal", "execute_code")
                        ),
                    }
                )
            except Exception:
                continue

        # Merge criteria spec + evaluated results for display
        merged_criteria: List[Dict[str, Any]] = []
        eval_by_id = {c["id"]: c for c in criteria_results}
        if criteria_results and not criteria_spec:
            merged_criteria = list(criteria_results)
        else:
            for idx, spec in enumerate(criteria_spec):
                cid = str(spec.get("id") or f"c{idx + 1}")
                ev = eval_by_id.get(cid)
                if ev:
                    merged_criteria.append(ev)
                else:
                    merged_criteria.append(
                        {
                            "id": cid,
                            "title": str(spec.get("title") or ""),
                            "status": "pending",
                            "evidence_refs": [],
                            "gap_note": "",
                        }
                    )

        # Parent swarm references
        parent_refs: List[Dict[str, Any]] = []
        for pid in index_row.get("parent_swarm_ids") or []:
            p_idx = storage.get_swarm_index(pid)
            if p_idx:
                parent_refs.append(
                    {
                        "id": p_idx["id"],
                        "title": p_idx["title"],
                        "source_id": p_idx.get("source_id"),
                    }
                )

        base_view.update(
            {
                "root_task_id": index_row["root_task_id"],
                "verifier_task_id": index_row["verifier_task_id"],
                "synthesizer_task_id": synth_id,
                "scope": index_row["scope"],
                "criteria": merged_criteria,
                "parent_swarms": parent_refs,
                "timeout_sec": index_row["timeout_sec"],
                "active_pids": active_pids,
                "profile_permissions": profile_permissions,
                "nodes": nodes,
                "links": [
                    {
                        "from_task_id": l["parent_id"],
                        "to_task_id": l["child_id"],
                        "link_type": (
                            "parent_of"
                            if l["parent_id"] == index_row["root_task_id"]
                            else "blocks"
                        ),
                        "parent_id": l["parent_id"],
                        "child_id": l["child_id"],
                    }
                    for l in links
                ],
                "comments": [
                    {
                        "id": c["id"],
                        "task_id": c["task_id"],
                        "author": c["author"],
                        "body": c["body"],
                        "created_at": _ts_to_iso(c["created_at"]),
                    }
                    for c in comments
                ],
                "final_result": synth_parsed,
                "synthesizer_validation_error": synth_err if invalid_synthesizer_done else "",
            }
        )
        return base_view

    # ==================== Public Service Operations ====================

    def list_templates(self) -> List[Dict[str, Any]]:
        return storage.list_swarm_templates()

    def get_template(self, template_id: str) -> Dict[str, Any]:
        return storage.get_swarm_template(template_id)

    def create_template(
        self,
        template_id_or_payload: Any,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if isinstance(template_id_or_payload, dict) and payload is None:
            raw_payload = dict(template_id_or_payload)
            tid = str(raw_payload.get("id") or "").strip()
        else:
            tid = str(template_id_or_payload or "").strip()
            raw_payload = dict(payload or {})
        return storage.save_swarm_template(tid, raw_payload, is_create=True)

    def update_template(self, template_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        return storage.save_swarm_template(template_id, payload, is_create=False)

    def delete_template(self, template_id: str) -> bool:
        return storage.delete_swarm_template(template_id)

    def get_prefill(
        self,
        *,
        source_type: Optional[str] = None,
        source_id: Optional[str] = None,
        source_url: Optional[str] = None,
        alert_context: Optional[Dict[str, str]] = None,
        parent_swarm_id: Optional[str] = None,
        template_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        selected_tpl = (
            storage.get_swarm_template(template_id)
            if template_id
            else storage.get_swarm_template("tpl-incident-triage")
        )
        raw_scope = selected_tpl.get("default_scope") or {}
        alert_vars: Dict[str, str] = {}
        if source_type == "alert" and source_id:
            ctx = alert_context or {}
            alert_vars = {
                "event_id": source_id,
                "event_name": ctx.get("title") or f"告警 {source_id}",
                "time_window": str(raw_scope.get("time_window") or "近 24 小时"),
            }
        rendered_goal = (
            render_single_pass(selected_tpl.get("default_goal", ""), alert_vars)
            if (template_id and alert_vars)
            else (selected_tpl.get("default_goal", "") if template_id else "")
        )
        rendered_bg = (
            render_single_pass(selected_tpl.get("default_background", ""), alert_vars)
            if (template_id and alert_vars)
            else (selected_tpl.get("default_background", "") if template_id else "")
        )
        prefill: Dict[str, Any] = {
            "template_id": selected_tpl["id"],
            "template": selected_tpl,
            "title": "",
            "goal": rendered_goal,
            "background": rendered_bg,
            "source_type": source_type or "manual",
            "source_id": source_id or "",
            "source_url": source_url or "",
            "related_objects": list(raw_scope.get("targets") or []),
            "parent_swarm_ids": [],
            "criteria": [
                dict(c)
                for c in (
                    selected_tpl.get("default_criteria")
                    or DEFAULT_INCIDENT_TEMPLATE["default_criteria"]
                )
            ],
            "scope": {
                "tenant": str(raw_scope.get("tenant") or "default"),
                "targets": list(raw_scope.get("targets") or []),
                "time_window": str(raw_scope.get("time_window") or "近 24 小时"),
                "constraints_note": str(raw_scope.get("constraints_note") or "") if template_id else "",
            },
        }

        if source_type == "alert" and source_id:
            ctx = alert_context or {}
            tpl_label = selected_tpl.get("name") or "事件协作研判"
            prefill["title"] = ctx.get("title") or (
                f"{tpl_label} · {source_id}" if template_id else f"事件协作研判 · {source_id}"
            )
            alert_bg = ctx.get("context_markdown") or f"关联告警编号：{source_id}"
            tpl_bg = rendered_bg.strip() if template_id else ""
            prefill["background"] = (
                f"{alert_bg}\n\n{tpl_bg}" if (tpl_bg and tpl_bg not in alert_bg) else alert_bg
            )
            prefill["goal"] = (
                f"【{selected_tpl['name']}】针对告警 {source_id}：{rendered_goal}"
                if (template_id and rendered_goal)
                else f"研判告警 {source_id} 是否涉及账号或主机失陷，确认受影响对象并给出证据引用与缺口说明。"
            )
            # Extract likely objects (IP / host) from alert context + template default targets
            objs: List[str] = [source_id]
            for m in re.findall(r"`([a-zA-Z0-9._:-]{4,64})`", alert_bg):
                if m not in objs and len(objs) < 8:
                    objs.append(m)
            for t_obj in raw_scope.get("targets") or []:
                if t_obj and t_obj not in objs and len(objs) < 8:
                    objs.append(t_obj)
            prefill["related_objects"] = objs
            prefill["scope"]["targets"] = objs

        if parent_swarm_id:
            parent_idx = storage.get_swarm_index(parent_swarm_id)
            if not parent_idx:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到来源协作任务 [{parent_swarm_id}]")
            snap = self._read_board_snapshot_sync(parent_swarm_id)
            pview = self._build_swarm_view(parent_idx, snap, include_detail=True)
            prefill["parent_swarm_ids"] = [parent_swarm_id]
            prefill["title"] = f"延续调查 · {parent_idx['title']}"[:60]
            prefill["source_type"] = parent_idx.get("source_type") or "manual"
            prefill["source_id"] = parent_idx.get("source_id") or ""
            prefill["source_url"] = parent_idx.get("source_url") or ""
            prefill["related_objects"] = list(parent_idx.get("related_objects") or [])
            prefill["scope"] = dict(parent_idx.get("scope") or prefill["scope"])
            final_res = pview.get("final_result") or {}
            summary = final_res.get("summary") or pview.get("failure_reason") or "来源任务尚未产出最终结论"
            unresolved = final_res.get("unresolved_items") or []
            bg_lines = [
                f"### 承接来源协作任务（{parent_swarm_id} · {parent_idx['title']}）",
                f"- **原目标**：{parent_idx['original_goal']}",
                f"- **原结论摘要**：{summary}",
            ]
            if unresolved:
                bg_lines.append("- **原未确认事项**：" + "；".join(unresolved))
            prefill["background"] = "\n".join(bg_lines)
            prefill["goal"] = f"基于 {parent_swarm_id} 的已有结论与未确认缺口，进一步核查并补齐关键证据。"

        return prefill

    def _compose_swarm_goal_prompt(
        self,
        *,
        goal: str,
        background: str,
        scope: Dict[str, Any],
        criteria: List[Dict[str, str]],
        parent_summaries: List[str],
    ) -> str:
        criteria_json = json.dumps(criteria, ensure_ascii=False)
        parts = [
            f"任务目标：{goal.strip()}",
            f"调查范围：租户={scope.get('tenant') or 'default'}；对象={', '.join(scope.get('targets') or []) or '见背景'}；时间窗={scope.get('time_window') or '近 24 小时'}",
        ]
        if scope.get("constraints_note"):
            parts.append(f"操作约束：{scope['constraints_note']}")
        if background.strip():
            parts.append(f"背景与资料：\n{background.strip()[:2000]}")
        if parent_summaries:
            parts.append("来源历史任务只读参考：\n" + "\n".join(parent_summaries[:8]))
        parts.append(f"<!-- criteria_spec {criteria_json} -->")
        parts.append(
            "Synthesizer 最终结案必须严格输出合法 JSON（禁止纯散文兜底）："
            '{"verdict":"compromised|benign|suspicious|inconclusive","summary":"...","criteria_results":[{"id":"c1","title":"...","status":"satisfied|unsatisfied|insufficient_evidence","evidence_refs":["..."],"gap_note":"..."}],"unresolved_items":["..."]}'
        )
        return "\n\n".join(parts)

    async def create_swarm(
        self,
        *,
        title: str,
        goal: str,
        background: str,
        mission_type: str,
        source_type: str,
        source_id: Optional[str],
        source_url: Optional[str],
        related_objects: List[str],
        scope: Dict[str, Any],
        criteria: List[Dict[str, str]],
        workers: List[Dict[str, str]],
        verifier: str,
        synthesizer: str,
        parent_swarm_ids: List[str],
        timeout_sec: int,
        idempotency_key: Optional[str],
        creator_id: str,
        planning_mode: Optional[str] = None, planner: Optional[str] = None,
        candidate_profiles: Optional[List[str]] = None,
        board_prefix: str = "msn",
    ) -> Dict[str, Any]:
        # Idempotency check
        if idempotency_key:
            existing = storage.get_swarm_index_by_idempotency(idempotency_key)
            if existing:
                snap = self._read_board_snapshot_sync(existing["id"])
                view = self._build_swarm_view(existing, snap, include_detail=True)
                view["deduplicated"] = True
                return view

        if not goal.strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "任务目标不能为空")
        if planning_mode not in (None,"auto","fixed"):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "非法规划模式")
        if planning_mode == "auto":
            candidates = list(dict.fromkeys(candidate_profiles or []))
            if not planner or len(candidates)<2:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "请选择一个规划者和至少两个执行角色")
            planner = validate_slug(planner,"Planner")
            if not storage.get_profile_config(planner).get("enabled",True):
                raise_api_error(503,ErrorCode.AGENT_UNAVAILABLE,"规划者不可用")
            workers = [{"profile":p,"title":p} for p in candidates]
        else:
            planner, candidates = None, []
        if not workers:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "至少需要配置 1 个并行 Worker 智能体")
        if len(parent_swarm_ids) > 8:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "最多关联 8 个来源历史协作任务")
        source_url = _validate_source_url(source_url)

        # Validate all involved profiles exist & are enabled
        involved_profiles: List[str] = []
        worker_specs: List[Tuple[str, str]] = []
        for w in workers:
            p_slug = validate_slug(str(w.get("profile") or ""), "Worker Profile")
            w_title = str(w.get("title") or f"{p_slug} 核查").strip()[:80]
            cfg = storage.get_profile_config(p_slug)
            if not cfg.get("enabled", True):
                raise_api_error(
                    503,
                    ErrorCode.AGENT_UNAVAILABLE,
                    f"智能体 [{p_slug}] 已停用，无法参与协作任务",
                )
            worker_specs.append((p_slug, w_title))
            if p_slug not in involved_profiles:
                involved_profiles.append(p_slug)

        verifier_slug = validate_slug(verifier, "Verifier Profile")
        synth_slug = validate_slug(synthesizer, "Synthesizer Profile")
        for role_slug in (verifier_slug, synth_slug):
            cfg = storage.get_profile_config(role_slug)
            if not cfg.get("enabled", True):
                raise_api_error(
                    503,
                    ErrorCode.AGENT_UNAVAILABLE,
                    f"智能体 [{role_slug}] 已停用，无法参与协作任务",
                )
            if role_slug not in involved_profiles:
                involved_profiles.append(role_slug)

        # Normalize criteria
        clean_criteria: List[Dict[str, str]] = []
        for idx, c in enumerate(criteria or DEFAULT_INCIDENT_TEMPLATE["default_criteria"]):
            ctitle = str(c.get("title") or "").strip()
            if ctitle:
                clean_criteria.append(
                    {"id": str(c.get("id") or f"c{idx + 1}").strip(), "title": ctitle}
                )
        if not clean_criteria:
            clean_criteria = [dict(c) for c in DEFAULT_INCIDENT_TEMPLATE["default_criteria"]]

        # Collect parent swarm read-only summaries
        parent_summaries: List[str] = []
        clean_parents: List[str] = []
        for pid in parent_swarm_ids:
            p_idx = storage.get_swarm_index(pid)
            if p_idx:
                clean_parents.append(pid)
                psnap = self._read_board_snapshot_sync(pid)
                pview = self._build_swarm_view(p_idx, psnap, include_detail=True)
                p_sum = (pview.get("final_result") or {}).get("summary") or p_idx["original_goal"]
                parent_summaries.append(f"- [{pid}] {p_idx['title']}：{p_sum[:240]}")

        # Validate source_url scheme if provided (prevent javascript:/data: injection)
        clean_source_url = (source_url or "").strip()
        if clean_source_url and not clean_source_url.startswith(("http://", "https://", "/")):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "来源链接仅允许 http/https 或站内相对路径")

        prefix = validate_slug(board_prefix, "看板前缀")
        board_slug = f"{prefix}-{uuid.uuid4().hex[:8]}"
        composed_goal = self._compose_swarm_goal_prompt(
            goal=goal,
            background=background,
            scope=scope,
            criteria=clean_criteria,
            parent_summaries=parent_summaries,
        )

        if planner and planner not in involved_profiles:
            involved_profiles.append(planner)
        created = dict(root_id=wf.ROOT,verifier_id=wf.VERIFY,synthesizer_id=wf.FINAL)
        board = wf.new_board(composed_goal,worker_specs,verifier_slug,synth_slug,planner,candidates,
                             max(60,int(timeout_sec or bridge_settings.swarm_default_timeout_sec)))
        if not planner:
            wf.expand(board, await wf.plan_board(board,set()))
        wf.save(board_slug,board)
        clean_title = (title or "").strip() or f"事件研判 · {source_id or board_slug}"
        index_row = storage.insert_swarm_index(
            {
                "id": board_slug,
                "title": clean_title[:100],
                "root_task_id": created["root_id"],
                "verifier_task_id": created["verifier_id"],
                "synthesizer_task_id": created["synthesizer_id"],
                "mission_type": mission_type or "incident_triage",
                "source_type": source_type or "manual",
                "source_id": (source_id or "").strip() or None,
                "source_url": clean_source_url or None,
                "related_objects": [str(x).strip() for x in related_objects if str(x).strip()][:12],
                "original_goal": goal.strip(),
                "scope": scope or {},
                "criteria_spec": clean_criteria,
                "parent_swarm_ids": clean_parents,
                "profiles": involved_profiles,
                "timeout_sec": max(60, int(timeout_sec or bridge_settings.swarm_default_timeout_sec)),
                "idempotency_key": idempotency_key,
                "creator_id": creator_id,
            }
        )

        await wf.launch(board_slug,board)
        snap = self._read_board_snapshot_sync(board_slug)
        return self._build_swarm_view(index_row, snap, include_detail=True)

    def resolve_swarm_params(
        self,
        *,
        title: str = "",
        goal: str = "",
        background: str = "",
        mission_type: Optional[str] = None,
        source_type: str = "manual",
        source_id: Optional[str] = None,
        source_url: Optional[str] = None,
        related_objects: Optional[List[str]] = None,
        scope: Optional[Dict[str, Any]] = None,
        criteria: Optional[List[Dict[str, Any]]] = None,
        workers: Optional[List[Dict[str, Any]]] = None,
        verifier: Optional[str] = None,
        synthesizer: Optional[str] = None,
        parent_swarm_ids: Optional[List[str]] = None,
        timeout_sec: Optional[int] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        planning_mode: Optional[str] = None, planner: Optional[str] = None,
        candidate_profiles: Optional[List[str]] = None,
        expand_macros: bool = False,
    ) -> Dict[str, Any]:
        """Resolve optional `template_id` + `variables` and direct fields into `create_swarm` kwargs."""
        tid = (template_id or "").strip().lower() or None
        tpl = storage.get_swarm_template(tid) if tid else None
        resolved_vars: Dict[str, str] = {}
        if tpl is not None:
            resolved_vars = resolve_template_variables(
                tpl.get("variables") or [],
                variables,
                expand_macros=expand_macros,
                template_id=tid,
            )

        raw_goal = goal.strip() if (goal or "").strip() else (tpl.get("default_goal") if tpl else "")
        final_goal = render_single_pass(str(raw_goal or "").strip(), resolved_vars).strip()
        if not final_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "协作任务目标 goal 不能为空")

        raw_bg = (
            background
            if (background is not None and background.strip())
            else (tpl.get("default_background") if tpl else "")
        )
        final_bg = render_single_pass(str(raw_bg or "").strip(), resolved_vars).strip()

        raw_title = title.strip() if (title or "").strip() else ""
        if not raw_title and tpl:
            ev_label = (
                resolved_vars.get("event_name")
                or resolved_vars.get("event_id")
                or source_id
                or ""
            )
            raw_title = f"{tpl['name']} · {ev_label}" if ev_label else tpl["name"]
        final_title = render_single_pass(raw_title, resolved_vars).strip()

        base_scope = dict((tpl.get("default_scope") if tpl else {}) or {})
        merged_scope = {**base_scope, **(scope or {})}
        if isinstance(merged_scope.get("time_window"), str):
            merged_scope["time_window"] = render_single_pass(
                merged_scope["time_window"], resolved_vars
            )
        if isinstance(merged_scope.get("constraints_note"), str):
            merged_scope["constraints_note"] = render_single_pass(
                merged_scope["constraints_note"], resolved_vars
            )
        if not merged_scope.get("targets") and source_id:
            merged_scope["targets"] = [source_id]

        raw_criteria = criteria if criteria else (tpl.get("default_criteria") if tpl else DEFAULT_INCIDENT_TEMPLATE["default_criteria"])
        final_criteria = [
            {
                "id": str(c.get("id") or f"c{idx + 1}").strip(),
                "title": render_single_pass(str(c.get("title") or "").strip(), resolved_vars).strip(),
            }
            for idx, c in enumerate(raw_criteria or [])
            if isinstance(c, dict) and str(c.get("title") or "").strip()
        ]

        raw_workers = workers if workers else (tpl.get("default_workers") if tpl else DEFAULT_INCIDENT_TEMPLATE["default_workers"])
        final_workers = [
            {
                "profile": str(w.get("profile") or "").strip(),
                "title": render_single_pass(str(w.get("title") or "").strip(), resolved_vars).strip(),
            }
            for w in (raw_workers or [])
            if isinstance(w, dict) and str(w.get("profile") or "").strip()
        ]

        final_verifier = (verifier or (tpl.get("default_verifier") if tpl else "") or DEFAULT_INCIDENT_TEMPLATE["default_verifier"]).strip()
        final_synthesizer = (synthesizer or (tpl.get("default_synthesizer") if tpl else "") or DEFAULT_INCIDENT_TEMPLATE["default_synthesizer"]).strip()
        final_mission_type = (mission_type or (tpl.get("mission_type") if tpl else "") or "incident_triage").strip()
        final_timeout = int(
            timeout_sec
            if timeout_sec is not None
            else (
                tpl.get("default_timeout_sec")
                if tpl and tpl.get("default_timeout_sec")
                else bridge_settings.swarm_default_timeout_sec
            )
        )
        final_timeout = max(60, min(3600, final_timeout))

        rel_objs = list(related_objects or merged_scope.get("targets") or [])
        if resolved_vars.get("event_id") and resolved_vars["event_id"] not in rel_objs:
            rel_objs.append(resolved_vars["event_id"])

        return {
            "title": final_title,
            "goal": final_goal,
            "background": final_bg,
            "mission_type": final_mission_type,
            "source_type": source_type or "manual",
            "source_id": source_id or resolved_vars.get("event_id") or None,
            "source_url": source_url,
            "related_objects": rel_objs,
            "scope": merged_scope,
            "criteria": final_criteria,
            "planning_mode": planning_mode or (tpl or {}).get("default_planning_mode") or "fixed",
            "planner": planner or (tpl or {}).get("default_planner"),
            "candidate_profiles": candidate_profiles or (tpl or {}).get("default_candidate_profiles") or [],
            "workers": final_workers,
            "verifier": final_verifier,
            "synthesizer": final_synthesizer,
            "parent_swarm_ids": list(parent_swarm_ids or []),
            "timeout_sec": final_timeout,
        }

    async def wait_for_swarm(self, swarm_id: str, timeout_sec: Optional[int] = None) -> Dict[str, Any]:
        """Poll Kanban board status until terminal state or timeout."""
        idx_row = storage.get_swarm_index(swarm_id)
        if not idx_row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
        budget = max(60, int(timeout_sec or idx_row.get("timeout_sec") or bridge_settings.swarm_default_timeout_sec))
        deadline = time.monotonic() + float(budget)
        while True:
            detail = self.get_swarm_detail(swarm_id)
            if detail["status"] in ("completed", "failed", "cancelled", "archived"):
                return detail
            if time.monotonic() >= deadline:
                raise_api_error(
                    504,
                    ErrorCode.EXECUTION_TIMEOUT,
                    f"协作任务 [{swarm_id}] 执行超时（>{budget}s）",
                    {"swarm_id": swarm_id, "status": detail["status"], "swarm": detail},
                )
            await asyncio.sleep(0.5)

    async def execute_swarm_sync(
        self,
        *,
        creator_id: str,
        title: str = "",
        goal: str = "",
        background: str = "",
        mission_type: Optional[str] = None,
        source_type: str = "api",
        source_id: Optional[str] = None,
        source_url: Optional[str] = None,
        related_objects: Optional[List[str]] = None,
        scope: Optional[Dict[str, Any]] = None,
        criteria: Optional[List[Dict[str, Any]]] = None,
        workers: Optional[List[Dict[str, Any]]] = None,
        verifier: Optional[str] = None,
        synthesizer: Optional[str] = None,
        parent_swarm_ids: Optional[List[str]] = None,
        timeout_sec: Optional[int] = None,
        idempotency_key: Optional[str] = None,
        template_id: Optional[str] = None,
        variables: Optional[Dict[str, Any]] = None,
        planning_mode: Optional[str] = None, planner: Optional[str] = None,
        candidate_profiles: Optional[List[str]] = None,
        board_prefix: str = "msn",
    ) -> Dict[str, Any]:
        """Create and synchronously wait for a collaboration task under global concurrency limit (default 3)."""
        params = self.resolve_swarm_params(
            title=title,
            goal=goal,
            background=background,
            mission_type=mission_type,
            source_type=source_type,
            source_id=source_id,
            source_url=source_url,
            related_objects=related_objects,
            scope=scope,
            criteria=criteria,
            workers=workers,
            planning_mode=planning_mode, planner=planner, candidate_profiles=candidate_profiles,
            verifier=verifier,
            synthesizer=synthesizer,
            parent_swarm_ids=parent_swarm_ids,
            timeout_sec=timeout_sec,
            template_id=template_id,
            variables=variables,
        )
        sem = self._get_sync_semaphore()
        async with sem:
            created = await self.create_swarm(
                **params,
                idempotency_key=idempotency_key,
                creator_id=creator_id,
                board_prefix=board_prefix,
            )
            final = await self.wait_for_swarm(created["id"], timeout_sec=params["timeout_sec"])
            if final["status"] == "failed":
                raise_api_error(
                    502,
                    ErrorCode.EXECUTION_FAILED,
                    final.get("failure_reason") or "协作任务执行失败",
                    {"swarm_id": final["id"], "swarm": final},
                )
            if final["status"] == "cancelled":
                raise_api_error(
                    409,
                    ErrorCode.CONFLICT,
                    "协作任务已被取消",
                    {"swarm_id": final["id"], "swarm": final},
                )
            return final

    def list_swarms(
        self,
        *,
        view: str = "active",
        q: Optional[str] = None,
        status_filter: Optional[str] = None,
        page: int = 1,
        page_size: int = 20,
    ) -> Dict[str, Any]:
        rows = storage.list_swarm_indexes(view=view, q=q)
        items: List[Dict[str, Any]] = []
        for idx_row in rows:
            snap = self._read_board_snapshot_sync(idx_row["id"])
            item = self._build_swarm_view(idx_row, snap, include_detail=False)
            if status_filter and status_filter != "all" and item["status"] != status_filter:
                continue
            items.append(item)

        total = len(items)
        p = max(1, page)
        ps = max(1, min(100, page_size))
        start = (p - 1) * ps
        return {
            "items": items[start : start + ps],
            "total": total,
            "page": p,
            "page_size": ps,
        }

    def get_swarm_detail(self, swarm_id: str) -> Dict[str, Any]:
        idx_row = storage.get_swarm_index(swarm_id)
        if not idx_row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
        snap = self._read_board_snapshot_sync(swarm_id)
        return self._build_swarm_view(idx_row, snap, include_detail=True)

    def read_node_log(self, swarm_id: str, task_id: str, tail_bytes: int = 32000) -> Dict[str, Any]:
        idx_row = storage.get_swarm_index(swarm_id)
        if not idx_row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
        if not TASK_ID_RE.match(task_id or ""):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法的节点标识 [{task_id}]")

        snap = self._read_board_snapshot_sync(swarm_id)
        task_ids = {t["id"] for t in snap.get("tasks") or []}
        if task_id not in task_ids:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"节点 [{task_id}] 不属于协作任务 [{swarm_id}]")

        logs_dir = (self._board_dir(swarm_id) / "logs").resolve()
        log_path = (logs_dir / f"{task_id}.log").resolve()
        if not str(log_path).startswith(str(logs_dir) + os.sep):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "非法的节点日志路径")

        if snap.get("generation"):
            data = json.dumps([r for r in snap["runs"] if r["task_id"]==task_id],ensure_ascii=False)
            return dict(swarm_id=swarm_id,task_id=task_id,content=data[-tail_bytes:],truncated=len(data)>tail_bytes)
        if not log_path.exists():
            return {"swarm_id": swarm_id, "task_id": task_id, "content": "", "truncated": False}

        data = log_path.read_bytes()
        truncated = len(data) > tail_bytes
        if truncated:
            data = data[-tail_bytes:]
        return {
            "swarm_id": swarm_id,
            "task_id": task_id,
            "content": data.decode("utf-8", errors="replace"),
            "truncated": truncated,
        }

    async def add_comment(
        self, swarm_id: str, content: str, author: str, task_id: Optional[str] = None
    ) -> Dict[str, Any]:
        idx_row = storage.get_swarm_index(swarm_id)
        if not idx_row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")
        if idx_row.get("archived_at"):
            raise_api_error(409, ErrorCode.CONFLICT, "已归档任务不可补充信息，请先还原")
        body = (content or "").strip()
        if not body:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "补充信息内容不能为空")

        target_tid = task_id or idx_row["root_task_id"]
        if not TASK_ID_RE.match(target_tid):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法的目标卡片标识 [{target_tid}]")

        board = self.mutable_board(swarm_id)
        if not any(t["id"]==target_tid for t in board["tasks"]):
            raise_api_error(404,ErrorCode.NOT_FOUND,"节点不存在")
        board["comments"].append(dict(id=len(board["comments"])+1,task_id=target_tid,
                                     author=author,body=body,created_at=int(time.time())))
        wf.save(swarm_id,board)
        return self.get_swarm_detail(swarm_id)

    def mutable_board(self,sid):
        board = wf.load(sid)
        if not board:
            raise_api_error(409,ErrorCode.CONFLICT,"历史看板只读")
        return board

    async def cancel_swarm(self, swarm_id):
        board = self.mutable_board(swarm_id)
        if self.get_swarm_detail(swarm_id)["status"] not in ("queued","running"):
            raise_api_error(409,ErrorCode.CONFLICT,"任务已结束")
        board["cancelled"]=True
        for t in board["tasks"]:
            if t["status"] in ("running","todo"):
                t["status"]="cancelled"
        wf.save(swarm_id,board)
        storage.update_swarm_index(swarm_id,cancelled_at=_now_iso())
        for t in wf.active.get(swarm_id,[]):
            t.cancel()
        await wf.DBOS.cancel_workflow_async(wf.workflow_id(swarm_id,board))
        return self.get_swarm_detail(swarm_id)

    async def retry_swarm(self,swarm_id,operator):
        board = self.mutable_board(swarm_id)
        detail = self.get_swarm_detail(swarm_id)
        if detail["status"] not in ("cancelled","failed"):
            raise_api_error(409,ErrorCode.CONFLICT,"仅可重试失败或取消的任务")
        board.update(cancelled=False,generation=board["generation"]+1,deadline=time.time()+detail["timeout_sec"])
        if detail["invalid_synthesizer_done"]:
            new_id = f"t_final{board['generation']}"
            board["tasks"].append(wf.card(new_id,"汇总报告",board["synthesizer"],[wf.VERIFY]))
            board["links"].append(dict(parent_id=wf.VERIFY,child_id=new_id))
            storage.update_swarm_index(swarm_id,synthesizer_task_id=new_id)
        for t in board["tasks"]:
            if t["status"]!="done":
                t.update(status="todo",last_failure_error=None)
        wf.save(swarm_id,board)
        storage.update_swarm_index(swarm_id,cancelled_at=None)
        await wf.launch(swarm_id,board)
        return self.get_swarm_detail(swarm_id)

    async def control_swarm(
        self,
        swarm_id: str,
        *,
        action: str,
        operator: str,
        title: Optional[str] = None,
    ) -> Dict[str, Any]:
        idx_row = storage.get_swarm_index(swarm_id)
        if not idx_row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务 [{swarm_id}]")

        self.mutable_board(swarm_id)
        if action == "rename":
            new_title = (title or "").strip()
            if not new_title:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "新任务名称不能为空")
            storage.update_swarm_index(swarm_id, title=new_title[:100])
            return self.get_swarm_detail(swarm_id)

        if action == "cancel":
            return await self.cancel_swarm(swarm_id)

        if action == "retry":
            return await self.retry_swarm(swarm_id, operator=operator)

        if action == "archive":
            snap = self._read_board_snapshot_sync(swarm_id)
            view = self._build_swarm_view(idx_row, snap, include_detail=False)
            if view["status"] not in TERMINAL_ARCHIVE_STATES:
                raise_api_error(
                    409,
                    ErrorCode.CONFLICT,
                    f"仅终态任务（已完成/失败/已取消）可归档，当前状态为 {view['status']}",
                )
            storage.update_swarm_index(swarm_id, archived_at=_now_iso())
            return self.get_swarm_detail(swarm_id)

        if action == "restore":
            if not idx_row.get("archived_at"):
                raise_api_error(409, ErrorCode.CONFLICT, "当前任务未归档，无需还原")
            storage.update_swarm_index(swarm_id, archived_at=None)
            return self.get_swarm_detail(swarm_id)

        raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的协作任务控制动作 [{action}]")

    def purge_swarm_for_cleanup(self, swarm_id: str) -> bool:
        """Internal cleanup helper for `vrf-` verification boards only."""
        bdir = self._board_dir(swarm_id)
        if bdir.exists():
            shutil.rmtree(bdir, ignore_errors=True)
        with storage._conn() as conn:
            conn.execute("DELETE FROM kv_state WHERE key=?",("agno_board:"+swarm_id,))
        return storage.delete_swarm_index(swarm_id)


    async def dispatch_board_once(self, swarm_id):
        board = wf.load(swarm_id)
        if board and self.get_swarm_detail(swarm_id)["status"] in ("queued","running"):
            await wf.launch(swarm_id,board)

    def start_background_dispatcher(self):
        async def recover():
            for row in storage.list_swarm_indexes(view="active"):
                await self.dispatch_board_once(row["id"])
        self._dispatch_task = asyncio.create_task(recover())

    async def stop_background_dispatcher(self):
        if self._dispatch_task:
            await self._dispatch_task


swarm_service = SwarmService()
