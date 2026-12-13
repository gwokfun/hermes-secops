"""Platform-owned SQLite store. No agent data files are opened here."""

import os, json, re, time, hashlib, sqlite3, uuid
from pathlib import Path
from datetime import datetime
from typing import Any, Dict, List, Optional
from backend.errors import ErrorCode, raise_api_error
from shared.task_templates import DEFAULT_SINGLE_TASK_TIMEOUT_SEC

DATA_DIR = Path(os.getenv("BACKEND_DATA_DIR", ".runtime_data/backend")).resolve()
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _short_hash(seed: str) -> str:
    return hashlib.sha1(f"{seed}-{time.time_ns()}".encode()).hexdigest()[:7]


def validate_slug(name: str, label: str = "标识") -> str:
    cleaned = (name or "").strip().lower()
    if not SLUG_RE.match(cleaned):
        raise_api_error(
            400,
            ErrorCode.BAD_REQUEST,
            f"{label} [{name}] 不合法：仅允许小写字母、数字、中划线或下划线",
        )
    return cleaned


class BusinessStorage:
    def __init__(self, directory=DATA_DIR):
        self.data_dir = Path(directory)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "business.db"
        self._init_db()
        self._seed_playbooks_if_missing()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scheduled_tasks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    target_type TEXT NOT NULL,
                    source_mode TEXT NOT NULL DEFAULT 'template',
                    template_id TEXT,
                    variables_json TEXT NOT NULL DEFAULT '{}',
                    custom_payload_json TEXT NOT NULL DEFAULT '{}',
                    cron_expr TEXT NOT NULL,
                    timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
                    overlap_policy TEXT NOT NULL DEFAULT 'skip',
                    timeout_sec INTEGER NOT NULL DEFAULT 600,
                    last_run_at TEXT,
                    last_status TEXT,
                    last_target_id TEXT,
                    next_run_at TEXT,
                    creator_id TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS schedule_runs (
                    id TEXT PRIMARY KEY,
                    schedule_id TEXT NOT NULL,
                    trigger_mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    target_id TEXT,
                    rendered_variables_json TEXT NOT NULL DEFAULT '{}',
                    error_message TEXT,
                    triggered_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_schedule_runs_sched_ts
                    ON schedule_runs (schedule_id, triggered_at DESC);

                CREATE TABLE IF NOT EXISTS playbooks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT '事件处置',
                    description TEXT NOT NULL DEFAULT '',
                    is_builtin INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'published',
                    current_version INTEGER NOT NULL DEFAULT 1,
                    dsl_json TEXT NOT NULL DEFAULT '{}',
                    creator_id TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS playbook_versions (
                    id TEXT PRIMARY KEY,
                    playbook_id TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    dsl_json TEXT NOT NULL DEFAULT '{}',
                    change_note TEXT NOT NULL DEFAULT '',
                    published_by TEXT NOT NULL DEFAULT 'admin',
                    published_at TEXT NOT NULL,
                    UNIQUE(playbook_id, version)
                );

                CREATE TABLE IF NOT EXISTS playbook_runs (
                    id TEXT PRIMARY KEY,
                    playbook_id TEXT NOT NULL,
                    playbook_name TEXT NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    trigger_source TEXT NOT NULL DEFAULT 'manual',
                    trigger_payload_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'queued',
                    current_node_id TEXT,
                    context_json TEXT NOT NULL DEFAULT '{}',
                    error_code TEXT,
                    error_message TEXT,
                    forked_from_run_id TEXT,
                    forked_from_step INTEGER,
                    idempotency_key TEXT UNIQUE,
                    creator_id TEXT NOT NULL DEFAULT 'admin',
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    last_seq INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_playbook_runs_pb_started
                    ON playbook_runs (playbook_id, started_at DESC);

                CREATE TABLE IF NOT EXISTS playbook_step_logs (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    step_seq INTEGER NOT NULL,
                    node_id TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    node_label TEXT NOT NULL,
                    status TEXT NOT NULL,
                    input_json TEXT NOT NULL DEFAULT '{}',
                    output_json TEXT NOT NULL DEFAULT '{}',
                    error_message TEXT,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    started_at TEXT NOT NULL,
                    finished_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_playbook_step_logs_run_seq
                    ON playbook_step_logs (run_id, step_seq ASC);

                CREATE TABLE IF NOT EXISTS playbook_approvals (
                    id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    playbook_id TEXT NOT NULL,
                    playbook_name TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    node_label TEXT NOT NULL,
                    action_summary TEXT NOT NULL,
                    evidence_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    assignee_role TEXT NOT NULL DEFAULT 'platform_admin',
                    sla_timeout_sec INTEGER NOT NULL DEFAULT 1800,
                    decided_by TEXT,
                    decision_comment TEXT,
                    created_at TEXT NOT NULL,
                    decided_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_playbook_approvals_status
                    ON playbook_approvals (status, created_at DESC);
                """
            )

    # ==================== Scheduled Tasks (SQLite) ====================

    def _row_to_schedule(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "name": row["name"],
            "description": row["description"] or "",
            "enabled": bool(row["enabled"]),
            "target_type": row["target_type"],
            "source_mode": row["source_mode"],
            "template_id": row["template_id"],
            "variables": json.loads(row["variables_json"] or "{}"),
            "custom_payload": json.loads(row["custom_payload_json"] or "{}"),
            "cron_expr": row["cron_expr"],
            "timezone": row["timezone"] or "Asia/Shanghai",
            "overlap_policy": row["overlap_policy"] or "skip",
            "timeout_sec": int(row["timeout_sec"] or DEFAULT_SINGLE_TASK_TIMEOUT_SEC),
            "last_run_at": row["last_run_at"],
            "last_status": row["last_status"],
            "last_target_id": row["last_target_id"],
            "next_run_at": row["next_run_at"],
            "creator_id": row["creator_id"] or "admin",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def list_scheduled_tasks(self) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scheduled_tasks ORDER BY created_at DESC, id DESC"
            ).fetchall()
            return [self._row_to_schedule(r) for r in rows]

    def get_scheduled_task(self, schedule_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM scheduled_tasks WHERE id = ?", (schedule_id,)
            ).fetchone()
            return self._row_to_schedule(row) if row else None

    def create_scheduled_task(self, item: Dict[str, Any]) -> Dict[str, Any]:
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scheduled_tasks (
                    id, name, description, enabled, target_type, source_mode,
                    template_id, variables_json, custom_payload_json,
                    cron_expr, timezone, overlap_policy, timeout_sec,
                    last_run_at, last_status, last_target_id, next_run_at,
                    creator_id, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["id"],
                    item["name"],
                    item.get("description") or "",
                    1 if item.get("enabled", True) else 0,
                    item["target_type"],
                    item["source_mode"],
                    item.get("template_id"),
                    json.dumps(item.get("variables") or {}, ensure_ascii=False),
                    json.dumps(item.get("custom_payload") or {}, ensure_ascii=False),
                    item["cron_expr"],
                    item.get("timezone") or "Asia/Shanghai",
                    item.get("overlap_policy") or "skip",
                    int(item.get("timeout_sec") or DEFAULT_SINGLE_TASK_TIMEOUT_SEC),
                    item.get("last_run_at"),
                    item.get("last_status"),
                    item.get("last_target_id"),
                    item.get("next_run_at"),
                    item.get("creator_id") or "admin",
                    now,
                    now,
                ),
            )
        return self.get_scheduled_task(item["id"])  # type: ignore[return-value]

    def update_scheduled_task(
        self, schedule_id: str, patch: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        existing = self.get_scheduled_task(schedule_id)
        if not existing:
            return None
        mapped: Dict[str, Any] = {"updated_at": _now_iso()}
        simple_cols = (
            "name",
            "description",
            "target_type",
            "source_mode",
            "cron_expr",
            "timezone",
            "overlap_policy",
        )
        for col in simple_cols:
            if col in patch and patch[col] is not None:
                mapped[col] = patch[col]
        for col in ("template_id", "next_run_at"):
            if col in patch:
                mapped[col] = patch[col]
        if "enabled" in patch and patch["enabled"] is not None:
            mapped["enabled"] = 1 if patch["enabled"] else 0
        if "timeout_sec" in patch and patch["timeout_sec"] is not None:
            mapped["timeout_sec"] = max(5, min(3600, int(patch["timeout_sec"])))
        if "variables" in patch and patch["variables"] is not None:
            mapped["variables_json"] = json.dumps(
                patch["variables"], ensure_ascii=False
            )
        if "custom_payload" in patch and patch["custom_payload"] is not None:
            mapped["custom_payload_json"] = json.dumps(
                patch["custom_payload"], ensure_ascii=False
            )

        cols = ", ".join(f"{k} = ?" for k in mapped.keys())
        vals = list(mapped.values()) + [schedule_id]
        with self._conn() as conn:
            conn.execute(f"UPDATE scheduled_tasks SET {cols} WHERE id = ?", vals)
        return self.get_scheduled_task(schedule_id)

    def update_scheduled_task_runtime(
        self, schedule_id: str, **fields: Any
    ) -> Optional[Dict[str, Any]]:
        allowed = {"last_run_at", "last_status", "last_target_id", "next_run_at"}
        filtered = {k: v for k, v in fields.items() if k in allowed}
        if not filtered:
            return self.get_scheduled_task(schedule_id)
        filtered["updated_at"] = _now_iso()
        cols = ", ".join(f"{k} = ?" for k in filtered.keys())
        vals = list(filtered.values()) + [schedule_id]
        with self._conn() as conn:
            conn.execute(f"UPDATE scheduled_tasks SET {cols} WHERE id = ?", vals)
        return self.get_scheduled_task(schedule_id)

    def delete_scheduled_task(self, schedule_id: str) -> bool:
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM schedule_runs WHERE schedule_id = ?", (schedule_id,)
            )
            cur = conn.execute(
                "DELETE FROM scheduled_tasks WHERE id = ?", (schedule_id,)
            )
            return cur.rowcount > 0

    def insert_schedule_run(self, run_rec: Dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO schedule_runs (
                    id, schedule_id, trigger_mode, status, target_type,
                    target_id, rendered_variables_json, error_message, triggered_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_rec["id"],
                    run_rec["schedule_id"],
                    run_rec["trigger_mode"],
                    run_rec["status"],
                    run_rec["target_type"],
                    run_rec.get("target_id"),
                    json.dumps(
                        run_rec.get("rendered_variables") or {}, ensure_ascii=False
                    ),
                    run_rec.get("error_message"),
                    run_rec["triggered_at"],
                ),
            )

    def list_schedule_runs(
        self, schedule_id: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM schedule_runs WHERE schedule_id = ? ORDER BY triggered_at DESC, rowid DESC LIMIT ?",
                (schedule_id, max(1, min(200, int(limit)))),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "schedule_id": r["schedule_id"],
                    "trigger_mode": r["trigger_mode"],
                    "status": r["status"],
                    "target_type": r["target_type"],
                    "target_id": r["target_id"],
                    "rendered_variables": json.loads(
                        r["rendered_variables_json"] or "{}"
                    ),
                    "error_message": r["error_message"],
                    "triggered_at": r["triggered_at"],
                }
                for r in rows
            ]

    # ==================== Playbook Orchestration Storage (v4.0 — DBOS Transact) ====================

    def _seed_playbooks_if_missing(self) -> None:
        from backend.workflow.playbook_dsl import get_builtin_playbook_templates

        now = _now_iso()
        templates = get_builtin_playbook_templates()
        with self._conn() as conn:
            for tpl in templates:
                dsl_str = json.dumps(tpl["dsl"], ensure_ascii=False)
                row = conn.execute(
                    "SELECT id, is_builtin FROM playbooks WHERE id = ?", (tpl["id"],)
                ).fetchone()
                if row:
                    conn.execute(
                        "UPDATE playbooks SET is_builtin = 1, dsl_json = ? WHERE id = ?",
                        (dsl_str, tpl["id"]),
                    )
                    continue
                conn.execute(
                    """
                    INSERT INTO playbooks (
                        id, name, category, description, is_builtin, status,
                        current_version, dsl_json, creator_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tpl["id"],
                        tpl["name"],
                        tpl["category"],
                        tpl["description"],
                        1 if tpl.get("is_builtin") else 0,
                        tpl.get("status", "published"),
                        int(tpl.get("current_version") or 1),
                        dsl_str,
                        "system",
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO playbook_versions (
                        id, playbook_id, version, dsl_json, change_note, published_by, published_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"pbv-{tpl['id']}-v1",
                        tpl["id"],
                        1,
                        dsl_str,
                        "系统内置标准 SOC 剧本基线 v1",
                        "system",
                        now,
                    ),
                )

    def _row_to_playbook(self, row: sqlite3.Row) -> Dict[str, Any]:
        try:
            dsl = json.loads(row["dsl_json"] or "{}")
        except Exception:
            dsl = {"schema_version": "1.0", "variables": [], "nodes": [], "edges": []}
        return {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "category": str(row["category"]),
            "description": str(row["description"] or ""),
            "is_builtin": bool(row["is_builtin"]),
            "status": str(row["status"] or "draft"),
            "current_version": int(row["current_version"] or 1),
            "dsl": dsl,
            "node_count": len(dsl.get("nodes") or []),
            "edge_count": len(dsl.get("edges") or []),
            "creator_id": str(row["creator_id"] or "admin"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_playbooks(
        self,
        *,
        category: Optional[str] = None,
        status: Optional[str] = None,
        q: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        self._seed_playbooks_if_missing()
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM playbooks ORDER BY is_builtin DESC, updated_at DESC"
            ).fetchall()
        items = [self._row_to_playbook(r) for r in rows]
        if category:
            items = [x for x in items if x["category"] == category]
        if status:
            items = [x for x in items if x["status"] == status]
        if q:
            kw = q.strip().lower()
            items = [
                x
                for x in items
                if kw in x["id"].lower()
                or kw in x["name"].lower()
                or kw in x["description"].lower()
            ]
        return items

    def get_playbook(self, playbook_id: str) -> Dict[str, Any]:
        self._seed_playbooks_if_missing()
        slug = validate_slug(playbook_id, "剧本标识")
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM playbooks WHERE id = ?", (slug,)
            ).fetchone()
        if not row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本 [{slug}]")
        return self._row_to_playbook(row)

    def save_playbook(
        self,
        payload: Dict[str, Any],
        *,
        playbook_id: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        from backend.workflow.playbook_dsl import validate_playbook_dsl

        self._seed_playbooks_if_missing()
        raw_id = playbook_id or payload.get("id") or f"pb-{uuid.uuid4().hex[:8]}"
        slug = validate_slug(str(raw_id), "剧本标识")

        with self._conn() as conn:
            existing_row = conn.execute(
                "SELECT * FROM playbooks WHERE id = ?", (slug,)
            ).fetchone()

        existing = self._row_to_playbook(existing_row) if existing_row else None
        merged = {**(existing or {}), **payload}
        name = str(merged.get("name") or "").strip()[:80]
        if not name:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "剧本名称不能为空")
        category = str(merged.get("category") or "事件处置").strip()[:32] or "事件处置"
        description = str(merged.get("description") or "").strip()[:400]
        status = str(
            merged.get("status") or (existing["status"] if existing else "draft")
        ).strip()
        if status not in ("draft", "published", "disabled"):
            status = "draft"

        raw_dsl = merged.get("dsl")
        if not isinstance(raw_dsl, dict):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "剧本 DSL 必须为 JSON 对象")

        parsed_dsl, errors = validate_playbook_dsl(raw_dsl)
        if errors or parsed_dsl is None:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"剧本 DSL 拓扑校验未通过：{'; '.join(errors[:3])}",
                detail={"errors": errors},
            )

        normalized_dsl = parsed_dsl.model_dump()
        dsl_str = json.dumps(normalized_dsl, ensure_ascii=False)
        now = _now_iso()
        is_builtin = 1 if (existing and existing["is_builtin"]) else 0
        current_ver = int(existing["current_version"]) if existing else 1

        with self._conn() as conn:
            if existing:
                conn.execute(
                    """
                    UPDATE playbooks
                    SET name = ?, category = ?, description = ?, status = ?,
                        dsl_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (name, category, description, status, dsl_str, now, slug),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO playbooks (
                        id, name, category, description, is_builtin, status,
                        current_version, dsl_json, creator_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        slug,
                        name,
                        category,
                        description,
                        is_builtin,
                        status,
                        current_ver,
                        dsl_str,
                        operator,
                        now,
                        now,
                    ),
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO playbook_versions (
                        id, playbook_id, version, dsl_json, change_note, published_by, published_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f"pbv-{slug}-v1",
                        slug,
                        1,
                        dsl_str,
                        str(payload.get("change_note") or "初始版本创建"),
                        operator,
                        now,
                    ),
                )
        return self.get_playbook(slug)

    def publish_playbook(
        self,
        playbook_id: str,
        *,
        change_note: str = "",
        operator: str = "admin",
    ) -> Dict[str, Any]:
        from backend.workflow.playbook_dsl import validate_playbook_dsl

        pb = self.get_playbook(playbook_id)
        parsed_dsl, errors = validate_playbook_dsl(pb["dsl"])
        if errors or parsed_dsl is None:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"剧本发布失败，DSL 校验不通过：{'; '.join(errors[:3])}",
                detail={"errors": errors},
            )

        now = _now_iso()
        with self._conn() as conn:
            max_ver_row = conn.execute(
                "SELECT MAX(version) AS max_v FROM playbook_versions WHERE playbook_id = ?",
                (pb["id"],),
            ).fetchone()
            next_ver = (
                int(
                    (
                        max_ver_row["max_v"]
                        if max_ver_row and max_ver_row["max_v"]
                        else pb["current_version"]
                    )
                    or 0
                )
                + 1
            )
            dsl_str = json.dumps(parsed_dsl.model_dump(), ensure_ascii=False)
            conn.execute(
                """
                UPDATE playbooks
                SET status = 'published', current_version = ?, dsl_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (next_ver, dsl_str, now, pb["id"]),
            )
            conn.execute(
                """
                INSERT INTO playbook_versions (
                    id, playbook_id, version, dsl_json, change_note, published_by, published_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"pbv-{pb['id']}-v{next_ver}",
                    pb["id"],
                    next_ver,
                    dsl_str,
                    (change_note or f"发布版本 v{next_ver}").strip()[:200],
                    operator,
                    now,
                ),
            )
        return self.get_playbook(pb["id"])

    def list_playbook_versions(self, playbook_id: str) -> List[Dict[str, Any]]:
        pb = self.get_playbook(playbook_id)
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM playbook_versions WHERE playbook_id = ? ORDER BY version DESC",
                (pb["id"],),
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for r in rows:
            try:
                dsl = json.loads(r["dsl_json"] or "{}")
            except Exception:
                dsl = {}
            items.append(
                {
                    "id": str(r["id"]),
                    "playbook_id": str(r["playbook_id"]),
                    "version": int(r["version"]),
                    "dsl": dsl,
                    "change_note": str(r["change_note"] or ""),
                    "published_by": str(r["published_by"] or "admin"),
                    "published_at": str(r["published_at"]),
                }
            )
        return items

    def delete_playbook(self, playbook_id: str) -> bool:
        pb = self.get_playbook(playbook_id)
        if pb["is_builtin"]:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"系统内置基准剧本 [{pb['id']}] 不可删除",
            )
        with self._conn() as conn:
            conn.execute("DELETE FROM playbooks WHERE id = ?", (pb["id"],))
            conn.execute(
                "DELETE FROM playbook_versions WHERE playbook_id = ?", (pb["id"],)
            )
        return True

    def _row_to_playbook_run(self, row: sqlite3.Row) -> Dict[str, Any]:
        try:
            trigger_payload = json.loads(row["trigger_payload_json"] or "{}")
        except Exception:
            trigger_payload = {}
        try:
            context = json.loads(row["context_json"] or "{}")
        except Exception:
            context = {}
        return {
            "id": str(row["id"]),
            "playbook_id": str(row["playbook_id"]),
            "playbook_name": str(row["playbook_name"]),
            "version": int(row["version"] or 1),
            "trigger_source": str(row["trigger_source"] or "manual"),
            "trigger_payload": trigger_payload,
            "status": str(row["status"] or "queued"),
            "current_node_id": row["current_node_id"],
            "context": context,
            "error_code": row["error_code"],
            "error_message": row["error_message"],
            "forked_from_run_id": row["forked_from_run_id"],
            "forked_from_step": row["forked_from_step"],
            "idempotency_key": row["idempotency_key"],
            "creator_id": str(row["creator_id"] or "admin"),
            "started_at": str(row["started_at"]),
            "finished_at": row["finished_at"],
            "last_seq": int(row["last_seq"] or 0),
        }

    def create_playbook_run(self, record: Dict[str, Any]) -> Dict[str, Any]:
        now = _now_iso()
        run_id = str(record.get("id") or f"pbrun-{uuid.uuid4().hex[:10]}")
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO playbook_runs (
                    id, playbook_id, playbook_name, version, trigger_source,
                    trigger_payload_json, status, current_node_id, context_json,
                    error_code, error_message, forked_from_run_id, forked_from_step,
                    idempotency_key, creator_id, started_at, finished_at, last_seq
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(record["playbook_id"]),
                    str(record.get("playbook_name") or record["playbook_id"]),
                    int(record.get("version") or 1),
                    str(record.get("trigger_source") or "manual"),
                    json.dumps(record.get("trigger_payload") or {}, ensure_ascii=False),
                    str(record.get("status") or "queued"),
                    record.get("current_node_id"),
                    json.dumps(record.get("context") or {}, ensure_ascii=False),
                    record.get("error_code"),
                    record.get("error_message"),
                    record.get("forked_from_run_id"),
                    record.get("forked_from_step"),
                    record.get("idempotency_key"),
                    str(record.get("creator_id") or "admin"),
                    str(record.get("started_at") or now),
                    record.get("finished_at"),
                    int(record.get("last_seq") or 0),
                ),
            )
        return self.get_playbook_run(run_id)  # type: ignore[return-value]

    def get_playbook_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM playbook_runs WHERE id = ?", (run_id,)
            ).fetchone()
        return self._row_to_playbook_run(row) if row else None

    def get_playbook_run_by_idempotency(
        self, idempotency_key: str
    ) -> Optional[Dict[str, Any]]:
        if not idempotency_key:
            return None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM playbook_runs WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
        return self._row_to_playbook_run(row) if row else None

    def list_playbook_runs(
        self,
        *,
        playbook_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if playbook_id and status:
                rows = conn.execute(
                    "SELECT * FROM playbook_runs WHERE playbook_id = ? AND status = ? ORDER BY started_at DESC LIMIT ?",
                    (playbook_id, status, limit),
                ).fetchall()
            elif playbook_id:
                rows = conn.execute(
                    "SELECT * FROM playbook_runs WHERE playbook_id = ? ORDER BY started_at DESC LIMIT ?",
                    (playbook_id, limit),
                ).fetchall()
            elif status:
                rows = conn.execute(
                    "SELECT * FROM playbook_runs WHERE status = ? ORDER BY started_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM playbook_runs ORDER BY started_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [self._row_to_playbook_run(r) for r in rows]

    def update_playbook_run(
        self, run_id: str, **fields: Any
    ) -> Optional[Dict[str, Any]]:
        allowed = {
            "status",
            "current_node_id",
            "context",
            "error_code",
            "error_message",
            "finished_at",
            "last_seq",
        }
        updates: List[str] = []
        params: List[Any] = []
        for k, v in fields.items():
            if k not in allowed:
                continue
            if k == "context":
                updates.append("context_json = ?")
                params.append(json.dumps(v or {}, ensure_ascii=False))
            else:
                updates.append(f"{k} = ?")
                params.append(v)
        if not updates:
            return self.get_playbook_run(run_id)
        params.append(run_id)
        with self._conn() as conn:
            conn.execute(
                f"UPDATE playbook_runs SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )
        return self.get_playbook_run(run_id)

    def next_playbook_run_seq(self, run_id: str) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT last_seq FROM playbook_runs WHERE id = ?", (run_id,)
            ).fetchone()
            next_val = int(row["last_seq"] if row else 0) + 1
            conn.execute(
                "UPDATE playbook_runs SET last_seq = ? WHERE id = ?",
                (next_val, run_id),
            )
        return next_val

    def upsert_playbook_step_log(self, log_rec: Dict[str, Any]) -> Dict[str, Any]:
        log_id = str(
            log_rec.get("id")
            or f"pbsl-{log_rec['run_id']}-{log_rec['step_seq']}-{log_rec['node_id']}"
        )
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO playbook_step_logs (
                    id, run_id, step_seq, node_id, node_type, node_label,
                    status, input_json, output_json, error_message,
                    duration_ms, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    output_json = excluded.output_json,
                    error_message = excluded.error_message,
                    duration_ms = excluded.duration_ms,
                    finished_at = excluded.finished_at
                """,
                (
                    log_id,
                    str(log_rec["run_id"]),
                    int(log_rec.get("step_seq") or 1),
                    str(log_rec["node_id"]),
                    str(log_rec.get("node_type") or ""),
                    str(log_rec.get("node_label") or log_rec["node_id"]),
                    str(log_rec.get("status") or "running"),
                    json.dumps(log_rec.get("input") or {}, ensure_ascii=False),
                    json.dumps(log_rec.get("output") or {}, ensure_ascii=False),
                    log_rec.get("error_message"),
                    int(log_rec.get("duration_ms") or 0),
                    str(log_rec.get("started_at") or now),
                    log_rec.get("finished_at"),
                ),
            )
        return {
            "id": log_id,
            "run_id": str(log_rec["run_id"]),
            "step_seq": int(log_rec.get("step_seq") or 1),
            "node_id": str(log_rec["node_id"]),
            "node_type": str(log_rec.get("node_type") or ""),
            "node_label": str(log_rec.get("node_label") or log_rec["node_id"]),
            "status": str(log_rec.get("status") or "running"),
            "input": log_rec.get("input") or {},
            "output": log_rec.get("output") or {},
            "error_message": log_rec.get("error_message"),
            "duration_ms": int(log_rec.get("duration_ms") or 0),
            "started_at": str(log_rec.get("started_at") or now),
            "finished_at": log_rec.get("finished_at"),
        }

    def list_playbook_step_logs(self, run_id: str) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM playbook_step_logs WHERE run_id = ? ORDER BY step_seq ASC",
                (run_id,),
            ).fetchall()
        items: List[Dict[str, Any]] = []
        for r in rows:
            try:
                inp = json.loads(r["input_json"] or "{}")
            except Exception:
                inp = {}
            try:
                out = json.loads(r["output_json"] or "{}")
            except Exception:
                out = {}
            items.append(
                {
                    "id": str(r["id"]),
                    "run_id": str(r["run_id"]),
                    "step_seq": int(r["step_seq"]),
                    "node_id": str(r["node_id"]),
                    "node_type": str(r["node_type"]),
                    "node_label": str(r["node_label"]),
                    "status": str(r["status"]),
                    "input": inp,
                    "output": out,
                    "error_message": r["error_message"],
                    "duration_ms": int(r["duration_ms"] or 0),
                    "started_at": str(r["started_at"]),
                    "finished_at": r["finished_at"],
                }
            )
        return items

    def _row_to_playbook_approval(self, row: sqlite3.Row) -> Dict[str, Any]:
        try:
            evidence = json.loads(row["evidence_json"] or "{}")
        except Exception:
            evidence = {}
        return {
            "id": str(row["id"]),
            "run_id": str(row["run_id"]),
            "playbook_id": str(row["playbook_id"]),
            "playbook_name": str(row["playbook_name"]),
            "node_id": str(row["node_id"]),
            "node_label": str(row["node_label"]),
            "action_summary": str(row["action_summary"] or ""),
            "evidence": evidence,
            "status": str(row["status"] or "pending"),
            "assignee_role": str(row["assignee_role"] or "platform_admin"),
            "sla_timeout_sec": int(row["sla_timeout_sec"] or 1800),
            "decided_by": row["decided_by"],
            "decision_comment": row["decision_comment"],
            "created_at": str(row["created_at"]),
            "decided_at": row["decided_at"],
        }

    def create_playbook_approval(self, record: Dict[str, Any]) -> Dict[str, Any]:
        approval_id = str(record.get("id") or f"pbapr-{uuid.uuid4().hex[:10]}")
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO playbook_approvals (
                    id, run_id, playbook_id, playbook_name, node_id, node_label,
                    action_summary, evidence_json, status, assignee_role,
                    sla_timeout_sec, decided_by, decision_comment, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval_id,
                    str(record["run_id"]),
                    str(record["playbook_id"]),
                    str(record.get("playbook_name") or record["playbook_id"]),
                    str(record["node_id"]),
                    str(record.get("node_label") or record["node_id"]),
                    str(record.get("action_summary") or ""),
                    json.dumps(record.get("evidence") or {}, ensure_ascii=False),
                    str(record.get("status") or "pending"),
                    str(record.get("assignee_role") or "platform_admin"),
                    int(record.get("sla_timeout_sec") or 1800),
                    record.get("decided_by"),
                    record.get("decision_comment"),
                    str(record.get("created_at") or now),
                    record.get("decided_at"),
                ),
            )
        return self.get_playbook_approval(approval_id)  # type: ignore[return-value]

    def get_playbook_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM playbook_approvals WHERE id = ?", (approval_id,)
            ).fetchone()
        return self._row_to_playbook_approval(row) if row else None

    def list_playbook_approvals(
        self,
        *,
        status: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if status and run_id:
                rows = conn.execute(
                    "SELECT * FROM playbook_approvals WHERE status = ? AND run_id = ? ORDER BY created_at DESC",
                    (status, run_id),
                ).fetchall()
            elif status:
                rows = conn.execute(
                    "SELECT * FROM playbook_approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            elif run_id:
                rows = conn.execute(
                    "SELECT * FROM playbook_approvals WHERE run_id = ? ORDER BY created_at DESC",
                    (run_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM playbook_approvals ORDER BY created_at DESC"
                ).fetchall()
        return [self._row_to_playbook_approval(r) for r in rows]

    def decide_playbook_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        operator: str = "admin",
        comment: str = "",
    ) -> Dict[str, Any]:
        apr = self.get_playbook_approval(approval_id)
        if not apr:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到审批单 [{approval_id}]")
        if apr["status"] != "pending":
            raise_api_error(
                409,
                ErrorCode.CONFLICT,
                f"审批单 [{approval_id}] 已处理（当前状态：{apr['status']}）",
            )
        norm_decision = (
            "approved" if decision in ("approve", "approved") else "rejected"
        )
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                UPDATE playbook_approvals
                SET status = ?, decided_by = ?, decision_comment = ?, decided_at = ?
                WHERE id = ?
                """,
                (norm_decision, operator, comment.strip()[:500], now, approval_id),
            )
        return self.get_playbook_approval(approval_id)  # type: ignore[return-value]
