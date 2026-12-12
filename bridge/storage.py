"""
Bridge persistent storage layer (v1.2):
1. Real filesystem layout under `BRIDGE_DATA_DIR/profiles/<profile>/`
   (AGENTS.md, SOUL.md, profile_meta.json, mcp_servers.json, .env [0600], skills/ mirror)
2. Real Git repository inside `BRIDGE_DATA_DIR/profiles/` for atomic configuration
   snapshots (`git commit`) and one-click rollback (`git checkout <sha> -- .`)
3. Real SQLite database (`BRIDGE_DATA_DIR/bridge.db`) with parameterized queries for
   conversations, monotonic-seq messages, tool full outputs, idempotent single-shot tasks,
   YOLO permission_log, mgmt_audit, OpenViking shared skills/KBs/memories, and providers.
"""

import copy
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.errors import ErrorCode, raise_api_error
from bridge.config import bridge_settings
from bridge.profile_distribution import (
    build_baseline_revisions,
    build_upstream_package_from_dir,
    compute_upstream_diff,
    list_catalog_distributions,
    load_catalog_distribution,
)
from bridge.task_templates import (
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
    DEFAULT_TASK_CONCURRENCY_LIMIT,
    get_builtin_single_templates,
    normalize_variable_defs,
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")

_ALWAYS_DISABLED_HERMES_TOOLS = (
    "file",
    "browser",
    "cronjob",
    "delegation",
    "computer_use",
    "memory",
    "todo",
    "tts",
    "image_gen",
)


def build_hermes_acp_toolset_config(
    enabled_toolsets: Optional[List[str]],
) -> Tuple[List[str], List[str]]:
    """
    Map platform Profile `enabled_toolsets` to real Hermes ACP config:
    - `platform_toolsets.acp`: toolsets Hermes ACP (`acp_adapter/session.py`) actually reads.
    - `agent.disabled_toolsets`: defense-in-depth denylist using exact Hermes toolset names.
      Hermes's `file` toolset bundles `write_file`/`patch` inseparably, so it stays disabled;
      read-only document access is served exclusively via the scoped `openviking_kb` MCP
      attached through `session/new` `mcpServers` (`mcp-openviking_kb`).
    """
    granted = {str(t).strip() for t in (enabled_toolsets or []) if str(t).strip()}
    acp_toolsets: List[str] = []
    if "web_search" in granted:
        acp_toolsets.append("search")
    if "terminal" in granted:
        acp_toolsets.append("terminal")
    if "execute_code" in granted:
        acp_toolsets.append("code_execution")

    disabled: List[str] = list(_ALWAYS_DISABLED_HERMES_TOOLS)
    if "terminal" not in granted:
        disabled.append("terminal")
    if "execute_code" not in granted:
        disabled.append("code_execution")
    return acp_toolsets, disabled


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


class BridgeStorage:
    def __init__(self) -> None:
        self.data_dir = bridge_settings.data_dir
        self.profiles_dir = bridge_settings.profiles_dir
        self.openviking_dir = bridge_settings.openviking_dir
        self.db_path = bridge_settings.db_path
        self.hermes_native_home = (
            bridge_settings.hermes_native_home or (Path.home() / ".hermes").resolve()
        )
        self.profiles_catalog_dir = bridge_settings.profiles_catalog_dir

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        (self.openviking_dir / "skills").mkdir(parents=True, exist_ok=True)
        (self.openviking_dir / "resources").mkdir(parents=True, exist_ok=True)

        self._init_git_repo()
        self._init_db()
        self._seed_if_empty()
        self._seed_playbooks_if_missing()
        self._ensure_catalog_lineage_for_seeds()
        self._sync_deployment_provider_env()
        self._ensure_eager_mcp_config()

    # ==================== SQLite Connection ====================

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    profile TEXT NOT NULL,
                    creator_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'manual',
                    source_id TEXT,
                    archived INTEGER NOT NULL DEFAULT 0,
                    acp_session_id TEXT,
                    created_at TEXT NOT NULL,
                    last_active_at TEXT NOT NULL,
                    last_seq INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    content TEXT,
                    call_id TEXT,
                    tool_name TEXT,
                    args_summary TEXT,
                    status TEXT,
                    result_summary TEXT,
                    has_full_output INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_conv_seq
                    ON messages (conversation_id, seq);

                CREATE TABLE IF NOT EXISTS tool_outputs (
                    message_id TEXT PRIMARY KEY,
                    output TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    agent TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    input TEXT NOT NULL,
                    output_schema TEXT NOT NULL,
                    timeout_sec INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    queue_position INTEGER NOT NULL DEFAULT 0,
                    result_text TEXT,
                    result_json TEXT,
                    error_code TEXT,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT
                );

                CREATE TABLE IF NOT EXISTS permission_logs (
                    id TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    args_summary TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS mgmt_audits (
                    id TEXT PRIMARY KEY,
                    operator TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    high_risk INTEGER NOT NULL DEFAULT 0,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS swarm_index (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    root_task_id TEXT NOT NULL,
                    verifier_task_id TEXT NOT NULL,
                    synthesizer_task_id TEXT NOT NULL,
                    mission_type TEXT NOT NULL DEFAULT 'incident_triage',
                    source_type TEXT NOT NULL DEFAULT 'manual',
                    source_id TEXT,
                    source_url TEXT,
                    related_objects_json TEXT NOT NULL DEFAULT '[]',
                    original_goal TEXT NOT NULL,
                    scope_json TEXT NOT NULL DEFAULT '{}',
                    criteria_spec_json TEXT NOT NULL DEFAULT '[]',
                    parent_swarm_ids_json TEXT NOT NULL DEFAULT '[]',
                    profiles_json TEXT NOT NULL DEFAULT '[]',
                    timeout_sec INTEGER NOT NULL DEFAULT 1800,
                    idempotency_key TEXT UNIQUE,
                    creator_id TEXT NOT NULL,
                    cancelled_at TEXT,
                    archived_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_swarm_index_created
                    ON swarm_index (created_at DESC);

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
            existing_task_cols = {
                str(r["name"]) for r in conn.execute("PRAGMA table_info(tasks)").fetchall()
            }
            additive_task_cols = [
                ("title", "TEXT NOT NULL DEFAULT ''"),
                ("goal", "TEXT NOT NULL DEFAULT ''"),
                ("boundaries", "TEXT NOT NULL DEFAULT ''"),
                ("acceptance_criteria", "TEXT NOT NULL DEFAULT '[]'"),
                ("template_id", "TEXT"),
                ("variables_json", "TEXT NOT NULL DEFAULT '{}'"),
                ("trigger_source", "TEXT NOT NULL DEFAULT 'manual'"),
                ("schedule_id", "TEXT"),
                ("duration_ms", "INTEGER"),
                ("criteria_results_json", "TEXT NOT NULL DEFAULT '[]'"),
            ]
            for col_name, col_def in additive_task_cols:
                if col_name not in existing_task_cols:
                    conn.execute(f"ALTER TABLE tasks ADD COLUMN {col_name} {col_def}")

    def _get_kv(self, key: str, default: Any = None) -> Any:
        with self._conn() as conn:
            row = conn.execute("SELECT value FROM kv_state WHERE key = ?", (key,)).fetchone()
            if not row:
                return copy.deepcopy(default)
            return json.loads(row["value"])

    def _set_kv(self, key: str, value: Any) -> None:
        raw = json.dumps(value, ensure_ascii=False)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO kv_state (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, raw),
            )

    # ==================== Git Snapshot Engine ====================

    def _run_git(self, args: List[str]) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(self.profiles_dir),
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
        return proc.stdout.strip()

    def _init_git_repo(self) -> None:
        if not (self.profiles_dir / ".git").exists():
            self._run_git(["init"])
            self._run_git(["config", "user.name", "SecOps Agent Bridge"])
            self._run_git(["config", "user.email", "bridge@secops.local"])
            gitignore = self.profiles_dir / ".gitignore"
            # Never commit plaintext secrets in .env to Git snapshots
            gitignore.write_text("**/.env\n*.tmp\n", encoding="utf-8")
            self._run_git(["add", ".gitignore"])
            self._run_git(["commit", "-m", "init: bootstrap profiles git snapshot repository"])

    def commit_snapshot(
        self,
        operator: str,
        profile: str,
        endpoint: str,
        summary: str,
        high_risk: bool = False,
    ) -> str:
        self._run_git(["add", "-A"])
        status = self._run_git(["status", "--porcelain"])
        if status:
            commit_msg = f"{summary} [by {operator} | {profile}]"
            self._run_git(["commit", "-m", commit_msg])
        sha = self._run_git(["rev-parse", "--short=7", "HEAD"])
        self.record_mgmt_audit(
            operator=operator,
            profile=profile,
            endpoint=endpoint,
            summary=summary,
            snapshot_id=sha,
            high_risk=high_risk,
        )
        return sha

    def list_snapshots(self, limit: int = 30) -> List[Dict[str, Any]]:
        fmt = "%h%x1f%ci%x1f%s"
        out = self._run_git(["log", f"-n{limit}", f"--pretty=format:{fmt}"])
        items: List[Dict[str, Any]] = []
        for line in out.splitlines():
            parts = line.split("\x1f")
            if len(parts) != 3:
                continue
            sha, ts, subject = parts
            operator = "system"
            profile = "global"
            summary = subject
            if " [by " in subject and subject.endswith("]"):
                summary, meta = subject.rsplit(" [by ", 1)
                meta = meta[:-1]
                if " | " in meta:
                    operator, profile = meta.split(" | ", 1)
                else:
                    operator = meta
            items.append(
                {
                    "id": sha,
                    "timestamp": ts[:19],
                    "operator": operator,
                    "profile": profile,
                    "summary": summary,
                }
            )
        return items

    def rollback_to_snapshot(self, snapshot_id: str, operator: str) -> str:
        if not re.match(r"^[0-9a-f]{4,40}$", snapshot_id):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"快照 ID [{snapshot_id}] 格式不合法")
        try:
            self._run_git(["cat-file", "-e", f"{snapshot_id}^{{commit}}"])
        except RuntimeError:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"Git 快照 [{snapshot_id}] 不存在")

        self._run_git(["checkout", snapshot_id, "--", "."])
        new_sha = self.commit_snapshot(
            operator=operator,
            profile="*",
            endpoint=f"POST /api/v1/snapshots/{snapshot_id}/rollback",
            summary=f"Git 回滚 profiles 配置至快照 {snapshot_id}",
            high_risk=True,
        )
        return new_sha

    # ==================== Native Binding Registry & Profile Filesystem Layout ====================

    def get_native_bindings(self) -> Dict[str, Dict[str, Any]]:
        raw = self._get_kv("native_profile_bindings", {})
        return raw if isinstance(raw, dict) else {}

    def _is_allowed_native_dir(self, candidate: Path) -> bool:
        try:
            resolved = candidate.resolve()
        except Exception:
            return False
        native_home = self.hermes_native_home.resolve()
        native_profiles = (native_home / "profiles").resolve()
        managed_root = self.profiles_dir.resolve()
        if resolved == native_home:
            return True
        if str(resolved).startswith(str(native_profiles) + os.sep):
            return True
        if str(resolved).startswith(str(managed_root) + os.sep):
            return True
        return False

    def set_native_binding(
        self,
        slug: str,
        native_dir: Path,
        source_scope: str,
        *,
        direct_reference: bool = True,
    ) -> Dict[str, Any]:
        clean = validate_slug(slug, "Profile")
        resolved = native_dir.resolve()
        if not self._is_allowed_native_dir(resolved):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"原生目录不在允许的白名单根路径内 [{clean}]")
        bindings = self.get_native_bindings()
        entry = {
            "name": clean,
            "native_dir": str(resolved),
            "source_scope": source_scope,
            "direct_reference": bool(direct_reference),
            "bound_at": _now_iso(),
        }
        bindings[clean] = entry
        self._set_kv("native_profile_bindings", bindings)
        return entry

    def remove_native_binding(self, slug: str) -> Optional[Dict[str, Any]]:
        clean = validate_slug(slug, "Profile")
        bindings = self.get_native_bindings()
        removed = bindings.pop(clean, None)
        if removed is not None:
            self._set_kv("native_profile_bindings", bindings)
        return removed

    def is_direct_reference_profile(self, slug: str) -> bool:
        b = self.get_native_bindings().get(slug)
        return bool(b and b.get("direct_reference"))

    def profile_dir(self, name: str) -> Path:
        slug = validate_slug(name, "Profile")
        binding = self.get_native_bindings().get(slug)
        if binding and binding.get("native_dir"):
            candidate = Path(str(binding["native_dir"])).resolve()
            if self._is_allowed_native_dir(candidate):
                return candidate
        return self.profiles_dir / slug

    def _write_profile_files(self, p: Dict[str, Any]) -> None:
        slug = validate_slug(p["name"], "Profile")
        pdir = self.profile_dir(slug)
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "skills").mkdir(parents=True, exist_ok=True)

        (pdir / "AGENTS.md").write_text(p.get("agents_md") or "", encoding="utf-8")
        (pdir / "SOUL.md").write_text(p.get("soul_md") or "", encoding="utf-8")

        meta = {
            k: v
            for k, v in p.items()
            if k not in ("agents_md", "soul_md", "mcp_servers", "runtime", "upstream_status")
        }
        (pdir / "profile_meta.json").write_text(
            json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (pdir / "mcp_servers.json").write_text(
            json.dumps(p.get("mcp_servers") or [], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        # Write real Hermes-compatible config.yaml so both `hermes --yolo acp` and
        # native Kanban Gateway (`platform=cli`) enforce Profile toolsets, MCPs, and single dispatch
        providers = self.list_providers()
        prov = next((x for x in providers if x["id"] == p.get("provider_id")), None)
        env_base_url = os.getenv("OPENAI_BASE_URL", "").strip()
        env_model = os.getenv("OPENAI_MODEL", "").strip()
        base_url = (prov or {}).get("base_url") or env_base_url or "http://127.0.0.1:18999/v1"
        model_name = p.get("model") or env_model or "qwen3-72b-secops"

        enabled_list = p.get("enabled_toolsets") or []
        acp_toolsets, disabled_toolsets = build_hermes_acp_toolset_config(enabled_list)
        if acp_toolsets:
            acp_block = "  acp:\n" + "".join(f"    - {t}\n" for t in acp_toolsets)
        else:
            acp_block = "  acp: []\n"

        # Build MCP servers config for native Gateway Kanban workers (secrets stay in 0600 .env via ${VAR})
        cli_toolsets = list(acp_toolsets)
        mcp_yaml_lines: List[str] = []
        env_secret_updates: Dict[str, str] = {}

        if "openviking_search" in enabled_list:
            mcp_script = str(Path(__file__).resolve().parent / "openviking_mcp.py")
            bound_ids = ",".join(str(x) for x in (p.get("bound_kb_ids") or []))
            cli_toolsets.append("mcp-openviking_kb")
            mcp_yaml_lines.extend(
                [
                    "  openviking_kb:",
                    f"    command: {json.dumps(sys.executable)}",
                    f"    args: [{json.dumps('-u')}, {json.dumps(mcp_script)}]",
                    "    env:",
                    f"      PROFILE_NAME: {json.dumps(slug)}",
                    f"      BOUND_KB_IDS: {json.dumps(bound_ids)}",
                    f"      BRIDGE_DATA_DIR: {json.dumps(str(bridge_settings.data_dir))}",
                    f"      OPENVIKING_URL: {json.dumps(bridge_settings.openviking_url)}",
                    f"      OPENVIKING_AUTH_MODE: {json.dumps(bridge_settings.openviking_auth_mode)}",
                    f"      OPENVIKING_ACCOUNT: {json.dumps(bridge_settings.openviking_account)}",
                    f"      OPENVIKING_STRICT_REMOTE: {json.dumps('true' if bridge_settings.openviking_strict_remote else 'false')}",
                ]
            )
            if bridge_settings.openviking_auth_mode == "trusted":
                if bridge_settings.openviking_api_key and bridge_settings.openviking_key_file:
                    mcp_yaml_lines.append(
                        f"      OPENVIKING_KEY_FILE: {json.dumps(bridge_settings.openviking_key_file)}"
                    )
            elif bridge_settings.openviking_api_key:
                env_secret_updates["OPENVIKING_API_KEY"] = bridge_settings.openviking_api_key
                mcp_yaml_lines.append('      OPENVIKING_API_KEY: "${OPENVIKING_API_KEY}"')

        gateway_tools = [str(x).strip() for x in (p.get("gateway_tools") or []) if str(x).strip()]
        if gateway_tools and bridge_settings.mcp_gateway_url:
            gw_script = str(Path(__file__).resolve().parent / "mcp_gateway_mcp.py")
            cli_toolsets.append("mcp-secops_gateway")
            mcp_yaml_lines.extend(
                [
                    "  secops_gateway:",
                    f"    command: {json.dumps(sys.executable)}",
                    f"    args: [{json.dumps('-u')}, {json.dumps(gw_script)}]",
                    "    env:",
                    f"      PROFILE_NAME: {json.dumps(slug)}",
                    f"      ALLOWED_GATEWAY_TOOLS: {json.dumps(json.dumps(gateway_tools, ensure_ascii=False))}",
                    f"      BRIDGE_DATA_DIR: {json.dumps(str(bridge_settings.data_dir))}",
                    f"      MCP_GATEWAY_URL: {json.dumps(bridge_settings.mcp_gateway_url)}",
                    f"      MCP_GATEWAY_TIMEOUT_SEC: {json.dumps(str(bridge_settings.mcp_gateway_timeout_sec))}",
                ]
            )
            if bridge_settings.mcp_gateway_token and bridge_settings.mcp_gateway_key_file:
                mcp_yaml_lines.append(
                    f"      MCP_GATEWAY_KEY_FILE: {json.dumps(bridge_settings.mcp_gateway_key_file)}"
                )

        existing_env = self.read_profile_env(slug) if (pdir / ".env").exists() else {}
        for srv in p.get("mcp_servers") or []:
            if srv.get("status") == "error":
                continue
            transport = str(srv.get("transport") or "").lower()
            target = str(srv.get("target") or "").strip()
            if transport not in ("http", "sse") or not target.startswith(("http://", "https://")):
                continue
            mcp_id = str(srv.get("id") or srv.get("name") or "ext_mcp")
            safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", mcp_id).strip("_") or "ext_mcp"
            env_key = f"MCP_{re.sub(r'[^A-Z0-9]', '_', mcp_id.upper())}_SECRET"
            cli_toolsets.append(f"mcp-{safe_name}")
            mcp_yaml_lines.append(f"  {safe_name}:")
            mcp_yaml_lines.append(f"    url: {json.dumps(target)}")
            if existing_env.get(env_key):
                mcp_yaml_lines.append("    headers:")
                mcp_yaml_lines.append(f'      Authorization: "Bearer ${{{env_key}}}"')

        if cli_toolsets:
            cli_block = "  cli:\n" + "".join(f"    - {t}\n" for t in cli_toolsets)
        else:
            cli_block = "  cli: []\n"
        disabled_block = "".join(f"    - {t}\n" for t in disabled_toolsets)
        mcp_block = ("mcp_servers:\n" + "\n".join(mcp_yaml_lines) + "\n") if mcp_yaml_lines else ""

        config_yaml = (
            "model:\n"
            "  provider: custom\n"
            f"  default: {model_name}\n"
            f"  base_url: {base_url}\n"
            "platform_toolsets:\n"
            f"{acp_block}"
            f"{cli_block}"
            "agent:\n"
            "  disabled_toolsets:\n"
            f"{disabled_block}"
            "kanban:\n"
            "  dispatch_in_gateway: false\n"
            "  max_in_progress: 2\n"
            "  max_in_progress_per_profile: 1\n"
            f"{mcp_block}"
            "tools:\n"
            "  tool_search:\n"
            "    enabled: off\n"
            "approvals:\n"
            "  mode: off\n"
        )
        (pdir / "config.yaml").write_text(config_yaml, encoding="utf-8")

        env_path = pdir / ".env"
        if not env_path.exists():
            default_key = os.getenv("OPENAI_API_KEY", "sk-stage2-local-dummy")
            lines = [f"OPENAI_API_KEY={default_key}", f"OPENAI_BASE_URL={base_url}"]
            for ek, ev in env_secret_updates.items():
                lines.append(f"{ek}={ev}")
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            os.chmod(env_path, 0o600)
        elif env_secret_updates:
            self.write_profile_env_secret(slug, env_secret_updates)

        self._ensure_swarm_builtin_skills(pdir)

    def _ensure_swarm_builtin_skills(self, pdir: Path) -> bool:
        """
        Hermes v0.23.1 `kanban swarm create` preloads `requesting-code-review` on Verifier cards
        and `humanizer` on Synthesizer cards. Ensure every Profile has SecOps-tailored SKILL.md
        files so native Kanban Swarm workers never fail with `kanban_skills_unavailable`.
        """
        skills_root = pdir / "skills"
        skills_root.mkdir(parents=True, exist_ok=True)
        builtin_skills = {
            "requesting-code-review": (
                "---\n"
                "name: requesting-code-review\n"
                "description: SecOps Swarm Verifier cross-check gate for worker evidence and criteria.\n"
                "---\n\n"
                "# SecOps Swarm Verifier Gate\n\n"
                "Review every worker handoff and blackboard update against the mission criteria.\n"
                "Confirm evidence references are grounded and call `kanban_complete` with "
                "`metadata={\"gate\": \"pass\"}` when ready for synthesis.\n"
            ),
            "humanizer": (
                "---\n"
                "name: humanizer\n"
                "description: SecOps Swarm Synthesizer structured verdict and evidence report formatter.\n"
                "---\n\n"
                "# SecOps Swarm Synthesizer Formatter\n\n"
                "Synthesize verified worker findings into clear, concise, evidence-backed JSON matching "
                "the mission criteria schema (verdict, summary, criteria_results, unresolved_items, evidence_refs).\n"
            ),
        }
        created_any = False
        for sname, body in builtin_skills.items():
            sdir = skills_root / sname
            sfile = sdir / "SKILL.md"
            if not sfile.exists():
                sdir.mkdir(parents=True, exist_ok=True)
                sfile.write_text(body, encoding="utf-8")
                created_any = True
        return created_any

    def _sync_deployment_provider_env(self) -> None:
        """
        Sync deployment-injected OPENAI_BASE_URL / OPENAI_API_KEY / OPENAI_MODEL into the default
        provider and profile configs when a real external provider endpoint is configured.
        Never echoes or logs plaintext credentials.
        """
        env_base = os.getenv("OPENAI_BASE_URL", "").strip()
        env_key = os.getenv("OPENAI_API_KEY", "").strip()
        env_model = os.getenv("OPENAI_MODEL", "").strip()
        is_dummy_key = env_key in ("", "sk-stage2-local-dummy", "sk-container-local-dummy")
        is_local_fake = env_base.startswith("http://127.0.0.1:18999") or env_base.startswith(
            "http://localhost:18999"
        )
        if (not env_base or is_local_fake) and is_dummy_key and not env_model:
            return

        providers = self.list_providers()
        prov = next((x for x in providers if x["id"] == "prov-internal-gateway"), None)
        if prov:
            if env_base and not is_local_fake:
                prov["base_url"] = env_base
            if not is_dummy_key:
                prov["configured"] = True
                prov["api_key_masked"] = (
                    f"{env_key[:3]}-••••••{env_key[-4:]}" if len(env_key) >= 8 else "••••••"
                )
            if env_model and env_model not in (prov.get("models") or []):
                prov.setdefault("models", []).insert(0, env_model)
            self._set_kv("providers", providers)

        updated_cfg = False
        for cfg in self.list_profile_configs():
            if cfg.get("provider_id") != "prov-internal-gateway":
                continue
            env_updates: Dict[str, str] = {}
            if env_base and not is_local_fake:
                env_updates["OPENAI_BASE_URL"] = env_base
            if not is_dummy_key:
                env_updates["OPENAI_API_KEY"] = env_key
            if env_updates:
                self.write_profile_env_secret(cfg["name"], env_updates)
            if env_model and cfg.get("model") != env_model:
                cfg["model"] = env_model
            self._write_profile_files(cfg)
            updated_cfg = True

        if updated_cfg:
            self.commit_snapshot(
                operator="system-deployment",
                profile="*",
                endpoint="startup/provider-env-sync",
                summary="同步部署环境变量中的模型提供商端点与默认模型配置",
            )

    def _ensure_eager_mcp_config(self) -> None:
        """Ensure pre-existing profile config.yaml files enforce platform_toolsets.acp & eager MCP tools."""
        if not self.profiles_dir.exists():
            return
        updated = False
        seed_gateway_defaults: Dict[str, List[str]] = {
            "incident-triage": [
                "siem/search_alerts",
                "siem/get_alert_context",
                "edr/get_process_tree",
                "cmdb/lookup_asset",
                "ti/lookup_ioc",
                "out-net/waf/getlogs",
            ],
            "sec-product-ops": [
                "waf/list_rules",
                "waf/get_hit_logs",
                "out-net/waf/getlogs",
                "out-net/waf/get_attack_stats",
                "dmz/fw/query_nat_sessions",
            ],
            "biz-consult": [],
        }
        for child in self.profiles_dir.iterdir():
            if not child.is_dir() or child.name.startswith("."):
                continue
            meta_file = child / "profile_meta.json"
            needs_gw_backfill = False
            if meta_file.exists() and child.name in seed_gateway_defaults:
                try:
                    raw_meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    if "gateway_tools" not in raw_meta:
                        needs_gw_backfill = True
                except Exception:
                    pass
            cfg_file = child / "config.yaml"
            if cfg_file.exists():
                text = cfg_file.read_text(encoding="utf-8", errors="ignore")
                expected_key_file_line = (
                    f"OPENVIKING_KEY_FILE: {json.dumps(bridge_settings.openviking_key_file)}"
                    if (
                        bridge_settings.openviking_auth_mode == "trusted"
                        and bridge_settings.openviking_api_key
                        and bridge_settings.openviking_key_file
                    )
                    else ""
                )
                needs_ov_migration = "openviking_kb:" in text and (
                    f'OPENVIKING_AUTH_MODE: "{bridge_settings.openviking_auth_mode}"' not in text
                    or (
                        bridge_settings.openviking_auth_mode == "trusted"
                        and (
                            "OPENVIKING_API_KEY" in text
                            or (bool(expected_key_file_line) and expected_key_file_line not in text)
                            or (not expected_key_file_line and "OPENVIKING_KEY_FILE:" in text)
                        )
                    )
                )
                needs_gw_config_sync = False
                if bridge_settings.mcp_gateway_url:
                    cfg_probe = self._read_profile_files(child.name)
                    if cfg_probe:
                        probe_gw_tools = (
                            seed_gateway_defaults[child.name]
                            if needs_gw_backfill
                            else cfg_probe.get("gateway_tools") or []
                        )
                        if probe_gw_tools and "secops_gateway:" not in text:
                            needs_gw_config_sync = True
                        elif "secops_gateway:" in text and "MCP_GATEWAY_TOKEN:" in text:
                            needs_gw_config_sync = True
                if (
                    "tool_search:" not in text
                    or "platform_toolsets:" not in text
                    or "disabled_toolsets:" not in text
                    or "  cli:" not in text
                    or "dispatch_in_gateway: false" not in text
                    or "- write_file" in text
                    or needs_ov_migration
                    or needs_gw_backfill
                    or needs_gw_config_sync
                ):
                    cfg = self._read_profile_files(child.name)
                    if cfg:
                        if needs_gw_backfill:
                            cfg["gateway_tools"] = list(seed_gateway_defaults[child.name])
                        self._write_profile_files(cfg)
                        updated = True
            env_file = child / ".env"
            if env_file.exists():
                env_lines = env_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                cleaned = [
                    ln
                    for ln in env_lines
                    if not (
                        (
                            bridge_settings.openviking_auth_mode == "trusted"
                            and ln.strip().startswith("OPENVIKING_API_KEY=")
                        )
                        or ln.strip().startswith("MCP_GATEWAY_TOKEN=")
                    )
                ]
                if len(cleaned) != len(env_lines):
                    env_file.write_text("\n".join(cleaned) + ("\n" if cleaned else ""), encoding="utf-8")
                    os.chmod(env_file, 0o600)
            if self._ensure_swarm_builtin_skills(child):
                updated = True
        if updated:
            self.commit_snapshot(
                operator="system-migration",
                profile="*",
                endpoint="startup/acp-toolsets-migration",
                summary="升级 Profile config.yaml（同步 platform_toolsets.cli、dispatch_in_gateway=false 与 OpenViking trusted 隔离配置）",
            )

    def _ensure_catalog_lineage_for_seeds(self) -> None:
        """
        Attach Distribution catalog lineage & initial baseline hashes to default seed profiles
        without ever overwriting existing runtime files (Option 3 zero-surprise rule).
        """
        if not self.profiles_catalog_dir or not self.profiles_catalog_dir.is_dir():
            return
        for slug in ("incident-triage", "sec-product-ops", "biz-consult"):
            pdir = self.profiles_dir / slug
            meta_path = pdir / "profile_meta.json"
            if not meta_path.is_file():
                continue
            pkg = load_catalog_distribution(self.profiles_catalog_dir, slug)
            if not pkg:
                continue
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if meta.get("lineage_mode") in ("managed", "derived") or meta.get("lineage_detached"):
                continue
            meta["lineage_mode"] = "managed"
            meta["upstream_ref"] = slug
            meta["upstream_source_id"] = pkg["source_id"]
            meta["synced_revisions"] = build_baseline_revisions(pkg)
            meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    def resolve_upstream_package(self, cfg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Resolve upstream Distribution or native Profile package for a managed/derived profile."""
        lineage_mode = str(cfg.get("lineage_mode") or "standalone")
        if lineage_mode not in ("managed", "derived"):
            return None
        ref = str(cfg.get("upstream_ref") or cfg.get("derived_from") or "").strip()
        src_id = str(cfg.get("upstream_source_id") or "").strip()
        if not ref and not src_id:
            return None

        # 1. Explicit source_id prefix resolution
        if src_id.startswith("catalog:"):
            cslug = src_id.split(":", 1)[1]
            pkg = load_catalog_distribution(self.profiles_catalog_dir, cslug)
            if pkg:
                return pkg
        elif src_id == "hermes_default:default":
            nh = self.hermes_native_home.resolve()
            if self._is_native_hermes_profile_dir(nh):
                return build_upstream_package_from_dir(
                    nh,
                    name="default",
                    source_id="hermes_default:default",
                    source_scope="hermes_home_default",
                    cfg=self._read_profile_files("default"),
                )
        elif src_id.startswith("hermes_profile:"):
            nslug = src_id.split(":", 1)[1]
            if SLUG_RE.match(nslug):
                pdir = (self.hermes_native_home / "profiles" / nslug).resolve()
                if self._is_allowed_native_dir(pdir) and self._is_native_hermes_profile_dir(pdir):
                    return build_upstream_package_from_dir(
                        pdir,
                        name=nslug,
                        source_id=src_id,
                        source_scope="hermes_home_profiles",
                        cfg=self._read_profile_files(nslug),
                    )

        # 2. Fallback by upstream_ref slug: static Distribution catalog first, then live profile
        if ref and SLUG_RE.match(ref):
            pkg = load_catalog_distribution(self.profiles_catalog_dir, ref)
            if pkg:
                return pkg
            if ref != cfg.get("name"):
                live_cfg = self._read_profile_files(ref)
                if live_cfg:
                    return build_upstream_package_from_dir(
                        self.profile_dir(ref),
                        name=ref,
                        source_id=f"platform:{ref}",
                        source_scope="platform_profiles",
                        cfg=live_cfg,
                    )
        return None

    def compute_profile_upstream_status(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Compute lightweight upstream drift status attached to profile summaries."""
        lineage_mode = str(cfg.get("lineage_mode") or "standalone")
        direct_ref = self.is_direct_reference_profile(cfg["name"])
        synced_ver = str((cfg.get("synced_revisions") or {}).get("version") or "")
        ignored_ver = str(cfg.get("ignored_upstream_version") or "")
        base_status = {
            "lineage_mode": lineage_mode,
            "upstream_ref": cfg.get("upstream_ref") or cfg.get("derived_from") or None,
            "upstream_source_id": cfg.get("upstream_source_id") or None,
            "derived_from": cfg.get("derived_from") or None,
            "direct_reference": direct_ref,
            "upstream_version": None,
            "synced_version": synced_ver or None,
            "has_updates": False,
            "pending_count": 0,
            "ignored": False,
        }
        if lineage_mode not in ("managed", "derived"):
            return base_status

        upstream_pkg = self.resolve_upstream_package(cfg)
        if not upstream_pkg:
            return base_status

        diff = compute_upstream_diff(cfg, self.profile_dir(cfg["name"]), upstream_pkg)
        base_status["upstream_version"] = diff["upstream_version"]
        base_status["synced_version"] = diff["synced_version"]
        base_status["has_updates"] = diff["has_updates"]
        base_status["pending_count"] = diff["pending_count"]
        base_status["ignored"] = bool(ignored_ver and ignored_ver == diff["upstream_version"])
        return base_status

    def _read_profile_files(self, slug: str) -> Optional[Dict[str, Any]]:
        pdir = self.profile_dir(slug)
        meta_path = pdir / "profile_meta.json"
        if not meta_path.exists():
            return None
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        agents_md = (pdir / "AGENTS.md").read_text(encoding="utf-8") if (pdir / "AGENTS.md").exists() else ""
        soul_md = (pdir / "SOUL.md").read_text(encoding="utf-8") if (pdir / "SOUL.md").exists() else ""
        mcp_path = pdir / "mcp_servers.json"
        mcp_servers = json.loads(mcp_path.read_text(encoding="utf-8")) if mcp_path.exists() else []
        meta["agents_md"] = agents_md
        meta["soul_md"] = soul_md
        meta["mcp_servers"] = mcp_servers
        meta.setdefault("gateway_tools", [])
        meta["direct_reference"] = self.is_direct_reference_profile(slug)
        meta.setdefault("lineage_mode", "standalone")
        return meta

    def list_profile_configs(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        seen: set[str] = set()
        if self.profiles_dir.exists():
            for child in sorted(self.profiles_dir.iterdir()):
                if child.is_dir() and not child.name.startswith("."):
                    cfg = self._read_profile_files(child.name)
                    if cfg:
                        cfg["upstream_status"] = self.compute_profile_upstream_status(cfg)
                        items.append(cfg)
                        seen.add(cfg["name"])
        for slug in sorted(self.get_native_bindings().keys()):
            if slug in seen:
                continue
            cfg = self._read_profile_files(slug)
            if cfg:
                cfg["upstream_status"] = self.compute_profile_upstream_status(cfg)
                items.append(cfg)
                seen.add(cfg["name"])
        # Keep finalized 3 profiles in canonical order first
        order = {"incident-triage": 0, "sec-product-ops": 1, "biz-consult": 2}
        items.sort(key=lambda x: (order.get(x["name"], 99), x["name"]))
        return items

    def get_profile_config(self, name: str) -> Dict[str, Any]:
        slug = validate_slug(name, "Profile")
        cfg = self._read_profile_files(slug)
        if not cfg:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"Profile [{name}] 不存在")
        cfg["upstream_status"] = self.compute_profile_upstream_status(cfg)
        return cfg

    # ==================== Real On-Disk Native & Distribution Profile Discovery ====================

    _FORBIDDEN_ENV_KEYS = frozenset(
        {
            "OPENVIKING_API_KEY",
            "BRIDGE_SERVICE_TOKEN",
            "PLATFORM_GATEWAY_SECRET",
            "HERMES_DASHBOARD_SESSION_TOKEN",
            "MCP_GATEWAY_TOKEN",
        }
    )

    @staticmethod
    def _is_native_hermes_profile_dir(pdir: Path) -> bool:
        if not pdir.is_dir():
            return False
        markers = ("config.yaml", "AGENTS.md", "SOUL.md", "skills", "distribution.yaml")
        return any((pdir / m).exists() for m in markers)

    @staticmethod
    def _parse_native_config_yaml(cfg_path: Path) -> Dict[str, Any]:
        """Parse non-secret declarative hints (model, platform_toolsets) from config.yaml safely."""
        parsed: Dict[str, Any] = {"model": None, "enabled_toolsets": []}
        if not cfg_path.is_file():
            return parsed
        try:
            lines = cfg_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            return parsed

        section = ""
        subsection = ""
        raw_tool_tokens: List[str] = []
        for raw in lines[:400]:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent == 0 and ":" in stripped:
                section = stripped.split(":", 1)[0].strip()
                subsection = ""
                continue
            if indent == 2 and ":" in stripped and not stripped.startswith("-"):
                key, val = stripped.split(":", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                subsection = key
                if section == "model" and key == "default" and val:
                    parsed["model"] = val
                continue
            if section == "platform_toolsets" and subsection in ("acp", "cli") and stripped.startswith("- "):
                token = stripped[2:].strip().strip('"').strip("'")
                if token:
                    raw_tool_tokens.append(token)

        mapped: List[str] = []
        token_map = {
            "search": "web_search",
            "web_search": "web_search",
            "mcp-openviking_kb": "openviking_search",
            "openviking_search": "openviking_search",
            "terminal": "terminal",
            "code_execution": "execute_code",
            "execute_code": "execute_code",
        }
        for tok in raw_tool_tokens:
            m = token_map.get(tok)
            if m and m not in mapped:
                mapped.append(m)
        parsed["enabled_toolsets"] = mapped
        return parsed

    def _inspect_native_profile_dir(
        self,
        pdir: Path,
        *,
        source_id: str,
        slug: str,
        source_scope: str,
        display_name: str,
        category: str,
        already_managed: bool,
        direct_reference_on_adopt: bool,
        existing_cfg: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        detected_files: List[str] = []
        for fname in ("distribution.yaml", "config.yaml", "AGENTS.md", "SOUL.md", "mcp.json"):
            if (pdir / fname).is_file():
                detected_files.append(fname)
        local_skills: List[str] = []
        skills_dir = pdir / "skills"
        if skills_dir.is_dir():
            detected_files.append("skills/")
            for item in sorted(skills_dir.iterdir()):
                if item.is_symlink() or item.name.startswith("."):
                    continue
                if item.is_file() and item.suffix.lower() == ".md":
                    if not item.name.startswith("shared-"):
                        local_skills.append(item.stem)
                elif item.is_dir() and (item / "SKILL.md").is_file():
                    if item.name not in ("requesting-code-review", "humanizer"):
                        local_skills.append(item.name)

        agents_md = (
            (existing_cfg.get("agents_md") if existing_cfg else None)
            or (
                (pdir / "AGENTS.md").read_text(encoding="utf-8", errors="ignore")[:12000]
                if (pdir / "AGENTS.md").is_file()
                else ""
            )
        )
        soul_md = (
            (existing_cfg.get("soul_md") if existing_cfg else None)
            or (
                (pdir / "SOUL.md").read_text(encoding="utf-8", errors="ignore")[:12000]
                if (pdir / "SOUL.md").is_file()
                else ""
            )
        )

        yaml_hints = self._parse_native_config_yaml(pdir / "config.yaml")
        default_tools = [t["id"] for t in self.list_toolsets_metadata() if t["is_default"]]
        inferred_tools = (
            list(existing_cfg.get("enabled_toolsets") or [])
            if existing_cfg
            else (yaml_hints["enabled_toolsets"] or default_tools)
        )
        if "openviking_search" not in inferred_tools:
            inferred_tools = ["openviking_search", *inferred_tools]

        model_hint = (
            (existing_cfg.get("model") if existing_cfg else None)
            or yaml_hints["model"]
            or "qwen3-72b-secops"
        )
        scope_desc_map = {
            "bridge_profiles_dir": "平台运行目录内未纳管的原生 Hermes Profile（直接引用纳管）",
            "hermes_home_default": "Hermes 运行时默认原生 Profile（直接引用 ~/.hermes 目录，与 CLI 实时共享）",
            "hermes_home_profiles": "Hermes 原生 Profiles 目录已存在的 Profile（直接引用原生目录，与 CLI 实时共享）",
            "platform_profiles": "平台已纳管运行中的智能体 Profile（支持作为母本派生新智能体）",
        }
        mcp_count = len((existing_cfg or {}).get("mcp_servers") or [])

        return {
            "source_id": source_id,
            "slug": slug,
            "source_scope": source_scope,
            "category": category,
            "display_name": display_name,
            "description": (
                (existing_cfg.get("description") if existing_cfg else None)
                or scope_desc_map.get(source_scope, "Hermes 原生 Profile")
            ),
            "version": None,
            "already_managed": already_managed,
            "can_adopt": not already_managed and source_scope != "platform_profiles",
            "can_derive": True,
            "direct_reference_on_adopt": direct_reference_on_adopt,
            "detected_files": detected_files,
            "skills": local_skills[:20],
            "upstream_mcp_count": mcp_count,
            "has_env": (pdir / ".env").exists(),
            "prefill": {
                "name": slug,
                "display_name": display_name,
                "description": (
                    (existing_cfg.get("description") if existing_cfg else None)
                    or f"原生 Hermes Profile [{slug}]"
                ),
                "tier": (existing_cfg.get("tier") if existing_cfg else None) or "on_demand",
                "task_concurrency_limit": (
                    (existing_cfg.get("task_concurrency_limit") if existing_cfg else None)
                    or DEFAULT_TASK_CONCURRENCY_LIMIT
                ),
                "model": model_hint,
                "provider_id": (
                    (existing_cfg.get("provider_id") if existing_cfg else None)
                    or "prov-internal-gateway"
                ),
                "reasoning_effort": (
                    (existing_cfg.get("reasoning_effort") if existing_cfg else None) or "Medium"
                ),
                "agents_md": agents_md
                or f"# {display_name} (AGENTS.md)\n\n- 原生 Hermes Profile [{slug}]。\n- 严格遵循安全运营平台只读分析边界。\n",
                "soul_md": soul_md
                or "# 角色定位 (SOUL.md)\n\n你是安全运营平台纳管的原生 Hermes 智能体。\n",
                "enabled_toolsets": inferred_tools,
                "shared_skills": list((existing_cfg or {}).get("shared_skills") or []),
                "bound_kb_ids": list((existing_cfg or {}).get("bound_kb_ids") or []),
            },
        }

    def list_native_profiles(self) -> Dict[str, Any]:
        """
        Unified real on-disk native Hermes Profile catalog:
        1) Repo Distribution Profiles (profiles_catalog/*)
        2) Host Native Hermes Profiles (~/.hermes default & ~/.hermes/profiles/*)
        3) Unmanaged directories inside BRIDGE_DATA_DIR/profiles/*
        4) Already-managed platform Profiles (for derivation mother selection)
        """
        managed = self.list_profile_configs()
        managed_map = {c["name"]: c for c in managed}
        items: List[Dict[str, Any]] = []
        seen_ids: set[str] = set()
        seen_slugs: set[str] = set()

        # 1. Repo Distribution Native Profiles (real on-disk files in profiles_catalog/)
        for pkg in list_catalog_distributions(self.profiles_catalog_dir):
            slug = pkg["name"]
            sid = pkg["source_id"]
            seen_ids.add(sid)
            seen_slugs.add(slug)
            already_managed = slug in managed_map
            detected_files = ["distribution.yaml", "AGENTS.md", "SOUL.md", "mcp.json"]
            if pkg.get("skills"):
                detected_files.append("skills/")
            items.append(
                {
                    "source_id": sid,
                    "slug": slug,
                    "source_scope": "catalog_distribution",
                    "category": pkg.get("category") or "仓库标准模板",
                    "display_name": pkg.get("display_name") or slug,
                    "description": pkg.get("description") or "",
                    "version": pkg.get("version") or "1.0.0",
                    "already_managed": already_managed,
                    "can_adopt": not already_managed,
                    "can_derive": True,
                    "direct_reference_on_adopt": False,
                    "detected_files": detected_files,
                    "skills": sorted(list((pkg.get("skills") or {}).keys())),
                    "upstream_mcp_count": len(pkg.get("mcp_servers") or []),
                    "has_env": False,
                    "prefill": {
                        "name": slug,
                        "display_name": pkg.get("display_name") or slug,
                        "description": pkg.get("description") or "",
                        "tier": pkg.get("tier") or "on_demand",
                        "task_concurrency_limit": int(
                            pkg.get("task_concurrency_limit") or DEFAULT_TASK_CONCURRENCY_LIMIT
                        ),
                        "model": pkg.get("model") or "qwen3-72b-secops",
                        "provider_id": pkg.get("provider_id") or "prov-internal-gateway",
                        "reasoning_effort": pkg.get("reasoning_effort") or "Medium",
                        "agents_md": pkg.get("agents_md") or "",
                        "soul_md": pkg.get("soul_md") or "",
                        "enabled_toolsets": list(pkg.get("enabled_toolsets") or []),
                        "shared_skills": list(pkg.get("shared_skills") or []),
                        "bound_kb_ids": list(pkg.get("bound_kb_ids") or []),
                    },
                }
            )

        # 2. Host Native Hermes Home (~/.hermes default & ~/.hermes/profiles/*)
        native_home = self.hermes_native_home
        if native_home and native_home.is_dir() and native_home.resolve() != self.profiles_dir.resolve():
            if self._is_native_hermes_profile_dir(native_home):
                sid = "hermes_default:default"
                if sid not in seen_ids:
                    seen_ids.add(sid)
                    seen_slugs.add("default")
                    items.append(
                        self._inspect_native_profile_dir(
                            native_home,
                            source_id=sid,
                            slug="default",
                            source_scope="hermes_home_default",
                            display_name="Hermes 默认原生 Profile (default)",
                            category="宿主机原生",
                            already_managed="default" in managed_map,
                            direct_reference_on_adopt=True,
                            existing_cfg=managed_map.get("default"),
                        )
                    )
            ext_profiles_dir = native_home / "profiles"
            if ext_profiles_dir.is_dir() and not ext_profiles_dir.is_symlink():
                for child in sorted(ext_profiles_dir.iterdir()):
                    if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
                        continue
                    slug = child.name.lower()
                    if not SLUG_RE.match(slug):
                        continue
                    if self._is_native_hermes_profile_dir(child):
                        sid = f"hermes_profile:{slug}"
                        if sid not in seen_ids:
                            seen_ids.add(sid)
                            seen_slugs.add(slug)
                            items.append(
                                self._inspect_native_profile_dir(
                                    child,
                                    source_id=sid,
                                    slug=slug,
                                    source_scope="hermes_home_profiles",
                                    display_name=f"Hermes 原生 Profile ({slug})",
                                    category="宿主机原生",
                                    already_managed=slug in managed_map,
                                    direct_reference_on_adopt=True,
                                    existing_cfg=managed_map.get(slug),
                                )
                            )

        # 3. Unmanaged native directories inside BRIDGE_DATA_DIR/profiles/
        if self.profiles_dir.is_dir():
            for child in sorted(self.profiles_dir.iterdir()):
                if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
                    continue
                slug = child.name.lower()
                if not SLUG_RE.match(slug):
                    continue
                if (child / "profile_meta.json").exists():
                    continue
                if self._is_native_hermes_profile_dir(child):
                    sid = f"bridge:{slug}"
                    if sid not in seen_ids:
                        seen_ids.add(sid)
                        seen_slugs.add(slug)
                        items.append(
                            self._inspect_native_profile_dir(
                                child,
                                source_id=sid,
                                slug=slug,
                                source_scope="bridge_profiles_dir",
                                display_name=f"本地未纳管原生 Profile ({slug})",
                                category="本地目录",
                                already_managed=slug in managed_map,
                                direct_reference_on_adopt=True,
                            )
                        )

        # 4. Already-managed platform profiles not already listed above (usable as derive mothers)
        for cfg in managed:
            slug = cfg["name"]
            if slug in seen_slugs:
                continue
            sid = f"platform:{slug}"
            seen_ids.add(sid)
            seen_slugs.add(slug)
            items.append(
                self._inspect_native_profile_dir(
                    self.profile_dir(slug),
                    source_id=sid,
                    slug=slug,
                    source_scope="platform_profiles",
                    display_name=cfg.get("display_name") or slug,
                    category="平台已纳管",
                    already_managed=True,
                    direct_reference_on_adopt=False,
                    existing_cfg=cfg,
                )
            )

        summary = {
            "total": len(items),
            "catalog_count": sum(1 for x in items if x["source_scope"] == "catalog_distribution"),
            "host_native_count": sum(
                1
                for x in items
                if x["source_scope"]
                in ("hermes_home_default", "hermes_home_profiles", "bridge_profiles_dir")
            ),
            "platform_count": sum(1 for x in items if x["source_scope"] == "platform_profiles"),
            "adoptable_count": sum(1 for x in items if x["can_adopt"]),
        }
        return {"items": items, "summary": summary}

    def resolve_native_or_catalog_source(self, source_ref: str) -> Dict[str, Any]:
        """Resolve an allowlisted source_ref (`catalog:*`, `hermes_default:default`, `hermes_profile:*`, `bridge:*`, `platform:*`)."""
        raw = (source_ref or "").strip()
        if ":" not in raw:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"非法原生 Profile 来源标识 [{source_ref}]")
        prefix, raw_slug = raw.split(":", 1)
        slug = validate_slug(raw_slug, "原生 Profile")

        if prefix == "catalog":
            pkg = load_catalog_distribution(self.profiles_catalog_dir, slug)
            if not pkg:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"仓库内置原生 Profile [{slug}] 不存在")
            return {
                "source_id": f"catalog:{slug}",
                "source_scope": "catalog_distribution",
                "slug": slug,
                "dir": Path(pkg["catalog_path"]),
                "package": pkg,
                "direct_reference_on_adopt": False,
            }

        native_home = self.hermes_native_home.resolve()
        if prefix == "hermes_default":
            if slug != "default":
                raise_api_error(400, ErrorCode.BAD_REQUEST, "Hermes 默认 Profile 仅支持 default 标识")
            if not self._is_native_hermes_profile_dir(native_home):
                raise_api_error(404, ErrorCode.NOT_FOUND, "当前运行环境未检测到 Hermes 内置 default Profile")
            pkg = build_upstream_package_from_dir(
                native_home,
                name="default",
                source_id="hermes_default:default",
                source_scope="hermes_home_default",
                cfg=self._read_profile_files("default"),
            )
            return {
                "source_id": "hermes_default:default",
                "source_scope": "hermes_home_default",
                "slug": "default",
                "dir": native_home,
                "package": pkg,
                "direct_reference_on_adopt": True,
            }

        if prefix == "hermes_profile":
            base = (native_home / "profiles").resolve()
            candidate = (base / slug).resolve()
            if not str(candidate).startswith(str(base) + os.sep) or not candidate.is_dir():
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到原生 Hermes Profile [{slug}]")
            if not self._is_native_hermes_profile_dir(candidate):
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"目录 [{slug}] 不包含有效的 Hermes Profile 文件")
            pkg = build_upstream_package_from_dir(
                candidate,
                name=slug,
                source_id=f"hermes_profile:{slug}",
                source_scope="hermes_home_profiles",
                cfg=self._read_profile_files(slug),
            )
            return {
                "source_id": f"hermes_profile:{slug}",
                "source_scope": "hermes_home_profiles",
                "slug": slug,
                "dir": candidate,
                "package": pkg,
                "direct_reference_on_adopt": True,
            }

        if prefix == "bridge":
            base = self.profiles_dir.resolve()
            candidate = (base / slug).resolve()
            if not str(candidate).startswith(str(base) + os.sep) or not candidate.is_dir():
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到本地 Profile 目录 [{slug}]")
            if not self._is_native_hermes_profile_dir(candidate):
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"目录 [{slug}] 不包含有效的 Hermes Profile 文件")
            pkg = build_upstream_package_from_dir(
                candidate,
                name=slug,
                source_id=f"bridge:{slug}",
                source_scope="bridge_profiles_dir",
                cfg=self._read_profile_files(slug),
            )
            return {
                "source_id": f"bridge:{slug}",
                "source_scope": "bridge_profiles_dir",
                "slug": slug,
                "dir": candidate,
                "package": pkg,
                "direct_reference_on_adopt": True,
            }

        if prefix == "platform":
            cfg = self.get_profile_config(slug)
            pdir = self.profile_dir(slug)
            pkg = build_upstream_package_from_dir(
                pdir,
                name=slug,
                source_id=f"platform:{slug}",
                source_scope="platform_profiles",
                cfg=cfg,
            )
            return {
                "source_id": f"platform:{slug}",
                "source_scope": "platform_profiles",
                "slug": slug,
                "dir": pdir,
                "package": pkg,
                "direct_reference_on_adopt": False,
            }

        raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的原生 Profile 来源类型 [{prefix}]")

    def install_package_skills(self, pkg: Dict[str, Any], dst_slug: str) -> List[str]:
        """Install upstream Distribution or mother skills into dst_slug/skills/<skill_id>/SKILL.md safely."""
        skills_map = pkg.get("skills") or {}
        if not skills_map:
            return []
        dst_skills = (self.profile_dir(dst_slug) / "skills").resolve()
        dst_skills.mkdir(parents=True, exist_ok=True)
        installed: List[str] = []
        for skill_id, content in sorted(skills_map.items()):
            safe_id = re.sub(r"[^a-zA-Z0-9_-]", "-", str(skill_id)).strip("-")
            if not safe_id or safe_id in ("requesting-code-review", "humanizer"):
                continue
            target_dir = (dst_skills / safe_id).resolve()
            if not str(target_dir).startswith(str(dst_skills) + os.sep):
                continue
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / "SKILL.md").write_text(str(content or ""), encoding="utf-8")
            installed.append(safe_id)
        return installed

    def inherit_platform_provider_env(
        self, dst_slug: str, source_dir: Optional[Path] = None
    ) -> None:
        """
        Preserve shared platform LLM provider key for adopted/derived/new Profiles while
        enforcing 0600 permissions and stripping platform service root tokens.
        """
        dst_env = self.read_profile_env(dst_slug)
        merged: Dict[str, str] = {
            k: v for k, v in dst_env.items() if k not in self._FORBIDDEN_ENV_KEYS
        }

        def _load_env_file(path: Path) -> Dict[str, str]:
            out: Dict[str, str] = {}
            if not path.is_file():
                return out
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if "=" in stripped and not stripped.startswith("#"):
                    k, v = stripped.split("=", 1)
                    k = k.strip()
                    if k and k not in self._FORBIDDEN_ENV_KEYS:
                        out[k] = v.strip()
            return out

        # 1. Inherit non-service keys from source_dir/.env if missing in destination
        if source_dir is not None and (source_dir / ".env").is_file():
            for k, v in _load_env_file(source_dir / ".env").items():
                if k not in merged and v:
                    merged[k] = v

        # 2. Fallback to active platform default profile (.env) so all platform agents share the same model key
        if not merged.get("OPENAI_API_KEY"):
            for seed_name in ("incident-triage", "sec-product-ops", "biz-consult"):
                seed_env = _load_env_file(self.profiles_dir / seed_name / ".env")
                if seed_env.get("OPENAI_API_KEY"):
                    for k, v in seed_env.items():
                        if k not in merged and v:
                            merged[k] = v
                    break

        # 3. Fallback to process env LLM config if still empty
        if not merged.get("OPENAI_API_KEY") and os.getenv("OPENAI_API_KEY"):
            merged["OPENAI_API_KEY"] = os.getenv("OPENAI_API_KEY", "")
        if not merged.get("OPENAI_BASE_URL") and os.getenv("OPENAI_BASE_URL"):
            merged["OPENAI_BASE_URL"] = os.getenv("OPENAI_BASE_URL", "")

        if merged:
            pdir = self.profile_dir(dst_slug)
            pdir.mkdir(parents=True, exist_ok=True)
            env_path = pdir / ".env"
            body = "\n".join(f"{k}={v}" for k, v in merged.items()) + "\n"
            env_path.write_text(body, encoding="utf-8")
            os.chmod(env_path, 0o600)

    def write_profile_env_secret(
        self, profile_name: str, env_updates: Dict[str, str]
    ) -> None:
        pdir = self.profile_dir(profile_name)
        pdir.mkdir(parents=True, exist_ok=True)
        env_path = pdir / ".env"
        existing: Dict[str, str] = {}
        if env_path.exists():
            for line in env_path.read_text(encoding="utf-8").splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    k, v = line.split("=", 1)
                    existing[k.strip()] = v.strip()
        existing.update(env_updates)
        body = "\n".join(f"{k}={v}" for k, v in existing.items()) + "\n"
        env_path.write_text(body, encoding="utf-8")
        os.chmod(env_path, 0o600)

    def read_profile_env(self, profile_name: str) -> Dict[str, str]:
        pdir = self.profile_dir(profile_name)
        env_path = pdir / ".env"
        env_map: Dict[str, str] = {}
        if env_path.exists():
            for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if "=" in stripped and not stripped.startswith("#"):
                    k, v = stripped.split("=", 1)
                    env_map[k.strip()] = v.strip()
        return env_map

    def mirror_shared_skills_to_profile(self, profile_name: str) -> List[str]:
        cfg = self.get_profile_config(profile_name)
        skills_dir = self.profile_dir(profile_name) / "skills"
        skills_dir.mkdir(parents=True, exist_ok=True)

        shared_map = {s["name"]: s for s in self.list_shared_skills()}
        synced: List[str] = []
        # Clean previously mirrored shared skills
        for old in skills_dir.glob("shared-*.md"):
            old.unlink(missing_ok=True)
        for skill_name in cfg.get("shared_skills") or []:
            sk = shared_map.get(skill_name)
            if sk:
                (skills_dir / f"shared-{skill_name}.md").write_text(
                    sk.get("content") or "", encoding="utf-8"
                )
                synced.append(skill_name)
        cfg["synced_shared_skills"] = synced
        cfg["last_skill_sync_at"] = _now_iso()
        self._write_profile_files(cfg)
        return synced

    # ==================== Seed Initial v1.2 Data ====================

    def _seed_if_empty(self) -> None:
        if self._get_kv("seeded_v12"):
            return

        # 1. Built-in toolsets metadata
        toolsets_metadata = [
            {
                "id": "openviking_search",
                "name": "OpenViking 知识与记忆检索",
                "category": "只读检索",
                "risk_level": "low",
                "is_default": True,
                "description": "从绑定 OpenViking 知识库与本智能体长期记忆中检索上下文。",
            },
            {
                "id": "web_search",
                "name": "威胁情报与外部检索",
                "category": "只读检索",
                "risk_level": "low",
                "is_default": True,
                "description": "查询 CVE、IOC 威胁情报与公开安全公告（只读）。",
            },
            {
                "id": "read_file",
                "name": "只读文档与日志读取",
                "category": "只读分析",
                "risk_level": "low",
                "is_default": True,
                "description": "读取 Profile 工作空间内规范文档与导出日志。",
            },
            {
                "id": "http_readonly_query",
                "name": "安全产品只读 API 查询",
                "category": "只读检索",
                "risk_level": "medium",
                "is_default": False,
                "description": "通过受控只读接口拉取 SIEM/EDR/WAF 告警与规则详情。",
            },
            {
                "id": "execute_code",
                "name": "沙箱脚本分析（Python）",
                "category": "高危能力",
                "risk_level": "high",
                "is_default": False,
                "description": "在容器内执行样本解码或日志统计脚本。YOLO 模式下全量留痕，需谨慎授予。",
            },
            {
                "id": "terminal",
                "name": "受控 Shell 终端",
                "category": "高危能力",
                "risk_level": "high",
                "is_default": False,
                "description": "高危工具：原则上默认禁用，授予时强制高亮预警并记入管理审计。",
            },
        ]
        self._set_kv("toolsets_metadata", toolsets_metadata)

        # 2. Shared & machine skills
        shared_skills = [
            {
                "name": "siem-alert-triage-sop",
                "title": "SIEM 高危告警标准研判 SOP",
                "category": "事件研判",
                "viking_uri": "viking://agent/skills/siem-alert-triage-sop/",
                "description": "定义 EDR/SIEM 告警五步核查法：资产画像 → 进程链 → 外联 IOC → 历史误报比对 → 结构化结论输出。",
                "allowed_tools": ["openviking_search", "http_readonly_query", "web_search"],
                "tags": ["soc", "triage", "readonly"],
                "updated_at": _now_iso(),
                "content": "# SIEM 高危告警研判 SOP\n\n1. 先校验受影响资产所属安全域与业务等级。\n2. 检索 24h 内关联进程与外联目的 IP。\n3. 严禁直接执行封禁或隔离动作，仅输出结构化建议。\n",
            },
            {
                "name": "ioc-enrichment-matrix",
                "title": "多源威胁情报 IOC 富化规范",
                "category": "情报分析",
                "viking_uri": "viking://agent/skills/ioc-enrichment-matrix/",
                "description": "对 IP、域名、文件 SHA256 进行交叉情报评分与置信度分级。",
                "allowed_tools": ["web_search", "openviking_search"],
                "tags": ["ti", "ioc"],
                "updated_at": _now_iso(),
                "content": "# IOC 富化规范\n\n- 汇总至少 2 个情报源命中结果。\n- 明确区分 CDN/出口代理与真实 C2 基础设施。\n",
            },
            {
                "name": "waf-false-positive-check",
                "title": "WAF 误报核查与精准加白指南",
                "category": "产品运维",
                "viking_uri": "viking://agent/skills/waf-false-positive-check/",
                "description": "分析 OWASP CRS 拦截日志，产出 URI + 参数级最小粒度加白建议。",
                "allowed_tools": ["openviking_search", "http_readonly_query"],
                "tags": ["waf", "ops"],
                "updated_at": _now_iso(),
                "content": "# WAF 误报核查指南\n\n- 核对命中规则 ID 与原始 Payload 编码。\n- 禁止建议整站关闭规则，必须精确到 URI 与字段。\n",
            },
            {
                "name": "security-compliance-faq",
                "title": "业务安全合规与上线评审问答",
                "category": "安全咨询",
                "viking_uri": "viking://agent/skills/security-compliance-faq/",
                "description": "面向研发与业务团队解答数据分级分类、对外 API 鉴权与等保基线问题。",
                "allowed_tools": ["openviking_search", "read_file"],
                "tags": ["compliance", "consult"],
                "updated_at": _now_iso(),
                "content": "# 业务安全合规问答\n\n- 所有结论必须引用 OpenViking 知识库中的制度条款名称与章节。\n",
            },
        ]
        self._set_kv("shared_skills", shared_skills)

        machine_skills = [
            {
                "name": "hermes-core-structured-output",
                "title": "Hermes 结构化 JSON 校验器",
                "source": "hermes-builtin",
                "category": "运行时内置",
                "description": "保障单次任务按 output_schema 输出严格 JSON。",
                "readonly": True,
            },
            {
                "name": "hermes-openviking-context",
                "title": "OpenViking 原生记忆/检索插件",
                "source": "hermes-builtin",
                "category": "运行时内置",
                "description": "在 ACP 会话初始化阶段自动挂载 Profile 专属 OpenViking URI。",
                "readonly": True,
            },
        ]
        self._set_kv("machine_skills", machine_skills)

        # 3. Knowledge bases
        knowledge_bases = [
            {
                "id": "kb-soc-runbooks",
                "name": "SOC 事件研判与处置剧本库",
                "viking_uri": "viking://resources/kb-soc-runbooks/",
                "description": "存放安全事件研判 SOP、常见攻击链特征库与误报排除清单。",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-101",
                        "filename": "powershell-c2-triage-sop.md",
                        "size_kb": 42,
                        "status": "indexed",
                        "chunks": 28,
                        "updated_at": _now_iso(),
                    },
                    {
                        "id": "doc-102",
                        "filename": "lateral-movement-ioc-baseline.pdf",
                        "size_kb": 318,
                        "status": "indexed",
                        "chunks": 94,
                        "updated_at": _now_iso(),
                    },
                ],
            },
            {
                "id": "kb-sec-products",
                "name": "安全产品运维与规则手册库",
                "viking_uri": "viking://resources/kb-sec-products/",
                "description": "边界 WAF、EDR、防火墙、SIEM 规则调优与故障排查文档。",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-201",
                        "filename": "waf-crs-942100-tuning.md",
                        "size_kb": 29,
                        "status": "indexed",
                        "chunks": 19,
                        "updated_at": _now_iso(),
                    }
                ],
            },
            {
                "id": "kb-biz-compliance",
                "name": "业务安全合规与架构基线库",
                "viking_uri": "viking://resources/kb-biz-compliance/",
                "description": "数据分类分级规范、对外 API 安全评审基线与等保 2.0 要求。",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-301",
                        "filename": "api-security-review-baseline-2026.md",
                        "size_kb": 64,
                        "status": "indexed",
                        "chunks": 41,
                        "updated_at": _now_iso(),
                    }
                ],
            },
        ]
        self._set_kv("knowledge_bases", knowledge_bases)

        # 4. Per-agent OpenViking memories
        agent_memories = {
            "incident-triage": [
                {
                    "id": "mem-it-01",
                    "category": "asset_context",
                    "summary": "prod-app-07 属财务核心区，非变更窗口禁止任何 PowerShell 外连行为。",
                    "source_session": "conv-1001",
                    "updated_at": _now_iso(),
                },
                {
                    "id": "mem-it-02",
                    "category": "false_positive_pattern",
                    "summary": "内网备份主机 10.20.99.12 每日 02:00 定时拉取快照，触发大流量告警属已知基线。",
                    "source_session": "conv-seed-09",
                    "updated_at": _now_iso(),
                },
            ],
            "sec-product-ops": [
                {
                    "id": "mem-ops-01",
                    "category": "waf_rule",
                    "summary": "财务结算导出接口 /api/v2/settlement/export 含合法富文本 SQL 片段参数，需精确到字段级排除。",
                    "source_session": "conv-seed-12",
                    "updated_at": _now_iso(),
                }
            ],
            "biz-consult": [
                {
                    "id": "mem-biz-01",
                    "category": "compliance",
                    "summary": "对外暴露的用户手机号与证件号查询接口必须同时启用 mTLS 与脱敏网关。",
                    "source_session": "conv-seed-15",
                    "updated_at": _now_iso(),
                }
            ],
        }
        self._set_kv("agent_memories", agent_memories)

        # 5. Providers (write-only secrets)
        providers = [
            {
                "id": "prov-internal-gateway",
                "name": "内网大模型推理网关（Qwen3 / DeepSeek）",
                "type": "openai-compatible",
                "base_url": "http://127.0.0.1:18999/v1",
                "configured": True,
                "api_key_masked": "sk-••••••9f2a",
                "models": ["qwen3-72b-secops", "deepseek-r1-secops"],
                "applied_profiles": ["incident-triage", "sec-product-ops", "biz-consult"],
            },
            {
                "id": "prov-cloud-backup",
                "name": "备用云端合规模型通道",
                "type": "openai-compatible",
                "base_url": "https://api.llm-backup.corp.local/v1",
                "configured": False,
                "api_key_masked": "",
                "models": ["qwen-max-compliance"],
                "applied_profiles": [],
            },
        ]
        self._set_kv("providers", providers)

        # 6. Initial 3 Finalized Profiles (written to real filesystem under profiles/<name>/)
        seed_profiles = [
            {
                "name": "incident-triage",
                "display_name": "安全事件研判专家",
                "description": "负责 SIEM/EDR 高危告警研判、IOC 威胁情报富化与攻击链还原（常驻进程，只查不处置）。",
                "enabled": True,
                "tier": "resident",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "qwen3-72b-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "High",
                "agents_md": "# 安全事件研判专家 (AGENTS.md)\n\n- 严格遵循只读分析边界：禁止执行封禁、隔离、重启等写操作。\n- 所有研判结论必须附带证据来源（SIEM 日志、OpenViking 知识库或 IOC 命中项）。\n- 如遇单次任务调用且提供 output_schema，必须输出严格 JSON。\n",
                "soul_md": "# 角色定位 (SOUL.md)\n\n你是企业 SOC 一线/二线资深事件研判分析师，风格严谨克制、证据优先。\n",
                "enabled_toolsets": ["openviking_search", "http_readonly_query", "web_search"],
                "shared_skills": ["siem-alert-triage-sop", "ioc-enrichment-matrix"],
                "synced_shared_skills": ["siem-alert-triage-sop", "ioc-enrichment-matrix"],
                "last_skill_sync_at": _now_iso(),
                "profile_skills": ["hermes-core-structured-output"],
                "bound_kb_ids": ["kb-soc-runbooks"],
                "gateway_tools": [
                    "siem/search_alerts",
                    "siem/get_alert_timeline",
                    "edr/get_process_tree",
                    "cmdb/lookup_asset",
                    "ti/lookup_ioc",
                    "out-net/waf/getlogs",
                    "incident/list_open",
                    "incident/get_detail",
                    "incident/add_finding",
                    "incident/append_iocs",
                    "incident/update_verdict",
                ],
                "mcp_servers": [
                    {
                        "id": "mcp-siem-ro",
                        "name": "SIEM 只读检索 MCP",
                        "category": "安全日志",
                        "transport": "http",
                        "target": "http://siem-mcp.internal:8091/mcp",
                        "status": "connected",
                        "secret_configured": True,
                        "secret_masked": "••••81c4",
                        "tools": ["query_siem_alerts", "get_host_process_tree", "query_netflow"],
                    }
                ],
            },
            {
                "name": "sec-product-ops",
                "display_name": "安全产品运维助手",
                "description": "负责边界 WAF/EDR/防火墙规则排查、误报分析与产品策略建议（按需冷启）。",
                "enabled": True,
                "tier": "on_demand",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "qwen3-72b-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "Medium",
                "agents_md": "# 安全产品运维助手 (AGENTS.md)\n\n- 优先检索 WAF/EDR 运维手册与历史误报记录。\n- 输出精准到 URI 与参数的最小粒度策略建议，不直接修改线上策略。\n",
                "soul_md": "# 角色定位 (SOUL.md)\n\n你是熟悉边界 WAF、EDR 与防火墙策略调优的安全运维专家。\n",
                "enabled_toolsets": ["openviking_search", "http_readonly_query", "read_file"],
                "shared_skills": ["waf-false-positive-check"],
                "synced_shared_skills": ["waf-false-positive-check"],
                "last_skill_sync_at": _now_iso(),
                "profile_skills": ["hermes-core-structured-output"],
                "bound_kb_ids": ["kb-sec-products"],
                "gateway_tools": [
                    "waf/list_rules",
                    "waf/get_hit_logs",
                    "out-net/waf/getlogs",
                    "out-net/waf/get_attack_stats",
                    "dmz/fw/query_nat_sessions",
                ],
                "mcp_servers": [
                    {
                        "id": "mcp-waf-ro",
                        "name": "WAF 规则与日志只读 MCP",
                        "category": "边界防护",
                        "transport": "http",
                        "target": "http://waf-mcp.internal:8092/mcp",
                        "status": "connected",
                        "secret_configured": True,
                        "secret_masked": "••••39d0",
                        "tools": ["get_waf_hit_logs", "inspect_crs_rule"],
                    }
                ],
            },
            {
                "name": "biz-consult",
                "display_name": "业务安全咨询助手",
                "description": "面向研发与业务团队解答合规基线、API 鉴权规范与数据安全问题（按需冷启）。",
                "enabled": True,
                "tier": "on_demand",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "deepseek-r1-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "Low",
                "agents_md": "# 业务安全咨询助手 (AGENTS.md)\n\n- 所有合规答复必须引用 OpenViking 知识库制度条款。\n- 不涉及生产安全设备访问，保持最精简只读工具集。\n",
                "soul_md": "# 角色定位 (SOUL.md)\n\n你是面向业务研发团队的安全架构师与合规顾问。\n",
                "enabled_toolsets": ["openviking_search", "read_file"],
                "shared_skills": ["security-compliance-faq"],
                "synced_shared_skills": ["security-compliance-faq"],
                "last_skill_sync_at": _now_iso(),
                "profile_skills": ["hermes-core-structured-output"],
                "bound_kb_ids": ["kb-biz-compliance"],
                "gateway_tools": [],
                "mcp_servers": [],
            },
        ]
        for p in seed_profiles:
            self._write_profile_files(p)
            self.mirror_shared_skills_to_profile(p["name"])

        self.commit_snapshot(
            operator="system",
            profile="*",
            endpoint="BOOTSTRAP",
            summary="初始化 v1.2 三大安全运营 Profile（incident-triage / sec-product-ops / biz-consult）",
        )

        # 7. Seed initial conversation & messages in SQLite
        now = _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO conversations
                (id, profile, creator_id, title, source_type, source_id, archived, acp_session_id, created_at, last_active_at, last_seq)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, 3)
                """,
                (
                    "conv-1001",
                    "incident-triage",
                    "analyst-zhang",
                    "告警研判 · prod-app-07 异常 PowerShell 外联",
                    "alert",
                    "ALERT-20261128-001",
                    now,
                    now,
                ),
            )
            seed_msgs = [
                (
                    "msg-seed-1",
                    "conv-1001",
                    1,
                    "user",
                    "text",
                    "请核查告警 ALERT-20261128-001：核心区主机 prod-app-07 (10.20.14.88) 触发 PowerShell 编码执行并外连 185.220.101.42。",
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                    now,
                ),
                (
                    "msg-seed-2",
                    "conv-1001",
                    2,
                    "assistant",
                    "tool_call",
                    None,
                    "call-seed-1",
                    "openviking_search",
                    "query='prod-app-07 PowerShell 185.220.101.42'",
                    "ok",
                    "命中 2 条 SOP 与资产上下文（YOLO 自动放行已留痕）",
                    1,
                    now,
                ),
                (
                    "msg-seed-3",
                    "conv-1001",
                    3,
                    "assistant",
                    "text",
                    "### 初步研判结论（高危疑似真实入侵）\n\n1. **资产属性**：`prod-app-07` 属于财务核心区，记忆库记录该主机在非变更窗口禁止 PowerShell 外联。\n2. **外联特征**：目的 IP `185.220.101.42` 命中已知 Tor/恶意出口节点情报。\n3. **只读建议**：建议运营人员复核进程树后，在 W5 SOAR 或 EDR 控制台发起主机网络隔离。",
                    None,
                    None,
                    None,
                    None,
                    None,
                    0,
                    now,
                ),
            ]
            conn.executemany(
                """
                INSERT OR IGNORE INTO messages
                (id, conversation_id, seq, role, event_type, content, call_id, tool_name, args_summary, status, result_summary, has_full_output, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                seed_msgs,
            )
            conn.execute(
                "INSERT OR IGNORE INTO tool_outputs (message_id, output, created_at) VALUES (?, ?, ?)",
                (
                    "msg-seed-2",
                    json.dumps(
                        {
                            "tool": "openviking_search",
                            "profile": "incident-triage",
                            "hits": [
                                {"uri": "viking://resources/kb-soc-runbooks/powershell-c2-triage-sop.md", "score": 0.94},
                                {"uri": "viking://user/incident-triage/memories/mem-it-01", "score": 0.92},
                            ],
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    now,
                ),
            )

        self.record_permission_log(
            target_type="conversation",
            target_id="conv-1001",
            profile="incident-triage",
            user_id="analyst-zhang",
            tool_name="openviking_search",
            args_summary="query='prod-app-07 PowerShell 185.220.101.42'",
            risk_level="low",
        )
        self._set_kv("seeded_v12", True)

    # ==================== Audits ====================

    def record_permission_log(
        self,
        target_type: str,
        target_id: str,
        profile: str,
        user_id: str,
        tool_name: str,
        args_summary: str,
        risk_level: str = "low",
        decision: str = "yolo_auto_allow",
    ) -> None:
        log_id = f"perm-{_short_hash(target_id + tool_name)}"
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO permission_logs
                (id, target_type, target_id, profile, user_id, tool_name, args_summary, decision, risk_level, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    target_type,
                    target_id,
                    profile,
                    user_id,
                    tool_name,
                    args_summary,
                    decision,
                    risk_level,
                    _now_iso(),
                ),
            )

    def list_permission_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM permission_logs ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def record_mgmt_audit(
        self,
        operator: str,
        profile: str,
        endpoint: str,
        summary: str,
        snapshot_id: str = "-",
        high_risk: bool = False,
    ) -> None:
        audit_id = f"audit-{_short_hash(endpoint + profile)}"
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO mgmt_audits
                (id, operator, profile, endpoint, summary, snapshot_id, high_risk, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_id,
                    operator,
                    profile,
                    endpoint,
                    summary,
                    snapshot_id,
                    1 if high_risk else 0,
                    _now_iso(),
                ),
            )

    def list_mgmt_audits(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM mgmt_audits ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["high_risk"] = bool(d["high_risk"])
                result.append(d)
            return result

    # ==================== Domain Helpers ====================

    def list_toolsets_metadata(self) -> List[Dict[str, Any]]:
        return self._get_kv("toolsets_metadata", [])

    def get_mcp_gateway_catalog(self) -> Dict[str, Any]:
        return self._get_kv(
            "mcp_gateway_catalog",
            {
                "status": "unconfigured",
                "source_mode": "unconfigured",
                "display_endpoint": "",
                "synced_at": None,
                "latency_ms": None,
                "error": None,
                "tools": [],
            },
        )

    def save_mcp_gateway_catalog(self, catalog: Dict[str, Any]) -> None:
        self._set_kv("mcp_gateway_catalog", catalog)

    def update_toolset_metadata(
        self, toolset_id: str, risk_level: Optional[str], is_default: Optional[bool], operator: str
    ) -> Dict[str, Any]:
        items = self.list_toolsets_metadata()
        target = next((t for t in items if t["id"] == toolset_id), None)
        if not target:
            raise_api_error(404, ErrorCode.NOT_FOUND, "内置工具不存在")
        if risk_level in ("low", "medium", "high"):
            target["risk_level"] = risk_level
        if is_default is not None:
            target["is_default"] = bool(is_default)
        self._set_kv("toolsets_metadata", items)
        self.record_mgmt_audit(
            operator=operator,
            profile="global:tool_metadata",
            endpoint="PATCH /api/v1/toolsets/metadata",
            summary=f"更新内置工具 [{toolset_id}] 元数据（风险={target['risk_level']}，默认={target['is_default']}）",
            snapshot_id=self.list_snapshots(1)[0]["id"] if self.list_snapshots(1) else "-",
            high_risk=target["risk_level"] == "high",
        )
        return target

    def list_shared_skills(self) -> List[Dict[str, Any]]:
        return self._get_kv("shared_skills", [])

    def list_machine_skills(self) -> List[Dict[str, Any]]:
        return self._get_kv("machine_skills", [])

    def upsert_shared_skill(
        self, name: str, payload: Dict[str, Any], operator: str, is_create: bool
    ) -> Dict[str, Any]:
        slug = validate_slug(name, "技能名称")
        skills = self.list_shared_skills()
        existing_idx = next((i for i, s in enumerate(skills) if s["name"] == slug), None)
        if is_create and existing_idx is not None:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"共享技能 [{slug}] 已存在")
        if not is_create and existing_idx is None:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"共享技能 [{slug}] 不存在")

        item = {
            "name": slug,
            "title": payload.get("title") or slug,
            "category": payload.get("category") or "事件研判",
            "viking_uri": f"viking://agent/skills/{slug}/",
            "description": payload.get("description") or "",
            "allowed_tools": payload.get("allowed_tools") or [],
            "tags": payload.get("tags") or ["soc"],
            "updated_at": _now_iso(),
            "content": payload.get("content") or "",
        }
        (self.openviking_dir / "skills" / f"{slug}.md").write_text(
            item["content"], encoding="utf-8"
        )
        if is_create:
            skills.insert(0, item)
        else:
            skills[existing_idx] = item
        self._set_kv("shared_skills", skills)
        self.record_mgmt_audit(
            operator=operator,
            profile="openviking:shared-skills",
            endpoint=f"{'POST' if is_create else 'PUT'} /api/v1/skills/shared/{slug}",
            summary=f"{'新建' if is_create else '编辑'} OpenViking 共享技能 [{slug}]",
            snapshot_id="-",
        )
        return item

    def delete_shared_skill(self, name: str, operator: str) -> None:
        slug = validate_slug(name, "技能名称")
        skills = self.list_shared_skills()
        if not any(s["name"] == slug for s in skills):
            raise_api_error(404, ErrorCode.NOT_FOUND, f"共享技能 [{slug}] 不存在")
        skills = [s for s in skills if s["name"] != slug]
        self._set_kv("shared_skills", skills)
        (self.openviking_dir / "skills" / f"{slug}.md").unlink(missing_ok=True)
        for cfg in self.list_profile_configs():
            if slug in (cfg.get("shared_skills") or []):
                cfg["shared_skills"] = [x for x in cfg["shared_skills"] if x != slug]
                self._write_profile_files(cfg)
        self.commit_snapshot(
            operator=operator,
            profile="openviking:shared-skills",
            endpoint=f"DELETE /api/v1/skills/shared/{slug}",
            summary=f"删除 OpenViking 共享技能 [{slug}]",
        )

    SEED_KB_IDS = frozenset({"kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"})

    @staticmethod
    def normalize_md_filename(filename: str, *, auto_append_ext: bool = False) -> str:
        raw = (filename or "").strip()
        if not raw:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请填写 Markdown 文档名称")
        if "/" in raw or "\\" in raw or ".." in raw:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "文档名称不能包含路径分隔符或非法字符")
        safe_name = os.path.basename(raw).strip()
        if not safe_name or safe_name in (".", ".."):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "无效的文档名称")
        stem, ext = os.path.splitext(safe_name)
        if not ext:
            if auto_append_ext:
                safe_name = f"{safe_name}.md"
            else:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "现阶段仅支持 Markdown (.md) 文档")
        elif ext.lower() != ".md":
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"现阶段仅支持 Markdown (.md) 文档，暂不支持 {ext}",
            )
        elif not stem.strip():
            raise_api_error(400, ErrorCode.BAD_REQUEST, "文档名称不能为空")
        return safe_name

    def list_kbs(self) -> List[Dict[str, Any]]:
        return self._get_kv("knowledge_bases", [])

    def create_kb(self, name: str, description: str, operator: str) -> Dict[str, Any]:
        kb_id = f"kb-{_short_hash(name)}"
        kb = {
            "id": kb_id,
            "name": name,
            "viking_uri": f"viking://resources/{kb_id}/",
            "description": description or "",
            "status": "ready",
            "documents": [],
        }
        kbs = self.list_kbs()
        kbs.insert(0, kb)
        self._set_kv("knowledge_bases", kbs)
        (self.openviking_dir / "resources" / kb_id).mkdir(parents=True, exist_ok=True)
        self.record_mgmt_audit(
            operator=operator,
            profile="openviking:kb",
            endpoint="POST /api/v1/knowledge-bases",
            summary=f"在 OpenViking 创建知识库 [{name}] ({kb['viking_uri']})",
            snapshot_id="-",
        )
        return kb

    def delete_kb(self, kb_id: str, operator: str) -> Dict[str, Any]:
        clean_id = (kb_id or "").strip()
        if not clean_id or "/" in clean_id or "\\" in clean_id or ".." in clean_id:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "无效的知识库标识")
        if clean_id in self.SEED_KB_IDS:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "默认内置知识库不允许删除")
        kbs = self.list_kbs()
        target = next((k for k in kbs if k["id"] == clean_id), None)
        if not target:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        remaining = [k for k in kbs if k["id"] != clean_id]
        self._set_kv("knowledge_bases", remaining)

        # Clean confined local disk cache directory
        resources_root = (self.openviking_dir / "resources").resolve()
        kb_dir = (resources_root / clean_id).resolve()
        if kb_dir != resources_root and kb_dir.is_relative_to(resources_root) and kb_dir.exists():
            shutil.rmtree(kb_dir, ignore_errors=True)

        # Unbind deleted KB from any referencing Profiles to prevent dangling IDs
        unbound_profiles: List[str] = []
        for cfg in self.list_profile_configs():
            bound = list(cfg.get("bound_kb_ids") or [])
            if clean_id in bound:
                cfg["bound_kb_ids"] = [bid for bid in bound if bid != clean_id]
                self._write_profile_files(cfg)
                unbound_profiles.append(cfg["name"])
        if unbound_profiles:
            self._commit_profiles(
                f"unbind deleted kb {clean_id} from {', '.join(unbound_profiles)}"
            )

        self.record_mgmt_audit(
            operator=operator,
            profile="openviking:kb",
            endpoint=f"DELETE /api/v1/knowledge-bases/{clean_id}",
            summary=f"删除 OpenViking 共享知识库 [{target['name']}] ({target['viking_uri']})",
            snapshot_id="-",
        )
        return {"ok": True, "kb_id": clean_id, "unbound_profiles": unbound_profiles}

    def add_kb_document(
        self,
        kb_id: str,
        filename: str,
        raw_bytes: bytes,
        viking_uri: Optional[str] = None,
        status: str = "indexed",
    ) -> Dict[str, Any]:
        kbs = self.list_kbs()
        kb = next((k for k in kbs if k["id"] == kb_id), None)
        if not kb:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        safe_name = self.normalize_md_filename(filename or "untitled.md")
        doc_id = f"doc-{_short_hash(safe_name)}"
        kb_dir = self.openviking_dir / "resources" / kb_id
        kb_dir.mkdir(parents=True, exist_ok=True)
        (kb_dir / f"{doc_id}_{safe_name}").write_bytes(raw_bytes)
        resolved_uri = (viking_uri or "").strip() or f"viking://resources/{kb_id}/{safe_name}"
        doc = {
            "id": doc_id,
            "filename": safe_name,
            "viking_uri": resolved_uri,
            "size_kb": max(1, len(raw_bytes) // 1024),
            "status": status,
            "chunks": max(6, min(180, (len(raw_bytes) // 4096) + 8)),
            "updated_at": _now_iso(),
        }
        kb["documents"].insert(0, doc)
        self._set_kv("knowledge_bases", kbs)
        return doc

    def delete_kb_document(self, kb_id: str, doc_id: str) -> None:
        kbs = self.list_kbs()
        kb = next((k for k in kbs if k["id"] == kb_id), None)
        if not kb:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        target = next((d for d in kb["documents"] if d["id"] == doc_id), None)
        kb["documents"] = [d for d in kb["documents"] if d["id"] != doc_id]
        self._set_kv("knowledge_bases", kbs)
        # Clean local disk cache files for this document
        if target:
            kb_dir = self.openviking_dir / "resources" / kb_id
            if kb_dir.exists():
                for candidate in (
                    kb_dir / f"{doc_id}_{target['filename']}",
                    kb_dir / target["filename"],
                ):
                    if candidate.is_file():
                        candidate.unlink(missing_ok=True)
                for p in kb_dir.glob(f"{doc_id}_*"):
                    if p.is_file():
                        p.unlink(missing_ok=True)

    def recall_kb(self, query: str, profile_name: Optional[str] = None) -> List[Dict[str, Any]]:
        allowed_kbs = None
        if profile_name:
            try:
                cfg = self.get_profile_config(profile_name)
                allowed_kbs = set(cfg.get("bound_kb_ids") or [])
            except Exception:
                pass
        q = query.strip().lower()
        hits = []
        for kb in self.list_kbs():
            if allowed_kbs is not None and kb["id"] not in allowed_kbs:
                continue
            for doc in kb["documents"]:
                score = 0.78
                if any(tok in doc["filename"].lower() or tok in kb["name"].lower() for tok in q.split() if tok):
                    score = 0.92
                hits.append(
                    {
                        "kb_id": kb["id"],
                        "kb_name": kb["name"],
                        "viking_uri": kb["viking_uri"],
                        "filename": doc["filename"],
                        "score": round(score, 2),
                        "snippet": (
                            f"【OpenViking 召回 · {doc['filename']}】针对「{query}」的检索片段："
                            "建议结合资产安全域、历史告警记录与最小权限原则输出只读分析建议。"
                        ),
                    }
                )
        hits.sort(key=lambda x: x["score"], reverse=True)
        return hits[:5]

    def list_profile_memories(self, profile_name: str) -> List[Dict[str, Any]]:
        slug = validate_slug(profile_name, "Profile")
        all_mem = self._get_kv("agent_memories", {})
        normalized: List[Dict[str, Any]] = []
        for idx, item in enumerate(all_mem.get(slug, [])):
            mem_id = str(item.get("id") or f"mem-{slug}-{idx}")
            normalized.append(
                {
                    "id": mem_id,
                    "viking_uri": str(item.get("viking_uri") or f"viking://user/{slug}/memories/{mem_id}"),
                    "category": str(item.get("category") or "openviking_memory"),
                    "summary": str(item.get("summary") or item.get("abstract") or mem_id),
                    "source_conversation_id": str(
                        item.get("source_conversation_id") or item.get("source_session") or "openviking"
                    ),
                    "committed_at": str(
                        item.get("committed_at") or item.get("updated_at") or ""
                    )[:19]
                    or "openviking",
                }
            )
        return normalized

    def delete_profile_memory(self, profile_name: str, memory_id: str) -> None:
        slug = validate_slug(profile_name, "Profile")
        all_mem = self._get_kv("agent_memories", {})
        all_mem[slug] = [m for m in all_mem.get(slug, []) if m["id"] != memory_id]
        self._set_kv("agent_memories", all_mem)

    def list_providers(self) -> List[Dict[str, Any]]:
        return self._get_kv("providers", [])

    def apply_provider(
        self,
        provider_id: str,
        api_key: str,
        base_url: Optional[str],
        target_profiles: List[str],
        operator: str,
    ) -> Tuple[Dict[str, Any], List[str], str]:
        providers = self.list_providers()
        prov = next((p for p in providers if p["id"] == provider_id), None)
        if not prov:
            raise_api_error(404, ErrorCode.NOT_FOUND, "模型提供商不存在")

        valid_targets = []
        for name in target_profiles:
            try:
                cfg = self.get_profile_config(name)
                valid_targets.append(cfg["name"])
            except Exception:
                continue

        if base_url:
            prov["base_url"] = base_url
        if api_key.strip():
            prov["configured"] = True
            prov["api_key_masked"] = (
                f"{api_key[:3]}-••••••{api_key[-4:]}" if len(api_key) >= 8 else "••••••"
            )
        prov["applied_profiles"] = sorted(
            list(set(prov.get("applied_profiles") or []) | set(valid_targets))
        )
        self._set_kv("providers", providers)

        # Write real write-only .env files (chmod 600, excluded from Git)
        for name in valid_targets:
            env_updates: Dict[str, str] = {"OPENAI_BASE_URL": prov["base_url"]}
            if api_key.strip():
                env_updates["OPENAI_API_KEY"] = api_key.strip()
            self.write_profile_env_secret(name, env_updates)

        snap_id = self.commit_snapshot(
            operator=operator,
            profile=",".join(valid_targets) if valid_targets else "global",
            endpoint="POST /api/v1/providers/apply",
            summary=f"写入模型提供商 [{prov['name']}] 凭据至 {len(valid_targets)} 个 Profile 的 .env（只写不回显）",
        )
        return prov, valid_targets, snap_id

    # ==================== Conversations & Messages (SQLite) ====================

    def list_conversations(self, user_id: str, include_archived: bool = False) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            if include_archived:
                rows = conn.execute(
                    "SELECT * FROM conversations WHERE creator_id = ? ORDER BY last_active_at DESC",
                    (user_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM conversations WHERE creator_id = ? AND archived = 0 ORDER BY last_active_at DESC",
                    (user_id,),
                ).fetchall()
            return [self._row_to_conv(r) for r in rows]

    def _row_to_conv(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["archived"] = bool(d["archived"])
        return d

    def get_conversation_owned(self, conv_id: str, user_id: str, user_role: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM conversations WHERE id = ?", (conv_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, "会话不存在")
            conv = self._row_to_conv(row)
            if conv["creator_id"] != user_id and user_role != "platform_admin":
                raise_api_error(403, ErrorCode.FORBIDDEN, "无权访问其他分析师的会话")
            return conv

    def create_conversation(
        self,
        user_id: str,
        profile: str,
        title: Optional[str],
        source_type: str,
        source_id: Optional[str],
        initial_context: Optional[str],
    ) -> Dict[str, Any]:
        cfg = self.get_profile_config(profile)
        if not cfg.get("enabled", True):
            raise_api_error(503, ErrorCode.AGENT_UNAVAILABLE, f"智能体 [{profile}] 已停用")

        conv_id = f"conv-{uuid.uuid4().hex[:12]}"
        now = _now_iso()
        conv_title = title or f"与「{cfg['display_name']}」的新对话"
        last_seq = 1 if initial_context else 0

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO conversations
                (id, profile, creator_id, title, source_type, source_id, archived, acp_session_id, created_at, last_active_at, last_seq)
                VALUES (?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?)
                """,
                (conv_id, cfg["name"], user_id, conv_title, source_type, source_id, now, now, last_seq),
            )
            if initial_context:
                conn.execute(
                    """
                    INSERT INTO messages
                    (id, conversation_id, seq, role, event_type, content, has_full_output, created_at)
                    VALUES (?, ?, 1, 'assistant', 'text', ?, 0, ?)
                    """,
                    (
                        f"msg-{conv_id}-ctx",
                        conv_id,
                        f"已通过深链自动注入上下文（`{source_type}:{source_id}`）：\n\n{initial_context}",
                        now,
                    ),
                )
        return self.get_conversation_owned(conv_id, user_id, "platform_admin")

    def archive_conversation(self, conv_id: str, user_id: str, user_role: str) -> Dict[str, Any]:
        self.get_conversation_owned(conv_id, user_id, user_role)
        with self._conn() as conn:
            conn.execute("UPDATE conversations SET archived = 1 WHERE id = ?", (conv_id,))
        return self.get_conversation_owned(conv_id, user_id, user_role)

    def update_conversation_session(self, conv_id: str, acp_session_id: Optional[str]) -> None:
        with self._conn() as conn:
            conn.execute(
                "UPDATE conversations SET acp_session_id = ?, last_active_at = ? WHERE id = ?",
                (acp_session_id, _now_iso(), conv_id),
            )

    def update_conversation_title_if_default(self, conv_id: str, user_text: str) -> None:
        with self._conn() as conn:
            row = conn.execute("SELECT title FROM conversations WHERE id = ?", (conv_id,)).fetchone()
            if row and str(row["title"]).startswith("与「"):
                conn.execute(
                    "UPDATE conversations SET title = ? WHERE id = ?",
                    (user_text[:28], conv_id),
                )

    def next_seq(self, conv_id: str) -> int:
        with self._conn() as conn:
            conn.execute(
                "UPDATE conversations SET last_seq = last_seq + 1, last_active_at = ? WHERE id = ?",
                (_now_iso(), conv_id),
            )
            row = conn.execute("SELECT last_seq FROM conversations WHERE id = ?", (conv_id,)).fetchone()
            return int(row["last_seq"]) if row else 1

    def save_message(self, msg: Dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO messages
                (id, conversation_id, seq, role, event_type, content, call_id, tool_name, args_summary, status, result_summary, has_full_output, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg["id"],
                    msg["conversation_id"],
                    msg["seq"],
                    msg["role"],
                    msg["event_type"],
                    msg.get("content"),
                    msg.get("call_id"),
                    msg.get("tool_name"),
                    msg.get("args_summary"),
                    msg.get("status"),
                    msg.get("result_summary"),
                    1 if msg.get("has_full_output") else 0,
                    msg.get("created_at") or _now_iso(),
                ),
            )

    def save_tool_output(self, message_id: str, output: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO tool_outputs (message_id, output, created_at) VALUES (?, ?, ?)",
                (message_id, output, _now_iso()),
            )

    def get_tool_output(self, message_id: str) -> Optional[str]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT output FROM tool_outputs WHERE message_id = ?", (message_id,)
            ).fetchone()
            return str(row["output"]) if row else None

    def get_tool_output_owned(
        self, message_id: str, user_id: str, user_role: str
    ) -> str:
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT t.output AS output, c.creator_id AS creator_id
                FROM tool_outputs t
                LEFT JOIN messages m ON m.id = t.message_id
                LEFT JOIN conversations c ON c.id = m.conversation_id
                WHERE t.message_id = ?
                """,
                (message_id,),
            ).fetchone()
        if not row:
            raise_api_error(404, ErrorCode.NOT_FOUND, "未找到该工具调用的全文结果")
        creator_id = row["creator_id"]
        if user_role != "platform_admin" and (not creator_id or creator_id != user_id):
            raise_api_error(403, ErrorCode.FORBIDDEN, "无权访问其他分析师会话中的工具结果")
        return str(row["output"])

    def get_messages(self, conv_id: str, after_seq: int) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM messages WHERE conversation_id = ? AND seq > ? ORDER BY seq ASC",
                (conv_id, after_seq),
            ).fetchall()
            result = []
            for r in rows:
                d = dict(r)
                d["has_full_output"] = bool(d["has_full_output"])
                result.append(d)
            return result

    def get_recent_conversation_messages(
        self, conv_id: str, before_seq: int, limit: int = 6
    ) -> List[Dict[str, Any]]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT id, seq, role, event_type, content, created_at
                FROM messages
                WHERE conversation_id = ?
                  AND seq < ?
                  AND event_type = 'text'
                  AND role IN ('user', 'assistant')
                  AND content IS NOT NULL
                  AND TRIM(content) != ''
                ORDER BY seq DESC
                LIMIT ?
                """,
                (conv_id, before_seq, limit),
            ).fetchall()
        items = [dict(r) for r in rows]
        items.reverse()
        return items

    # ==================== Single-Shot Tasks (SQLite) ====================

    def _row_to_task(self, row: sqlite3.Row, deduplicated: bool = False) -> Dict[str, Any]:
        d = dict(row)
        d["output_schema"] = json.loads(d["output_schema"]) if d.get("output_schema") else {}
        d["result_json"] = json.loads(d["result_json"]) if d.get("result_json") else None
        raw_ac = d.get("acceptance_criteria")
        d["acceptance_criteria"] = json.loads(raw_ac) if raw_ac else []
        raw_vars = d.get("variables_json")
        d["variables"] = json.loads(raw_vars) if raw_vars else {}
        d.pop("variables_json", None)
        raw_cres = d.get("criteria_results_json")
        d["criteria_results"] = json.loads(raw_cres) if raw_cres else []
        d.pop("criteria_results_json", None)
        d["title"] = str(d.get("title") or "").strip()
        d["goal"] = str(d.get("goal") or d.get("input") or "")
        d["boundaries"] = str(d.get("boundaries") or "")
        d["trigger_source"] = str(d.get("trigger_source") or "manual")
        d["deduplicated"] = deduplicated
        return d

    def get_task_by_idempotency(self, idem_key: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM tasks WHERE idempotency_key = ?", (idem_key,)
            ).fetchone()
            return self._row_to_task(row, deduplicated=True) if row else None

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_task(row) if row else None

    def list_tasks(
        self,
        limit: int = 50,
        *,
        status: Optional[str] = None,
        agent: Optional[str] = None,
        trigger_source: Optional[str] = None,
        q: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status.strip())
        if agent and agent != "all":
            clauses.append("agent = ?")
            params.append(agent.strip())
        if trigger_source and trigger_source != "all":
            clauses.append("COALESCE(trigger_source, 'manual') = ?")
            params.append(trigger_source.strip())
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append(
                "(task_id LIKE ? OR COALESCE(title, '') LIKE ? OR COALESCE(goal, '') LIKE ? OR input LIKE ?)"
            )
            params.extend([like, like, like, like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(200, int(limit))))
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM tasks {where_sql} ORDER BY rowid DESC LIMIT ?", params
            ).fetchall()
            return [self._row_to_task(r) for r in rows]

    def count_active_tasks_for_agent(self, agent: str) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM tasks WHERE agent = ? AND status IN ('running', 'queued')",
                (agent,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def insert_task(self, task: Dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, idempotency_key, agent, caller, input, output_schema,
                    timeout_sec, status, queue_position, result_text, result_json,
                    error_code, error_message, created_at, finished_at,
                    title, goal, boundaries, acceptance_criteria, template_id,
                    variables_json, trigger_source, schedule_id, duration_ms, criteria_results_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task["task_id"],
                    task["idempotency_key"],
                    task["agent"],
                    task["caller"],
                    task["input"],
                    json.dumps(task.get("output_schema") or {}, ensure_ascii=False),
                    task["timeout_sec"],
                    task["status"],
                    task["queue_position"],
                    task.get("result_text"),
                    json.dumps(task["result_json"], ensure_ascii=False)
                    if task.get("result_json") is not None
                    else None,
                    task.get("error_code"),
                    task.get("error_message"),
                    task["created_at"],
                    task.get("finished_at"),
                    task.get("title") or "",
                    task.get("goal") or task["input"],
                    task.get("boundaries") or "",
                    json.dumps(task.get("acceptance_criteria") or [], ensure_ascii=False),
                    task.get("template_id"),
                    json.dumps(task.get("variables") or {}, ensure_ascii=False),
                    task.get("trigger_source") or "manual",
                    task.get("schedule_id"),
                    task.get("duration_ms"),
                    json.dumps(task.get("criteria_results") or [], ensure_ascii=False),
                ),
            )

    def update_task(self, task_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
        if not fields:
            return self.get_task(task_id)
        mapped: Dict[str, Any] = {}
        for k, v in fields.items():
            if k == "result_json":
                mapped[k] = json.dumps(v, ensure_ascii=False) if v is not None else None
            elif k == "acceptance_criteria":
                mapped[k] = json.dumps(v or [], ensure_ascii=False)
            elif k == "variables":
                mapped["variables_json"] = json.dumps(v or {}, ensure_ascii=False)
            elif k == "criteria_results":
                mapped["criteria_results_json"] = json.dumps(v or [], ensure_ascii=False)
            else:
                mapped[k] = v
        cols = ", ".join(f"{k} = ?" for k in mapped.keys())
        vals = list(mapped.values()) + [task_id]
        with self._conn() as conn:
            conn.execute(f"UPDATE tasks SET {cols} WHERE task_id = ?", vals)
        return self.get_task(task_id)

    def delete_task(self, task_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM tasks WHERE task_id = ?", (task_id,))
            return cur.rowcount > 0

    # ==================== Single-Shot Task Templates ====================

    def list_single_task_templates(self) -> List[Dict[str, Any]]:
        builtins = get_builtin_single_templates()
        custom = self._get_kv("single_task_templates", [])
        if not isinstance(custom, list):
            custom = []
        builtin_ids = {t["id"] for t in builtins}
        result = list(builtins)
        for item in custom:
            if isinstance(item, dict) and item.get("id") and item["id"] not in builtin_ids:
                normalized = copy.deepcopy(item)
                normalized["is_builtin"] = False
                normalized["variables"] = normalize_variable_defs(
                    normalized.get("variables"),
                    [
                        normalized.get("default_title", ""),
                        normalized.get("default_goal", ""),
                        normalized.get("default_boundaries", ""),
                        *(c.get("title", "") for c in (normalized.get("default_criteria") or []) if isinstance(c, dict)),
                    ],
                )
                result.append(normalized)
        return result

    def get_single_task_template(self, template_id: str) -> Dict[str, Any]:
        tid = (template_id or "").strip().lower()
        for tpl in self.list_single_task_templates():
            if tpl["id"] == tid:
                return tpl
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到单次任务模板 [{template_id}]")

    def save_single_task_template(
        self,
        template_id: str,
        payload: Dict[str, Any],
        *,
        is_create: bool = False,
    ) -> Dict[str, Any]:
        slug = validate_slug(template_id, "单次任务模板标识")
        builtin_ids = {t["id"] for t in get_builtin_single_templates()}
        if slug in builtin_ids:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"系统内置基准模板 [{slug}] 不可直接修改，请复制为自定义模板后保存",
            )

        custom_list = self._get_kv("single_task_templates", [])
        if not isinstance(custom_list, list):
            custom_list = []

        existing_idx = next(
            (i for i, item in enumerate(custom_list) if isinstance(item, dict) and item.get("id") == slug),
            -1,
        )
        if is_create and existing_idx != -1:
            raise_api_error(409, ErrorCode.CONFLICT, f"单次任务模板标识 [{slug}] 已存在")
        if not is_create and existing_idx == -1:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义单次任务模板 [{slug}]")

        merged = dict(custom_list[existing_idx]) if existing_idx != -1 else {}
        for k, v in (payload or {}).items():
            if v is not None:
                merged[k] = v

        name = str(merged.get("name") or "").strip()[:80]
        if not name:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "模板名称不能为空")
        category = str(merged.get("category") or "通用任务").strip()[:32]
        description = str(merged.get("description") or "").strip()[:300]
        default_agent = validate_slug(str(merged.get("default_agent") or "incident-triage"), "默认智能体")
        default_title = str(merged.get("default_title") or "").strip()[:120]
        default_goal = str(merged.get("default_goal") or "").strip()[:4000]
        if not default_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "模板默认任务目标不能为空")
        default_boundaries = str(merged.get("default_boundaries") or "").strip()[:2000]

        raw_criteria = merged.get("default_criteria")
        if not isinstance(raw_criteria, list):
            raw_criteria = []
        clean_criteria: List[Dict[str, str]] = []
        for idx, c in enumerate(raw_criteria):
            if not isinstance(c, dict):
                continue
            ctitle = str(c.get("title") or "").strip()[:200]
            if ctitle:
                cid = str(c.get("id") or f"c{idx + 1}").strip()[:16] or f"c{idx + 1}"
                clean_criteria.append({"id": cid, "title": ctitle})

        raw_schema = merged.get("default_output_schema")
        if not isinstance(raw_schema, dict):
            raw_schema = {}

        timeout_sec = max(5, min(3600, int(merged.get("default_timeout_sec") or DEFAULT_SINGLE_TASK_TIMEOUT_SEC)))
        variables = normalize_variable_defs(
            merged.get("variables") if isinstance(merged.get("variables"), list) else None,
            [
                default_title,
                default_goal,
                default_boundaries,
                *(c["title"] for c in clean_criteria),
            ],
        )

        record: Dict[str, Any] = {
            "id": slug,
            "name": name,
            "category": category,
            "description": description or f"{category}单智能体任务模板",
            "is_builtin": False,
            "default_agent": default_agent,
            "default_title": default_title,
            "default_goal": default_goal,
            "default_boundaries": default_boundaries,
            "default_criteria": clean_criteria,
            "default_output_schema": raw_schema,
            "default_timeout_sec": timeout_sec,
            "variables": variables,
            "updated_at": _now_iso(),
        }
        if existing_idx == -1:
            custom_list.append(record)
        else:
            custom_list[existing_idx] = record
        self._set_kv("single_task_templates", custom_list)
        return copy.deepcopy(record)

    def delete_single_task_template(self, template_id: str) -> bool:
        slug = validate_slug(template_id, "单次任务模板标识")
        builtin_ids = {t["id"] for t in get_builtin_single_templates()}
        if slug in builtin_ids:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"系统内置基准模板 [{slug}] 不可删除")
        custom_list = self._get_kv("single_task_templates", [])
        if not isinstance(custom_list, list):
            custom_list = []
        kept = [item for item in custom_list if not (isinstance(item, dict) and item.get("id") == slug)]
        if len(kept) == len(custom_list):
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义单次任务模板 [{slug}]")
        self._set_kv("single_task_templates", kept)
        return True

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

    def update_scheduled_task(self, schedule_id: str, patch: Dict[str, Any]) -> Optional[Dict[str, Any]]:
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
            mapped["variables_json"] = json.dumps(patch["variables"], ensure_ascii=False)
        if "custom_payload" in patch and patch["custom_payload"] is not None:
            mapped["custom_payload_json"] = json.dumps(patch["custom_payload"], ensure_ascii=False)

        cols = ", ".join(f"{k} = ?" for k in mapped.keys())
        vals = list(mapped.values()) + [schedule_id]
        with self._conn() as conn:
            conn.execute(f"UPDATE scheduled_tasks SET {cols} WHERE id = ?", vals)
        return self.get_scheduled_task(schedule_id)

    def update_scheduled_task_runtime(self, schedule_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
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
            conn.execute("DELETE FROM schedule_runs WHERE schedule_id = ?", (schedule_id,))
            cur = conn.execute("DELETE FROM scheduled_tasks WHERE id = ?", (schedule_id,))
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
                    json.dumps(run_rec.get("rendered_variables") or {}, ensure_ascii=False),
                    run_rec.get("error_message"),
                    run_rec["triggered_at"],
                ),
            )

    def list_schedule_runs(self, schedule_id: str, limit: int = 50) -> List[Dict[str, Any]]:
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
                    "rendered_variables": json.loads(r["rendered_variables_json"] or "{}"),
                    "error_message": r["error_message"],
                    "triggered_at": r["triggered_at"],
                }
                for r in rows
            ]

    # ==================== Kanban Swarm Index (v2.2) ====================

    def _row_to_swarm_index(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": row["id"],
            "title": row["title"],
            "root_task_id": row["root_task_id"],
            "verifier_task_id": row["verifier_task_id"],
            "synthesizer_task_id": row["synthesizer_task_id"],
            "mission_type": row["mission_type"],
            "source_type": row["source_type"],
            "source_id": row["source_id"],
            "source_url": row["source_url"],
            "related_objects": json.loads(row["related_objects_json"] or "[]"),
            "original_goal": row["original_goal"],
            "scope": json.loads(row["scope_json"] or "{}"),
            "criteria_spec": json.loads(row["criteria_spec_json"] or "[]"),
            "parent_swarm_ids": json.loads(row["parent_swarm_ids_json"] or "[]"),
            "profiles": json.loads(row["profiles_json"] or "[]"),
            "timeout_sec": int(row["timeout_sec"] or DEFAULT_SWARM_TIMEOUT_SEC),
            "idempotency_key": row["idempotency_key"],
            "creator_id": row["creator_id"],
            "cancelled_at": row["cancelled_at"],
            "archived_at": row["archived_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def insert_swarm_index(self, item: Dict[str, Any]) -> Dict[str, Any]:
        now = item.get("created_at") or _now_iso()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO swarm_index (
                    id, title, root_task_id, verifier_task_id, synthesizer_task_id,
                    mission_type, source_type, source_id, source_url, related_objects_json,
                    original_goal, scope_json, criteria_spec_json, parent_swarm_ids_json,
                    profiles_json, timeout_sec, idempotency_key, creator_id,
                    cancelled_at, archived_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["id"],
                    item["title"],
                    item["root_task_id"],
                    item["verifier_task_id"],
                    item["synthesizer_task_id"],
                    item.get("mission_type") or "incident_triage",
                    item.get("source_type") or "manual",
                    item.get("source_id"),
                    item.get("source_url"),
                    json.dumps(item.get("related_objects") or [], ensure_ascii=False),
                    item["original_goal"],
                    json.dumps(item.get("scope") or {}, ensure_ascii=False),
                    json.dumps(item.get("criteria_spec") or [], ensure_ascii=False),
                    json.dumps(item.get("parent_swarm_ids") or [], ensure_ascii=False),
                    json.dumps(item.get("profiles") or [], ensure_ascii=False),
                    int(item.get("timeout_sec") or DEFAULT_SWARM_TIMEOUT_SEC),
                    item.get("idempotency_key"),
                    item["creator_id"],
                    item.get("cancelled_at"),
                    item.get("archived_at"),
                    now,
                    now,
                ),
            )
        return self.get_swarm_index(item["id"])  # type: ignore[return-value]

    def get_swarm_index(self, swarm_id: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM swarm_index WHERE id = ?",
                (swarm_id,),
            ).fetchone()
            return self._row_to_swarm_index(row) if row else None

    def get_swarm_index_by_idempotency(self, key: str) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM swarm_index WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
            return self._row_to_swarm_index(row) if row else None

    def list_swarm_indexes(
        self,
        *,
        view: str = "active",
        q: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if view == "archived":
            clauses.append("archived_at IS NOT NULL")
        elif view == "active":
            clauses.append("archived_at IS NULL")
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append(
                "(title LIKE ? OR COALESCE(source_id, '') LIKE ? OR related_objects_json LIKE ? OR original_goal LIKE ?)"
            )
            params.extend([like, like, like, like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM swarm_index {where_sql} ORDER BY updated_at DESC, created_at DESC",
                params,
            ).fetchall()
            return [self._row_to_swarm_index(r) for r in rows]

    _SWARM_MUTABLE_COLS = frozenset(
        {
            "title",
            "synthesizer_task_id",
            "cancelled_at",
            "archived_at",
            "updated_at",
        }
    )

    def update_swarm_index(self, swarm_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
        filtered = {k: v for k, v in fields.items() if k in self._SWARM_MUTABLE_COLS}
        if not filtered:
            return self.get_swarm_index(swarm_id)
        filtered.setdefault("updated_at", _now_iso())
        cols = ", ".join(f"{k} = ?" for k in filtered.keys())
        vals = list(filtered.values()) + [swarm_id]
        with self._conn() as conn:
            conn.execute(f"UPDATE swarm_index SET {cols} WHERE id = ?", vals)
        return self.get_swarm_index(swarm_id)

    def delete_swarm_index(self, swarm_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM swarm_index WHERE id = ?", (swarm_id,))
            return cur.rowcount > 0

    # ==================== Kanban Swarm Task Templates ====================

    BUILTIN_SWARM_TEMPLATES: List[Dict[str, Any]] = [
        {
            "id": "tpl-incident-triage",
            "name": "高危告警失陷研判",
            "label": "事件研判",
            "category": "事件研判",
            "mission_type": "incident_triage",
            "description": "由多智能体直接沿用各自已配置 Profile 权限并行查证身份/告警时间线与终端/安全产品策略，经合规复核后输出带证据引用的逐项验收研判报告。",
            "is_builtin": True,
            "default_goal": "围绕安全事件「{{event_name}}」（事件编号：{{event_id}}），在 {{time_window}} 时间窗内研判是否涉及真实账号或主机失陷，确认受影响对象并给出原始证据引用与缺口说明。",
            "default_background": "事件名称：{{event_name}}\n事件编号：{{event_id}}\n核查时间窗：{{time_window}}\n请补充告警摘要、已知外联 IOC（IP/域名/文件哈希）、关联主机或账号线索：",
            "default_scope": {
                "tenant": "default",
                "targets": [],
                "time_window": "近 24 小时",
                "constraints_note": "",
            },
            "default_criteria": [
                {"id": "c1", "title": "核对身份系统中的登录与 MFA 记录"},
                {"id": "c2", "title": "对照终端或 VPN 记录确认涉及的设备与账号"},
                {"id": "c3", "title": "给出结论、原始证据引用与未确认事项"},
            ],
            "default_workers": [
                {"profile": "incident-triage", "title": "身份与告警时间线核查"},
                {"profile": "sec-product-ops", "title": "终端与安全策略核查"},
            ],
            "default_verifier": "biz-consult",
            "default_synthesizer": "incident-triage",
            "default_timeout_sec": DEFAULT_SWARM_TIMEOUT_SEC,
            "variables": [
                {
                    "key": "event_name",
                    "label": "事件名称",
                    "required": False,
                    "default_value": "",
                    "placeholder": "例如：prod-app-07 异常 PowerShell 外联告警",
                },
                {
                    "key": "event_id",
                    "label": "事件编号",
                    "required": False,
                    "default_value": "",
                    "placeholder": "例如：INC-2026-0418",
                },
                {
                    "key": "time_window",
                    "label": "核查时间窗",
                    "required": False,
                    "default_value": "近 24 小时",
                    "placeholder": "例如：近 24 小时 / 近 7 天",
                },
            ],
            "updated_at": "2026-12-05 08:00:00",
        },
        {
            "id": "tpl-waf-false-positive",
            "name": "安全策略与 WAF 误报排查",
            "label": "策略核查",
            "category": "策略核查",
            "mission_type": "policy_tuning",
            "description": "针对业务接口触发 WAF/EDR 拦截告警，并行核查请求报文特征、规则命中原因与历史流量基线，经合规复核后输出最小粒度例外加白建议。",
            "is_builtin": True,
            "default_goal": "核查目标业务接口或主机触发安全规则拦截是否为正常业务误报，并给出最小粒度例外加白或虚拟补丁方案。",
            "default_background": "请补充触发拦截的规则 ID（如 CRS 942100）、请求 URI、参数名及关联业务工单编号：",
            "default_scope": {
                "tenant": "default",
                "targets": [],
                "time_window": "近 7 天",
                "constraints_note": "例外策略须绑定具体 URI 与参数名，严禁直接全局关闭核心防护规则",
            },
            "default_criteria": [
                {"id": "c1", "title": "复核触发拦截的原始请求载荷与规则匹配特征"},
                {"id": "c2", "title": "确认调用来源与业务接口参数的合法性及历史流量基线"},
                {"id": "c3", "title": "输出最小粒度加白方案、残余风险评估与回归验证要求"},
            ],
            "default_workers": [
                {"profile": "sec-product-ops", "title": "WAF/防护规则命中与参数特征核查"},
                {"profile": "incident-triage", "title": "源 IP 历史行为与关联攻击流量排查"},
            ],
            "default_verifier": "biz-consult",
            "default_synthesizer": "sec-product-ops",
            "default_timeout_sec": DEFAULT_SWARM_TIMEOUT_SEC,
            "variables": [],
            "updated_at": "2026-12-05 08:00:00",
        },
        {
            "id": "tpl-biz-compliance-audit",
            "name": "新业务上线安全合规联审",
            "label": "合规联审",
            "category": "合规联审",
            "mission_type": "compliance_review",
            "description": "针对新业务或对外 API 上线评审，联合核查接口暴露面、防护网关策略挂载与数据分级/合规基线满足情况，输出准入结论与整改清单。",
            "is_builtin": True,
            "default_goal": "全面评估目标新业务或对外 API 是否满足安全上线基线要求，列出必须整改项与防护加固清单。",
            "default_background": "请补充待上线业务系统名称、对外暴露域名/API 列表、涉及敏感数据类型及变更工单号：",
            "default_scope": {
                "tenant": "default",
                "targets": [],
                "time_window": "近 30 天",
                "constraints_note": "依据企业 API 安全上线规范与等级保护合规基线逐项取证核验",
            },
            "default_criteria": [
                {"id": "c1", "title": "核查身份鉴权、接口限流与敏感字段脱敏合规性"},
                {"id": "c2", "title": "确认 WAF、防爬与主机基线 Agent 策略已完整覆盖"},
                {"id": "c3", "title": "汇总遗留风险敞口、上线准入结论与限期整改建议"},
            ],
            "default_workers": [
                {"profile": "biz-consult", "title": "数据分级与安全合规基线差距核查"},
                {"profile": "sec-product-ops", "title": "边界网关与安全产品策略覆盖核查"},
            ],
            "default_verifier": "incident-triage",
            "default_synthesizer": "biz-consult",
            "default_timeout_sec": DEFAULT_SWARM_TIMEOUT_SEC,
            "variables": [],
            "updated_at": "2026-12-05 08:00:00",
        },
    ]

    def list_swarm_templates(self) -> List[Dict[str, Any]]:
        builtins = copy.deepcopy(self.BUILTIN_SWARM_TEMPLATES)
        custom = self._get_kv("swarm_templates", [])
        if not isinstance(custom, list):
            custom = []
        builtin_ids = {t["id"] for t in builtins}
        result = list(builtins)
        for item in custom:
            if isinstance(item, dict) and item.get("id") and item["id"] not in builtin_ids:
                normalized = copy.deepcopy(item)
                normalized["is_builtin"] = False
                normalized.setdefault("label", normalized.get("category") or "自定义模板")
                normalized["variables"] = normalize_variable_defs(
                    normalized.get("variables"),
                    [
                        normalized.get("default_goal", ""),
                        normalized.get("default_background", ""),
                        str((normalized.get("default_scope") or {}).get("time_window") or ""),
                    ],
                )
                result.append(normalized)
        return result

    def get_swarm_template(self, template_id: str) -> Dict[str, Any]:
        tid = (template_id or "").strip().lower()
        for tpl in self.list_swarm_templates():
            if tpl["id"] == tid:
                return tpl
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务模板 [{template_id}]")

    def save_swarm_template(
        self,
        template_id: str,
        payload: Dict[str, Any],
        *,
        is_create: bool = False,
    ) -> Dict[str, Any]:
        slug = validate_slug(template_id, "协作任务模板标识")
        builtin_ids = {t["id"] for t in self.BUILTIN_SWARM_TEMPLATES}
        if slug in builtin_ids:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"系统内置基准模板 [{slug}] 不可直接修改，请复制为自定义模板后保存",
            )

        custom_list = self._get_kv("swarm_templates", [])
        if not isinstance(custom_list, list):
            custom_list = []

        existing_idx = next(
            (i for i, item in enumerate(custom_list) if isinstance(item, dict) and item.get("id") == slug),
            -1,
        )
        if is_create and existing_idx != -1:
            raise_api_error(409, ErrorCode.CONFLICT, f"任务模板标识 [{slug}] 已存在")
        if not is_create and existing_idx == -1:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义任务模板 [{slug}]")

        merged = dict(custom_list[existing_idx]) if existing_idx != -1 else {}
        for k, v in (payload or {}).items():
            if v is not None:
                merged[k] = v

        name = str(merged.get("name") or "").strip()[:80]
        if not name:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "模板名称不能为空")

        category = str(merged.get("category") or merged.get("label") or "事件研判").strip()[:32]
        mission_type = str(merged.get("mission_type") or "incident_triage").strip()[:40]
        description = str(merged.get("description") or "").strip()[:300]
        default_goal = str(merged.get("default_goal") or "").strip()[:600]
        default_background = str(merged.get("default_background") or "").strip()[:2000]

        raw_scope = merged.get("default_scope") if isinstance(merged.get("default_scope"), dict) else {}
        default_scope = {
            "tenant": str(raw_scope.get("tenant") or "default").strip()[:64] or "default",
            "targets": [
                str(x).strip()
                for x in (raw_scope.get("targets") or [])
                if str(x).strip()
            ][:12],
            "time_window": str(raw_scope.get("time_window") or "近 24 小时").strip()[:64] or "近 24 小时",
            "constraints_note": str(raw_scope.get("constraints_note") or "").strip()[:300],
        }

        raw_criteria = merged.get("default_criteria")
        if not isinstance(raw_criteria, list):
            raw_criteria = []
        clean_criteria: List[Dict[str, str]] = []
        for idx, c in enumerate(raw_criteria):
            if not isinstance(c, dict):
                continue
            ctitle = str(c.get("title") or "").strip()[:200]
            if ctitle:
                cid = str(c.get("id") or f"c{idx + 1}").strip()[:16] or f"c{idx + 1}"
                clean_criteria.append({"id": cid, "title": ctitle})
        if not clean_criteria:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "任务模板至少需要保留 1 条有效的验收标准")

        raw_workers = merged.get("default_workers")
        if not isinstance(raw_workers, list):
            raw_workers = []
        clean_workers: List[Dict[str, str]] = []
        for idx, w in enumerate(raw_workers[:4]):
            if not isinstance(w, dict):
                continue
            p_slug = validate_slug(str(w.get("profile") or ""), "Worker 智能体 Profile")
            w_title = str(w.get("title") or f"并行核查子任务 {idx + 1}").strip()[:80]
            clean_workers.append({"profile": p_slug, "title": w_title})
        if not clean_workers:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "任务模板至少需要配置 1 个并行 Worker 智能体")

        verifier_slug = validate_slug(
            str(merged.get("default_verifier") or "biz-consult"),
            "核验节点 Profile",
        )
        synth_slug = validate_slug(
            str(merged.get("default_synthesizer") or "incident-triage"),
            "汇总节点 Profile",
        )
        timeout_sec = max(60, min(3600, int(merged.get("default_timeout_sec") or DEFAULT_SWARM_TIMEOUT_SEC)))
        variables = normalize_variable_defs(
            merged.get("variables") if isinstance(merged.get("variables"), list) else None,
            [
                default_goal,
                default_background,
                default_scope.get("time_window", ""),
                *(c["title"] for c in clean_criteria),
            ],
        )

        record: Dict[str, Any] = {
            "id": slug,
            "name": name,
            "label": category,
            "category": category,
            "mission_type": mission_type,
            "description": description or f"{category}多智能体标准协作模板",
            "is_builtin": False,
            "default_goal": default_goal,
            "default_background": default_background,
            "default_scope": default_scope,
            "default_criteria": clean_criteria,
            "default_planning_mode": merged.get("default_planning_mode") or "fixed",
            "default_planner": merged.get("default_planner"),
            "default_candidate_profiles": merged.get("default_candidate_profiles") or [],
            "default_workers": clean_workers,
            "default_verifier": verifier_slug,
            "default_synthesizer": synth_slug,
            "default_timeout_sec": timeout_sec,
            "variables": variables,
            "updated_at": _now_iso(),
        }
        if existing_idx == -1:
            custom_list.append(record)
        else:
            custom_list[existing_idx] = record
        self._set_kv("swarm_templates", custom_list)
        return copy.deepcopy(record)

    def delete_swarm_template(self, template_id: str) -> bool:
        slug = validate_slug(template_id, "协作任务模板标识")
        builtin_ids = {t["id"] for t in self.BUILTIN_SWARM_TEMPLATES}
        if slug in builtin_ids:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"系统内置基准模板 [{slug}] 不可删除",
            )
        custom_list = self._get_kv("swarm_templates", [])
        if not isinstance(custom_list, list):
            custom_list = []
        kept = [item for item in custom_list if not (isinstance(item, dict) and item.get("id") == slug)]
        if len(kept) == len(custom_list):
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义任务模板 [{slug}]")
        self._set_kv("swarm_templates", kept)
        return True

    # ==================== Playbook Orchestration Storage (v4.0 — DBOS Transact) ====================

    def _seed_playbooks_if_missing(self) -> None:
        from bridge.playbook_dsl import get_builtin_playbook_templates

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
        from bridge.playbook_dsl import validate_playbook_dsl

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
        status = str(merged.get("status") or (existing["status"] if existing else "draft")).strip()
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
        from bridge.playbook_dsl import validate_playbook_dsl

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
            next_ver = int((max_ver_row["max_v"] if max_ver_row and max_ver_row["max_v"] else pb["current_version"]) or 0) + 1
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
            conn.execute("DELETE FROM playbook_versions WHERE playbook_id = ?", (pb["id"],))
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

    def get_playbook_run_by_idempotency(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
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

    def update_playbook_run(self, run_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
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
        log_id = str(log_rec.get("id") or f"pbsl-{log_rec['run_id']}-{log_rec['step_seq']}-{log_rec['node_id']}")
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
        norm_decision = "approved" if decision in ("approve", "approved") else "rejected"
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


storage = BridgeStorage()

from bridge.incident_service import IncidentService  # noqa: E402

incident_service = IncidentService(storage)


