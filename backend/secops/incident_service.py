"""
Native Alert & Incident Hub Service (PRD v5.0).

Self-contained domain module operating on the platform `business.db` SQLite database
via parameterized SQL queries (ready to be split into an independent container
if production scale requires it).

Tables owned (8 independent tables, zero mutation of legacy tables):
  - `alerts`
  - `incidents`
  - `incident_artifacts`
  - `incident_timeline`
  - `incident_links`
  - `incident_tasks`
  - `incident_lookup_tables`
  - `incident_automation_rules`
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import threading
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.errors import ErrorCode, PlatformApiError, raise_api_error
from backend.secops.ioc_extractor import extract_iocs, normalize_artifact_value

SEED_INCIDENTS: Tuple[str, ...] = (
    "seed-inc-powershell-c2",
    "seed-inc-waf-sqli",
)

SEED_ALERTS: Tuple[str, ...] = (
    "seed-alt-edr-ps-001",
    "seed-alt-siem-c2-002",
    "seed-alt-waf-sqli-003",
    "seed-alt-dns-tunnel-004",
)

SEED_LOOKUP_TABLES: Tuple[str, ...] = (
    "seed-tbl-known-scanners",
    "seed-tbl-vip-assets",
    "seed-tbl-trusted-egress",
)

SEED_AUTOMATION_RULES: Tuple[str, ...] = (
    "seed-rule-suppress-scanner",
    "seed-rule-vip-escalate",
    "seed-rule-auto-triage-c2",
)

SEED_INCIDENT_TASKS: Tuple[str, ...] = (
    "seed-itask-001",
    "seed-itask-002",
    "seed-itask-003",
)

VALID_SEVERITIES: Set[str] = {"critical", "high", "medium", "low"}
VALID_PRIORITIES: Set[str] = {"P0", "P1", "P2", "P3"}
VALID_CATEGORIES: Set[str] = {
    "intrusion",
    "malware",
    "c2",
    "web_attack",
    "data_exfil",
    "policy_violation",
    "other",
}
VALID_ALERT_SOURCES: Set[str] = {"siem", "edr", "waf", "ids", "webhook", "manual"}
VALID_ALERT_STATUSES: Set[str] = {"new", "acknowledged", "promoted", "suppressed"}
VALID_INCIDENT_STATUSES: Set[str] = {
    "open",
    "triaging",
    "containing",
    "resolved",
    "closed",
    "false_positive",
}
VALID_VERDICTS: Set[str] = {
    "pending",
    "true_positive",
    "false_positive",
    "benign_positive",
    "suspicious",
}
VALID_ARTIFACT_TYPES: Set[str] = {
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "md5",
    "sha1",
    "sha256",
    "cve",
    "email",
    "hostname",
}
VALID_REPUTATIONS: Set[str] = {"unknown", "benign", "suspicious", "malicious"}
VALID_LINK_TYPES: Set[str] = {
    "conversation",
    "task",
    "swarm",
    "playbook_run",
    "approval",
    "kb_doc",
}
VALID_FOLLOWUP_NOTE_TYPES: Set[str] = {
    "manual_note",
    "triage_result",
    "remediation_result",
    "handoff",
}
VALID_NOTE_ACTOR_TYPES: Set[str] = {"user", "agent", "playbook", "system"}
VALID_NOTE_SOURCE_TYPES: Set[str] = {"manual", "task", "swarm", "playbook_run", "conversation"}
FOLLOWUP_NOTE_EVENT_MAP: Dict[str, str] = {
    "manual_note": "followup_note",
    "triage_result": "triage_note",
    "remediation_result": "remediation_note",
    "handoff": "handoff_note",
}
FOLLOWUP_NOTE_LABEL_MAP: Dict[str, str] = {
    "manual_note": "人工跟进",
    "triage_result": "研判结果",
    "remediation_result": "处理结果",
    "handoff": "交接/升级说明",
}

VALID_RULE_EVENTS: Set[str] = {"alert_ingest", "incident_created"}
VALID_RULE_OPS: Set[str] = {"eq", "neq", "contains", "in", "in_lookup_table"}
VALID_RULE_FIELDS_BY_EVENT: Dict[str, Set[str]] = {
    "alert_ingest": {
        "source",
        "severity",
        "asset",
        "src_ip",
        "dst_ip",
        "rule_id",
        "title",
        "description",
        "mitre_technique",
        "hit_count",
    },
    "incident_created": {
        "category",
        "severity",
        "priority",
        "source_type",
        "title",
        "summary",
        "affected_assets",
        "tags",
    },
}
VALID_RULE_ACTIONS: Set[str] = {
    "suppress_alert",
    "escalate_severity",
    "add_tags",
    "auto_promote",
    "trigger_triage",
    "trigger_playbook",
}
VALID_TASK_STATUSES: Set[str] = {"pending", "in_progress", "done"}
VALID_LOOKUP_KEY_TYPES: Set[str] = {"ip", "domain", "host", "cidr", "mixed"}
VALID_FOLLOWUP_COMMANDS: Set[str] = {"enrich", "whois", "asset", "waf", "lookup", "triage"}

ALERT_TRANSITIONS: Dict[str, Set[str]] = {
    "new": {"acknowledged", "promoted", "suppressed"},
    "acknowledged": {"promoted", "suppressed"},
    "suppressed": {"new"},
    "promoted": set(),
}

INCIDENT_TRANSITIONS: Dict[str, Set[str]] = {
    "open": {"triaging", "containing", "false_positive", "closed"},
    "triaging": {"containing", "resolved", "false_positive", "closed"},
    "containing": {"resolved", "triaging", "closed"},
    "resolved": {"closed", "triaging"},
    "closed": {"triaging"},
    "false_positive": {"triaging"},
}

SEVERITY_TO_PRIORITY: Dict[str, str] = {
    "critical": "P0",
    "high": "P1",
    "medium": "P2",
    "low": "P3",
}

VERDICT_OUTPUT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdict": {
            "type": "string",
            "enum": ["true_positive", "false_positive", "benign_positive", "suspicious"],
        },
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "recommended_severity": {
            "type": "string",
            "enum": ["critical", "high", "medium", "low"],
        },
        "summary": {"type": "string"},
        "evidence": {"type": "array", "items": {"type": "string"}},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
        "extracted_iocs": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "type": {"type": "string"},
                    "value": {"type": "string"},
                    "reputation": {"type": "string"},
                },
            },
        },
    },
    "required": ["verdict", "confidence", "summary"],
}


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _safe_json_loads(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except Exception:
        return default


def compute_alert_fingerprint(
    source: str,
    rule_id: str,
    asset: str,
    src_ip: str,
    dst_ip: str,
    title: str = "",
) -> str:
    key = "|".join(
        [
            (source or "manual").strip().lower(),
            (rule_id or "").strip().lower(),
            (asset or "").strip().lower(),
            (src_ip or "").strip().lower(),
            (dst_ip or "").strip().lower(),
        ]
    )
    if key.replace("|", "") == (source or "manual").strip().lower():
        key = f"{key}|{(title or '').strip().lower()}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:24]


class IncidentService:
    """Self-contained Alert & Incident management engine backed by SQLite."""

    def __init__(self, storage_ref: Any) -> None:
        self._storage = storage_ref
        self._trigger_lock = threading.Lock()
        self._pending_rule_triggers: List[Dict[str, Any]] = []
        self.init_tables()
        self.seed_if_missing()

    def _conn(self) -> sqlite3.Connection:
        return self._storage._conn()

    def init_tables(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    external_id TEXT,
                    fingerprint TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'manual',
                    rule_id TEXT NOT NULL DEFAULT '',
                    rule_name TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    severity TEXT NOT NULL DEFAULT 'medium',
                    status TEXT NOT NULL DEFAULT 'new',
                    asset TEXT NOT NULL DEFAULT '',
                    src_ip TEXT NOT NULL DEFAULT '',
                    dst_ip TEXT NOT NULL DEFAULT '',
                    mitre_tactic TEXT NOT NULL DEFAULT '',
                    mitre_technique TEXT NOT NULL DEFAULT '',
                    hit_count INTEGER NOT NULL DEFAULT 1,
                    incident_id TEXT,
                    raw_payload_json TEXT NOT NULL DEFAULT '{}',
                    extracted_iocs_json TEXT NOT NULL DEFAULT '[]',
                    first_seen_at TEXT NOT NULL,
                    last_seen_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_status_sev
                    ON alerts (status, severity, last_seen_at DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint
                    ON alerts (fingerprint);
                CREATE INDEX IF NOT EXISTS idx_alerts_incident_id
                    ON alerts (incident_id);

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT 'intrusion',
                    severity TEXT NOT NULL DEFAULT 'high',
                    status TEXT NOT NULL DEFAULT 'open',
                    priority TEXT NOT NULL DEFAULT 'P2',
                    source_type TEXT NOT NULL DEFAULT 'manual',
                    source_id TEXT,
                    dedup_key TEXT,
                    affected_assets_json TEXT NOT NULL DEFAULT '[]',
                    mitre_techniques_json TEXT NOT NULL DEFAULT '[]',
                    tags_json TEXT NOT NULL DEFAULT '[]',
                    assignee TEXT NOT NULL DEFAULT 'admin',
                    verdict TEXT NOT NULL DEFAULT 'pending',
                    verdict_confidence REAL,
                    verdict_json TEXT NOT NULL DEFAULT '{}',
                    resolution_summary TEXT NOT NULL DEFAULT '',
                    alert_count INTEGER NOT NULL DEFAULT 0,
                    ioc_count INTEGER NOT NULL DEFAULT 0,
                    last_timeline_seq INTEGER NOT NULL DEFAULT 0,
                    creator_id TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    resolved_at TEXT,
                    closed_at TEXT
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_status_sev
                    ON incidents (status, severity, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_verdict
                    ON incidents (verdict, updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_dedup_key
                    ON incidents (dedup_key);

                CREATE TABLE IF NOT EXISTS incident_artifacts (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    artifact_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    normalized_value TEXT NOT NULL,
                    is_internal INTEGER NOT NULL DEFAULT 0,
                    source TEXT NOT NULL DEFAULT 'auto_extracted',
                    reputation TEXT NOT NULL DEFAULT 'unknown',
                    enrichment_json TEXT NOT NULL DEFAULT '{}',
                    first_seen_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(incident_id, artifact_type, normalized_value)
                );
                CREATE INDEX IF NOT EXISTS idx_artifacts_norm_val
                    ON incident_artifacts (normalized_value);
                CREATE INDEX IF NOT EXISTS idx_artifacts_incident
                    ON incident_artifacts (incident_id);

                CREATE TABLE IF NOT EXISTS incident_timeline (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    actor_type TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_timeline_inc_seq
                    ON incident_timeline (incident_id, seq ASC);

                CREATE TABLE IF NOT EXISTS incident_links (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    link_type TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    title TEXT NOT NULL DEFAULT '',
                    meta_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    UNIQUE(incident_id, link_type, target_id)
                );
                CREATE INDEX IF NOT EXISTS idx_links_incident
                    ON incident_links (incident_id);
                CREATE INDEX IF NOT EXISTS idx_links_target
                    ON incident_links (link_type, target_id);

                CREATE TABLE IF NOT EXISTS incident_lookup_tables (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    key_type TEXT NOT NULL DEFAULT 'mixed',
                    entries_json TEXT NOT NULL DEFAULT '[]',
                    is_seed INTEGER NOT NULL DEFAULT 0,
                    updated_by TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_automation_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    event_type TEXT NOT NULL DEFAULT 'alert_ingest',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    priority INTEGER NOT NULL DEFAULT 100,
                    conditions_json TEXT NOT NULL DEFAULT '[]',
                    actions_json TEXT NOT NULL DEFAULT '[]',
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    last_hit_at TEXT,
                    is_seed INTEGER NOT NULL DEFAULT 0,
                    created_by TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rules_event_enabled
                    ON incident_automation_rules (event_type, enabled, priority ASC);

                CREATE TABLE IF NOT EXISTS incident_tasks (
                    id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    priority TEXT NOT NULL DEFAULT 'P1',
                    assignee TEXT NOT NULL DEFAULT 'admin',
                    playbook_id TEXT,
                    notes TEXT NOT NULL DEFAULT '',
                    due_at TEXT,
                    completed_at TEXT,
                    created_by TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_incident_tasks_inc
                    ON incident_tasks (incident_id, status);
                """
            )

    def seed_if_missing(self) -> None:
        now = _now_iso()
        with self._conn() as conn:
            # 1. Seed incident: PowerShell C2
            inc1 = conn.execute(
                "SELECT id FROM incidents WHERE id = ?", ("seed-inc-powershell-c2",)
            ).fetchone()
            if not inc1:
                verdict_1 = {
                    "verdict": "true_positive",
                    "confidence": 0.94,
                    "recommended_severity": "critical",
                    "summary": (
                        "主机 prod-app-07.corp.local (10.20.14.88) 存在 w3wp.exe 拉起混淆 PowerShell "
                        "并持续外联境外高危 C2 地址 185.220.101.42:443 的完整攻击链，确认为真实入侵事件。"
                    ),
                    "evidence": [
                        "EDR 进程树命中 w3wp.exe -> powershell.exe -enc，父子进程异常",
                        "SIEM NetFlow 记录近 15 分钟向 185.220.101.42:443 建立 14 次心跳连接",
                        "边界威胁情报标记 185.220.101.42 为活跃 C2 节点（置信度 92/100）",
                    ],
                    "recommended_actions": [
                        "通过 DBOS 剧本在边界 WAF/防火墙封禁 185.220.101.42（需人工审批确认）",
                        "对 prod-app-07.corp.local 发起 EDR 网络隔离并留存内存镜像",
                        "核查同网段 10.20.14.0/24 横向移动痕迹",
                    ],
                    "source_type": "agent",
                    "source_id": "seed-triage-001",
                    "agent": "incident-triage",
                    "updated_at": now,
                }
                conn.execute(
                    """
                    INSERT INTO incidents (
                        id, title, summary, category, severity, status, priority,
                        source_type, source_id, dedup_key,
                        affected_assets_json, mitre_techniques_json, tags_json,
                        assignee, verdict, verdict_confidence, verdict_json,
                        resolution_summary, alert_count, ioc_count, last_timeline_seq,
                        creator_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "seed-inc-powershell-c2",
                        "核心业务主机 PowerShell 混淆执行并外联疑似 C2",
                        (
                            "EDR 与 SIEM 联合检出生产应用主机 prod-app-07.corp.local (10.20.14.88) "
                            "执行编码 PowerShell 并向 185.220.101.42:443 周期性回连，疑似 Webshell 落地后控守。"
                        ),
                        "c2",
                        "critical",
                        "triaging",
                        "P0",
                        "alert",
                        "seed-alt-edr-ps-001",
                        "prod-app-07.corp.local:c2",
                        json.dumps(["prod-app-07.corp.local", "10.20.14.88"], ensure_ascii=False),
                        json.dumps(["T1059.001", "T1071.001"], ensure_ascii=False),
                        json.dumps(["核心业务区", "C2外联", "EDR+SIEM关联"], ensure_ascii=False),
                        "admin",
                        "true_positive",
                        0.94,
                        json.dumps(verdict_1, ensure_ascii=False),
                        "",
                        2,
                        4,
                        3,
                        "system",
                        now,
                        now,
                    ),
                )
                seed_artifacts_1 = [
                    (
                        "seed-art-001",
                        "seed-inc-powershell-c2",
                        "ipv4",
                        "185.220.101.42",
                        "185.220.101.42",
                        0,
                        "auto_extracted",
                        "malicious",
                        json.dumps({"threat_score": 92, "tags": ["C2", "CobaltStrike"]}, ensure_ascii=False),
                    ),
                    (
                        "seed-art-002",
                        "seed-inc-powershell-c2",
                        "ipv4",
                        "10.20.14.88",
                        "10.20.14.88",
                        1,
                        "auto_extracted",
                        "suspicious",
                        json.dumps({"zone": "核心业务区", "owner": "订单交易组"}, ensure_ascii=False),
                    ),
                    (
                        "seed-art-003",
                        "seed-inc-powershell-c2",
                        "hostname",
                        "prod-app-07.corp.local",
                        "prod-app-07.corp.local",
                        1,
                        "auto_extracted",
                        "suspicious",
                        json.dumps({"os": "Linux/Windows Hybrid", "criticality": "Tier-0"}, ensure_ascii=False),
                    ),
                    (
                        "seed-art-004",
                        "seed-inc-powershell-c2",
                        "sha256",
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        0,
                        "alert",
                        "malicious",
                        json.dumps({"sample": "stage2_loader.ps1"}, ensure_ascii=False),
                    ),
                ]
                for a in seed_artifacts_1:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO incident_artifacts (
                            id, incident_id, artifact_type, value, normalized_value,
                            is_internal, source, reputation, enrichment_json,
                            first_seen_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (*a, now, now),
                    )
                seed_tl_1 = [
                    (
                        "seed-tl-001",
                        "seed-inc-powershell-c2",
                        1,
                        "created",
                        "system",
                        "alert-engine",
                        "由高危 EDR 告警 seed-alt-edr-ps-001 自动升级创建事件",
                        json.dumps({"alert_id": "seed-alt-edr-ps-001"}, ensure_ascii=False),
                    ),
                    (
                        "seed-tl-002",
                        "seed-inc-powershell-c2",
                        2,
                        "alert_attached",
                        "system",
                        "alert-engine",
                        "归并关联 SIEM 告警 seed-alt-siem-c2-002（同资产外联 C2），自动提取 4 项 IOC",
                        json.dumps({"alert_id": "seed-alt-siem-c2-002", "ioc_count": 4}, ensure_ascii=False),
                    ),
                    (
                        "seed-tl-003",
                        "seed-inc-powershell-c2",
                        3,
                        "verdict_updated",
                        "agent",
                        "incident-triage",
                        "智能体 incident-triage 输出研判结论：确认真实威胁（置信度 94%），建议封禁 185.220.101.42",
                        json.dumps({"verdict": "true_positive", "confidence": 0.94}, ensure_ascii=False),
                    ),
                ]
                for tl in seed_tl_1:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO incident_timeline (
                            id, incident_id, seq, event_type, actor_type, actor_id,
                            summary, detail_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (*tl, now),
                    )

            # 2. Seed incident: WAF SQLi
            inc2 = conn.execute(
                "SELECT id FROM incidents WHERE id = ?", ("seed-inc-waf-sqli",)
            ).fetchone()
            if not inc2:
                conn.execute(
                    """
                    INSERT INTO incidents (
                        id, title, summary, category, severity, status, priority,
                        source_type, source_id, dedup_key,
                        affected_assets_json, mitre_techniques_json, tags_json,
                        assignee, verdict, verdict_confidence, verdict_json,
                        resolution_summary, alert_count, ioc_count, last_timeline_seq,
                        creator_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "seed-inc-waf-sqli",
                        "财务结算接口触发 WAF 942100 SQL 注入拦截核查",
                        (
                            "外网边界 WAF（华东一区）拦截针对 portal.corp.example 接口 /api/v2/settlement/export "
                            "的规则 942100 (SQLi) 请求，来源 IP 198.51.100.77，需核查属于外部攻击还是业务报文误报。"
                        ),
                        "web_attack",
                        "medium",
                        "open",
                        "P2",
                        "alert",
                        "seed-alt-waf-sqli-003",
                        "portal.corp.example:waf-942100",
                        json.dumps(["portal.corp.example"], ensure_ascii=False),
                        json.dumps(["T1190"], ensure_ascii=False),
                        json.dumps(["WAF误报核查", "财务接口"], ensure_ascii=False),
                        "admin",
                        "pending",
                        None,
                        "{}",
                        "",
                        1,
                        2,
                        1,
                        "system",
                        now,
                        now,
                    ),
                )
                seed_artifacts_2 = [
                    (
                        "seed-art-005",
                        "seed-inc-waf-sqli",
                        "ipv4",
                        "198.51.100.77",
                        "198.51.100.77",
                        0,
                        "auto_extracted",
                        "suspicious",
                        json.dumps({"waf_hits_1h": 18}, ensure_ascii=False),
                    ),
                    (
                        "seed-art-006",
                        "seed-inc-waf-sqli",
                        "domain",
                        "portal.corp.example",
                        "portal.corp.example",
                        0,
                        "auto_extracted",
                        "benign",
                        json.dumps({"asset_role": "对外结算门户"}, ensure_ascii=False),
                    ),
                ]
                for a in seed_artifacts_2:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO incident_artifacts (
                            id, incident_id, artifact_type, value, normalized_value,
                            is_internal, source, reputation, enrichment_json,
                            first_seen_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (*a, now, now),
                    )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO incident_timeline (
                        id, incident_id, seq, event_type, actor_type, actor_id,
                        summary, detail_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        "seed-tl-004",
                        "seed-inc-waf-sqli",
                        1,
                        "created",
                        "system",
                        "alert-engine",
                        "由 WAF 拦截告警 seed-alt-waf-sqli-003 创建事件，等待安全运营研判",
                        json.dumps({"alert_id": "seed-alt-waf-sqli-003"}, ensure_ascii=False),
                        now,
                    ),
                )

            # 3. Seed alerts (4 total: 3 promoted + 1 new)
            seed_alerts = [
                (
                    "seed-alt-edr-ps-001",
                    "EDR-2026-90412",
                    compute_alert_fingerprint("edr", "EDR-PS-001", "prod-app-07.corp.local", "10.20.14.88", "185.220.101.42"),
                    "edr",
                    "EDR-PS-001",
                    "异常 PowerShell 编码执行",
                    "EDR 检测到 w3wp.exe 拉起编码 PowerShell 脚本",
                    "主机 prod-app-07.corp.local (10.20.14.88) 执行 powershell.exe -enc 混淆命令，疑似落盘 stage2_loader.ps1。",
                    "critical",
                    "promoted",
                    "prod-app-07.corp.local",
                    "10.20.14.88",
                    "185.220.101.42",
                    "TA0002 Execution",
                    "T1059.001",
                    3,
                    "seed-inc-powershell-c2",
                    json.dumps(
                        {
                            "host": "prod-app-07.corp.local",
                            "src_ip": "10.20.14.88",
                            "dst_ip": "185.220.101.42",
                            "parent_process": "w3wp.exe",
                            "command_line": "powershell.exe -NoP -W Hidden -enc JABj...",
                            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                        },
                        ensure_ascii=False,
                    ),
                ),
                (
                    "seed-alt-siem-c2-002",
                    "SIEM-2026-77210",
                    compute_alert_fingerprint("siem", "SIEM-C2-019", "prod-app-07.corp.local", "10.20.14.88", "185.220.101.42"),
                    "siem",
                    "SIEM-C2-019",
                    "核心区主机周期性外联高危境外 IP",
                    "SIEM NetFlow 检出 prod-app-07 持续回连 185.220.101.42:443",
                    "近 15 分钟内建立 14 次周期性 HTTPS 心跳外联至 185.220.101.42，命中 C2 威胁情报库。",
                    "high",
                    "promoted",
                    "prod-app-07.corp.local",
                    "10.20.14.88",
                    "185.220.101.42",
                    "TA0011 Command and Control",
                    "T1071.001",
                    14,
                    "seed-inc-powershell-c2",
                    json.dumps(
                        {
                            "host": "prod-app-07.corp.local",
                            "src_ip": "10.20.14.88",
                            "dst_ip": "185.220.101.42",
                            "dst_port": 443,
                            "connections_15m": 14,
                        },
                        ensure_ascii=False,
                    ),
                ),
                (
                    "seed-alt-waf-sqli-003",
                    "WAF-2026-33108",
                    compute_alert_fingerprint("waf", "WAF-942100", "portal.corp.example", "198.51.100.77", ""),
                    "waf",
                    "WAF-942100",
                    "OWASP CRS 942100 SQL Injection",
                    "外网 WAF 拦截 /api/v2/settlement/export SQL 注入特征",
                    "来源 IP 198.51.100.77 访问 portal.corp.example 财务导出接口命中规则 942100，近 1 小时触发 18 次。",
                    "medium",
                    "promoted",
                    "portal.corp.example",
                    "198.51.100.77",
                    "",
                    "TA0001 Initial Access",
                    "T1190",
                    18,
                    "seed-inc-waf-sqli",
                    json.dumps(
                        {
                            "domain": "portal.corp.example",
                            "uri": "/api/v2/settlement/export",
                            "src_ip": "198.51.100.77",
                            "rule_id": "942100",
                        },
                        ensure_ascii=False,
                    ),
                ),
                (
                    "seed-alt-dns-tunnel-004",
                    "IDS-2026-55019",
                    compute_alert_fingerprint("ids", "IDS-DNS-042", "dev-jump-02.corp.local", "10.20.30.15", "203.0.113.99"),
                    "ids",
                    "IDS-DNS-042",
                    "疑似 DNS 隐蔽隧道高频 TXT 查询",
                    "跳板机 dev-jump-02 向异常域名 exfil-c2.evil-example.net 发起高频高熵 DNS 查询",
                    "10 分钟内向 hxxp://exfil-c2[.]evil-example[.]net 及解析器 203.0.113.99 发送 420 次超长子域名 TXT 请求，疑似数据外泄通道。",
                    "high",
                    "new",
                    "dev-jump-02.corp.local",
                    "10.20.30.15",
                    "203.0.113.99",
                    "TA0010 Exfiltration",
                    "T1048.003",
                    6,
                    None,
                    json.dumps(
                        {
                            "host": "dev-jump-02.corp.local",
                            "src_ip": "10.20.30.15",
                            "dst_ip": "203.0.113.99",
                            "queried_domain": "exfil-c2[.]evil-example[.]net",
                            "cve_ref": "CVE-2024-3094",
                            "query_count_10m": 420,
                        },
                        ensure_ascii=False,
                    ),
                ),
            ]
            for alt in seed_alerts:
                exists = conn.execute("SELECT id FROM alerts WHERE id = ?", (alt[0],)).fetchone()
                if exists:
                    continue
                iocs = extract_iocs(
                    {"title": alt[6], "description": alt[7], "payload": _safe_json_loads(alt[17], {})},
                    source="alert",
                )
                conn.execute(
                    """
                    INSERT INTO alerts (
                        id, external_id, fingerprint, source, rule_id, rule_name,
                        title, description, severity, status, asset, src_ip, dst_ip,
                        mitre_tactic, mitre_technique, hit_count, incident_id,
                        raw_payload_json, extracted_iocs_json,
                        first_seen_at, last_seen_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        *alt,
                        json.dumps(iocs, ensure_ascii=False),
                        now,
                        now,
                        now,
                        now,
                    ),
                )

            # 4. Seed Lookup Tables (3 baseline tables)
            seed_tables = [
                (
                    "seed-tbl-known-scanners",
                    "授权扫描器白名单",
                    "企业授权周期性漏扫与红蓝演练出口地址清单，命中告警自动降噪抑制。",
                    "ip",
                    [
                        {"value": "192.0.2.50", "note": "企业授权周期性漏洞扫描器出口节点", "tag": "scanner"},
                        {"value": "198.51.100.200", "note": "授权红蓝对抗演练白名单地址", "tag": "redteam-allowlist"},
                    ],
                ),
                (
                    "seed-tbl-vip-assets",
                    "核心 VIP 资产清单",
                    "核心生产支付、统一门户及高敏数据资产列表，命中后自动升级告警/事件严重度。",
                    "mixed",
                    [
                        {"value": "prod-app-07.corp.local", "note": "P0 核心支付应用节点", "tag": "P0-Core"},
                        {"value": "10.20.14.88", "note": "prod-app-07 生产内网 IP", "tag": "P0-Core"},
                        {"value": "portal.corp.example", "note": "对外门户与结算主站", "tag": "DMZ-VIP"},
                    ],
                ),
                (
                    "seed-tbl-trusted-egress",
                    "可信外联域名清单",
                    "经审批的企业软件升级与统一身份认证外联域名白名单。",
                    "domain",
                    [
                        {"value": "update.corp.example", "note": "企业内网软件分发域名", "tag": "trusted"},
                        {"value": "auth-sso.corp.example", "note": "统一身份认证网关", "tag": "trusted"},
                    ],
                ),
            ]
            for tid, tname, tdesc, ktype, entries in seed_tables:
                if conn.execute("SELECT id FROM incident_lookup_tables WHERE id = ?", (tid,)).fetchone():
                    continue
                conn.execute(
                    """
                    INSERT INTO incident_lookup_tables (
                        id, name, description, key_type, entries_json, is_seed, updated_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, 'system', ?, ?)
                    """,
                    (tid, tname, tdesc, ktype, json.dumps(entries, ensure_ascii=False), now, now),
                )

            # 5. Seed Automation Rules (3 baseline rules; auto-triage seeded disabled)
            seed_rules = [
                (
                    "seed-rule-suppress-scanner",
                    "已知授权扫描器告警自动抑制",
                    "当原始告警源 IP 命中《授权扫描器白名单》查找表时，自动置为 suppressed 降噪。",
                    "alert_ingest",
                    1,
                    10,
                    [{"field": "src_ip", "op": "in_lookup_table", "value": "seed-tbl-known-scanners"}],
                    [{"type": "suppress_alert"}],
                ),
                (
                    "seed-rule-vip-escalate",
                    "VIP 资产告警自动升级高危",
                    "当告警关联资产命中《核心 VIP 资产清单》时，自动将严重度提级至 critical。",
                    "alert_ingest",
                    1,
                    20,
                    [{"field": "asset", "op": "in_lookup_table", "value": "seed-tbl-vip-assets"}],
                    [{"type": "escalate_severity", "value": "critical"}],
                ),
                (
                    "seed-rule-auto-triage-c2",
                    "C2 新建事件自动补充标签与 AI 初判",
                    "新建 C2 类型安全事件时，自动打标 Auto-Triaged 并触发 AI 分诊（默认关闭，按需开启）。",
                    "incident_created",
                    0,
                    30,
                    [{"field": "category", "op": "eq", "value": "c2"}],
                    [{"type": "add_tags", "value": ["Auto-Triaged"]}, {"type": "trigger_triage"}],
                ),
            ]
            for rid, rname, rdesc, revt, renabled, rprio, rconds, racts in seed_rules:
                if conn.execute("SELECT id FROM incident_automation_rules WHERE id = ?", (rid,)).fetchone():
                    continue
                conn.execute(
                    """
                    INSERT INTO incident_automation_rules (
                        id, name, description, event_type, enabled, priority,
                        conditions_json, actions_json, hit_count, is_seed, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 'system', ?, ?)
                    """,
                    (
                        rid,
                        rname,
                        rdesc,
                        revt,
                        renabled,
                        rprio,
                        json.dumps(rconds, ensure_ascii=False),
                        json.dumps(racts, ensure_ascii=False),
                        now,
                        now,
                    ),
                )

            # 6. Seed Incident Checklist Tasks (3 baseline checklist items)
            seed_tasks = [
                (
                    "seed-itask-001",
                    "seed-inc-powershell-c2",
                    "验证 EDR 进程树并留存 w3wp.exe / powershell.exe 内存转储",
                    "done",
                    "P0",
                    "admin",
                    None,
                    "已确认 w3wp.exe 拉起编码 PowerShell，阶段2载荷 sha256 已入库。",
                    now,
                ),
                (
                    "seed-itask-002",
                    "seed-inc-powershell-c2",
                    "审批并执行外网 WAF / 边界防火墙封禁 C2 IP 185.220.101.42",
                    "pending",
                    "P0",
                    "admin",
                    "seed-pb-waf-block-ip",
                    "待确认审批单后阻断出向回连。",
                    None,
                ),
                (
                    "seed-itask-003",
                    "seed-inc-waf-sqli",
                    "通过 /waf 检索 /api/v2/settlement/export 原始请求体核查误报",
                    "pending",
                    "P2",
                    "admin",
                    None,
                    "结合业务研发确认导出参数是否含保留 SQL 关键字。",
                    None,
                ),
            ]
            for tk_id, tk_inc, tk_title, tk_status, tk_prio, tk_assignee, tk_pb, tk_notes, tk_done_at in seed_tasks:
                if conn.execute("SELECT id FROM incident_tasks WHERE id = ?", (tk_id,)).fetchone():
                    continue
                conn.execute(
                    """
                    INSERT INTO incident_tasks (
                        id, incident_id, title, status, priority, assignee,
                        playbook_id, notes, completed_at, created_by, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'system', ?, ?)
                    """,
                    (tk_id, tk_inc, tk_title, tk_status, tk_prio, tk_assignee, tk_pb, tk_notes, tk_done_at, now, now),
                )

    # ==================== Row Serializers ====================

    def _row_to_alert(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "external_id": row["external_id"],
            "fingerprint": str(row["fingerprint"]),
            "source": str(row["source"]),
            "rule_id": str(row["rule_id"] or ""),
            "rule_name": str(row["rule_name"] or ""),
            "title": str(row["title"]),
            "description": str(row["description"] or ""),
            "severity": str(row["severity"]),
            "status": str(row["status"]),
            "asset": str(row["asset"] or ""),
            "src_ip": str(row["src_ip"] or ""),
            "dst_ip": str(row["dst_ip"] or ""),
            "mitre_tactic": str(row["mitre_tactic"] or ""),
            "mitre_technique": str(row["mitre_technique"] or ""),
            "hit_count": int(row["hit_count"] or 1),
            "incident_id": row["incident_id"],
            "raw_payload": _safe_json_loads(row["raw_payload_json"], {}),
            "extracted_iocs": _safe_json_loads(row["extracted_iocs_json"], []),
            "first_seen_at": str(row["first_seen_at"]),
            "last_seen_at": str(row["last_seen_at"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_incident(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "title": str(row["title"]),
            "summary": str(row["summary"] or ""),
            "category": str(row["category"] or "intrusion"),
            "severity": str(row["severity"] or "high"),
            "status": str(row["status"] or "open"),
            "priority": str(row["priority"] or "P2"),
            "source_type": str(row["source_type"] or "manual"),
            "source_id": row["source_id"],
            "dedup_key": row["dedup_key"],
            "affected_assets": _safe_json_loads(row["affected_assets_json"], []),
            "mitre_techniques": _safe_json_loads(row["mitre_techniques_json"], []),
            "tags": _safe_json_loads(row["tags_json"], []),
            "assignee": str(row["assignee"] or "admin"),
            "verdict": str(row["verdict"] or "pending"),
            "verdict_confidence": row["verdict_confidence"],
            "verdict_detail": _safe_json_loads(row["verdict_json"], {}),
            "resolution_summary": str(row["resolution_summary"] or ""),
            "alert_count": int(row["alert_count"] or 0),
            "ioc_count": int(row["ioc_count"] or 0),
            "last_timeline_seq": int(row["last_timeline_seq"] or 0),
            "creator_id": str(row["creator_id"] or "admin"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "resolved_at": row["resolved_at"],
            "closed_at": row["closed_at"],
        }

    def _row_to_artifact(self, row: sqlite3.Row, related_count: int = 0) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "incident_id": str(row["incident_id"]),
            "artifact_type": str(row["artifact_type"]),
            "value": str(row["value"]),
            "normalized_value": str(row["normalized_value"]),
            "is_internal": bool(row["is_internal"]),
            "source": str(row["source"] or "auto_extracted"),
            "reputation": str(row["reputation"] or "unknown"),
            "enrichment": _safe_json_loads(row["enrichment_json"], {}),
            "related_incident_count": related_count,
            "first_seen_at": str(row["first_seen_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_timeline(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "incident_id": str(row["incident_id"]),
            "seq": int(row["seq"]),
            "event_type": str(row["event_type"]),
            "actor_type": str(row["actor_type"]),
            "actor_id": str(row["actor_id"]),
            "summary": str(row["summary"]),
            "detail": _safe_json_loads(row["detail_json"], {}),
            "created_at": str(row["created_at"]),
        }

    def _row_to_link(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "incident_id": str(row["incident_id"]),
            "link_type": str(row["link_type"]),
            "target_id": str(row["target_id"]),
            "title": str(row["title"] or ""),
            "meta": _safe_json_loads(row["meta_json"], {}),
            "created_at": str(row["created_at"]),
        }

    def _row_to_lookup_table(self, row: sqlite3.Row) -> Dict[str, Any]:
        entries = _safe_json_loads(row["entries_json"], [])
        if not isinstance(entries, list):
            entries = []
        return {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "description": str(row["description"] or ""),
            "key_type": str(row["key_type"] or "mixed"),
            "entries": entries,
            "entry_count": len(entries),
            "is_seed": bool(row["is_seed"]),
            "updated_by": str(row["updated_by"] or "admin"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_automation_rule(self, row: sqlite3.Row) -> Dict[str, Any]:
        conds = _safe_json_loads(row["conditions_json"], [])
        acts = _safe_json_loads(row["actions_json"], [])
        return {
            "id": str(row["id"]),
            "name": str(row["name"]),
            "description": str(row["description"] or ""),
            "event_type": str(row["event_type"]),
            "enabled": bool(row["enabled"]),
            "priority": int(row["priority"] or 100),
            "conditions": conds if isinstance(conds, list) else [],
            "actions": acts if isinstance(acts, list) else [],
            "hit_count": int(row["hit_count"] or 0),
            "last_hit_at": row["last_hit_at"],
            "is_seed": bool(row["is_seed"]),
            "created_by": str(row["created_by"] or "admin"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _row_to_incident_task(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": str(row["id"]),
            "incident_id": str(row["incident_id"]),
            "title": str(row["title"]),
            "status": str(row["status"] or "pending"),
            "priority": str(row["priority"] or "P1"),
            "assignee": str(row["assignee"] or "admin"),
            "playbook_id": row["playbook_id"],
            "notes": str(row["notes"] or ""),
            "due_at": row["due_at"],
            "completed_at": row["completed_at"],
            "created_by": str(row["created_by"] or "admin"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    # ==================== Internal Helpers ====================

    def _append_timeline(
        self,
        conn: sqlite3.Connection,
        incident_id: str,
        *,
        event_type: str,
        actor_type: str,
        actor_id: str,
        summary: str,
        detail: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        row = conn.execute(
            "SELECT last_timeline_seq FROM incidents WHERE id = ?", (incident_id,)
        ).fetchone()
        next_seq = (int(row["last_timeline_seq"]) if row else 0) + 1
        now = _now_iso()
        tl_id = f"tl-{uuid.uuid4().hex[:10]}"
        conn.execute(
            """
            INSERT INTO incident_timeline (
                id, incident_id, seq, event_type, actor_type, actor_id,
                summary, detail_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tl_id,
                incident_id,
                next_seq,
                event_type,
                actor_type,
                actor_id,
                summary[:600],
                json.dumps(detail or {}, ensure_ascii=False),
                now,
            ),
        )
        conn.execute(
            "UPDATE incidents SET last_timeline_seq = ?, updated_at = ? WHERE id = ?",
            (next_seq, now, incident_id),
        )
        return {
            "id": tl_id,
            "incident_id": incident_id,
            "seq": next_seq,
            "event_type": event_type,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "summary": summary[:600],
            "detail": detail or {},
            "created_at": now,
        }

    def _merge_artifacts_conn(
        self,
        conn: sqlite3.Connection,
        incident_id: str,
        artifacts: List[Dict[str, Any]],
    ) -> int:
        if not artifacts:
            return 0
        now = _now_iso()
        inserted = 0
        for item in artifacts:
            atype = str(item.get("artifact_type") or item.get("type") or "").strip().lower()
            raw_val = str(item.get("value") or "").strip()
            if not raw_val or atype not in VALID_ARTIFACT_TYPES:
                continue
            norm, detected_internal = normalize_artifact_value(atype, raw_val)
            is_internal = 1 if (item.get("is_internal") or detected_internal) else 0
            source = str(item.get("source") or "auto_extracted").strip() or "auto_extracted"
            reputation = str(item.get("reputation") or "unknown").strip().lower()
            if reputation not in VALID_REPUTATIONS:
                reputation = "unknown"
            enrichment = item.get("enrichment") if isinstance(item.get("enrichment"), dict) else {}

            existing = conn.execute(
                """
                SELECT id, reputation, enrichment_json FROM incident_artifacts
                WHERE incident_id = ? AND artifact_type = ? AND normalized_value = ?
                """,
                (incident_id, atype, norm),
            ).fetchone()
            if existing:
                # Upgrade reputation or merge enrichment if richer info provided
                new_rep = reputation if (reputation != "unknown") else str(existing["reputation"])
                old_enr = _safe_json_loads(existing["enrichment_json"], {})
                merged_enr = {**old_enr, **enrichment} if enrichment else old_enr
                if new_rep != existing["reputation"] or enrichment:
                    conn.execute(
                        """
                        UPDATE incident_artifacts
                        SET reputation = ?, enrichment_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (new_rep, json.dumps(merged_enr, ensure_ascii=False), now, existing["id"]),
                    )
            else:
                art_id = f"art-{uuid.uuid4().hex[:10]}"
                conn.execute(
                    """
                    INSERT INTO incident_artifacts (
                        id, incident_id, artifact_type, value, normalized_value,
                        is_internal, source, reputation, enrichment_json,
                        first_seen_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        art_id,
                        incident_id,
                        atype,
                        raw_val[:500],
                        norm[:500],
                        is_internal,
                        source,
                        reputation,
                        json.dumps(enrichment, ensure_ascii=False),
                        now,
                        now,
                    ),
                )
                inserted += 1

        cnt_row = conn.execute(
            "SELECT COUNT(*) AS c FROM incident_artifacts WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        conn.execute(
            "UPDATE incidents SET ioc_count = ?, updated_at = ? WHERE id = ?",
            (int(cnt_row["c"]) if cnt_row else 0, now, incident_id),
        )
        return inserted

    def _add_link_conn(
        self,
        conn: sqlite3.Connection,
        incident_id: str,
        *,
        link_type: str,
        target_id: str,
        title: str = "",
        meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if link_type not in VALID_LINK_TYPES:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的关联类型 [{link_type}]")
        now = _now_iso()
        existing = conn.execute(
            "SELECT * FROM incident_links WHERE incident_id = ? AND link_type = ? AND target_id = ?",
            (incident_id, link_type, target_id),
        ).fetchone()
        if existing:
            if title or meta:
                merged_meta = {**_safe_json_loads(existing["meta_json"], {}), **(meta or {})}
                conn.execute(
                    "UPDATE incident_links SET title = ?, meta_json = ? WHERE id = ?",
                    (title or existing["title"], json.dumps(merged_meta, ensure_ascii=False), existing["id"]),
                )
                existing = conn.execute(
                    "SELECT * FROM incident_links WHERE id = ?", (existing["id"],)
                ).fetchone()
            return self._row_to_link(existing)

        lnk_id = f"lnk-{uuid.uuid4().hex[:10]}"
        conn.execute(
            """
            INSERT INTO incident_links (
                id, incident_id, link_type, target_id, title, meta_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                lnk_id,
                incident_id,
                link_type,
                target_id,
                (title or target_id)[:200],
                json.dumps(meta or {}, ensure_ascii=False),
                now,
            ),
        )
        row = conn.execute("SELECT * FROM incident_links WHERE id = ?", (lnk_id,)).fetchone()
        return self._row_to_link(row)

    def _get_pending_approvals_for_incident(
        self, conn: sqlite3.Connection, incident_id: str
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            "SELECT target_id FROM incident_links WHERE incident_id = ? AND link_type = 'playbook_run'",
            (incident_id,),
        ).fetchall()
        run_ids = [str(r["target_id"]) for r in rows]
        if not run_ids:
            return []
        placeholders = ",".join("?" for _ in run_ids)
        apr_rows = conn.execute(
            f"SELECT * FROM playbook_approvals WHERE run_id IN ({placeholders}) ORDER BY created_at DESC",
            tuple(run_ids),
        ).fetchall()
        return [self._storage._row_to_playbook_approval(r) for r in apr_rows]

    # ==================== Alerts API ====================

    def list_alerts(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        source: Optional[str] = None,
        incident_id: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            params.append(status)
        if severity and severity != "all":
            clauses.append("severity = ?")
            params.append(severity)
        if source and source != "all":
            clauses.append("source = ?")
            params.append(source)
        if incident_id:
            clauses.append("incident_id = ?")
            params.append(incident_id)
        if q:
            like = f"%{q.strip()}%"
            clauses.append("(title LIKE ? OR description LIKE ? OR asset LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR id LIKE ?)")
            params.extend([like, like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM alerts {where} ORDER BY last_seen_at DESC LIMIT ?",
                (*params, max(1, min(limit, 300))),
            ).fetchall()
            stats_rows = conn.execute(
                "SELECT status, COUNT(*) AS c FROM alerts GROUP BY status"
            ).fetchall()
        counts = {str(r["status"]): int(r["c"]) for r in stats_rows}
        return {
            "items": [self._row_to_alert(r) for r in rows],
            "summary": {
                "total": sum(counts.values()),
                "new": counts.get("new", 0),
                "acknowledged": counts.get("acknowledged", 0),
                "promoted": counts.get("promoted", 0),
                "suppressed": counts.get("suppressed", 0),
            },
        }

    def get_alert(self, alert_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到告警 [{alert_id}]")
        return self._row_to_alert(row)

    def ingest_alert(
        self,
        payload: Dict[str, Any],
        *,
        operator: str = "admin",
    ) -> Tuple[int, Dict[str, Any], bool, Optional[Dict[str, Any]]]:
        """
        Ingest an alert with fingerprint folding.
        Returns (http_status, alert_dict, folded_bool, auto_promoted_incident_or_None).
        """
        title = str(payload.get("title") or "").strip()
        if not title:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "告警标题 title 不能为空")

        source = str(payload.get("source") or "manual").strip().lower()
        if source not in VALID_ALERT_SOURCES:
            source = "webhook"
        severity = str(payload.get("severity") or "medium").strip().lower()
        if severity not in VALID_SEVERITIES:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的告警级别 [{severity}]")

        rule_id = str(payload.get("rule_id") or "").strip()
        rule_name = str(payload.get("rule_name") or "").strip()
        description = str(payload.get("description") or "").strip()
        asset = str(payload.get("asset") or "").strip()
        src_ip = str(payload.get("src_ip") or "").strip()
        dst_ip = str(payload.get("dst_ip") or "").strip()
        mitre_tactic = str(payload.get("mitre_tactic") or "").strip()
        mitre_technique = str(payload.get("mitre_technique") or "").strip()
        external_id = str(payload.get("external_id") or "").strip() or None
        raw_payload = payload.get("raw_payload") if isinstance(payload.get("raw_payload"), dict) else {}
        auto_promote = bool(payload.get("auto_promote", False))
        custom_id = str(payload.get("id") or "").strip()

        fingerprint = str(payload.get("fingerprint") or "").strip() or compute_alert_fingerprint(
            source, rule_id, asset, src_ip, dst_ip, title
        )

        iocs = extract_iocs(
            {
                "title": title,
                "description": description,
                "asset": asset,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "raw_payload": raw_payload,
            },
            source="alert",
        )
        now = _now_iso()

        # Apply automation rules on alert ingest
        rule_eval_record = {
            "source": source,
            "severity": severity,
            "asset": asset,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "mitre_technique": mitre_technique,
            "hit_count": 1,
        }

        with self._conn() as conn:
            suppress_by_rule = False
            rule_hits: List[str] = []
            matched_rules = self._run_rules_for_event_conn(conn, "alert_ingest", rule_eval_record)
            sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            for mr in matched_rules:
                rule_hits.append(mr["id"])
                for act in mr["actions"]:
                    atype = str(act.get("type") or "")
                    if atype == "suppress_alert":
                        suppress_by_rule = True
                    elif atype == "escalate_severity":
                        target_sev = str(act.get("value") or "high").strip().lower()
                        if target_sev in VALID_SEVERITIES and sev_rank.get(target_sev, 0) > sev_rank.get(severity, 0):
                            severity = target_sev
                    elif atype == "auto_promote":
                        auto_promote = True

            # Check active alert with same fingerprint for folding
            existing = conn.execute(
                """
                SELECT * FROM alerts
                WHERE fingerprint = ? AND status IN ('new', 'acknowledged')
                ORDER BY last_seen_at DESC LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
            if existing and not suppress_by_rule:
                old_iocs = _safe_json_loads(existing["extracted_iocs_json"], [])
                seen_k = {(x.get("artifact_type"), x.get("normalized_value")) for x in old_iocs if isinstance(x, dict)}
                merged_iocs = list(old_iocs)
                for x in iocs:
                    k = (x["artifact_type"], x["normalized_value"])
                    if k not in seen_k:
                        seen_k.add(k)
                        merged_iocs.append(x)
                new_hits = int(existing["hit_count"] or 1) + 1
                old_sev = str(existing["severity"] or "medium")
                merged_sev = severity if sev_rank.get(severity, 0) > sev_rank.get(old_sev, 0) else old_sev
                conn.execute(
                    """
                    UPDATE alerts
                    SET hit_count = ?, severity = ?, last_seen_at = ?, updated_at = ?, extracted_iocs_json = ?
                    WHERE id = ?
                    """,
                    (
                        new_hits,
                        merged_sev,
                        now,
                        now,
                        json.dumps(merged_iocs, ensure_ascii=False),
                        existing["id"],
                    ),
                )
                updated_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (existing["id"],)).fetchone()
                alert_dict = self._row_to_alert(updated_row)
                promoted_inc = None
                if auto_promote and not alert_dict.get("incident_id"):
                    promoted_inc, alert_dict = self.promote_alert(alert_dict["id"], operator=operator)
                return 200, alert_dict, True, promoted_inc

            init_status = "suppressed" if suppress_by_rule else "new"
            if rule_hits:
                raw_payload = {**raw_payload, "_matched_rule_ids": rule_hits}
            alert_id = custom_id or f"alt-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6]}"
            conn.execute(
                """
                INSERT INTO alerts (
                    id, external_id, fingerprint, source, rule_id, rule_name,
                    title, description, severity, status, asset, src_ip, dst_ip,
                    mitre_tactic, mitre_technique, hit_count, incident_id,
                    raw_payload_json, extracted_iocs_json,
                    first_seen_at, last_seen_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    external_id,
                    fingerprint,
                    source,
                    rule_id,
                    rule_name,
                    title[:300],
                    description[:4000],
                    severity,
                    init_status,
                    asset[:200],
                    src_ip[:120],
                    dst_ip[:120],
                    mitre_tactic[:120],
                    mitre_technique[:60],
                    1,
                    None,
                    json.dumps(raw_payload, ensure_ascii=False),
                    json.dumps(iocs, ensure_ascii=False),
                    now,
                    now,
                    now,
                    now,
                ),
            )
            created_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            alert_dict = self._row_to_alert(created_row)

        promoted_inc = None
        if auto_promote and alert_dict["status"] != "suppressed":
            promoted_inc, alert_dict = self.promote_alert(
                alert_dict["id"],
                dedup_key=str(payload.get("dedup_key") or "").strip() or None,
                operator=operator,
            )
        return 201, alert_dict, False, promoted_inc

    def update_alert(
        self,
        alert_id: str,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到告警 [{alert_id}]")
            cur_status = str(row["status"])
            next_status = cur_status
            if status is not None and status != cur_status:
                if status not in VALID_ALERT_STATUSES:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的告警状态 [{status}]")
                if status not in ALERT_TRANSITIONS.get(cur_status, set()):
                    raise_api_error(
                        400,
                        ErrorCode.BAD_REQUEST,
                        f"告警状态不支持从 [{cur_status}] 流转至 [{status}]",
                    )
                next_status = status

            next_sev = str(row["severity"])
            if severity is not None:
                if severity not in VALID_SEVERITIES:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的告警级别 [{severity}]")
                next_sev = severity

            now = _now_iso()
            conn.execute(
                "UPDATE alerts SET status = ?, severity = ?, updated_at = ? WHERE id = ?",
                (next_status, next_sev, now, alert_id),
            )
            updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return self._row_to_alert(updated)

    def promote_alert(
        self,
        alert_id: str,
        *,
        target_incident_id: Optional[str] = None,
        title: Optional[str] = None,
        category: Optional[str] = None,
        dedup_key: Optional[str] = None,
        operator: str = "admin",
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Promote an alert into a new incident or merge into an existing incident."""
        now = _now_iso()
        with self._conn() as conn:
            alt_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not alt_row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到告警 [{alert_id}]")
            alt = self._row_to_alert(alt_row)
            if alt["status"] == "promoted" and alt.get("incident_id"):
                raise_api_error(
                    409,
                    ErrorCode.CONFLICT,
                    f"告警 [{alert_id}] 已关联事件 [{alt['incident_id']}]，无需重复升级",
                )

            resolved_target_id = (target_incident_id or "").strip() or None
            if not resolved_target_id and dedup_key:
                match_inc = conn.execute(
                    """
                    SELECT id FROM incidents
                    WHERE dedup_key = ? AND status NOT IN ('closed', 'false_positive')
                    ORDER BY updated_at DESC LIMIT 1
                    """,
                    (dedup_key,),
                ).fetchone()
                if match_inc:
                    resolved_target_id = str(match_inc["id"])

            if resolved_target_id:
                inc_row = conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (resolved_target_id,)
                ).fetchone()
                if not inc_row:
                    raise_api_error(404, ErrorCode.NOT_FOUND, f"目标事件 [{resolved_target_id}] 不存在")
                inc = self._row_to_incident(inc_row)
                assets = list(dict.fromkeys([*inc["affected_assets"], *([alt["asset"]] if alt["asset"] else []), *([alt["src_ip"]] if alt["src_ip"] else [])]))
                mitres = list(dict.fromkeys([*inc["mitre_techniques"], *([alt["mitre_technique"]] if alt["mitre_technique"] else [])]))
                conn.execute(
                    "UPDATE alerts SET status = 'promoted', incident_id = ?, updated_at = ? WHERE id = ?",
                    (resolved_target_id, now, alert_id),
                )
                cnt_row = conn.execute(
                    "SELECT COUNT(*) AS c FROM alerts WHERE incident_id = ?", (resolved_target_id,)
                ).fetchone()
                conn.execute(
                    """
                    UPDATE incidents
                    SET affected_assets_json = ?, mitre_techniques_json = ?, alert_count = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        json.dumps(assets, ensure_ascii=False),
                        json.dumps(mitres, ensure_ascii=False),
                        int(cnt_row["c"]) if cnt_row else inc["alert_count"] + 1,
                        now,
                        resolved_target_id,
                    ),
                )
                added_iocs = self._merge_artifacts_conn(conn, resolved_target_id, alt["extracted_iocs"])
                self._append_timeline(
                    conn,
                    resolved_target_id,
                    event_type="alert_attached",
                    actor_type="user",
                    actor_id=operator,
                    summary=f"归并告警 [{alert_id}]（{alt['title']}），新增 {added_iocs} 项 IOC",
                    detail={"alert_id": alert_id, "added_iocs": added_iocs},
                )
                final_inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (resolved_target_id,)).fetchone()
                final_alt_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                return self._row_to_incident(final_inc_row), self._row_to_alert(final_alt_row)

            # Create a fresh incident from this alert
            inc_id = f"inc-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6]}"
            inc_title = (title or "").strip() or alt["title"]
            inc_cat = (category or "").strip().lower()
            if inc_cat not in VALID_CATEGORIES:
                if alt["source"] == "waf":
                    inc_cat = "web_attack"
                elif "c2" in inc_title.lower() or "隧道" in inc_title or "tunnel" in inc_title.lower():
                    inc_cat = "c2"
                else:
                    inc_cat = "intrusion"
            sev = alt["severity"]
            prio = SEVERITY_TO_PRIORITY.get(sev, "P2")
            assets = [x for x in dict.fromkeys([alt["asset"], alt["src_ip"]]) if x]
            mitres = [alt["mitre_technique"]] if alt["mitre_technique"] else []

            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, summary, category, severity, status, priority,
                    source_type, source_id, dedup_key,
                    affected_assets_json, mitre_techniques_json, tags_json,
                    assignee, verdict, verdict_confidence, verdict_json,
                    resolution_summary, alert_count, ioc_count, last_timeline_seq,
                    creator_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    inc_title[:300],
                    alt["description"][:4000],
                    inc_cat,
                    sev,
                    "open",
                    prio,
                    "alert",
                    alert_id,
                    dedup_key,
                    json.dumps(assets, ensure_ascii=False),
                    json.dumps(mitres, ensure_ascii=False),
                    json.dumps([alt["source"].upper()], ensure_ascii=False),
                    operator,
                    "pending",
                    None,
                    "{}",
                    "",
                    1,
                    0,
                    0,
                    operator,
                    now,
                    now,
                ),
            )
            conn.execute(
                "UPDATE alerts SET status = 'promoted', incident_id = ?, updated_at = ? WHERE id = ?",
                (inc_id, now, alert_id),
            )
            added_iocs = self._merge_artifacts_conn(conn, inc_id, alt["extracted_iocs"])
            self._append_timeline(
                conn,
                inc_id,
                event_type="created",
                actor_type="user",
                actor_id=operator,
                summary=f"由告警 [{alert_id}] 升级创建安全事件，自动提取 {added_iocs} 项 IOC",
                detail={"alert_id": alert_id, "added_iocs": added_iocs},
            )
            self._apply_incident_created_rules_conn(conn, inc_id)
            final_inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
            final_alt_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return self._row_to_incident(final_inc_row), self._row_to_alert(final_alt_row)

    # ==================== Incidents API ====================

    def list_incidents(
        self,
        *,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        verdict: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 100,
    ) -> Dict[str, Any]:
        clauses: List[str] = []
        params: List[Any] = []
        if status and status != "all":
            if status == "active":
                clauses.append("status NOT IN ('closed', 'false_positive')")
            else:
                clauses.append("status = ?")
                params.append(status)
        if severity and severity != "all":
            clauses.append("severity = ?")
            params.append(severity)
        if verdict and verdict != "all":
            clauses.append("verdict = ?")
            params.append(verdict)
        if q:
            like = f"%{q.strip()}%"
            clauses.append("(title LIKE ? OR summary LIKE ? OR id LIKE ? OR affected_assets_json LIKE ?)")
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM incidents {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(limit, 300))),
            ).fetchall()

            # Compute KPI summary
            open_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM incidents WHERE status NOT IN ('closed', 'false_positive')"
            ).fetchone()["c"]
            crit_high_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM incidents WHERE status NOT IN ('closed', 'false_positive') AND severity IN ('critical', 'high')"
            ).fetchone()["c"]
            new_alert_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM alerts WHERE status = 'new'"
            ).fetchone()["c"]

            # Pending approvals map per incident
            pending_apr_rows = conn.execute(
                """
                SELECT l.incident_id, COUNT(a.id) AS c
                FROM incident_links l
                JOIN playbook_approvals a ON a.run_id = l.target_id
                WHERE l.link_type = 'playbook_run' AND a.status = 'pending'
                GROUP BY l.incident_id
                """
            ).fetchall()
            pending_map = {str(r["incident_id"]): int(r["c"]) for r in pending_apr_rows}

        items: List[Dict[str, Any]] = []
        for r in rows:
            inc = self._row_to_incident(r)
            inc["pending_approval_count"] = pending_map.get(inc["id"], 0)
            items.append(inc)

        return {
            "items": items,
            "summary": {
                "total_open": int(open_cnt or 0),
                "critical_high": int(crit_high_cnt or 0),
                "pending_approvals": sum(pending_map.values()),
                "new_alerts": int(new_alert_cnt or 0),
            },
        }

    def create_incident(
        self,
        payload: Dict[str, Any],
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        title = str(payload.get("title") or "").strip()
        if not title:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "事件标题 title 不能为空")
        summary = str(payload.get("summary") or "").strip()
        category = str(payload.get("category") or "intrusion").strip().lower()
        if category not in VALID_CATEGORIES:
            category = "other"
        severity = str(payload.get("severity") or "high").strip().lower()
        if severity not in VALID_SEVERITIES:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的事件级别 [{severity}]")
        priority = str(payload.get("priority") or SEVERITY_TO_PRIORITY.get(severity, "P2")).strip().upper()
        if priority not in VALID_PRIORITIES:
            priority = SEVERITY_TO_PRIORITY.get(severity, "P2")

        source_type = str(payload.get("source_type") or "manual").strip().lower()
        source_id = str(payload.get("source_id") or "").strip() or None
        dedup_key = str(payload.get("dedup_key") or "").strip() or None
        affected_assets = [str(x).strip() for x in (payload.get("affected_assets") or []) if str(x).strip()]
        mitre_techniques = [str(x).strip() for x in (payload.get("mitre_techniques") or []) if str(x).strip()]
        tags = [str(x).strip() for x in (payload.get("tags") or []) if str(x).strip()]
        assignee = str(payload.get("assignee") or operator or "admin").strip()
        custom_id = str(payload.get("id") or "").strip()
        inc_id = custom_id or f"inc-{datetime.now().strftime('%Y%m%d')}-{uuid.uuid4().hex[:6]}"
        now = _now_iso()

        auto_iocs = extract_iocs(
            {
                "title": title,
                "summary": summary,
                "affected_assets": affected_assets,
                "raw_text": payload.get("raw_text") or "",
            },
            source="auto_extracted",
        )
        manual_iocs = payload.get("artifacts") if isinstance(payload.get("artifacts"), list) else []

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    id, title, summary, category, severity, status, priority,
                    source_type, source_id, dedup_key,
                    affected_assets_json, mitre_techniques_json, tags_json,
                    assignee, verdict, verdict_confidence, verdict_json,
                    resolution_summary, alert_count, ioc_count, last_timeline_seq,
                    creator_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    title[:300],
                    summary[:8000],
                    category,
                    severity,
                    "open",
                    priority,
                    source_type,
                    source_id,
                    dedup_key,
                    json.dumps(affected_assets, ensure_ascii=False),
                    json.dumps(mitre_techniques, ensure_ascii=False),
                    json.dumps(tags, ensure_ascii=False),
                    assignee,
                    "pending",
                    None,
                    "{}",
                    "",
                    0,
                    0,
                    0,
                    operator,
                    now,
                    now,
                ),
            )
            added_iocs = self._merge_artifacts_conn(conn, inc_id, [*auto_iocs, *manual_iocs])
            if source_type in VALID_LINK_TYPES and source_id:
                self._add_link_conn(
                    conn,
                    inc_id,
                    link_type=source_type,
                    target_id=source_id,
                    title=f"来源 {source_type}: {source_id}",
                    meta={"origin": True},
                )
            self._append_timeline(
                conn,
                inc_id,
                event_type="created",
                actor_type="user",
                actor_id=operator,
                summary=f"创建安全事件（来源：{source_type}），自动提取 {added_iocs} 项 IOC",
                detail={"source_type": source_type, "source_id": source_id, "added_iocs": added_iocs},
            )
            self._apply_incident_created_rules_conn(conn, inc_id)
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (inc_id,)).fetchone()
        return self._row_to_incident(row)

    def get_incident_detail(self, incident_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc_row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")

            alert_rows = conn.execute(
                "SELECT * FROM alerts WHERE incident_id = ? ORDER BY last_seen_at DESC",
                (incident_id,),
            ).fetchall()
            art_rows = conn.execute(
                "SELECT * FROM incident_artifacts WHERE incident_id = ? ORDER BY is_internal ASC, updated_at DESC",
                (incident_id,),
            ).fetchall()
            # Cross-incident correlation count per normalized_value
            norm_vals = list({str(r["normalized_value"]) for r in art_rows})
            rel_counts: Dict[str, int] = {}
            if norm_vals:
                placeholders = ",".join("?" for _ in norm_vals)
                cnt_rows = conn.execute(
                    f"""
                    SELECT normalized_value, COUNT(DISTINCT incident_id) AS c
                    FROM incident_artifacts
                    WHERE normalized_value IN ({placeholders}) AND incident_id != ?
                    GROUP BY normalized_value
                    """,
                    (*norm_vals, incident_id),
                ).fetchall()
                rel_counts = {str(r["normalized_value"]): int(r["c"]) for r in cnt_rows}

            tl_rows = conn.execute(
                "SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY seq ASC",
                (incident_id,),
            ).fetchall()
            link_rows = conn.execute(
                "SELECT * FROM incident_links WHERE incident_id = ? ORDER BY created_at DESC",
                (incident_id,),
            ).fetchall()
            task_rows = conn.execute(
                "SELECT * FROM incident_tasks WHERE incident_id = ? ORDER BY CASE status WHEN 'done' THEN 2 WHEN 'in_progress' THEN 0 ELSE 1 END, created_at ASC",
                (incident_id,),
            ).fetchall()
            approvals = self._get_pending_approvals_for_incident(conn, incident_id)

        inc = self._row_to_incident(inc_row)
        inc["pending_approval_count"] = sum(1 for a in approvals if a.get("status") == "pending")
        return {
            "incident": inc,
            "alerts": [self._row_to_alert(r) for r in alert_rows],
            "artifacts": [
                self._row_to_artifact(r, related_count=rel_counts.get(str(r["normalized_value"]), 0))
                for r in art_rows
            ],
            "timeline": [self._row_to_timeline(r) for r in tl_rows],
            "links": [self._row_to_link(r) for r in link_rows],
            "tasks": [self._row_to_incident_task(r) for r in task_rows],
            "approvals": approvals,
        }

    def update_incident(
        self,
        incident_id: str,
        patch: Dict[str, Any],
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        now = _now_iso()
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            inc = self._row_to_incident(row)

            updates: Dict[str, Any] = {}
            tl_events: List[Tuple[str, str, Dict[str, Any]]] = []

            if "status" in patch and patch["status"] is not None:
                next_status = str(patch["status"]).strip().lower()
                if next_status not in VALID_INCIDENT_STATUSES:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的事件状态 [{next_status}]")
                cur_status = inc["status"]
                if next_status != cur_status:
                    allowed = INCIDENT_TRANSITIONS.get(cur_status, set())
                    if next_status not in allowed:
                        raise_api_error(
                            400,
                            ErrorCode.BAD_REQUEST,
                            f"事件状态不允许从 [{cur_status}] 直接流转至 [{next_status}]",
                        )
                    updates["status"] = next_status
                    if next_status == "resolved":
                        updates["resolved_at"] = now
                    elif next_status in ("closed", "false_positive"):
                        updates["closed_at"] = now
                    elif next_status == "triaging" and cur_status in ("closed", "false_positive", "resolved"):
                        updates["closed_at"] = None
                    tl_events.append(
                        (
                            "status_changed",
                            f"事件状态从 {cur_status} 流转至 {next_status}",
                            {"from": cur_status, "to": next_status},
                        )
                    )

            if "severity" in patch and patch["severity"] is not None:
                next_sev = str(patch["severity"]).strip().lower()
                if next_sev not in VALID_SEVERITIES:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的事件级别 [{next_sev}]")
                if next_sev != inc["severity"]:
                    updates["severity"] = next_sev
                    if "priority" not in patch:
                        updates["priority"] = SEVERITY_TO_PRIORITY.get(next_sev, inc["priority"])
                    tl_events.append(
                        (
                            "severity_changed",
                            f"事件级别调整：{inc['severity']} → {next_sev}",
                            {"from": inc["severity"], "to": next_sev},
                        )
                    )

            if "priority" in patch and patch["priority"] is not None:
                prio = str(patch["priority"]).strip().upper()
                if prio in VALID_PRIORITIES:
                    updates["priority"] = prio

            if "category" in patch and patch["category"] is not None:
                cat = str(patch["category"]).strip().lower()
                if cat in VALID_CATEGORIES:
                    updates["category"] = cat

            for text_col in ("title", "summary", "assignee", "resolution_summary"):
                if text_col in patch and patch[text_col] is not None:
                    updates[text_col] = str(patch[text_col]).strip()

            if "tags" in patch and isinstance(patch["tags"], list):
                updates["tags_json"] = json.dumps(
                    [str(x).strip() for x in patch["tags"] if str(x).strip()], ensure_ascii=False
                )
            if "affected_assets" in patch and isinstance(patch["affected_assets"], list):
                updates["affected_assets_json"] = json.dumps(
                    [str(x).strip() for x in patch["affected_assets"] if str(x).strip()], ensure_ascii=False
                )

            if updates:
                updates["updated_at"] = now
                set_clause = ", ".join(f"{col} = ?" for col in updates.keys())
                conn.execute(
                    f"UPDATE incidents SET {set_clause} WHERE id = ?",
                    (*updates.values(), incident_id),
                )

            for ev_type, ev_summary, ev_detail in tl_events:
                self._append_timeline(
                    conn,
                    incident_id,
                    event_type=ev_type,
                    actor_type="user",
                    actor_id=operator,
                    summary=ev_summary,
                    detail=ev_detail,
                )

            # Extract any new IOCs if summary or resolution_summary changed
            extra_text = " ".join(
                [str(patch.get("summary") or ""), str(patch.get("resolution_summary") or "")]
            ).strip()
            if extra_text:
                new_iocs = extract_iocs(extra_text, source="auto_extracted")
                self._merge_artifacts_conn(conn, incident_id, new_iocs)

            updated_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(updated_row)

    def add_comment(
        self,
        incident_id: str,
        *,
        content: str,
        operator: str = "admin",
        actor_type: str = "user",
        event_type: str = "comment",
    ) -> Dict[str, Any]:
        body = (content or "").strip()
        if not body:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "评论内容不能为空")
        with self._conn() as conn:
            exists = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not exists:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            extracted = extract_iocs(body, source="auto_extracted")
            added = self._merge_artifacts_conn(conn, incident_id, extracted)
            tl = self._append_timeline(
                conn,
                incident_id,
                event_type=event_type,
                actor_type=actor_type,
                actor_id=operator,
                summary=body,
                detail={"extracted_iocs_added": added},
            )
        return {"timeline_entry": tl, "extracted_iocs_added": added}

    def is_verdict_human_locked(self, incident_id: str) -> bool:
        """Return True if an analyst has already manually set/overridden the top verdict."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT verdict, verdict_json FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()
        if not row:
            return False
        verdict_val = str(row["verdict"] or "pending")
        vd = _safe_json_loads(row["verdict_json"], {})
        return verdict_val != "pending" and str(vd.get("source_type") or "") == "user"

    def add_followup_note(
        self,
        incident_id: str,
        *,
        content: str,
        note_type: str = "manual_note",
        title: str = "",
        operator: str = "admin",
        actor_type: str = "user",
        source_type: Optional[str] = None,
        source_id: Optional[str] = None,
        verdict_candidate: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append a structured human or agent follow-up note without 600-char content truncation."""
        body = (content or "").strip()
        if not body:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "跟进说明内容不能为空")
        if len(body) > 12000:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "跟进说明内容长度不能超过 12000 字符")

        clean_note_type = (note_type or "manual_note").strip().lower()
        if clean_note_type not in VALID_FOLLOWUP_NOTE_TYPES:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"不支持的跟进类型 [{clean_note_type}]，允许值：manual_note / triage_result / remediation_result / handoff",
            )

        clean_actor_type = (actor_type or "user").strip().lower()
        if clean_actor_type not in VALID_NOTE_ACTOR_TYPES:
            clean_actor_type = "user"

        clean_source_type = (source_type or "").strip().lower() or None
        if clean_source_type and clean_source_type not in VALID_NOTE_SOURCE_TYPES:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的来源类型 [{clean_source_type}]")
        clean_source_id = (source_id or "").strip()[:160] or None
        clean_title = (title or "").strip()[:200]
        clean_operator = (operator or "admin").strip()[:120] or "admin"

        event_type = FOLLOWUP_NOTE_EVENT_MAP[clean_note_type]
        label = FOLLOWUP_NOTE_LABEL_MAP[clean_note_type]
        first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), body)
        summary_text = f"[{label}] {clean_title}：{first_line}" if clean_title else f"[{label}] {first_line}"

        with self._conn() as conn:
            exists = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not exists:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")

            extracted = extract_iocs({"title": clean_title, "content": body}, source="auto_extracted")
            added = self._merge_artifacts_conn(conn, incident_id, extracted)

            if clean_source_type in VALID_LINK_TYPES and clean_source_id:
                self._add_link_conn(
                    conn,
                    incident_id,
                    link_type=clean_source_type,
                    target_id=clean_source_id,
                    title=clean_title or f"来源 {clean_source_type}: {clean_source_id}",
                    meta={"via_followup_note": True, "note_type": clean_note_type},
                )

            detail_payload: Dict[str, Any] = {
                "is_followup": True,
                "note_type": clean_note_type,
                "title": clean_title,
                "full_content": body,
                "extracted_iocs_added": added,
            }
            if clean_source_type:
                detail_payload["source_type"] = clean_source_type
            if clean_source_id:
                detail_payload["source_id"] = clean_source_id
            if isinstance(verdict_candidate, dict) and verdict_candidate.get("verdict"):
                detail_payload["verdict_candidate"] = verdict_candidate
            if isinstance(metadata, dict) and metadata:
                detail_payload["metadata"] = metadata

            tl = self._append_timeline(
                conn,
                incident_id,
                event_type=event_type,
                actor_type=clean_actor_type,
                actor_id=clean_operator,
                summary=summary_text,
                detail=detail_payload,
            )
        return {"timeline_entry": tl, "extracted_iocs_added": added}

    def upsert_artifacts(
        self,
        incident_id: str,
        artifacts: List[Dict[str, Any]],
        *,
        operator: str = "admin",
        actor_type: str = "user",
    ) -> Dict[str, Any]:
        with self._conn() as conn:
            exists = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not exists:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            added = self._merge_artifacts_conn(conn, incident_id, artifacts)
            if artifacts:
                self._append_timeline(
                    conn,
                    incident_id,
                    event_type="ioc_extracted",
                    actor_type=actor_type,
                    actor_id=operator,
                    summary=f"更新/补充 {len(artifacts)} 项 IOC 证据（新增 {added} 项）",
                    detail={"submitted": len(artifacts), "added": added},
                )
            art_rows = conn.execute(
                "SELECT * FROM incident_artifacts WHERE incident_id = ? ORDER BY is_internal ASC, updated_at DESC",
                (incident_id,),
            ).fetchall()
        return {"added": added, "items": [self._row_to_artifact(r) for r in art_rows]}

    def update_verdict(
        self,
        incident_id: str,
        verdict_payload: Dict[str, Any],
        *,
        operator: str = "incident-triage",
        actor_type: str = "agent",
    ) -> Dict[str, Any]:
        verdict_val = str(verdict_payload.get("verdict") or "").strip().lower()
        if verdict_val not in VALID_VERDICTS:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的研判结论 [{verdict_val}]")
        summary = str(verdict_payload.get("summary") or "").strip()
        if not summary:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "研判摘要 summary 不能为空")

        confidence_raw = verdict_payload.get("confidence")
        confidence: Optional[float] = None
        if confidence_raw is not None:
            try:
                confidence = max(0.0, min(1.0, float(confidence_raw)))
            except Exception:
                confidence = None

        rec_sev = str(verdict_payload.get("recommended_severity") or "").strip().lower()
        if rec_sev not in VALID_SEVERITIES:
            rec_sev = ""
        evidence = [str(x).strip() for x in (verdict_payload.get("evidence") or []) if str(x).strip()]
        rec_actions = [
            str(x).strip() for x in (verdict_payload.get("recommended_actions") or []) if str(x).strip()
        ]

        now = _now_iso()
        verdict_doc = {
            "verdict": verdict_val,
            "confidence": confidence,
            "recommended_severity": rec_sev or None,
            "summary": summary[:2000],
            "evidence": evidence[:20],
            "recommended_actions": rec_actions[:20],
            "source_type": str(verdict_payload.get("source_type") or actor_type),
            "source_id": verdict_payload.get("source_id"),
            "agent": str(verdict_payload.get("agent") or operator),
            "updated_at": now,
        }

        with self._conn() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            cur_status = str(row["status"])
            next_status = "triaging" if cur_status == "open" else cur_status

            conn.execute(
                """
                UPDATE incidents
                SET verdict = ?, verdict_confidence = ?, verdict_json = ?, status = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    verdict_val,
                    confidence,
                    json.dumps(verdict_doc, ensure_ascii=False),
                    next_status,
                    now,
                    incident_id,
                ),
            )
            # Extract IOCs from summary + explicit extracted_iocs
            extra_iocs = extract_iocs({"summary": summary, "evidence": evidence}, source="agent")
            explicit_iocs = verdict_payload.get("extracted_iocs") or []
            if isinstance(explicit_iocs, list):
                for item in explicit_iocs:
                    if isinstance(item, dict) and item.get("value"):
                        extra_iocs.append(
                            {
                                "artifact_type": str(item.get("artifact_type") or item.get("type") or "ipv4").lower(),
                                "value": str(item["value"]),
                                "reputation": str(item.get("reputation") or "suspicious").lower(),
                                "source": "agent",
                            }
                        )
            added_iocs = self._merge_artifacts_conn(conn, incident_id, extra_iocs)
            conf_str = f"（置信度 {int(confidence * 100)}%）" if confidence is not None else ""
            self._append_timeline(
                conn,
                incident_id,
                event_type="verdict_updated",
                actor_type=actor_type,
                actor_id=operator,
                summary=f"更新研判结论：{verdict_val}{conf_str} — {summary[:240]}",
                detail={"verdict": verdict_val, "confidence": confidence, "added_iocs": added_iocs},
            )
            updated_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return self._row_to_incident(updated_row)

    def add_link(
        self,
        incident_id: str,
        *,
        link_type: str,
        target_id: str,
        title: str = "",
        meta: Optional[Dict[str, Any]] = None,
        operator: str = "admin",
        actor_type: str = "user",
        auto_advance_status: Optional[str] = None,
        timeline_summary: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            lnk = self._add_link_conn(
                conn,
                incident_id,
                link_type=link_type,
                target_id=target_id,
                title=title,
                meta=meta,
            )
            cur_status = str(row["status"])
            if auto_advance_status and auto_advance_status in INCIDENT_TRANSITIONS.get(cur_status, set()):
                conn.execute(
                    "UPDATE incidents SET status = ?, updated_at = ? WHERE id = ?",
                    (auto_advance_status, _now_iso(), incident_id),
                )
            self._append_timeline(
                conn,
                incident_id,
                event_type="playbook_triggered" if link_type == "playbook_run" else "link_added",
                actor_type=actor_type,
                actor_id=operator,
                summary=timeline_summary or f"关联 {link_type}：{title or target_id}",
                detail={"link_type": link_type, "target_id": target_id},
            )
        return lnk

    # ==================== Cross-Engine Sync Callbacks ====================

    def find_incident_ids_by_link(self, link_type: str, target_id: str) -> List[str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT incident_id FROM incident_links WHERE link_type = ? AND target_id = ?",
                (link_type, target_id),
            ).fetchall()
        return [str(r["incident_id"]) for r in rows]

    def on_playbook_approval_created(self, run_id: str, approval_record: Dict[str, Any]) -> None:
        inc_ids = self.find_incident_ids_by_link("playbook_run", run_id)
        if not inc_ids:
            return
        apr_id = str(approval_record.get("id") or "")
        summary = str(approval_record.get("action_summary") or "剧本高危节点等待审批")
        with self._conn() as conn:
            for inc_id in inc_ids:
                self._add_link_conn(
                    conn,
                    inc_id,
                    link_type="approval",
                    target_id=apr_id,
                    title=summary[:120],
                    meta={"run_id": run_id, "status": "pending"},
                )
                self._append_timeline(
                    conn,
                    inc_id,
                    event_type="approval_required",
                    actor_type="playbook",
                    actor_id=str(approval_record.get("playbook_id") or "playbook"),
                    summary=f"处置剧本挂起等待人工审批：{summary}",
                    detail={"run_id": run_id, "approval_id": apr_id},
                )

    def on_playbook_approval_decided(self, run_id: str, approval_record: Dict[str, Any]) -> None:
        inc_ids = self.find_incident_ids_by_link("playbook_run", run_id)
        if not inc_ids:
            return
        apr_id = str(approval_record.get("id") or "")
        decision = str(approval_record.get("status") or "")
        decided_by = str(approval_record.get("decided_by") or "admin")
        comment = str(approval_record.get("decision_comment") or "")
        label = "已批准" if decision == "approved" else "已驳回"
        with self._conn() as conn:
            for inc_id in inc_ids:
                self._append_timeline(
                    conn,
                    inc_id,
                    event_type="approval_decided",
                    actor_type="user",
                    actor_id=decided_by,
                    summary=f"审批单 [{apr_id}] {label}{f'（意见：{comment}）' if comment else ''}",
                    detail={"run_id": run_id, "approval_id": apr_id, "decision": decision, "comment": comment},
                )

    def on_playbook_run_finished(
        self,
        run_id: str,
        status: str,
        playbook_name: str = "",
        *,
        context: Optional[Dict[str, Any]] = None,
        error_message: str = "",
    ) -> None:
        inc_ids = self.find_incident_ids_by_link("playbook_run", run_id)
        if not inc_ids:
            return
        ctx = context if isinstance(context, dict) else {}
        vars_map = ctx.get("variables") if isinstance(ctx.get("variables"), dict) else {}
        nodes_map = ctx.get("nodes") if isinstance(ctx.get("nodes"), dict) else {}

        status_label = "执行成功" if status == "succeeded" else ("执行失败" if status == "failed" else status)
        pb_label = playbook_name or run_id
        lines = [f"剧本「{pb_label}」({run_id}) {status_label}。"]

        target_bits: List[str] = []
        for k, cn in (("src_ip", "来源IP"), ("host", "受影响主机"), ("ioc", "处置IOC")):
            v = vars_map.get(k)
            if v:
                target_bits.append(f"{cn}: {v}")
        ioc_list = vars_map.get("ioc_list")
        if isinstance(ioc_list, list) and ioc_list:
            target_bits.append(f"批量IOC({len(ioc_list)}项): {', '.join(str(x) for x in ioc_list[:8])}")
        if target_bits:
            lines.append("处置对象：" + " | ".join(target_bits))

        if nodes_map:
            lines.append("关键节点产出：")
            shown = 0
            for nid, nout in nodes_map.items():
                if shown >= 8:
                    break
                if isinstance(nout, dict):
                    brief = (
                        nout.get("summary")
                        or nout.get("message")
                        or nout.get("action_summary")
                        or nout.get("decision")
                        or nout.get("status")
                    )
                    if not brief:
                        brief = json.dumps(nout, ensure_ascii=False)[:180]
                    lines.append(f"- `{nid}`: {str(brief)[:220]}")
                    shown += 1
                elif nout is not None:
                    lines.append(f"- `{nid}`: {str(nout)[:220]}")
                    shown += 1

        if error_message:
            lines.append(f"异常原因：{error_message[:500]}")

        full_body = "\n".join(lines)
        for inc_id in inc_ids:
            try:
                self.add_followup_note(
                    inc_id,
                    content=full_body,
                    note_type="remediation_result",
                    title=f"剧本处置回执 · {pb_label} ({status_label})",
                    operator=pb_label,
                    actor_type="playbook",
                    source_type="playbook_run",
                    source_id=run_id,
                    metadata={"run_id": run_id, "status": status, "node_count": len(nodes_map)},
                )
            except Exception:
                continue

    # ==================== Context & KB Builders ====================

    def build_deeplink_context(self, incident_id: str) -> Dict[str, str]:
        detail = self.get_incident_detail(incident_id)
        inc = detail["incident"]
        arts = detail["artifacts"]
        alerts = detail["alerts"]
        lines = [
            f"### 关联安全事件上下文（{inc['id']}）",
            f"- **事件标题**：{inc['title']}",
            f"- **级别 / 优先级 / 状态**：{inc['severity'].upper()} / {inc['priority']} / {inc['status']}",
            f"- **事件分类**：{inc['category']}",
        ]
        if inc["affected_assets"]:
            lines.append(f"- **受影响资产**：`{', '.join(inc['affected_assets'])}`")
        if inc["mitre_techniques"]:
            lines.append(f"- **ATT&CK 技战术**：`{', '.join(inc['mitre_techniques'])}`")
        if inc["summary"]:
            lines.append(f"- **事件摘要**：{inc['summary']}")
        if inc["verdict"] != "pending" and inc["verdict_detail"]:
            vd = inc["verdict_detail"]
            lines.append(
                f"- **当前研判结论**：{inc['verdict']}（置信度 {vd.get('confidence')}）— {vd.get('summary', '')}"
            )
        if arts:
            ioc_preview = ", ".join(
                f"`{a['value']}`({a['artifact_type']}/{a['reputation']})" for a in arts[:12]
            )
            lines.append(f"- **已提取 IOC（共 {len(arts)} 项）**：{ioc_preview}")
        if alerts:
            lines.append(f"- **关联原始告警（共 {len(alerts)} 条）**：" + "; ".join(a["title"] for a in alerts[:5]))
        lines.append("- **请协助**：结合以上事件证据与授权工具/知识库开展深入研判，并输出结构化发现与处置建议。")
        return {
            "title": f"事件研判 · {inc['title']}"[:60],
            "context_markdown": "\n".join(lines),
        }

    def build_kb_archive_markdown(self, incident_id: str) -> Tuple[str, str]:
        detail = self.get_incident_detail(incident_id)
        inc = detail["incident"]
        arts = detail["artifacts"]
        alerts = detail["alerts"]
        timeline = detail["timeline"]
        vd = inc.get("verdict_detail") or {}

        filename = f"incident-{inc['id']}-postmortem.md"
        lines = [
            f"# 安全事件复盘报告：{inc['title']}",
            "",
            f"- **事件编号**：`{inc['id']}`",
            f"- **严重等级 / 优先级**：{inc['severity'].upper()} / {inc['priority']}",
            f"- **当前状态**：{inc['status']}",
            f"- **分类**：{inc['category']}",
            f"- **受影响资产**：{', '.join(inc['affected_assets']) or '无'}",
            f"- **ATT&CK 技战术**：{', '.join(inc['mitre_techniques']) or '无'}",
            f"- **创建时间**：{inc['created_at']}",
            f"- **更新时间**：{inc['updated_at']}",
            "",
            "## 1. 事件概述",
            inc["summary"] or "（无详细描述）",
            "",
            "## 2. 研判结论（Agent Verdict）",
            f"- **结论**：`{inc['verdict']}`（置信度：{inc['verdict_confidence'] if inc['verdict_confidence'] is not None else '未评估'}）",
            f"- **研判摘要**：{vd.get('summary') or '暂无'}",
        ]
        if vd.get("evidence"):
            lines.append("- **关键证据**：")
            for ev in vd["evidence"]:
                lines.append(f"  - {ev}")
        if vd.get("recommended_actions"):
            lines.append("- **处置建议**：")
            for act in vd["recommended_actions"]:
                lines.append(f"  - {act}")

        lines.extend(["", f"## 3. IOC 证据清单（共 {len(arts)} 项）"])
        if arts:
            lines.append("| 类型 | 指标值 | 内外网 | 信誉 | 来源 |")
            lines.append("| :--- | :--- | :---: | :---: | :--- |")
            for a in arts:
                scope = "内网" if a["is_internal"] else "外网"
                lines.append(
                    f"| `{a['artifact_type']}` | `{a['value']}` | {scope} | `{a['reputation']}` | {a['source']} |"
                )
        else:
            lines.append("（无提取指标）")

        lines.extend(["", f"## 4. 关联告警（共 {len(alerts)} 条）"])
        for a in alerts:
            lines.append(
                f"- `{a['id']}` [{a['source'].upper()}/{a['severity']}] {a['title']}（命中 {a['hit_count']} 次）"
            )

        followup_entries = [
            tl
            for tl in timeline
            if tl.get("event_type")
            in {"followup_note", "triage_note", "remediation_note", "handoff_note", "comment", "agent_finding"}
            or (isinstance(tl.get("detail"), dict) and tl["detail"].get("is_followup"))
        ]
        lines.extend(["", f"## 5. 跟进说明与人机处置记录（共 {len(followup_entries)} 条）"])
        if followup_entries:
            for tl in followup_entries:
                det = tl.get("detail") if isinstance(tl.get("detail"), dict) else {}
                ntype = str(det.get("note_type") or ("triage_result" if tl.get("event_type") == "agent_finding" else "manual_note"))
                nlabel = FOLLOWUP_NOTE_LABEL_MAP.get(ntype, "跟进记录")
                ntitle = str(det.get("title") or "").strip()
                nbody = str(det.get("full_content") or tl.get("summary") or "").strip()
                header = f"### `#{tl['seq']}` [{nlabel}] {ntitle or ''} ({tl['actor_type']}:{tl['actor_id']} · {tl['created_at']})"
                lines.extend(["", header.strip(), nbody])
        else:
            lines.append("（暂无跟进说明）")

        tasks = detail.get("tasks") or []
        lines.extend(["", f"## 6. 处置清单（共 {len(tasks)} 项）"])
        if tasks:
            for tk in tasks:
                mark = "x" if tk.get("status") == "done" else " "
                pb = f"（剧本 `{tk['playbook_id']}`）" if tk.get("playbook_id") else ""
                lines.append(f"- [{mark}] [{tk.get('priority', 'P1')}] {tk.get('title', '')}{pb}")
        else:
            lines.append("（暂无处置清单项）")

        lines.extend(["", "## 7. 根因与结案总结", inc["resolution_summary"] or "（暂未填写根因总结）"])

        lines.extend(["", "## 8. 完整审计时间线"])
        for tl in timeline:
            lines.append(f"- `#{tl['seq']}` [{tl['created_at']}] ({tl['actor_type']}:{tl['actor_id']}) {tl['summary']}")

        return filename, "\n".join(lines) + "\n"

    # ==================== P1: Cross-Incident Artifact Lookup & Batch Operations ====================

    def find_incidents_by_artifact(
        self,
        value: str,
        *,
        artifact_type: Optional[str] = None,
        exclude_incident_id: Optional[str] = None,
        limit: int = 20,
    ) -> Dict[str, Any]:
        raw_val = (value or "").strip()
        if not raw_val:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "IOC 指标值 value 不能为空")
        if len(raw_val) > 512:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "IOC 指标值长度不能超过 512 字符")

        clean_type = (artifact_type or "").strip().lower()
        norm_val, _ = normalize_artifact_value(clean_type, raw_val)
        candidates = list(
            dict.fromkeys(
                [v for v in (norm_val, norm_val.lower(), norm_val.upper(), raw_val, raw_val.lower(), raw_val.upper()) if v]
            )
        )
        limit_clamped = max(1, min(100, int(limit or 20)))

        clauses = [f"a.normalized_value IN ({','.join('?' for _ in candidates)})"]
        params: List[Any] = [*candidates]

        if clean_type:
            clauses.append("a.artifact_type = ?")
            params.append(clean_type)
        if exclude_incident_id and exclude_incident_id.strip():
            clauses.append("a.incident_id != ?")
            params.append(exclude_incident_id.strip())

        where_sql = " AND ".join(clauses)
        params.append(limit_clamped * 2)

        with self._conn() as conn:
            rows = conn.execute(
                f"""
                SELECT
                    i.id,
                    i.title,
                    i.category,
                    i.severity,
                    i.priority,
                    i.status,
                    i.verdict,
                    i.verdict_confidence,
                    i.updated_at,
                    a.artifact_type,
                    a.value AS matched_value,
                    a.reputation,
                    a.is_internal
                FROM incident_artifacts a
                JOIN incidents i ON i.id = a.incident_id
                WHERE {where_sql}
                ORDER BY i.updated_at DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        items: List[Dict[str, Any]] = []
        seen_ids: Set[str] = set()
        for r in rows:
            inc_id = str(r["id"])
            if inc_id in seen_ids:
                continue
            seen_ids.add(inc_id)
            items.append(
                {
                    "id": inc_id,
                    "title": str(r["title"]),
                    "category": str(r["category"]),
                    "severity": str(r["severity"]),
                    "priority": str(r["priority"]),
                    "status": str(r["status"]),
                    "verdict": str(r["verdict"]),
                    "verdict_confidence": r["verdict_confidence"],
                    "updated_at": str(r["updated_at"]),
                    "artifact_type": str(r["artifact_type"]),
                    "matched_value": str(r["matched_value"]),
                    "reputation": str(r["reputation"]),
                    "is_internal": bool(r["is_internal"]),
                }
            )
            if len(items) >= limit_clamped:
                break

        return {
            "value": raw_val,
            "normalized_value": norm_val,
            "total": len(items),
            "items": items,
        }

    def batch_alerts(
        self,
        alert_ids: List[str],
        action: str,
        *,
        target_incident_id: Optional[str] = None,
        title: Optional[str] = None,
        category: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        clean_action = (action or "").strip().lower()
        if clean_action not in {"suppress", "activate", "promote_new", "merge"}:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"不支持的告警批量操作 [{clean_action}]，允许值：suppress / activate / promote_new / merge",
            )

        clean_ids = list(dict.fromkeys(str(x).strip() for x in (alert_ids or []) if str(x).strip()))
        if not clean_ids:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请至少选择一条告警")
        if len(clean_ids) > 100:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "单次批量操作最多支持 100 条告警")

        succeeded_ids: List[str] = []
        skipped: List[Dict[str, str]] = []
        result_incident: Optional[Dict[str, Any]] = None

        if clean_action in ("suppress", "activate"):
            next_status = "suppressed" if clean_action == "suppress" else "new"
            for aid in clean_ids:
                try:
                    al = self.get_alert(aid)
                    if al["status"] == "promoted" or al.get("incident_id"):
                        skipped.append({"id": aid, "reason": "告警已升级关联至事件，不支持批量状态覆盖"})
                        continue
                    if al["status"] == next_status:
                        skipped.append({"id": aid, "reason": "已处于目标状态"})
                        continue
                    self.update_alert(aid, status=next_status)
                    succeeded_ids.append(aid)
                except PlatformApiError as exc:
                    skipped.append({"id": aid, "reason": exc.message})
            return {
                "action": clean_action,
                "succeeded_ids": succeeded_ids,
                "skipped": skipped,
                "incident": None,
                "updated_count": len(succeeded_ids),
            }

        if clean_action == "merge":
            clean_target = (target_incident_id or "").strip()
            if not clean_target:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "批量归并必须指定 target_incident_id")
            # Validate target incident exists before mutating
            self.get_incident_detail(clean_target)
            for aid in clean_ids:
                try:
                    al = self.get_alert(aid)
                    if al.get("incident_id"):
                        skipped.append({"id": aid, "reason": f"告警已归属于事件 {al['incident_id']}"})
                        continue
                    inc, _ = self.promote_alert(
                        aid,
                        target_incident_id=clean_target,
                        operator=operator,
                    )
                    result_incident = inc
                    succeeded_ids.append(aid)
                except PlatformApiError as exc:
                    skipped.append({"id": aid, "reason": exc.message})
            return {
                "action": clean_action,
                "succeeded_ids": succeeded_ids,
                "skipped": skipped,
                "incident": result_incident,
                "updated_count": len(succeeded_ids),
            }

        # clean_action == "promote_new": promote highest-severity eligible alert first, merge remaining into it
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        eligible: List[Dict[str, Any]] = []
        for aid in clean_ids:
            try:
                al = self.get_alert(aid)
                if al.get("incident_id"):
                    skipped.append({"id": aid, "reason": f"告警已归属于事件 {al['incident_id']}"})
                else:
                    eligible.append(al)
            except PlatformApiError as exc:
                skipped.append({"id": aid, "reason": exc.message})

        if not eligible:
            return {
                "action": clean_action,
                "succeeded_ids": [],
                "skipped": skipped,
                "incident": None,
                "updated_count": 0,
            }

        eligible.sort(key=lambda a: sev_rank.get(str(a.get("severity")), 0), reverse=True)
        primary_alert = eligible[0]
        try:
            created_inc, _ = self.promote_alert(
                primary_alert["id"],
                title=(title or "").strip() or None,
                category=(category or "").strip() or None,
                operator=operator,
            )
            result_incident = created_inc
            succeeded_ids.append(primary_alert["id"])
        except PlatformApiError as exc:
            skipped.append({"id": primary_alert["id"], "reason": exc.message})
            return {
                "action": clean_action,
                "succeeded_ids": succeeded_ids,
                "skipped": skipped,
                "incident": None,
                "updated_count": 0,
            }

        created_inc_id = str(created_inc["id"])
        for extra_alert in eligible[1:]:
            try:
                inc, _ = self.promote_alert(
                    extra_alert["id"],
                    target_incident_id=created_inc_id,
                    operator=operator,
                )
                result_incident = inc
                succeeded_ids.append(extra_alert["id"])
            except PlatformApiError as exc:
                skipped.append({"id": extra_alert["id"], "reason": exc.message})

        return {
            "action": clean_action,
            "succeeded_ids": succeeded_ids,
            "skipped": skipped,
            "incident": result_incident,
            "updated_count": len(succeeded_ids),
        }

    def batch_incidents(
        self,
        incident_ids: List[str],
        action: str,
        *,
        status: Optional[str] = None,
        resolution_summary: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        clean_action = (action or "").strip().lower()
        action_to_status = {
            "close": "closed",
            "false_positive": "false_positive",
            "reopen": "triaging",
        }
        if clean_action == "set_status":
            target_status = (status or "").strip().lower()
            if target_status not in VALID_INCIDENT_STATUSES:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的目标事件状态 [{target_status}]")
        elif clean_action in action_to_status:
            target_status = action_to_status[clean_action]
        else:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"不支持的事件批量操作 [{clean_action}]，允许值：close / false_positive / reopen / set_status",
            )

        clean_ids = list(dict.fromkeys(str(x).strip() for x in (incident_ids or []) if str(x).strip()))
        if not clean_ids:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "请至少选择一条安全事件")
        if len(clean_ids) > 100:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "单次批量操作最多支持 100 条事件")

        succeeded_ids: List[str] = []
        skipped: List[Dict[str, str]] = []
        clean_resolution = (resolution_summary or "").strip()

        for inc_id in clean_ids:
            try:
                with self._conn() as conn:
                    row = conn.execute("SELECT status FROM incidents WHERE id = ?", (inc_id,)).fetchone()
                if not row:
                    skipped.append({"id": inc_id, "reason": f"未找到安全事件 [{inc_id}]"})
                    continue
                if str(row["status"]) == target_status:
                    skipped.append({"id": inc_id, "reason": "已处于目标状态"})
                    continue
                patch: Dict[str, Any] = {"status": target_status}
                if clean_resolution:
                    patch["resolution_summary"] = clean_resolution
                self.update_incident(inc_id, patch, operator=operator)
                succeeded_ids.append(inc_id)
            except PlatformApiError as exc:
                skipped.append({"id": inc_id, "reason": exc.message})

        return {
            "action": clean_action,
            "target_status": target_status,
            "succeeded_ids": succeeded_ids,
            "skipped": skipped,
            "updated_count": len(succeeded_ids),
        }

    # ==================== Tracecat Stage 1: Lookup Tables & IOC Enrichment ====================

    def _value_matches_entry(self, candidate: str, entry_val: str) -> bool:
        c = (candidate or "").strip().lower()
        e = (entry_val or "").strip().lower()
        if not c or not e:
            return False
        if c == e:
            return True
        if "/" in e:
            try:
                net = ipaddress.ip_network(e, strict=False)
                ip_obj = ipaddress.ip_address(c)
                return ip_obj in net
            except ValueError:
                return False
        return False

    def list_lookup_tables(self) -> Dict[str, Any]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_lookup_tables ORDER BY is_seed DESC, updated_at DESC"
            ).fetchall()
        items = [self._row_to_lookup_table(r) for r in rows]
        return {"items": items, "total": len(items)}

    def get_lookup_table(self, table_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM incident_lookup_tables WHERE id = ?", (table_id,)
            ).fetchone()
        if not row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到查找表 [{table_id}]")
        return self._row_to_lookup_table(row)

    def save_lookup_table(
        self,
        payload: Dict[str, Any],
        *,
        table_id: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        clean_id = (table_id or payload.get("id") or "").strip() or None
        name = str(payload.get("name") or "").strip()
        if not name and not clean_id:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "查找表名称 name 不能为空")
        key_type = str(payload.get("key_type") or "mixed").strip().lower()
        if key_type not in VALID_LOOKUP_KEY_TYPES:
            key_type = "mixed"
        description = str(payload.get("description") or "").strip()[:500]

        raw_entries = payload.get("entries")
        clean_entries: Optional[List[Dict[str, str]]] = None
        if isinstance(raw_entries, list):
            clean_entries = []
            seen_vals: Set[str] = set()
            for item in raw_entries[:500]:
                if isinstance(item, str):
                    val = item.strip()
                    note = ""
                    tag = ""
                elif isinstance(item, dict):
                    val = str(item.get("value") or "").strip()
                    note = str(item.get("note") or "").strip()[:240]
                    tag = str(item.get("tag") or "").strip()[:60]
                else:
                    continue
                if not val:
                    continue
                low = val.lower()
                if low in seen_vals:
                    continue
                seen_vals.add(low)
                clean_entries.append({"value": val[:256], "note": note, "tag": tag})

        now = _now_iso()
        with self._conn() as conn:
            if clean_id:
                existing = conn.execute(
                    "SELECT * FROM incident_lookup_tables WHERE id = ?", (clean_id,)
                ).fetchone()
            else:
                existing = None

            if existing:
                next_name = name[:120] if name else str(existing["name"])
                next_desc = description if "description" in payload else str(existing["description"])
                next_kt = key_type if "key_type" in payload else str(existing["key_type"])
                next_entries_json = (
                    json.dumps(clean_entries, ensure_ascii=False)
                    if clean_entries is not None
                    else str(existing["entries_json"])
                )
                conn.execute(
                    """
                    UPDATE incident_lookup_tables
                    SET name = ?, description = ?, key_type = ?, entries_json = ?, updated_by = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (next_name, next_desc, next_kt, next_entries_json, operator, now, clean_id),
                )
                row = conn.execute(
                    "SELECT * FROM incident_lookup_tables WHERE id = ?", (clean_id,)
                ).fetchone()
                return self._row_to_lookup_table(row)

            if not name:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "查找表名称 name 不能为空")
            new_id = clean_id or f"tbl-{uuid.uuid4().hex[:8]}"
            conn.execute(
                """
                INSERT INTO incident_lookup_tables (
                    id, name, description, key_type, entries_json, is_seed, updated_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
                """,
                (
                    new_id,
                    name[:120],
                    description,
                    key_type,
                    json.dumps(clean_entries or [], ensure_ascii=False),
                    operator,
                    now,
                    now,
                ),
            )
            row = conn.execute(
                "SELECT * FROM incident_lookup_tables WHERE id = ?", (new_id,)
            ).fetchone()
        return self._row_to_lookup_table(row)

    def delete_lookup_table(self, table_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM incident_lookup_tables WHERE id = ?", (table_id,)
            ).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到查找表 [{table_id}]")
            if bool(row["is_seed"]) or table_id in SEED_LOOKUP_TABLES:
                raise_api_error(403, ErrorCode.FORBIDDEN, f"内置基线查找表 [{table_id}] 受保护，不可删除")
            conn.execute("DELETE FROM incident_lookup_tables WHERE id = ?", (table_id,))
        return {"deleted": True, "id": table_id}

    def _match_lookup_tables_conn(
        self,
        conn: sqlite3.Connection,
        values: List[str],
        *,
        table_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clean_vals = [str(v).strip() for v in values if str(v).strip()]
        if not clean_vals:
            return []
        if table_id:
            rows = conn.execute(
                "SELECT * FROM incident_lookup_tables WHERE id = ?", (table_id,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM incident_lookup_tables").fetchall()

        matches: List[Dict[str, Any]] = []
        for row in rows:
            entries = _safe_json_loads(row["entries_json"], [])
            if not isinstance(entries, list):
                continue
            for val in clean_vals:
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    eval_str = str(entry.get("value") or "")
                    if self._value_matches_entry(val, eval_str):
                        matches.append(
                            {
                                "table_id": str(row["id"]),
                                "table_name": str(row["name"]),
                                "matched_value": val,
                                "entry_value": eval_str,
                                "note": str(entry.get("note") or ""),
                                "tag": str(entry.get("tag") or ""),
                            }
                        )
        return matches

    def match_lookup_tables(
        self,
        values: List[str],
        *,
        table_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clean_vals = [str(v).strip() for v in values if str(v).strip()]
        if not clean_vals:
            return []
        with self._conn() as conn:
            return self._match_lookup_tables_conn(conn, clean_vals, table_id=table_id)

    def apply_artifact_enrichments(
        self,
        incident_id: str,
        enriched_records: List[Dict[str, Any]],
        *,
        operator: str = "admin",
        actor_type: str = "user",
        gateway_used: bool = True,
    ) -> Dict[str, Any]:
        now = _now_iso()
        updated_items: List[Dict[str, Any]] = []
        with self._conn() as conn:
            inc = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")

            for rec in enriched_records:
                art_id = str(rec.get("artifact_id") or "").strip()
                raw_val = str(rec.get("value") or rec.get("ioc") or "").strip()
                if not raw_val and not art_id:
                    continue

                if art_id:
                    art_row = conn.execute(
                        "SELECT * FROM incident_artifacts WHERE id = ? AND incident_id = ?",
                        (art_id, incident_id),
                    ).fetchone()
                else:
                    art_row = conn.execute(
                        "SELECT * FROM incident_artifacts WHERE incident_id = ? AND (normalized_value = ? OR value = ?) LIMIT 1",
                        (incident_id, raw_val.lower(), raw_val),
                    ).fetchone()

                match_target = raw_val or (str(art_row["value"]) if art_row else "")
                lookup_matches = self._match_lookup_tables_conn(conn, [match_target]) if match_target else []
                enr_data = dict(rec.get("enrichment") or {})
                enr_data["lookup_matches"] = lookup_matches
                enr_data["gateway_mode"] = "mcp_gateway" if gateway_used else "local_simulator"
                enr_data["enriched_at"] = str(enr_data.get("enriched_at") or now)

                rep = str(rec.get("reputation") or enr_data.get("reputation") or "unknown").strip().lower()
                if rep not in VALID_REPUTATIONS:
                    rep = "unknown"

                if art_row:
                    old_enr = _safe_json_loads(art_row["enrichment_json"], {})
                    merged = {**old_enr, **enr_data}
                    final_rep = rep if rep != "unknown" else str(art_row["reputation"] or "unknown")
                    conn.execute(
                        """
                        UPDATE incident_artifacts
                        SET reputation = ?, enrichment_json = ?, updated_at = ?
                        WHERE id = ?
                        """,
                        (final_rep, json.dumps(merged, ensure_ascii=False), now, art_row["id"]),
                    )
                    refreshed = conn.execute(
                        "SELECT * FROM incident_artifacts WHERE id = ?", (art_row["id"],)
                    ).fetchone()
                    updated_items.append(self._row_to_artifact(refreshed))
                elif raw_val:
                    atype = str(rec.get("artifact_type") or enr_data.get("ioc_type") or "domain").strip().lower()
                    if atype not in VALID_ARTIFACT_TYPES:
                        atype = "domain" if "." in raw_val else "hostname"
                    self._merge_artifacts_conn(
                        conn,
                        incident_id,
                        [
                            {
                                "artifact_type": atype,
                                "value": raw_val,
                                "reputation": rep,
                                "source": "mcp_enrichment",
                                "enrichment": enr_data,
                            }
                        ],
                    )
                    refreshed = conn.execute(
                        "SELECT * FROM incident_artifacts WHERE incident_id = ? AND value = ? ORDER BY updated_at DESC LIMIT 1",
                        (incident_id, raw_val),
                    ).fetchone()
                    if refreshed:
                        updated_items.append(self._row_to_artifact(refreshed))

            if updated_items:
                preview_vals = ", ".join(f"{x['value']}({x['reputation']})" for x in updated_items[:4])
                self._append_timeline(
                    conn,
                    incident_id,
                    event_type="ioc_enriched",
                    actor_type=actor_type,
                    actor_id=operator,
                    summary=f"通过 MCP Gateway 富化 {len(updated_items)} 项 IOC 证据：{preview_vals}",
                    detail={
                        "enriched_count": len(updated_items),
                        "gateway_used": gateway_used,
                        "iocs": [x["value"] for x in updated_items],
                    },
                )

        return {
            "incident_id": incident_id,
            "enriched_count": len(updated_items),
            "gateway_used": gateway_used,
            "items": updated_items,
        }

    # ==================== Tracecat Stage 2: Safe Automation Rules ====================

    def pop_pending_rule_triggers(self) -> List[Dict[str, Any]]:
        with self._trigger_lock:
            items = list(self._pending_rule_triggers)
            self._pending_rule_triggers.clear()
            return items

    def _validate_rule_payload(
        self,
        event_type: str,
        conditions: Any,
        actions: Any,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        if event_type not in VALID_RULE_EVENTS:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"不支持的触发事件类型 [{event_type}]")
        if not isinstance(conditions, list) or not conditions:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "自动化规则至少需要包含一条匹配条件")
        if not isinstance(actions, list) or not actions:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "自动化规则至少需要包含一个执行动作")

        allowed_fields = VALID_RULE_FIELDS_BY_EVENT[event_type]
        clean_conds: List[Dict[str, Any]] = []
        for idx, c in enumerate(conditions[:12]):
            if not isinstance(c, dict):
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"条件 #{idx + 1} 格式无效")
            field = str(c.get("field") or "").strip()
            op = str(c.get("op") or "").strip()
            if field not in allowed_fields:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"字段 [{field}] 不在 {event_type} 允许白名单内")
            if op not in VALID_RULE_OPS:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"操作符 [{op}] 不在允许白名单内")
            val = c.get("value")
            if val is None or val == "":
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"条件 #{idx + 1} 缺少比较值 value")
            clean_conds.append({"field": field, "op": op, "value": val})

        clean_acts: List[Dict[str, Any]] = []
        for idx, a in enumerate(actions[:8]):
            if not isinstance(a, dict):
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"动作 #{idx + 1} 格式无效")
            atype = str(a.get("type") or "").strip()
            if atype not in VALID_RULE_ACTIONS:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"动作类型 [{atype}] 不在允许白名单内")
            act_item: Dict[str, Any] = {"type": atype}
            if "value" in a and a["value"] is not None:
                act_item["value"] = a["value"]
            clean_acts.append(act_item)

        return clean_conds, clean_acts

    def _eval_single_condition(
        self,
        conn: sqlite3.Connection,
        record: Dict[str, Any],
        cond: Dict[str, Any],
    ) -> Dict[str, Any]:
        field = str(cond.get("field") or "")
        op = str(cond.get("op") or "")
        target = cond.get("value")
        actual = record.get(field)

        # Normalize scalar vs list values
        candidates = actual if isinstance(actual, list) else [actual]
        candidates_str = [str(x).strip() for x in candidates if x is not None and str(x).strip() != ""]

        matched = False
        if op == "eq":
            t_low = str(target).strip().lower()
            matched = any(c.lower() == t_low for c in candidates_str)
        elif op == "neq":
            t_low = str(target).strip().lower()
            matched = all(c.lower() != t_low for c in candidates_str) if candidates_str else True
        elif op == "contains":
            t_low = str(target).strip().lower()
            matched = any(t_low in c.lower() for c in candidates_str)
        elif op == "in":
            t_list = target if isinstance(target, list) else [x.strip() for x in str(target).split(",") if x.strip()]
            t_set = {str(x).strip().lower() for x in t_list}
            matched = any(c.lower() in t_set for c in candidates_str)
        elif op == "in_lookup_table":
            tbl_id = str(target).strip()
            tbl_row = conn.execute(
                "SELECT entries_json FROM incident_lookup_tables WHERE id = ?", (tbl_id,)
            ).fetchone()
            if tbl_row:
                entries = _safe_json_loads(tbl_row["entries_json"], [])
                entry_vals = [str(e.get("value") or "") for e in entries if isinstance(e, dict)]
                matched = any(
                    self._value_matches_entry(c, ev)
                    for c in candidates_str
                    for ev in entry_vals
                )

        return {"field": field, "op": op, "target": target, "actual": actual, "matched": matched}

    def _run_rules_for_event_conn(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        record: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT * FROM incident_automation_rules
            WHERE event_type = ? AND enabled = 1
            ORDER BY priority ASC, created_at ASC
            """,
            (event_type,),
        ).fetchall()
        matched_rules: List[Dict[str, Any]] = []
        now = _now_iso()
        for r in rows:
            rule = self._row_to_automation_rule(r)
            conds = rule["conditions"]
            if not conds:
                continue
            evals = [self._eval_single_condition(conn, record, c) for c in conds]
            if all(ev["matched"] for ev in evals):
                conn.execute(
                    "UPDATE incident_automation_rules SET hit_count = hit_count + 1, last_hit_at = ? WHERE id = ?",
                    (now, rule["id"]),
                )
                rule["hit_count"] += 1
                rule["last_hit_at"] = now
                matched_rules.append(rule)
        return matched_rules

    def _apply_incident_created_rules_conn(self, conn: sqlite3.Connection, incident_id: str) -> None:
        inc_row = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if not inc_row:
            return
        inc = self._row_to_incident(inc_row)
        matched = self._run_rules_for_event_conn(conn, "incident_created", inc)
        if not matched:
            return

        now = _now_iso()
        sev_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        cur_sev = inc["severity"]
        cur_prio = inc["priority"]
        cur_tags = list(inc["tags"])
        queued_actions: List[Dict[str, Any]] = []

        for rule in matched:
            for act in rule["actions"]:
                atype = str(act.get("type") or "")
                if atype == "escalate_severity":
                    tsev = str(act.get("value") or "high").strip().lower()
                    if tsev in VALID_SEVERITIES and sev_rank.get(tsev, 0) > sev_rank.get(cur_sev, 0):
                        cur_sev = tsev
                        cur_prio = SEVERITY_TO_PRIORITY.get(tsev, cur_prio)
                elif atype == "add_tags":
                    raw_tags = act.get("value")
                    extra_tags = raw_tags if isinstance(raw_tags, list) else [str(raw_tags or "")]
                    for tg in extra_tags:
                        t_clean = str(tg).strip()
                        if t_clean and t_clean not in cur_tags:
                            cur_tags.append(t_clean)
                elif atype in ("trigger_triage", "trigger_playbook"):
                    queued_actions.append({"rule_id": rule["id"], "rule_name": rule["name"], **act})

        conn.execute(
            "UPDATE incidents SET severity = ?, priority = ?, tags_json = ?, updated_at = ? WHERE id = ?",
            (cur_sev, cur_prio, json.dumps(cur_tags, ensure_ascii=False), now, incident_id),
        )
        rule_names = ", ".join(r["name"] for r in matched)
        self._append_timeline(
            conn,
            incident_id,
            event_type="automation_rule_matched",
            actor_type="system",
            actor_id="rule-engine",
            summary=f"命中自动化编排规则（{len(matched)} 条）：{rule_names}",
            detail={"rule_ids": [r["id"] for r in matched], "queued_actions": queued_actions},
        )
        if queued_actions:
            with self._trigger_lock:
                for qa in queued_actions:
                    self._pending_rule_triggers.append({"incident_id": incident_id, **qa})

    def list_automation_rules(self) -> Dict[str, Any]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM incident_automation_rules ORDER BY priority ASC, is_seed DESC, created_at DESC"
            ).fetchall()
        items = [self._row_to_automation_rule(r) for r in rows]
        return {"items": items, "total": len(items)}

    def get_automation_rule(self, rule_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM incident_automation_rules WHERE id = ?", (rule_id,)
            ).fetchone()
        if not row:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自动化规则 [{rule_id}]")
        return self._row_to_automation_rule(row)

    def save_automation_rule(
        self,
        payload: Dict[str, Any],
        *,
        rule_id: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        clean_id = (rule_id or payload.get("id") or "").strip() or None
        now = _now_iso()
        with self._conn() as conn:
            existing = (
                conn.execute("SELECT * FROM incident_automation_rules WHERE id = ?", (clean_id,)).fetchone()
                if clean_id
                else None
            )
            if existing:
                old = self._row_to_automation_rule(existing)
                event_type = str(payload.get("event_type") or old["event_type"]).strip()
                conditions = payload.get("conditions") if "conditions" in payload else old["conditions"]
                actions = payload.get("actions") if "actions" in payload else old["actions"]
                clean_conds, clean_acts = self._validate_rule_payload(event_type, conditions, actions)
                next_name = str(payload.get("name") or old["name"]).strip()[:120]
                next_desc = str(payload.get("description") if "description" in payload else old["description"]).strip()[:500]
                next_enabled = 1 if bool(payload["enabled"]) else 0 if "enabled" in payload else (1 if old["enabled"] else 0)
                next_prio = int(payload.get("priority") or old["priority"])
                conn.execute(
                    """
                    UPDATE incident_automation_rules
                    SET name = ?, description = ?, event_type = ?, enabled = ?, priority = ?,
                        conditions_json = ?, actions_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        next_name,
                        next_desc,
                        event_type,
                        next_enabled,
                        max(1, min(999, next_prio)),
                        json.dumps(clean_conds, ensure_ascii=False),
                        json.dumps(clean_acts, ensure_ascii=False),
                        now,
                        clean_id,
                    ),
                )
                row = conn.execute("SELECT * FROM incident_automation_rules WHERE id = ?", (clean_id,)).fetchone()
                return self._row_to_automation_rule(row)

            name = str(payload.get("name") or "").strip()
            if not name:
                raise_api_error(400, ErrorCode.BAD_REQUEST, "自动化规则名称 name 不能为空")
            event_type = str(payload.get("event_type") or "alert_ingest").strip()
            clean_conds, clean_acts = self._validate_rule_payload(
                event_type, payload.get("conditions"), payload.get("actions")
            )
            new_id = clean_id or f"rule-{uuid.uuid4().hex[:8]}"
            enabled = 1 if bool(payload.get("enabled", True)) else 0
            prio = max(1, min(999, int(payload.get("priority") or 100)))
            desc = str(payload.get("description") or "").strip()[:500]
            conn.execute(
                """
                INSERT INTO incident_automation_rules (
                    id, name, description, event_type, enabled, priority,
                    conditions_json, actions_json, hit_count, is_seed, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?)
                """,
                (
                    new_id,
                    name[:120],
                    desc,
                    event_type,
                    enabled,
                    prio,
                    json.dumps(clean_conds, ensure_ascii=False),
                    json.dumps(clean_acts, ensure_ascii=False),
                    operator,
                    now,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM incident_automation_rules WHERE id = ?", (new_id,)).fetchone()
        return self._row_to_automation_rule(row)

    def delete_automation_rule(self, rule_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM incident_automation_rules WHERE id = ?", (rule_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自动化规则 [{rule_id}]")
            if bool(row["is_seed"]) or rule_id in SEED_AUTOMATION_RULES:
                raise_api_error(403, ErrorCode.FORBIDDEN, f"内置基线规则 [{rule_id}] 受保护，不可删除")
            conn.execute("DELETE FROM incident_automation_rules WHERE id = ?", (rule_id,))
        return {"deleted": True, "id": rule_id}

    def test_automation_rule(self, rule_id: str, sample_payload: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(sample_payload, dict):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "演练样本 sample_payload 必须是 JSON 对象")
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM incident_automation_rules WHERE id = ?", (rule_id,)).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自动化规则 [{rule_id}]")
            rule = self._row_to_automation_rule(row)
            cond_results = [
                self._eval_single_condition(conn, sample_payload, c) for c in rule["conditions"]
            ]
        matched = bool(cond_results) and all(cr["matched"] for cr in cond_results)
        return {
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "event_type": rule["event_type"],
            "matched": matched,
            "condition_results": cond_results,
            "planned_actions": rule["actions"] if matched else [],
        }

    # ==================== Tracecat Stage 3: Case Checklist Tasks & /commands ====================

    def list_incident_tasks(self, incident_id: str) -> Dict[str, Any]:
        with self._conn() as conn:
            inc = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            rows = conn.execute(
                "SELECT * FROM incident_tasks WHERE incident_id = ? ORDER BY CASE status WHEN 'done' THEN 2 WHEN 'in_progress' THEN 0 ELSE 1 END, created_at ASC",
                (incident_id,),
            ).fetchall()
        items = [self._row_to_incident_task(r) for r in rows]
        return {"items": items, "total": len(items)}

    def create_incident_task(
        self,
        incident_id: str,
        payload: Dict[str, Any],
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        title = str(payload.get("title") or "").strip()
        if not title:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "任务清单项标题 title 不能为空")
        status = str(payload.get("status") or "pending").strip().lower()
        if status not in VALID_TASK_STATUSES:
            status = "pending"
        priority = str(payload.get("priority") or "P1").strip().upper()
        if priority not in VALID_PRIORITIES:
            priority = "P1"
        assignee = str(payload.get("assignee") or operator or "admin").strip()[:120]
        playbook_id = str(payload.get("playbook_id") or "").strip()[:120] or None
        notes = str(payload.get("notes") or "").strip()[:1000]
        now = _now_iso()
        completed_at = now if status == "done" else None
        task_id = str(payload.get("id") or "").strip() or f"itask-{uuid.uuid4().hex[:8]}"

        with self._conn() as conn:
            inc = conn.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if not inc:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到安全事件 [{incident_id}]")
            conn.execute(
                """
                INSERT INTO incident_tasks (
                    id, incident_id, title, status, priority, assignee,
                    playbook_id, notes, due_at, completed_at, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task_id,
                    incident_id,
                    title[:240],
                    status,
                    priority,
                    assignee,
                    playbook_id,
                    notes,
                    payload.get("due_at"),
                    completed_at,
                    operator,
                    now,
                    now,
                ),
            )
            self._append_timeline(
                conn,
                incident_id,
                event_type="task_created",
                actor_type="user",
                actor_id=operator,
                summary=f"新增处置清单项 [{priority}]：{title[:180]}",
                detail={"task_id": task_id, "priority": priority, "playbook_id": playbook_id},
            )
            row = conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (task_id,)).fetchone()
        return self._row_to_incident_task(row)

    def update_incident_task(
        self,
        incident_id: str,
        task_id: str,
        patch: Dict[str, Any],
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        now = _now_iso()
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM incident_tasks WHERE id = ? AND incident_id = ?", (task_id, incident_id)
            ).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到事件处置清单项 [{task_id}]")
            old = self._row_to_incident_task(row)
            updates: Dict[str, Any] = {}
            if "title" in patch and patch["title"] is not None:
                t = str(patch["title"]).strip()
                if not t:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, "任务标题不能为空")
                updates["title"] = t[:240]
            if "status" in patch and patch["status"] is not None:
                st = str(patch["status"]).strip().lower()
                if st not in VALID_TASK_STATUSES:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"不合法的任务状态 [{st}]")
                updates["status"] = st
                if st == "done" and old["status"] != "done":
                    updates["completed_at"] = now
                elif st != "done":
                    updates["completed_at"] = None
            if "priority" in patch and patch["priority"] is not None:
                pr = str(patch["priority"]).strip().upper()
                if pr in VALID_PRIORITIES:
                    updates["priority"] = pr
            if "assignee" in patch and patch["assignee"] is not None:
                updates["assignee"] = str(patch["assignee"]).strip()[:120]
            if "notes" in patch and patch["notes"] is not None:
                updates["notes"] = str(patch["notes"]).strip()[:1000]
            if "playbook_id" in patch:
                updates["playbook_id"] = str(patch["playbook_id"] or "").strip()[:120] or None

            if updates:
                updates["updated_at"] = now
                set_clause = ", ".join(f"{k} = ?" for k in updates.keys())
                conn.execute(
                    f"UPDATE incident_tasks SET {set_clause} WHERE id = ?",
                    (*updates.values(), task_id),
                )
                if updates.get("status") == "done" and old["status"] != "done":
                    self._append_timeline(
                        conn,
                        incident_id,
                        event_type="task_completed",
                        actor_type="user",
                        actor_id=operator,
                        summary=f"完成处置清单项：{updates.get('title') or old['title']}",
                        detail={"task_id": task_id},
                    )
            refreshed = conn.execute("SELECT * FROM incident_tasks WHERE id = ?", (task_id,)).fetchone()
        return self._row_to_incident_task(refreshed)

    def delete_incident_task(
        self,
        incident_id: str,
        task_id: str,
        *,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM incident_tasks WHERE id = ? AND incident_id = ?", (task_id, incident_id)
            ).fetchone()
            if not row:
                raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到事件处置清单项 [{task_id}]")
            conn.execute("DELETE FROM incident_tasks WHERE id = ?", (task_id,))
        return {"deleted": True, "id": task_id, "incident_id": incident_id}

    def parse_followup_command(self, raw_text: str) -> Tuple[str, str]:
        text = (raw_text or "").strip()
        if not text.startswith("/"):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "斜杠指令必须以 / 开头，支持：/enrich /whois /asset /waf /lookup /triage")
        parts = text[1:].strip().split(None, 1)
        cmd = (parts[0] if parts else "").strip().lower()
        arg = (parts[1] if len(parts) > 1 else "").strip()
        if cmd not in VALID_FOLLOWUP_COMMANDS:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"不支持的快捷指令 [/{cmd}]，允许指令：/enrich /whois /asset /waf /lookup /triage",
            )
        if cmd != "triage" and not arg:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"指令 /{cmd} 需要指定目标参数，例如 /{cmd} 185.220.101.42")
        return cmd, arg

    # ==================== Tracecat Stage 3: SOC Metrics & SLA ====================

    def _parse_ts(self, ts: Optional[str]) -> Optional[datetime]:
        if not ts:
            return None
        s = str(ts).strip().replace("T", " ").replace("Z", "")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d"):
            try:
                return datetime.strptime(s[:26], fmt)
            except Exception:
                continue
        return None

    def get_incident_metrics(self) -> Dict[str, Any]:
        with self._conn() as conn:
            inc_rows = conn.execute("SELECT * FROM incidents").fetchall()
            alt_rows = conn.execute("SELECT * FROM alerts").fetchall()
            rule_rows = conn.execute(
                "SELECT id, name, event_type, enabled, hit_count, last_hit_at FROM incident_automation_rules ORDER BY hit_count DESC, priority ASC"
            ).fetchall()
            task_rows = conn.execute("SELECT status FROM incident_tasks").fetchall()
            try:
                apr_rows = conn.execute("SELECT status FROM playbook_approvals").fetchall()
            except Exception:
                apr_rows = []

            # Build earliest alert first_seen per incident for MTTD
            alert_min_rows = conn.execute(
                "SELECT incident_id, MIN(first_seen_at) AS min_first FROM alerts WHERE incident_id IS NOT NULL GROUP BY incident_id"
            ).fetchall()
            min_alert_map = {str(r["incident_id"]): str(r["min_first"]) for r in alert_min_rows if r["min_first"]}

        total_inc = len(inc_rows)
        open_inc = 0
        resolved_inc = 0
        fp_count = 0
        verdict_breakdown: Dict[str, int] = {}
        severity_breakdown: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        mttd_samples: List[float] = []
        mttr_samples: List[float] = []

        for r in inc_rows:
            st = str(r["status"] or "open")
            sev = str(r["severity"] or "medium")
            vrd = str(r["verdict"] or "pending")
            verdict_breakdown[vrd] = verdict_breakdown.get(vrd, 0) + 1
            severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
            if st not in ("closed", "false_positive"):
                open_inc += 1
            else:
                resolved_inc += 1
            if st == "resolved":
                resolved_inc += 1
            if st == "false_positive" or vrd == "false_positive":
                fp_count += 1

            c_dt = self._parse_ts(r["created_at"])
            end_dt = self._parse_ts(r["resolved_at"] or r["closed_at"])
            if c_dt and end_dt and end_dt >= c_dt:
                mttr_samples.append((end_dt - c_dt).total_seconds() / 60.0)
            a_first = min_alert_map.get(str(r["id"]))
            a_dt = self._parse_ts(a_first)
            if a_dt and c_dt and c_dt >= a_dt:
                mttd_samples.append((c_dt - a_dt).total_seconds() / 60.0)

        source_map: Dict[str, Dict[str, int]] = {}
        suppressed_alerts = 0
        for a in alt_rows:
            src = str(a["source"] or "manual")
            st = str(a["status"] or "new")
            bucket = source_map.setdefault(src, {"total": 0, "promoted": 0, "suppressed": 0, "new": 0})
            bucket["total"] += 1
            if st == "promoted":
                bucket["promoted"] += 1
            elif st == "suppressed":
                bucket["suppressed"] += 1
                suppressed_alerts += 1
            elif st == "new":
                bucket["new"] += 1

        source_stats = [
            {
                "source": src,
                "total": b["total"],
                "promoted": b["promoted"],
                "suppressed": b["suppressed"],
                "new": b["new"],
                "suppression_rate": round((b["suppressed"] / b["total"]) * 100.0, 1) if b["total"] else 0.0,
            }
            for src, b in sorted(source_map.items(), key=lambda kv: kv[1]["total"], reverse=True)
        ]

        task_counts = {"pending": 0, "in_progress": 0, "done": 0}
        for t in task_rows:
            ts_val = str(t["status"] or "pending")
            task_counts[ts_val] = task_counts.get(ts_val, 0) + 1
        total_tasks = len(task_rows)
        task_completion_rate = round((task_counts["done"] / total_tasks) * 100.0, 1) if total_tasks else 0.0

        apr_counts = {"pending": 0, "approved": 0, "rejected": 0}
        for a in apr_rows:
            ast = str(a["status"] or "pending")
            apr_counts[ast] = apr_counts.get(ast, 0) + 1
        total_apr = len(apr_rows)
        decided_apr = apr_counts["approved"] + apr_counts["rejected"]

        total_alerts = len(alt_rows)
        suppression_rate = round((suppressed_alerts / total_alerts) * 100.0, 1) if total_alerts else 0.0
        fp_rate = round((fp_count / total_inc) * 100.0, 1) if total_inc else 0.0

        return {
            "summary": {
                "total_incidents": total_inc,
                "open_incidents": open_inc,
                "resolved_incidents": resolved_inc,
                "total_alerts": total_alerts,
                "suppressed_alerts": suppressed_alerts,
                "suppression_rate": suppression_rate,
                "false_positive_rate": fp_rate,
                "mttd_minutes": round(sum(mttd_samples) / len(mttd_samples), 1) if mttd_samples else 0.0,
                "mttr_minutes": round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else 0.0,
                "total_tasks": total_tasks,
                "done_tasks": task_counts["done"],
                "task_completion_rate": task_completion_rate,
            },
            "verdict_breakdown": verdict_breakdown,
            "severity_breakdown": severity_breakdown,
            "source_stats": source_stats,
            "rule_stats": [
                {
                    "id": str(r["id"]),
                    "name": str(r["name"]),
                    "event_type": str(r["event_type"]),
                    "enabled": bool(r["enabled"]),
                    "hit_count": int(r["hit_count"] or 0),
                    "last_hit_at": r["last_hit_at"],
                }
                for r in rule_rows
            ],
            "task_stats": {
                "total": total_tasks,
                **task_counts,
                "completion_rate": task_completion_rate,
            },
            "approval_stats": {
                "total": total_apr,
                **apr_counts,
                "approval_rate": round((apr_counts["approved"] / decided_apr) * 100.0, 1) if decided_apr else 0.0,
            },
        }


def create_incident_service(storage_ref: Any) -> IncidentService:
    return IncidentService(storage_ref)
