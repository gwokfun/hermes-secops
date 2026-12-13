import asyncio
import copy
from datetime import datetime, timedelta
import hashlib
import json
import sqlite3
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo
from fastapi import WebSocket, WebSocketDisconnect

from backend.errors import ErrorCode, raise_api_error
from backend.platform_deps import CurrentUser
from backend.secops.incident_service import IncidentService, VERDICT_OUTPUT_SCHEMA
from backend.secops.local_mcp_gateway import (
    simulate_asset_lookup,
    simulate_ioc_enrichment,
    simulate_whois_lookup,
)
from shared.task_templates import (
    BUILTIN_SINGLE_TASK_TEMPLATES,
    DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
    DEFAULT_SWARM_TIMEOUT_SEC,
    DEFAULT_TASK_CONCURRENCY_LIMIT,
    compose_single_task_prompt,
    evaluate_criteria_results,
    expand_time_macros_in_text,
    expand_time_macros_in_vars,
    normalize_variable_defs,
    render_single_pass,
    resolve_template_variables,
)


def _now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _short_hash(seed: str) -> str:
    return hashlib.sha1(f"{seed}-{time.time()}".encode("utf-8")).hexdigest()[:7]


class MockBridgeStore:
    """
    Stateful in-memory simulation of the Runtime container's agent-bridge (v1.2).
    Used when BRIDGE_MODE=mock so frontend & platform backend can develop/verify full v1.2 contracts
    without a live 平台 + OpenViking container.
    """

    def __init__(self) -> None:
        self.max_processes = 6
        self.idle_timeout_min = 15
        self._pid_counter = 24100
        self._cancel_flags: Dict[str, bool] = {}
        self._custom_single_templates: List[Dict[str, Any]] = []
        self._custom_swarm_templates: List[Dict[str, Any]] = []
        self._single_sync_sem = asyncio.Semaphore(DEFAULT_TASK_CONCURRENCY_LIMIT)
        self._swarm_sync_sem = asyncio.Semaphore(DEFAULT_TASK_CONCURRENCY_LIMIT)
        self.scheduled_tasks: Dict[str, Dict[str, Any]] = {}
        self.schedule_runs: Dict[str, List[Dict[str, Any]]] = {}
        self.swarms: Dict[str, Dict[str, Any]] = {}

        # Global built-in toolset metadata (v1.2 §3.2: risk level + default tag)
        self.toolsets_metadata: List[Dict[str, Any]] = [
            {
                "id": "siem_query",
                "name": "siem_query",
                "category": "日志与取证",
                "desc": "查询 SIEM / ELK 告警与安全日志（只读）",
                "risk_level": "low",
                "is_default": True,
            },
            {
                "id": "cmdb_asset_lookup",
                "name": "cmdb_asset_lookup",
                "category": "资产与台账",
                "desc": "检索主机资产画像、负责人与业务归属（只读）",
                "risk_level": "low",
                "is_default": True,
            },
            {
                "id": "threat_intel_lookup",
                "name": "threat_intel_lookup",
                "category": "威胁情报",
                "desc": "查询 IOC（IP / 域名 / 文件 Hash）威胁情报（只读）",
                "risk_level": "low",
                "is_default": True,
            },
            {
                "id": "openviking_search",
                "name": "openviking_search",
                "category": "知识与记忆",
                "desc": "主动调用 OpenViking 检索绑定的知识库目录（只读）",
                "risk_level": "low",
                "is_default": True,
            },
            {
                "id": "sec_product_inspect",
                "name": "sec_product_inspect",
                "category": "安全产品运维",
                "desc": "查看 WAF / EDR / 防火墙策略与健康状态（只读）",
                "risk_level": "medium",
                "is_default": False,
            },
            {
                "id": "workspace_file_read",
                "name": "workspace_file_read",
                "category": "文件与工作区",
                "desc": "读取 Profile 工作区受限目录内的报告与样本摘要",
                "risk_level": "medium",
                "is_default": False,
            },
            {
                "id": "terminal_exec",
                "name": "terminal_exec",
                "category": "高危执行（受限）",
                "desc": "在 profile 隔离目录内执行受限诊断命令（策略标签）",
                "risk_level": "high",
                "is_default": False,
            },
        ]

        # Providers (credentials write-only; never echo plaintext)
        self.providers: List[Dict[str, Any]] = [
            {
                "id": "prov-internal-gateway",
                "name": "内网安全大模型网关",
                "protocol": "OpenAI 兼容",
                "base_url": "http://10.20.8.50:8080/v1",
                "configured": True,
                "api_key_masked": "sk-sec-••••••9a4f",
                "latency_ms": 210,
                "applied_profiles": ["incident-triage", "sec-product-ops", "biz-consult"],
                "models": [
                    {
                        "id": "qwen3-72b-secops",
                        "display_name": "Qwen3-72B SecOps",
                        "context_window": "128K",
                        "capability": "对话推理",
                        "enabled": True,
                    },
                    {
                        "id": "deepseek-r1-32b-internal",
                        "display_name": "DeepSeek-R1-32B（内网推理）",
                        "context_window": "64K",
                        "capability": "对话推理",
                        "enabled": True,
                    },
                ],
            },
            {
                "id": "prov-embedding-vlm",
                "name": "内网 Embedding / VLM 引擎",
                "protocol": "vLLM / Ollama",
                "base_url": "http://10.20.8.52:11434/v1",
                "configured": True,
                "api_key_masked": "local-••••••0012",
                "latency_ms": 68,
                "applied_profiles": ["incident-triage", "sec-product-ops"],
                "models": [
                    {
                        "id": "bge-m3-zh",
                        "display_name": "BGE-M3 中文安全向量模型",
                        "context_window": "8K",
                        "capability": "向量 Embedding",
                        "enabled": True,
                    },
                    {
                        "id": "qwen2.5-vl-7b",
                        "display_name": "Qwen2.5-VL-7B（文档解析）",
                        "context_window": "32K",
                        "capability": "视觉多模态",
                        "enabled": True,
                    },
                ],
            },
        ]

        # OpenViking Shared Skills (viking://agent/skills/<name>/)
        self.shared_skills: List[Dict[str, Any]] = [
            {
                "name": "alert-triage-sop",
                "title": "告警分级研判 SOP",
                "category": "事件研判",
                "viking_uri": "viking://agent/skills/alert-triage-sop/",
                "description": "按五步法完成 EDR/SIEM 告警核实、IOC 关联、误报排除与只读处置建议输出。",
                "allowed_tools": ["siem_query", "cmdb_asset_lookup", "threat_intel_lookup"],
                "tags": ["soc", "triage", "readonly"],
                "updated_at": "2026-11-27 18:20:00",
                "content": (
                    "---\n"
                    "name: alert-triage-sop\n"
                    "description: 告警分级研判与只读取证流程\n"
                    "allowed-tools: [siem_query, cmdb_asset_lookup, threat_intel_lookup]\n"
                    "tags: [soc, triage]\n"
                    "---\n\n"
                    "# 告警分级研判 SOP\n\n"
                    "1. 先查询 CMDB 资产归属与业务重要性。\n"
                    "2. 关联近 24 小时 SIEM 日志确认进程树与外联频次。\n"
                    "3. 对可疑 IP/域名/Hash 执行威胁情报核验。\n"
                    "4. 输出结构化结论（verdict / confidence / iocs / suggested_action），**禁止直接执行阻断动作**。\n"
                ),
            },
            {
                "name": "waf-false-positive-check",
                "title": "WAF 误报核查与加白规范",
                "category": "产品运维",
                "viking_uri": "viking://agent/skills/waf-false-positive-check/",
                "description": "结合 WAF 规则文档与业务接口特征判断是否误报，生成最小粒度例外规则建议。",
                "allowed_tools": ["sec_product_inspect", "openviking_search"],
                "tags": ["waf", "ops"],
                "updated_at": "2026-11-26 14:10:00",
                "content": (
                    "---\n"
                    "name: waf-false-positive-check\n"
                    "description: WAF 规则误报排查与精准加白建议\n"
                    "allowed-tools: [sec_product_inspect, openviking_search]\n"
                    "tags: [waf, ops]\n"
                    "---\n\n"
                    "# WAF 误报核查规范\n\n"
                    "1. 检索产品文档确认规则 ID 对应的检测特征。\n"
                    "2. 校验请求路径、参数名与业务白名单基线。\n"
                    "3. 给出精确到 URI + 参数名的最小加白建议，避免全局关闭规则。\n"
                ),
            },
            {
                "name": "ioc-enrichment-report",
                "title": "IOC 情报富化简报",
                "category": "威胁情报",
                "viking_uri": "viking://agent/skills/ioc-enrichment-report/",
                "description": "汇总外部与内部威胁情报命中记录，生成可直接附带至工单的简明情报卡片。",
                "allowed_tools": ["threat_intel_lookup", "openviking_search"],
                "tags": ["ioc", "intel"],
                "updated_at": "2026-11-25 11:05:00",
                "content": (
                    "---\n"
                    "name: ioc-enrichment-report\n"
                    "description: IOC 情报聚合与置信度评估\n"
                    "allowed-tools: [threat_intel_lookup, openviking_search]\n"
                    "tags: [ioc, intel]\n"
                    "---\n\n"
                    "# IOC 情报富化简报\n\n"
                    "- 列出命中来源、首次/最近活跃时间、归属家族与关联样本。\n"
                    "- 明确标注置信度（0.0-1.0）与核验时间。\n"
                ),
            },
        ]

        # Machine-level built-in skills (Dashboard read-only catalog)
        self.machine_skills: List[Dict[str, Any]] = [
            {
                "name": "secops-core-structured-output",
                "title": "结构化研判输出规范（内置）",
                "category": "系统内置",
                "source": "machine",
                "read_only": True,
                "version": "3.3.3",
                "description": "平台 镜像内置技能，保证单次任务与工作台输出严格遵循 JSON Schema。",
                "content": "# Agno Built-in Structured Output\n\n随 平台 运行时发布（只读）。用于规范 JSON Schema 约束输出。",
            },
            {
                "name": "secops-log-parser",
                "title": "安全日志字段解析器（内置）",
                "category": "日志与取证",
                "source": "machine",
                "read_only": True,
                "version": "3.3.3",
                "description": "解析常见 CEF / Syslog / EDR JSON 告警字段，提取关键实体与时间线。",
                "content": "# SecOps Log Parser\n\n随 平台 运行时发布（只读）。支持 CEF、Syslog 及主流 EDR 告警 JSON 提取。",
            },
        ]

        # 3 finalized v1.6/v1.2 Profiles (1 Agent = 1 Profile, NO lightweight agents)
        self.profiles: Dict[str, Dict[str, Any]] = {
            "incident-triage": {
                "name": "incident-triage",
                "display_name": "事件研判助手",
                "description": "告警/事件研判与只读取证；单次任务调试的核心目标智能体",
                "enabled": True,
                "tier": "resident",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "qwen3-72b-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "Medium",
                "agents_md": (
                    "# 事件研判助手 (AGENTS.md)\n\n"
                    "- 职责：协助 SOC 分析师开展告警分级研判、日志关联与威胁情报核验。\n"
                    "- 安全红线：仅使用只读查询工具，禁止执行阻断、隔离、删除等处置动作；所有处置建议写入 `suggested_action` 供人工或剧本审批执行。\n"
                    "- 记忆策略：关闭原生 MEMORY.md，长期岗位经验统一沉淀至 OpenViking。\n"
                ),
                "soul_md": (
                    "# 角色定位 (SOUL.md)\n\n"
                    "你是资深 L2/L3 安全运营研判专家。结论先行、证据链完整、不臆测未查证的资产或日志字段。\n"
                ),
                "enabled_toolsets": [
                    "siem_query",
                    "cmdb_asset_lookup",
                    "threat_intel_lookup",
                    "openviking_search",
                ],
                "shared_skills": ["alert-triage-sop", "ioc-enrichment-report"],
                "synced_shared_skills": ["alert-triage-sop", "ioc-enrichment-report"],
                "last_skill_sync_at": "2026-11-28 06:10:00",
                "profile_skills": ["secops-core-structured-output", "secops-log-parser"],
                "bound_kb_ids": ["kb-playbook", "kb-threat-intel"],
                "gateway_tools": [
                    "siem/search_alerts",
                    "siem/get_alert_timeline",
                    "edr/get_process_tree",
                    "cmdb/lookup_asset",
                    "ti/lookup_ioc",
                    "out-net/waf/getlogs",
                ],
                "mcp_servers": [
                    {
                        "id": "mcp-siem-readonly",
                        "name": "SIEM 只读检索 MCP",
                        "category": "日志与取证",
                        "transport": "http",
                        "target": "http://10.20.12.15:9201/mcp",
                        "status": "connected",
                        "secret_configured": True,
                        "secret_masked": "siem-ro-••••4b21",
                        "tools": ["search_siem_alerts", "query_process_tree", "get_netflow_summary"],
                    },
                    {
                        "id": "mcp-ti-hub",
                        "name": "威胁情报查询 MCP",
                        "category": "威胁情报",
                        "transport": "http",
                        "target": "http://10.20.12.22:9202/mcp",
                        "status": "connected",
                        "secret_configured": True,
                        "secret_masked": "ti-key-••••8e10",
                        "tools": ["lookup_ip_reputation", "lookup_file_hash"],
                    },
                ],
                "runtime": {
                    "status": "running",  # running | stopped | pending_recycle
                    "pid": 24101,
                    "active_sessions": 1,
                    "active_tasks": 0,
                    "memory_rss_mb": 412,
                    "last_active_at": _now_iso(),
                    "pending_config_change": False,
                },
            },
            "sec-product-ops": {
                "name": "sec-product-ops",
                "display_name": "安全产品维护助手",
                "description": "安全产品运维问答、WAF/EDR 规则核查与维护辅助",
                "enabled": True,
                "tier": "on_demand",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "qwen3-72b-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "Medium",
                "agents_md": (
                    "# 安全产品维护助手 (AGENTS.md)\n\n"
                    "- 职责：解答 WAF、EDR、防火墙等安全产品日常运维与规则误报核查问题。\n"
                    "- 原则：优先查阅 OpenViking 产品手册，再调用只读状态查看工具；仅提供变更建议与最小粒度加白方案。\n"
                ),
                "soul_md": (
                    "# 角色定位 (SOUL.md)\n\n"
                    "你是熟悉全栈企业安全设备的运维架构师，回答精准、步骤清晰并标注风险提示。\n"
                ),
                "enabled_toolsets": ["sec_product_inspect", "openviking_search"],
                "shared_skills": ["waf-false-positive-check"],
                "synced_shared_skills": ["waf-false-positive-check"],
                "last_skill_sync_at": "2026-11-28 05:30:00",
                "profile_skills": ["secops-core-structured-output"],
                "bound_kb_ids": ["kb-product-ops"],
                "gateway_tools": [
                    "waf/list_rules",
                    "waf/get_hit_logs",
                    "out-net/waf/getlogs",
                    "out-net/waf/get_attack_stats",
                    "dmz/fw/query_nat_sessions",
                ],
                "mcp_servers": [
                    {
                        "id": "mcp-waf-status",
                        "name": "边界 WAF 状态只读 MCP",
                        "category": "安全产品运维",
                        "transport": "http",
                        "target": "http://10.20.15.30:9310/mcp",
                        "status": "connected",
                        "secret_configured": True,
                        "secret_masked": "waf-ro-••••11c9",
                        "tools": ["list_waf_rules", "inspect_hit_logs"],
                    }
                ],
                "runtime": {
                    "status": "stopped",
                    "pid": None,
                    "active_sessions": 0,
                    "active_tasks": 0,
                    "memory_rss_mb": 0,
                    "last_active_at": "2026-11-28 04:15:00",
                    "pending_config_change": False,
                },
            },
            "biz-consult": {
                "name": "biz-consult",
                "display_name": "业务咨询助手",
                "description": "安全合规与业务安全咨询问答（极简工具集，原则上只检索不执行）",
                "enabled": True,
                "tier": "on_demand",
                "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                "model": "qwen3-72b-secops",
                "provider_id": "prov-internal-gateway",
                "reasoning_effort": "Low",
                "agents_md": (
                    "# 业务咨询助手 (AGENTS.md)\n\n"
                    "- 职责：解答业务部门关于安全接入规范、等保要求与产品安全能力的咨询。\n"
                    "- 工具约束：极简只读，原则上仅检索 OpenViking 知识库，不调用任何执行类工具。\n"
                ),
                "soul_md": (
                    "# 角色定位 (SOUL.md)\n\n"
                    "你是友好专业的安全业务顾问，用通俗易懂的语言回复业务研发与产品团队咨询。\n"
                ),
                "enabled_toolsets": ["openviking_search"],
                "shared_skills": [],
                "synced_shared_skills": [],
                "last_skill_sync_at": "2026-11-27 20:00:00",
                "profile_skills": [],
                "bound_kb_ids": ["kb-biz-docs"],
                "gateway_tools": [],
                "mcp_servers": [],
                "runtime": {
                    "status": "stopped",
                    "pid": None,
                    "active_sessions": 0,
                    "active_tasks": 0,
                    "memory_rss_mb": 0,
                    "last_active_at": "2026-11-27 19:40:00",
                    "pending_config_change": False,
                },
            },
        }

        # OpenViking Knowledge Bases (viking://resources/<kb>/)
        self.knowledge_bases: List[Dict[str, Any]] = [
            {
                "id": "kb-playbook",
                "name": "安全事件处置手册",
                "viking_uri": "viking://resources/kb-playbook/",
                "description": "勒索软件、Webshell、横向移动与高危告警分级响应 SOP 文档",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-pb-1",
                        "filename": "勒索软件与异常PowerShell应急响应手册-v3.2.pdf",
                        "size_kb": 1840,
                        "status": "indexed",
                        "chunks": 64,
                        "updated_at": "2026-11-25 10:15:00",
                    },
                    {
                        "id": "doc-pb-2",
                        "filename": "核心业务区横向移动排查指南.md",
                        "size_kb": 128,
                        "status": "indexed",
                        "chunks": 22,
                        "updated_at": "2026-11-26 16:40:00",
                    },
                ],
            },
            {
                "id": "kb-threat-intel",
                "name": "威胁情报分析报告库",
                "viking_uri": "viking://resources/kb-threat-intel/",
                "description": "APT 组织画像、季度威胁简报与重点攻击手法复盘（非结构化文档）",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-ti-1",
                        "filename": "2026Q4-境外C2基础设施特征简报.pdf",
                        "size_kb": 960,
                        "status": "indexed",
                        "chunks": 38,
                        "updated_at": "2026-11-27 09:30:00",
                    }
                ],
            },
            {
                "id": "kb-product-ops",
                "name": "安全产品文档与运维手册",
                "viking_uri": "viking://resources/kb-product-ops/",
                "description": "边界 WAF、EDR 探针、防火墙策略配置与常见误报排查手册",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-ops-1",
                        "filename": "边界WAF核心规则集942xxx误报核查手册.md",
                        "size_kb": 215,
                        "status": "indexed",
                        "chunks": 31,
                        "updated_at": "2026-11-24 15:20:00",
                    }
                ],
            },
            {
                "id": "kb-biz-docs",
                "name": "业务与安全产品介绍文档",
                "viking_uri": "viking://resources/kb-biz-docs/",
                "description": "面向业务团队的安全接入规范、等保 FAQ 与安全能力目录",
                "status": "ready",
                "documents": [
                    {
                        "id": "doc-biz-1",
                        "filename": "新业务上线安全评估与合规FAQ.md",
                        "size_kb": 96,
                        "status": "indexed",
                        "chunks": 18,
                        "updated_at": "2026-11-22 11:00:00",
                    }
                ],
            },
        ]

        # OpenViking Per-Agent Long-Term Memories (viking://user/<profile>/memories/)
        self.agent_memories: Dict[str, List[Dict[str, Any]]] = {
            "incident-triage": [
                {
                    "id": "mem-it-1",
                    "viking_uri": "viking://user/incident-triage/memories/m-001",
                    "category": "误报基线",
                    "summary": "财务批处理节点 fin-batch-02 每晚 02:00-02:15 会通过 PowerShell 触发合法账务对账脚本，签名方为 Corp-Internal-CA。",
                    "source_conversation_id": "conv-1001",
                    "committed_at": "2026-11-27 03:12:00",
                },
                {
                    "id": "mem-it-2",
                    "viking_uri": "viking://user/incident-triage/memories/m-002",
                    "category": "研判经验",
                    "summary": "外连 185.220.x.x 段且父进程为 w3wp.exe 或 powershell.exe -enc 时，历史确认恶意率超过 92%，应优先核查进程树与持久化计划任务。",
                    "source_conversation_id": "conv-1001",
                    "committed_at": "2026-11-27 15:44:00",
                },
            ],
            "sec-product-ops": [
                {
                    "id": "mem-ops-1",
                    "viking_uri": "viking://user/sec-product-ops/memories/m-001",
                    "category": "规则排障",
                    "summary": "财务结算导出接口 /api/v2/settlement/export 的 filterExpr 参数含合法 SQL 关键字，若需加白仅对单参数放行，严禁关闭整条 942100 规则。",
                    "source_conversation_id": "conv-1002",
                    "committed_at": "2026-11-26 17:08:00",
                }
            ],
            "biz-consult": [
                {
                    "id": "mem-biz-1",
                    "viking_uri": "viking://user/biz-consult/memories/m-001",
                    "category": "高频咨询",
                    "summary": "对外暴露 API 上线前须至少提前 3 个工作日提交安全架构评审与基线扫描工单。",
                    "source_conversation_id": "conv-1003",
                    "committed_at": "2026-11-25 14:20:00",
                }
            ],
        }

        # Conversations & Messages (with monotonic seq per conversation)
        self.conversations: Dict[str, Dict[str, Any]] = {
            "conv-1001": {
                "id": "conv-1001",
                "profile": "incident-triage",
                "creator_id": "analyst-zhang",
                "title": "告警研判 · ALERT-20261128-041",
                "source_type": "alert",
                "source_id": "ALERT-20261128-041",
                "archived": False,
                "created_at": "2026-11-28 06:45:00",
                "last_active_at": "2026-11-28 06:48:12",
                "last_seq": 5,
            },
            "conv-1002": {
                "id": "conv-1002",
                "profile": "sec-product-ops",
                "creator_id": "analyst-zhang",
                "title": "工单协助 · TKT-8832 WAF 942100 误报核查",
                "source_type": "ticket",
                "source_id": "TKT-8832",
                "archived": False,
                "created_at": "2026-11-27 16:20:00",
                "last_active_at": "2026-11-27 16:25:00",
                "last_seq": 2,
            },
        }

        # Full tool outputs indexed by message_id (for on-demand fetch)
        self.tool_full_outputs: Dict[str, str] = {
            "msg-1001-t1": json.dumps(
                {
                    "tool": "siem_query",
                    "host": "prod-app-07.corp.local",
                    "matched_events": 14,
                    "process_chain": "nginx -> python3 -> powershell.exe -nop -w hidden -enc JABj...",
                    "dst_ip": "185.220.101.42",
                    "dst_port": 443,
                    "first_seen": "2026-11-28T06:31:02Z",
                    "last_seen": "2026-11-28T06:44:51Z",
                },
                ensure_ascii=False,
                indent=2,
            ),
            "msg-1001-t2": json.dumps(
                {
                    "tool": "threat_intel_lookup",
                    "ioc": "185.220.101.42",
                    "verdict": "malicious",
                    "confidence": 0.94,
                    "tags": ["C2", "Tor-Exit", "CobaltStrike-Beacon"],
                    "sources": ["Internal-TI-Feed", "OpenViking-2026Q4-Report"],
                },
                ensure_ascii=False,
                indent=2,
            ),
        }

        self.messages: Dict[str, List[Dict[str, Any]]] = {
            "conv-1001": [
                {
                    "id": "msg-1001-1",
                    "conversation_id": "conv-1001",
                    "seq": 1,
                    "role": "user",
                    "event_type": "text",
                    "content": "请研判告警 ALERT-20261128-041：主机 prod-app-07 出现编码 PowerShell 外连 185.220.101.42:443，给出结论和只读处置建议。",
                    "created_at": "2026-11-28 06:45:02",
                },
                {
                    "id": "msg-1001-t1",
                    "conversation_id": "conv-1001",
                    "seq": 2,
                    "role": "assistant",
                    "event_type": "tool_call",
                    "call_id": "call-01",
                    "tool_name": "siem_query",
                    "args_summary": "host=prod-app-07.corp.local, window=24h",
                    "status": "ok",
                    "result_summary": "命中 14 条外联事件，进程链 python3 -> powershell.exe -enc 外连 185.220.101.42:443",
                    "has_full_output": True,
                    "created_at": "2026-11-28 06:45:05",
                },
                {
                    "id": "msg-1001-t2",
                    "conversation_id": "conv-1001",
                    "seq": 3,
                    "role": "assistant",
                    "event_type": "tool_call",
                    "call_id": "call-02",
                    "tool_name": "threat_intel_lookup",
                    "args_summary": "ioc=185.220.101.42",
                    "status": "ok",
                    "result_summary": "恶意 C2 / CobaltStrike Beacon，置信度 0.94",
                    "has_full_output": True,
                    "created_at": "2026-11-28 06:45:07",
                },
                {
                    "id": "msg-1001-2",
                    "conversation_id": "conv-1001",
                    "seq": 5,
                    "role": "assistant",
                    "event_type": "text",
                    "content": (
                        "### 研判结论：高危真实入侵事件（置信度 94%）\n\n"
                        "1. **证据链确认**：`prod-app-07.corp.local` 存在异常进程链 `python3 -> powershell.exe -enc`，近 15 分钟持续外连 `185.220.101.42:443` 共 14 次。\n"
                        "2. **情报与记忆印证**：`185.220.101.42` 命中高置信度 C2 情报；排除已知的财务夜间合法脚本基线。\n"
                        "3. **建议处置动作（本智能体仅只读研判，需人工或 SOAR 剧本执行）**：\n"
                        "   - 在边界防火墙封禁外连目标 `185.220.101.42`；\n"
                        "   - 通过 EDR 对 `prod-app-07` 执行主机网络隔离并保留内存镜像取证。\n"
                    ),
                    "created_at": "2026-11-28 06:45:12",
                },
            ],
            "conv-1002": [
                {
                    "id": "msg-1002-1",
                    "conversation_id": "conv-1002",
                    "seq": 1,
                    "role": "user",
                    "event_type": "text",
                    "content": "财务导出接口 /api/v2/settlement/export 命中 WAF 942100，帮忙核查是不是误报。",
                    "created_at": "2026-11-27 16:20:10",
                },
                {
                    "id": "msg-1002-2",
                    "conversation_id": "conv-1002",
                    "seq": 2,
                    "role": "assistant",
                    "event_type": "text",
                    "content": (
                        "已结合 OpenViking 产品手册与岗位历史记忆核查：\n"
                        "- 该接口的 `filterExpr` 参数包含合法聚合关键字，易触发 CRS 942100 误报；\n"
                        "- 建议仅针对 `URI=/api/v2/settlement/export` 且 `ARGS:filterExpr` 配置最小粒度例外规则，**切勿全局关闭 942100**。"
                    ),
                    "created_at": "2026-11-27 16:20:22",
                },
            ],
        }

        # Audit logs: permission_log (tool usage) & mgmt_audit
        self.permission_logs: List[Dict[str, Any]] = [
            {
                "id": "perm-001",
                "target_type": "conversation",
                "target_id": "conv-1001",
                "profile": "incident-triage",
                "user_id": "analyst-zhang",
                "tool_name": "siem_query",
                "args_summary": "host=prod-app-07.corp.local, window=24h",
                "decision": "tool_invoked",
                "risk_level": "low",
                "timestamp": "2026-11-28 06:45:04",
            },
            {
                "id": "perm-002",
                "target_type": "conversation",
                "target_id": "conv-1001",
                "profile": "incident-triage",
                "user_id": "analyst-zhang",
                "tool_name": "threat_intel_lookup",
                "args_summary": "ioc=185.220.101.42",
                "decision": "tool_invoked",
                "risk_level": "low",
                "timestamp": "2026-11-28 06:45:06",
            },
        ]

        # Git configuration snapshots (before every mutating config operation)
        self.snapshots: List[Dict[str, Any]] = []
        self._snapshot_states: Dict[str, Dict[str, Any]] = {}
        self.mgmt_audits: List[Dict[str, Any]] = []

        # Create baseline snapshot
        self._record_snapshot_and_audit(
            operator="system-init",
            profile="*",
            endpoint="POST /internal/bootstrap",
            summary="初始化首批 3 个定版 Profile（incident-triage / sec-product-ops / biz-consult）基线快照",
        )

        # Single-shot tasks (task_run)
        self.tasks: Dict[str, Dict[str, Any]] = {
            "task-demo-001": {
                "task_id": "task-demo-001",
                "idempotency_key": "soar-run-9901-step-triage",
                "agent": "incident-triage",
                "caller": "debug_console",
                "title": "告警研判 · prod-app-07 异常 PowerShell 外联",
                "goal": "研判外联 IP 185.220.101.42 及主机 prod-app-07 的高危 PowerShell 告警",
                "boundaries": "仅执行只读检索与取证分析，严禁直接隔离主机或下发封禁。",
                "acceptance_criteria": [
                    {"id": "c1", "title": "确认异常进程链与外联 C2 关联性"},
                    {"id": "c2", "title": "给出风险定性与人工处置建议"},
                ],
                "criteria_results": [
                    {"id": "c1", "title": "确认异常进程链与外联 C2 关联性", "status": "satisfied", "note": "已定位 python3 -> powershell.exe -enc 外连记录"},
                    {"id": "c2", "title": "给出风险定性与人工处置建议", "status": "satisfied", "note": "确认高危入侵并给出 W5 阻断建议"},
                ],
                "template_id": "tpl-single-incident-triage",
                "variables": {"event_name": "prod-app-07 异常 PowerShell 外联", "event_id": "INC-2026-0418", "time_window": "近 24 小时"},
                "trigger_source": "manual",
                "schedule_id": None,
                "duration_ms": 4000,
                "input": "研判外联 IP 185.220.101.42 及主机 prod-app-07 的高危 PowerShell 告警",
                "output_schema": {
                    "verdict": "malicious | benign | suspicious",
                    "confidence": "number(0-1)",
                    "iocs": "string[]",
                    "suggested_action": "string",
                },
                "timeout_sec": DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
                "status": "succeeded",
                "queue_position": 0,
                "result_text": "确认高危 C2 外联事件，建议经 W5 剧本阻断 185.220.101.42 并隔离主机 prod-app-07。",
                "result_json": {
                    "verdict": "malicious",
                    "confidence": 0.94,
                    "iocs": ["185.220.101.42", "prod-app-07.corp.local"],
                    "suggested_action": "block_ip_and_isolate_host_via_w5",
                },
                "error_code": None,
                "error_message": None,
                "created_at": "2026-11-28 06:50:00",
                "finished_at": "2026-11-28 06:50:04",
            }
        }
        self._idempotency_index: Dict[str, str] = {
            "soar-run-9901-step-triage": "task-demo-001"
        }

    # ==================== Snapshot & Audit Helpers ====================

    def _record_snapshot_and_audit(
        self,
        operator: str,
        profile: str,
        endpoint: str,
        summary: str,
        high_risk: bool = False,
    ) -> str:
        snap_id = f"snap-{_short_hash(endpoint + profile)}"
        commit_hash = _short_hash(snap_id + summary)
        created_at = _now_iso()

        # Deep-copy config portion of profiles for true rollback
        config_copy = {
            name: {k: copy.deepcopy(v) for k, v in p.items() if k != "runtime"}
            for name, p in self.profiles.items()
        }
        self._snapshot_states[snap_id] = config_copy

        self.snapshots.insert(
            0,
            {
                "id": snap_id,
                "commit_hash": commit_hash,
                "trigger_action": f"{endpoint} ({profile})",
                "summary": summary,
                "operator": operator,
                "created_at": created_at,
                "retention_days": 30,
            },
        )
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash(snap_id)}",
                "operator": operator,
                "profile": profile,
                "endpoint": endpoint,
                "summary": summary,
                "snapshot_id": snap_id,
                "high_risk": high_risk,
                "timestamp": created_at,
            },
        )
        return snap_id

    def _mark_profile_pending_recycle(self, profile_name: str) -> None:
        p = self.profiles.get(profile_name)
        if not p:
            return
        rt = p["runtime"]
        rt["pending_config_change"] = True
        if rt["status"] == "running":
            if rt["active_sessions"] == 0 and rt["active_tasks"] == 0:
                # Immediately recycle idle process
                self._pid_counter += 1
                rt["pid"] = self._pid_counter
                rt["pending_config_change"] = False
                rt["last_active_at"] = _now_iso()
            else:
                rt["status"] = "pending_recycle"

    def _ensure_process_started(self, profile_name: str) -> Tuple[bool, Dict[str, Any]]:
        """Start Agno profile on demand with max_processes LRU eviction check."""
        p = self.profiles.get(profile_name)
        if not p or not p["enabled"]:
            raise_api_error(
                503,
                ErrorCode.AGENT_UNAVAILABLE,
                f"智能体 [{profile_name}] 不存在或已停用",
                {"profile": profile_name},
            )

        rt = p["runtime"]
        if rt["status"] in ("running", "pending_recycle"):
            rt["last_active_at"] = _now_iso()
            return False, rt

        # Check pool capacity
        running_profiles = [
            item
            for item in self.profiles.values()
            if item["runtime"]["status"] in ("running", "pending_recycle")
        ]
        if len(running_profiles) >= self.max_processes:
            evictable = [
                item
                for item in running_profiles
                if item["runtime"]["active_sessions"] == 0
                and item["runtime"]["active_tasks"] == 0
                and item["tier"] != "resident"
            ]
            if not evictable:
                raise_api_error(
                    503,
                    ErrorCode.POOL_EXHAUSTED,
                    "当前活跃智能体已达进程池上限，请稍后再试或使用已在线智能体",
                    {
                        "max_processes": self.max_processes,
                        "active_profiles": [x["name"] for x in running_profiles],
                    },
                )
            evictable.sort(key=lambda x: x["runtime"]["last_active_at"])
            victim = evictable[0]
            victim["runtime"]["status"] = "stopped"
            victim["runtime"]["pid"] = None
            victim["runtime"]["memory_rss_mb"] = 0

        # Auto mirror sync shared skills before process launch (v1.2 §7.4)
        p["synced_shared_skills"] = list(p["shared_skills"])
        p["last_skill_sync_at"] = _now_iso()

        self._pid_counter += 1
        rt["status"] = "running"
        rt["pid"] = self._pid_counter
        rt["memory_rss_mb"] = 360 + (self._pid_counter % 90)
        rt["pending_config_change"] = False
        rt["last_active_at"] = _now_iso()
        return True, rt

    # ==================== Domain Operations ====================

    def list_enabled_agents(self) -> List[Dict[str, Any]]:
        result = []
        for p in self.profiles.values():
            if not p["enabled"]:
                continue
            result.append(
                {
                    "name": p["name"],
                    "display_name": p["display_name"],
                    "description": p["description"],
                    "tier": p["tier"],
                    "runtime_status": p["runtime"]["status"],
                    "model": p["model"],
                    "bound_kb_ids": p["bound_kb_ids"],
                }
            )
        return result

    def list_profiles(self) -> List[Dict[str, Any]]:
        return list(self.profiles.values())

    def get_profile(self, name: str) -> Dict[str, Any]:
        p = self.profiles.get(name)
        if not p:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"Profile [{name}] 不存在")
        return p

    def list_native_profiles(self) -> Dict[str, Any]:
        items: List[Dict[str, Any]] = [
            {
                "source_id": "catalog:phishing-analyst",
                "slug": "phishing-analyst",
                "source_scope": "catalog_distribution",
                "category": "事件研判",
                "display_name": "钓鱼邮件与社工研判专员",
                "description": "专职核查发信域 SPF/DKIM/DMARC、钓鱼 URL、附件哈希与仿冒特征（只读分析）。",
                "version": "1.0.0",
                "already_managed": "phishing-analyst" in self.profiles,
                "can_adopt": "phishing-analyst" not in self.profiles,
                "can_derive": True,
                "direct_reference_on_adopt": False,
                "detected_files": ["distribution.yaml", "AGENTS.md", "SOUL.md", "mcp.json", "skills/"],
                "skills": ["mail-header-forensics"],
                "upstream_mcp_count": 1,
                "has_env": False,
                "prefill": {
                    "name": "phishing-analyst",
                    "display_name": "钓鱼邮件与社工研判专员",
                    "description": "专职核查发信域 SPF/DKIM/DMARC、钓鱼 URL、附件哈希与仿冒特征（只读分析）。",
                    "tier": "on_demand",
                    "task_concurrency_limit": DEFAULT_TASK_CONCURRENCY_LIMIT,
                    "model": "qwen3-72b-secops",
                    "provider_id": "prov-internal-gateway",
                    "reasoning_effort": "High",
                    "agents_md": "# 钓鱼邮件与社工研判专员 (AGENTS.md)\n\n- 严禁主动点击外部可疑链接。\n",
                    "soul_md": "# 角色定位 (SOUL.md)\n\n你是专注反钓鱼与社会工程攻击识别的安全分析师。\n",
                    "enabled_toolsets": ["openviking_search", "web_search", "read_file"],
                    "shared_skills": ["ioc-enrichment-matrix"],
                    "bound_kb_ids": ["kb-soc-runbooks"],
                },
            },
        ]
        for p in self.profiles.values():
            items.append(
                {
                    "source_id": f"platform:{p['name']}",
                    "slug": p["name"],
                    "source_scope": "platform_profiles",
                    "category": "平台已纳管",
                    "display_name": p["display_name"],
                    "description": p["description"],
                    "version": None,
                    "already_managed": True,
                    "can_adopt": False,
                    "can_derive": True,
                    "direct_reference_on_adopt": False,
                    "detected_files": ["AGENTS.md", "SOUL.md"],
                    "skills": list(p.get("profile_skills") or []),
                    "upstream_mcp_count": len(p.get("mcp_servers") or []),
                    "has_env": True,
                    "prefill": {
                        "name": p["name"],
                        "display_name": p["display_name"],
                        "description": p["description"],
                        "tier": p["tier"],
                        "task_concurrency_limit": p["task_concurrency_limit"],
                        "model": p["model"],
                        "provider_id": p.get("provider_id") or "prov-internal-gateway",
                        "reasoning_effort": p.get("reasoning_effort") or "Medium",
                        "agents_md": p.get("agents_md") or "",
                        "soul_md": p.get("soul_md") or "",
                        "enabled_toolsets": list(p.get("enabled_toolsets") or []),
                        "shared_skills": list(p.get("shared_skills") or []),
                        "bound_kb_ids": list(p.get("bound_kb_ids") or []),
                    },
                }
            )
        return {
            "items": items,
            "summary": {
                "total": len(items),
                "catalog_count": 1,
                "host_native_count": 0,
                "platform_count": len(self.profiles),
                "adoptable_count": sum(1 for x in items if x["can_adopt"]),
            },
        }

    def get_profile_upstream_diff(self, name: str) -> Dict[str, Any]:
        p = self.get_profile(name)
        protected_mcps = [
            {"id": str(m.get("id") or ""), "name": str(m.get("name") or m.get("id") or "")}
            for m in (p.get("mcp_servers") or [])
            if isinstance(m, dict) and m.get("origin") != "upstream"
        ]
        return {
            "profile": p["name"],
            "lineage_mode": p.get("lineage_mode") or "managed",
            "upstream_ref": p.get("upstream_ref") or p["name"],
            "upstream_source_id": p.get("upstream_source_id") or f"catalog:{p['name']}",
            "upstream_source_scope": "repo_catalog",
            "upstream_version": "1.0.0",
            "synced_version": "1.0.0",
            "has_updates": False,
            "pending_count": 0,
            "ignored": False,
            "ignored_upstream_version": None,
            "prompts": {
                "agents_md": {
                    "key": "agents_md",
                    "filename": "AGENTS.md",
                    "status": "unchanged",
                    "has_change": False,
                    "diff_lines": [],
                },
                "soul_md": {
                    "key": "soul_md",
                    "filename": "SOUL.md",
                    "status": "unchanged",
                    "has_change": False,
                    "diff_lines": [],
                },
            },
            "tools_mcp": {
                "tools": {
                    "has_change": False,
                    "added": [],
                    "removed": [],
                    "current_toolsets": list(p.get("enabled_toolsets") or []),
                    "upstream_toolsets": list(p.get("enabled_toolsets") or []),
                    "high_risk_added": [],
                },
                "mcps": [],
                "protected_local_mcps": protected_mcps,
            },
            "skills": {"items": [], "local_only_skills": []},
        }

    def sync_profile_upstream(
        self, name: str, _payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        p = self.get_profile(name)
        snap = self._record_snapshot_and_audit(
            operator=user.username,
            profile=name,
            endpoint=f"POST /api/v1/profiles/{name}/upstream-sync",
            summary=f"按模块手动同步 Profile [{name}] 上游配置",
        )
        return {
            "profile": p,
            "sync": {
                "pre_snapshot_id": snap,
                "post_snapshot_id": snap,
                "applied": {
                    "agents_md": False,
                    "soul_md": False,
                    "tools": False,
                    "mcp_ids": [],
                    "skill_ids": [],
                },
                "remaining_diff": self.get_profile_upstream_diff(name),
            },
        }

    def perform_profile_upstream_action(
        self, name: str, action: str, user: CurrentUser
    ) -> Dict[str, Any]:
        p = self.get_profile(name)
        if action == "detach_lineage":
            p["lineage_mode"] = "standalone"
            p["upstream_ref"] = None
        return {"profile": p, "action": action}

    def create_profile(self, payload: Dict[str, Any], user: CurrentUser) -> Dict[str, Any]:
        name = payload["name"].strip().lower().replace(" ", "-")
        if not name or name in self.profiles:
            raise_api_error(
                409,
                ErrorCode.CONFLICT,
                f"Profile 标识 [{name}] 为空或已存在",
            )

        mode = str(payload.get("creation_mode") or "blank").strip().lower()
        source_ref = str(payload.get("source_ref") or "").strip()
        if mode == "adopt_native" and source_ref:
            summary = f"纳入原生 Profile [{source_ref}] 为 [{name}]（{payload.get('display_name', name)}）"
        elif mode == "derive" and source_ref:
            summary = f"从原生 Profile [{source_ref}] 派生新智能体 [{name}]（{payload.get('display_name', name)}）"
        else:
            summary = f"空白新建 Profile [{name}]（{payload.get('display_name', name)}）"

        self._record_snapshot_and_audit(
            operator=user.username,
            profile=name,
            endpoint="POST /api/v1/profiles",
            summary=summary,
        )

        default_tools = (
            [t["id"] for t in self.toolsets_metadata if t["is_default"]]
            if payload.get("use_default_tools", True)
            else []
        )
        raw_tools = payload.get("enabled_toolsets")
        new_profile = {
            "name": name,
            "display_name": payload.get("display_name") or name,
            "description": payload.get("description") or "安全运营专职智能体",
            "enabled": True,
            "tier": payload.get("tier", "on_demand"),
            "task_concurrency_limit": int(payload.get("task_concurrency_limit", DEFAULT_TASK_CONCURRENCY_LIMIT)),
            "model": payload.get("model", "qwen3-72b-secops"),
            "provider_id": payload.get("provider_id", "prov-internal-gateway"),
            "reasoning_effort": payload.get("reasoning_effort", "Medium"),
            "agents_md": payload.get("agents_md")
            or f"# {payload.get('display_name') or name} (AGENTS.md)\n\n- 严格遵循最小权限只读原则。\n",
            "soul_md": payload.get("soul_md")
            or "# 角色定位 (SOUL.md)\n\n你是安全运营平台专职智能体。\n",
            "enabled_toolsets": list(raw_tools) if raw_tools is not None else default_tools,
            "shared_skills": list(payload.get("shared_skills") or []),
            "synced_shared_skills": [],
            "last_skill_sync_at": None,
            "profile_skills": ["secops-core-structured-output"],
            "bound_kb_ids": list(payload.get("bound_kb_ids") or []),
            "gateway_tools": list(payload.get("gateway_tools") or []),
            "mcp_servers": [],
            "lineage_mode": "derived" if mode == "derive" else ("managed" if mode == "adopt_native" else "standalone"),
            "upstream_ref": source_ref.split(":", 1)[-1] if source_ref else None,
            "derived_from": source_ref.split(":", 1)[-1] if mode == "derive" and source_ref else None,
            "direct_reference": False,
            "runtime": {
                "status": "stopped",
                "pid": None,
                "active_sessions": 0,
                "active_tasks": 0,
                "memory_rss_mb": 0,
                "last_active_at": _now_iso(),
                "pending_config_change": False,
            },
        }
        self.profiles[name] = new_profile
        self.agent_memories.setdefault(name, [])
        return new_profile

    def update_profile(
        self, name: str, payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        p = self.get_profile(name)

        high_risk_granted = False
        if "enabled_toolsets" in payload:
            high_risk_ids = {
                t["id"] for t in self.toolsets_metadata if t["risk_level"] == "high"
            }
            added = set(payload["enabled_toolsets"]) - set(p["enabled_toolsets"])
            if added & high_risk_ids:
                high_risk_granted = True
        if "gateway_tools" in payload and payload["gateway_tools"] is not None:
            from shared.mcp_gateway import infer_tool_risk, parse_gateway_tool_name

            prev_gw = set(p.get("gateway_tools") or [])
            added_gw = set(payload["gateway_tools"]) - prev_gw
            if any(
                infer_tool_risk({}, parse_gateway_tool_name(t)["function_name"])[0] == "high"
                for t in added_gw
            ):
                high_risk_granted = True

        self._record_snapshot_and_audit(
            operator=user.username,
            profile=name,
            endpoint=f"PATCH /api/v1/profiles/{name}",
            summary=(
                f"更新 Profile [{name}] 配置"
                + ("（含高危工具授予）" if high_risk_granted else "")
            ),
            high_risk=high_risk_granted,
        )

        for field in (
            "display_name",
            "description",
            "enabled",
            "tier",
            "task_concurrency_limit",
            "model",
            "provider_id",
            "reasoning_effort",
            "agents_md",
            "soul_md",
            "enabled_toolsets",
            "shared_skills",
            "bound_kb_ids",
            "gateway_tools",
        ):
            if field in payload and payload[field] is not None:
                p[field] = payload[field]

        self._mark_profile_pending_recycle(name)
        return p

    def delete_profile(self, name: str, user: CurrentUser) -> None:
        self.get_profile(name)
        self._record_snapshot_and_audit(
            operator=user.username,
            profile=name,
            endpoint=f"DELETE /api/v1/profiles/{name}",
            summary=f"删除 Profile [{name}]",
            high_risk=True,
        )
        del self.profiles[name]

    def restart_profile(self, name: str, user: CurrentUser) -> Dict[str, Any]:
        p = self.get_profile(name)
        rt = p["runtime"]
        p["synced_shared_skills"] = list(p["shared_skills"])
        p["last_skill_sync_at"] = _now_iso()
        self._pid_counter += 1
        rt["status"] = "running"
        rt["pid"] = self._pid_counter
        rt["pending_config_change"] = False
        rt["memory_rss_mb"] = 370 + (self._pid_counter % 80)
        rt["last_active_at"] = _now_iso()
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash('restart' + name)}",
                "operator": user.username,
                "profile": name,
                "endpoint": f"POST /api/v1/profiles/{name}/restart",
                "summary": f"手动触发 Profile [{name}] Agno 角色立即重启生效（新 PID {rt['pid']}）",
                "snapshot_id": self.snapshots[0]["id"] if self.snapshots else "-",
                "high_risk": False,
                "timestamp": _now_iso(),
            },
        )
        return p

    # ==================== Skills (OpenViking Shared + Mirror Sync) ====================

    def create_or_update_shared_skill(
        self,
        name: str,
        payload: Dict[str, Any],
        user: CurrentUser,
        is_create: bool,
    ) -> Dict[str, Any]:
        slug = name.strip().lower().replace(" ", "-")
        existing = next((s for s in self.shared_skills if s["name"] == slug), None)
        if is_create and existing:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"共享技能 [{slug}] 已存在")
        if not is_create and not existing:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"共享技能 [{slug}] 不存在")

        self._record_snapshot_and_audit(
            operator=user.username,
            profile="openviking:shared-skills",
            endpoint=f"{'POST' if is_create else 'PUT'} /api/v1/skills/shared/{slug}",
            summary=f"{'新建' if is_create else '编辑'} OpenViking 共享技能 [{slug}]",
        )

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
        if is_create:
            self.shared_skills.insert(0, item)
        else:
            idx = self.shared_skills.index(existing)
            self.shared_skills[idx] = item
        return item

    def delete_shared_skill(self, name: str, user: CurrentUser) -> None:
        existing = next((s for s in self.shared_skills if s["name"] == name), None)
        if not existing:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"共享技能 [{name}] 不存在")
        self._record_snapshot_and_audit(
            operator=user.username,
            profile="openviking:shared-skills",
            endpoint=f"DELETE /api/v1/skills/shared/{name}",
            summary=f"删除 OpenViking 共享技能 [{name}]",
        )
        self.shared_skills = [s for s in self.shared_skills if s["name"] != name]
        for p in self.profiles.values():
            if name in p["shared_skills"]:
                p["shared_skills"] = [x for x in p["shared_skills"] if x != name]

    def sync_profile_skills(self, profile_name: str, user: CurrentUser) -> Dict[str, Any]:
        p = self.get_profile(profile_name)
        snap_id = self._record_snapshot_and_audit(
            operator=user.username,
            profile=profile_name,
            endpoint=f"POST /api/v1/profiles/{profile_name}/skills/sync",
            summary=f"从 OpenViking 镜像同步 {len(p['shared_skills'])} 个共享技能至 Profile [{profile_name}]",
        )
        p["synced_shared_skills"] = list(p["shared_skills"])
        p["last_skill_sync_at"] = _now_iso()
        self._mark_profile_pending_recycle(profile_name)
        return {
            "profile": p,
            "synced_skills": p["synced_shared_skills"],
            "snapshot_id": snap_id,
        }

    # ==================== Tools & Per-Profile MCP ====================

    def add_mcp_server(
        self, profile_name: str, payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        p = self.get_profile(profile_name)
        self._record_snapshot_and_audit(
            operator=user.username,
            profile=profile_name,
            endpoint=f"POST /api/v1/profiles/{profile_name}/mcp-servers",
            summary=f"为 Profile [{profile_name}] 新增 MCP [{payload.get('name')}]",
        )
        secret_val = (payload.get("secret") or "").strip()
        server = {
            "id": f"mcp-{_short_hash(payload.get('name', 'srv'))}",
            "name": payload["name"],
            "category": payload.get("category") or "安全集成",
            "transport": payload.get("transport", "http"),
            "target": payload["target"],
            "status": "connected",
            "secret_configured": bool(secret_val),
            "secret_masked": f"••••{secret_val[-4:]}" if len(secret_val) >= 4 else ("••••" if secret_val else ""),
            "tools": payload.get("tools") or ["health_check", "query_records"],
        }
        p["mcp_servers"].insert(0, server)
        self._mark_profile_pending_recycle(profile_name)
        return server

    def delete_mcp_server(
        self, profile_name: str, mcp_id: str, user: CurrentUser
    ) -> None:
        p = self.get_profile(profile_name)
        target = next((m for m in p["mcp_servers"] if m["id"] == mcp_id), None)
        if not target:
            raise_api_error(404, ErrorCode.NOT_FOUND, "MCP 配置不存在")
        self._record_snapshot_and_audit(
            operator=user.username,
            profile=profile_name,
            endpoint=f"DELETE /api/v1/profiles/{profile_name}/mcp-servers/{mcp_id}",
            summary=f"从 Profile [{profile_name}] 移除 MCP [{target['name']}]",
        )
        p["mcp_servers"] = [m for m in p["mcp_servers"] if m["id"] != mcp_id]
        self._mark_profile_pending_recycle(profile_name)

    def copy_mcp_server(
        self,
        source_profile: str,
        mcp_id: str,
        target_profiles: List[str],
        user: CurrentUser,
    ) -> Dict[str, Any]:
        src = self.get_profile(source_profile)
        item = next((m for m in src["mcp_servers"] if m["id"] == mcp_id), None)
        if not item:
            raise_api_error(404, ErrorCode.NOT_FOUND, "源 MCP 配置不存在")
        copied_to = []
        for target_name in target_profiles:
            if target_name == source_profile or target_name not in self.profiles:
                continue
            dst = self.profiles[target_name]
            self._record_snapshot_and_audit(
                operator=user.username,
                profile=target_name,
                endpoint=f"POST /api/v1/profiles/{source_profile}/mcp-servers/copy",
                summary=f"从 [{source_profile}] 复制 MCP [{item['name']}] 至 [{target_name}]",
            )
            cloned = copy.deepcopy(item)
            cloned["id"] = f"mcp-{_short_hash(target_name + item['name'])}"
            dst["mcp_servers"].insert(0, cloned)
            self._mark_profile_pending_recycle(target_name)
            copied_to.append(target_name)
        return {"copied_to": copied_to}

    def update_toolset_metadata(
        self, toolset_id: str, payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        item = next((t for t in self.toolsets_metadata if t["id"] == toolset_id), None)
        if not item:
            raise_api_error(404, ErrorCode.NOT_FOUND, "内置工具不存在")
        if "risk_level" in payload and payload["risk_level"] in ("low", "medium", "high"):
            item["risk_level"] = payload["risk_level"]
        if "is_default" in payload:
            item["is_default"] = bool(payload["is_default"])
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash(toolset_id)}",
                "operator": user.username,
                "profile": "global:tool_metadata",
                "endpoint": "PATCH /api/v1/toolsets/metadata",
                "summary": f"更新内置工具 [{toolset_id}] 元数据（风险={item['risk_level']}，默认={item['is_default']}）",
                "snapshot_id": self.snapshots[0]["id"] if self.snapshots else "-",
                "high_risk": item["risk_level"] == "high",
                "timestamp": _now_iso(),
            },
        )
        return item

    def _build_mock_gateway_cache(self) -> Dict[str, Any]:
        from backend.secops.local_mcp_gateway import CATALOG_TOOLS
        from shared.mcp_gateway import normalize_gateway_tool

        tools = [t for t in (normalize_gateway_tool(raw) for raw in CATALOG_TOOLS) if t]
        return {
            "status": "connected",
            "source_mode": "local_dev_gateway",
            "display_endpoint": "http://127.0.0.1:19100/mcp",
            "synced_at": _now_iso(),
            "latency_ms": 12,
            "error": None,
            "tools": tools,
        }

    def get_mcp_gateway_catalog(
        self,
        *,
        service_type: Optional[str] = None,
        network_zone: Optional[str] = None,
        risk_level: Optional[str] = None,
        query: Optional[str] = None,
    ) -> Dict[str, Any]:
        from shared.mcp_gateway import build_catalog_view

        return build_catalog_view(
            self._build_mock_gateway_cache(),
            list(self.profiles.values()),
            service_type=service_type,
            network_zone=network_zone,
            risk_level=risk_level,
            query=query,
        )

    def sync_mcp_gateway_catalog(self, user: CurrentUser) -> Dict[str, Any]:
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash('mcp-gw-sync')}",
                "operator": user.username,
                "profile": "global:mcp_gateway",
                "endpoint": "POST /api/v1/mcp-gateway/sync",
                "summary": "手动刷新内部 MCP Gateway 工具目录",
                "snapshot_id": self.snapshots[0]["id"] if self.snapshots else "-",
                "high_risk": False,
                "timestamp": _now_iso(),
            },
        )
        return self.get_mcp_gateway_catalog()

    def test_mcp_gateway_tool(
        self,
        tool_name: str,
        arguments: Dict[str, Any],
        confirm_high_risk: bool,
        user: CurrentUser,
    ) -> Dict[str, Any]:
        from backend.secops.local_mcp_gateway import _execute_tool

        catalog = self._build_mock_gateway_cache()
        meta = next((t for t in catalog["tools"] if t["name"] == tool_name), None)
        if not meta:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"MCP Gateway 工具 [{tool_name}] 不存在")
        if meta["risk_level"] == "high" and not confirm_high_risk:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"工具 [{tool_name}] 为高危操作，请勾选确认后再执行")
        out = _execute_tool(tool_name, arguments or {}, f"admin-test:{user.username}")
        return {
            "ok": True,
            "tool_name": tool_name,
            "latency_ms": 18,
            "is_error": False,
            "output_text": json.dumps(out, ensure_ascii=False, indent=2),
            "output_json": out,
        }

    # ==================== Knowledge & OpenViking Per-Agent Memory ====================

    def create_kb(self, payload: Dict[str, Any], user: CurrentUser) -> Dict[str, Any]:
        kb_id = f"kb-{_short_hash(payload['name'])}"
        kb = {
            "id": kb_id,
            "name": payload["name"],
            "viking_uri": f"viking://resources/{kb_id}/",
            "description": payload.get("description") or "",
            "status": "ready",
            "documents": [],
        }
        self.knowledge_bases.insert(0, kb)
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash(kb_id)}",
                "operator": user.username,
                "profile": "openviking:kb",
                "endpoint": "POST /api/v1/knowledge-bases",
                "summary": f"在 OpenViking 创建知识库 [{kb['name']}] ({kb['viking_uri']})",
                "snapshot_id": "-",
                "high_risk": False,
                "timestamp": _now_iso(),
            },
        )
        return kb

    def delete_kb(self, kb_id: str, user: CurrentUser) -> Dict[str, Any]:
        seed_ids = {"kb-soc-runbooks", "kb-sec-products", "kb-biz-compliance"}
        if kb_id in seed_ids:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "默认内置知识库不允许删除")
        target = next((k for k in self.knowledge_bases if k["id"] == kb_id), None)
        if not target:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        self.knowledge_bases = [k for k in self.knowledge_bases if k["id"] != kb_id]
        unbound_profiles: List[str] = []
        for prof in self.profiles.values():
            if kb_id in prof.get("bound_kb_ids", []):
                prof["bound_kb_ids"] = [bid for bid in prof["bound_kb_ids"] if bid != kb_id]
                unbound_profiles.append(prof["name"])
        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash(kb_id)}",
                "operator": user.username,
                "profile": "openviking:kb",
                "endpoint": f"DELETE /api/v1/knowledge-bases/{kb_id}",
                "summary": f"删除 OpenViking 共享知识库 [{target['name']}] ({target['viking_uri']})",
                "snapshot_id": "-",
                "high_risk": False,
                "timestamp": _now_iso(),
            },
        )
        return {"ok": True, "kb_id": kb_id, "unbound_profiles": unbound_profiles}

    def add_kb_document(
        self, kb_id: str, filename: str, size_bytes: int, user: CurrentUser
    ) -> Dict[str, Any]:
        kb = next((k for k in self.knowledge_bases if k["id"] == kb_id), None)
        if not kb:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        doc = {
            "id": f"doc-{_short_hash(filename)}",
            "filename": filename,
            "size_kb": max(1, size_bytes // 1024),
            "status": "indexed",
            "chunks": max(6, min(180, (size_bytes // 4096) + 8)),
            "updated_at": _now_iso(),
        }
        kb["documents"].insert(0, doc)
        return doc

    def delete_kb_document(self, kb_id: str, doc_id: str) -> None:
        kb = next((k for k in self.knowledge_bases if k["id"] == kb_id), None)
        if not kb:
            raise_api_error(404, ErrorCode.NOT_FOUND, "知识库不存在")
        kb["documents"] = [d for d in kb["documents"] if d["id"] != doc_id]

    def recall_kb(self, query: str, profile_name: Optional[str] = None) -> List[Dict[str, Any]]:
        allowed_kbs = None
        if profile_name and profile_name in self.profiles:
            allowed_kbs = set(self.profiles[profile_name]["bound_kb_ids"])

        q = query.strip().lower()
        hits = []
        for kb in self.knowledge_bases:
            if allowed_kbs is not None and kb["id"] not in allowed_kbs:
                continue
            for doc in kb["documents"]:
                base_score = 0.76
                if any(tok in doc["filename"].lower() or tok in kb["name"].lower() for tok in q.split() if tok):
                    base_score = 0.91
                hits.append(
                    {
                        "kb_id": kb["id"],
                        "kb_name": kb["name"],
                        "viking_uri": f"viking://resources/{kb['id']}/{doc['filename']}",
                        "filename": doc["filename"],
                        "score": round(base_score, 2),
                        "abstract": f"{doc['filename']}: {kb['description']}",
                        "snippet": (
                            f"【OpenViking L0 · {doc['filename']}】针对「{query}」的检索片段："
                            f"建议优先核查关联资产画像与 24h 安全日志，按最小权限输出只读研判结论与建议动作。"
                        ),
                    }
                )
        hits.sort(key=lambda x: x["score"], reverse=True)
        return hits[:5]

    def overview_kb(self, uri: str, profile_name: Optional[str] = None) -> Dict[str, Any]:
        parts = uri.replace("viking://resources/", "").strip("/").split("/")
        kb_id = parts[0] if parts else ""
        fname = parts[-1] if len(parts) > 1 else ""
        if profile_name and profile_name in self.profiles:
            if kb_id not in self.profiles[profile_name]["bound_kb_ids"]:
                raise_api_error(403, ErrorCode.FORBIDDEN, f"越权拦截：Profile [{profile_name}] 未绑定知识库 [{kb_id}]")
        kb = next((k for k in self.knowledge_bases if k["id"] == kb_id), None)
        if not kb:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"知识库 [{kb_id}] 不存在")
        doc = next((d for d in kb["documents"] if d["filename"] == fname), None) or (kb["documents"][0] if kb["documents"] else None)
        if not doc:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"文档 [{fname}] 不存在")
        return {
            "uri": f"viking://resources/{kb_id}/{doc['filename']}",
            "kb_id": kb_id,
            "filename": doc["filename"],
            "layer": "L1_overview",
            "overview": f"# L1 概览 · {doc['filename']}\n\n所属知识库：{kb['name']}\n简介：{kb['description']}\n切片数：{doc['chunks']}",
            "source": "mock",
        }

    def read_kb(self, uri: str, profile_name: Optional[str] = None) -> Dict[str, Any]:
        ov = self.overview_kb(uri, profile_name)
        return {
            "uri": ov["uri"],
            "kb_id": ov["kb_id"],
            "filename": ov["filename"],
            "layer": "L2_detail",
            "content": f"{ov['overview']}\n\n## L2 原文正文\n依据 {ov['filename']} 标准作业规范执行只读取证核查，禁止在对话推理态执行写操作。",
            "truncated": False,
            "source": "mock",
        }

    # ==================== Providers & Batch Apply (Write-Only Secrets) ====================

    def apply_provider_secret(
        self,
        provider_id: str,
        api_key: str,
        base_url: Optional[str],
        target_profiles: List[str],
        user: CurrentUser,
    ) -> Dict[str, Any]:
        prov = next((p for p in self.providers if p["id"] == provider_id), None)
        if not prov:
            raise_api_error(404, ErrorCode.NOT_FOUND, "模型提供商不存在")

        valid_targets = [name for name in target_profiles if name in self.profiles]
        snap_id = self._record_snapshot_and_audit(
            operator=user.username,
            profile=",".join(valid_targets) if valid_targets else "global",
            endpoint="POST /api/v1/providers/apply",
            summary=f"写入提供商 [{prov['name']}] 凭据至 {len(valid_targets)} 个 Profile 的 .env（只写不回显）",
        )
        if base_url:
            prov["base_url"] = base_url
        if api_key.strip():
            prov["configured"] = True
            prov["api_key_masked"] = (
                f"{api_key[:3]}-••••••{api_key[-4:]}" if len(api_key) >= 8 else "••••••"
            )
        prov["applied_profiles"] = sorted(
            list(set(prov["applied_profiles"]) | set(valid_targets))
        )
        for name in valid_targets:
            self._mark_profile_pending_recycle(name)
        return {"provider": prov, "applied_profiles": valid_targets, "snapshot_id": snap_id}

    # ==================== Snapshots & Rollback ====================

    def rollback_snapshot(self, snapshot_id: str, user: CurrentUser) -> Dict[str, Any]:
        saved = self._snapshot_states.get(snapshot_id)
        if not saved:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"快照 [{snapshot_id}] 不存在")

        restarted = []
        for name, cfg in saved.items():
            prev_rt = (
                self.profiles[name]["runtime"]
                if name in self.profiles
                else {
                    "status": "stopped",
                    "pid": None,
                    "active_sessions": 0,
                    "active_tasks": 0,
                    "memory_rss_mb": 0,
                    "last_active_at": _now_iso(),
                    "pending_config_change": False,
                }
            )
            restored = copy.deepcopy(cfg)
            restored["runtime"] = prev_rt
            self.profiles[name] = restored
            if prev_rt["status"] in ("running", "pending_recycle"):
                self._pid_counter += 1
                prev_rt["pid"] = self._pid_counter
                prev_rt["status"] = "running"
                prev_rt["pending_config_change"] = False
                restarted.append(name)

        self.mgmt_audits.insert(
            0,
            {
                "id": f"audit-{_short_hash('rollback' + snapshot_id)}",
                "operator": user.username,
                "profile": "*",
                "endpoint": f"POST /api/v1/snapshots/{snapshot_id}/rollback",
                "summary": f"已将 profiles 目录回滚至快照 [{snapshot_id}] 并回收重启 {len(restarted)} 个活跃进程",
                "snapshot_id": snapshot_id,
                "high_risk": True,
                "timestamp": _now_iso(),
            },
        )
        return {"ok": True, "snapshot_id": snapshot_id, "restarted_profiles": restarted}

    # ==================== Conversations & WS Streaming ====================

    def list_conversations(self, user: CurrentUser, include_archived: bool = False) -> List[Dict[str, Any]]:
        items = [
            c
            for c in self.conversations.values()
            if c["creator_id"] == user.user_id and (include_archived or not c["archived"])
        ]
        items.sort(key=lambda x: x["last_active_at"], reverse=True)
        return items

    def create_conversation(
        self,
        user: CurrentUser,
        profile_name: str,
        title: Optional[str] = None,
        source_type: str = "manual",
        source_id: Optional[str] = None,
        initial_context: Optional[str] = None,
    ) -> Dict[str, Any]:
        p = self.get_profile(profile_name)
        if not p["enabled"]:
            raise_api_error(503, ErrorCode.AGENT_UNAVAILABLE, f"智能体 [{profile_name}] 已停用")

        conv_id = f"conv-{int(time.time() * 1000) % 1000000}"
        now = _now_iso()
        conv = {
            "id": conv_id,
            "profile": profile_name,
            "creator_id": user.user_id,
            "title": title or f"与「{p['display_name']}」的新对话",
            "source_type": source_type,
            "source_id": source_id,
            "archived": False,
            "created_at": now,
            "last_active_at": now,
            "last_seq": 0,
        }
        self.conversations[conv_id] = conv
        self.messages[conv_id] = []

        if initial_context:
            conv["last_seq"] += 1
            self.messages[conv_id].append(
                {
                    "id": f"msg-{conv_id}-ctx",
                    "conversation_id": conv_id,
                    "seq": conv["last_seq"],
                    "role": "assistant",
                    "event_type": "text",
                    "content": f"已通过深链自动注入上下文（`{source_type}:{source_id}`）：\n\n{initial_context}",
                    "created_at": now,
                }
            )
        return conv

    def get_conversation_owned(self, conv_id: str, user: CurrentUser) -> Dict[str, Any]:
        conv = self.conversations.get(conv_id)
        if not conv:
            raise_api_error(404, ErrorCode.NOT_FOUND, "会话不存在")
        if conv["creator_id"] != user.user_id and user.role != "platform_admin":
            raise_api_error(403, ErrorCode.FORBIDDEN, "无权访问其他分析师的会话")
        return conv

    def get_messages(self, conv_id: str, after_seq: int, user: CurrentUser) -> List[Dict[str, Any]]:
        self.get_conversation_owned(conv_id, user)
        return [m for m in self.messages.get(conv_id, []) if m["seq"] > after_seq]

    async def handle_mock_ws(
        self, websocket: WebSocket, conv_id: str, after_seq: int, user: CurrentUser
    ) -> None:
        conv = self.conversations.get(conv_id)
        await websocket.accept()
        if not conv or (conv["creator_id"] != user.user_id and user.role != "platform_admin"):
            await websocket.send_json(
                {
                    "seq": after_seq,
                    "type": "error",
                    "code": ErrorCode.FORBIDDEN,
                    "message": "会话不存在或无访问权限",
                }
            )
            await websocket.close(code=1008)
            return

        # Replay any missed messages with seq > after_seq (v1.2 §3.3)
        missed = [m for m in self.messages.get(conv_id, []) if m["seq"] > after_seq]
        for m in missed:
            if m["event_type"] == "tool_call":
                await websocket.send_json(
                    {
                        "seq": m["seq"],
                        "type": "tool_call_end",
                        "message_id": m["id"],
                        "call_id": m.get("call_id", m["id"]),
                        "tool_name": m["tool_name"],
                        "args_summary": m.get("args_summary", ""),
                        "status": m.get("status", "ok"),
                        "result_summary": m.get("result_summary", ""),
                        "has_full_output": m.get("has_full_output", False),
                    }
                )
            elif m["role"] == "assistant":
                await websocket.send_json(
                    {
                        "seq": m["seq"],
                        "type": "text_delta",
                        "message_id": m["id"],
                        "delta": m["content"],
                    }
                )

        await websocket.send_json(
            {
                "seq": conv["last_seq"],
                "type": "status",
                "state": "ready",
                "message": "WS 已连接（1:1 透传模式）",
            }
        )

        active_turn: Optional[asyncio.Task] = None

        async def run_turn(user_text: str) -> None:
            profile_name = conv["profile"]
            self._cancel_flags[conv_id] = False
            try:
                # 1. Persist user message
                conv["last_seq"] += 1
                user_msg = {
                    "id": f"msg-{int(time.time() * 1000)}-u",
                    "conversation_id": conv_id,
                    "seq": conv["last_seq"],
                    "role": "user",
                    "event_type": "text",
                    "content": user_text,
                    "created_at": _now_iso(),
                }
                self.messages.setdefault(conv_id, []).append(user_msg)
                conv["last_active_at"] = _now_iso()
                if conv["title"].startswith("与「"):
                    conv["title"] = user_text[:28]

                # 2. Check / Cold-start Agno profile (v1.2 §5.3)
                p = self.profiles.get(profile_name)
                if not p or not p["enabled"]:
                    await websocket.send_json(
                        {
                            "seq": conv["last_seq"],
                            "type": "error",
                            "code": ErrorCode.AGENT_UNAVAILABLE,
                            "message": f"智能体 [{profile_name}] 不可用或已停用",
                        }
                    )
                    return

                was_stopped = p["runtime"]["status"] == "stopped"
                if was_stopped:
                    conv["last_seq"] += 1
                    await websocket.send_json(
                        {
                            "seq": conv["last_seq"],
                            "type": "status",
                            "state": "agent_starting",
                            "message": f"正在按需拉起 {p['display_name']} Agno 角色并完成能力协商...",
                        }
                    )
                    await asyncio.sleep(0.75)

                _, rt = self._ensure_process_started(profile_name)
                rt["active_sessions"] += 1

                if was_stopped:
                    conv["last_seq"] += 1
                    await websocket.send_json(
                        {
                            "seq": conv["last_seq"],
                            "type": "status",
                            "state": "ready",
                            "message": f"模拟角色已就绪（PID {rt['pid']}），已自动续发消息",
                        }
                    )

                # 3. Simulated tool execution in mock mode (auto-allow + permission_log)
                tool_name = (
                    p["enabled_toolsets"][0]
                    if p["enabled_toolsets"]
                    else "openviking_search"
                )
                tool_msg_id = f"msg-{int(time.time() * 1000)}-t"
                call_id = f"call-{_short_hash(tool_msg_id)}"
                args_summary = f"query='{user_text[:36]}', profile={profile_name}"

                # Record tool permission_log
                tool_meta = next(
                    (t for t in self.toolsets_metadata if t["id"] == tool_name), None
                )
                self.permission_logs.insert(
                    0,
                    {
                        "id": f"perm-{_short_hash(call_id)}",
                        "target_type": "conversation",
                        "target_id": conv_id,
                        "profile": profile_name,
                        "user_id": user.user_id,
                        "tool_name": tool_name,
                        "args_summary": args_summary,
                        "decision": "tool_invoked",
                        "risk_level": tool_meta["risk_level"] if tool_meta else "low",
                        "timestamp": _now_iso(),
                    },
                )

                conv["last_seq"] += 1
                await websocket.send_json(
                    {
                        "seq": conv["last_seq"],
                        "type": "tool_call_start",
                        "message_id": tool_msg_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "args_summary": args_summary,
                    }
                )
                await asyncio.sleep(0.55)

                if self._cancel_flags.get(conv_id):
                    raise asyncio.CancelledError()

                full_output = json.dumps(
                    {
                        "tool": tool_name,
                        "profile": profile_name,
                        "execution_mode": "mock (logged to permission_log)",
                        "openviking_kbs": p["bound_kb_ids"],
                        "query": user_text,
                        "records": [
                            {"matched": True, "severity": "high", "note": "已关联安全基线与历史岗位记忆"},
                            {"matched": True, "severity": "info", "note": "仅执行只读取证，未触达业务处置面"},
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                self.tool_full_outputs[tool_msg_id] = full_output
                result_summary = f"已完成只读检索（已记录调用），命中 2 条高相关安全上下文"

                conv["last_seq"] += 1
                tool_record = {
                    "id": tool_msg_id,
                    "conversation_id": conv_id,
                    "seq": conv["last_seq"],
                    "role": "assistant",
                    "event_type": "tool_call",
                    "call_id": call_id,
                    "tool_name": tool_name,
                    "args_summary": args_summary,
                    "status": "ok",
                    "result_summary": result_summary,
                    "has_full_output": True,
                    "created_at": _now_iso(),
                }
                self.messages[conv_id].append(tool_record)
                await websocket.send_json(
                    {
                        "seq": conv["last_seq"],
                        "type": "tool_call_end",
                        "message_id": tool_msg_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "args_summary": args_summary,
                        "status": "ok",
                        "result_summary": result_summary,
                        "has_full_output": True,
                    }
                )

                # 4. Stream assistant text_delta chunks
                reply_id = f"msg-{int(time.time() * 1000)}-a"
                chunks = [
                    f"### {p['display_name']} 研判与回复\n\n",
                    f"已基于 Profile **`{profile_name}`**（绑定知识库：{', '.join(p['bound_kb_ids']) or '无'}）完成只读核查：\n\n",
                    f"1. **输入聚焦**：`{user_text[:80]}`\n",
                    f"2. **工具取证**：已通过 `{tool_name}` 获取证据摘要（已记入 `permission_log`，点击上方工具卡片可按需查看完整 JSON 原文）。\n",
                    "3. **行动建议**：建议由安全运营人员复核后，在既有 W5 SOAR 剧本或目标产品控制台执行相应策略变更。\n",
                ]
                accumulated = ""
                for piece in chunks:
                    if self._cancel_flags.get(conv_id):
                        raise asyncio.CancelledError()
                    await asyncio.sleep(0.18)
                    accumulated += piece
                    conv["last_seq"] += 1
                    await websocket.send_json(
                        {
                            "seq": conv["last_seq"],
                            "type": "text_delta",
                            "message_id": reply_id,
                            "delta": piece,
                        }
                    )

                conv["last_seq"] += 1
                self.messages[conv_id].append(
                    {
                        "id": reply_id,
                        "conversation_id": conv_id,
                        "seq": conv["last_seq"],
                        "role": "assistant",
                        "event_type": "text",
                        "content": accumulated,
                        "created_at": _now_iso(),
                    }
                )
                conv["last_active_at"] = _now_iso()
                await websocket.send_json(
                    {
                        "seq": conv["last_seq"],
                        "type": "turn_end",
                        "message_id": reply_id,
                    }
                )
            except asyncio.CancelledError:
                conv["last_seq"] += 1
                await websocket.send_json(
                    {
                        "seq": conv["last_seq"],
                        "type": "status",
                        "state": "interrupted",
                        "message": "已中断当前回合（映射 取消当前回合）",
                    }
                )
            except Exception as exc:
                code = getattr(exc, "code", ErrorCode.EXECUTION_FAILED)
                msg = getattr(exc, "message", str(exc))
                conv["last_seq"] += 1
                await websocket.send_json(
                    {
                        "seq": conv["last_seq"],
                        "type": "error",
                        "code": code,
                        "message": msg,
                    }
                )
            finally:
                p_ref = self.profiles.get(profile_name)
                if p_ref and p_ref["runtime"]["active_sessions"] > 0:
                    p_ref["runtime"]["active_sessions"] -= 1
                    if (
                        p_ref["runtime"]["status"] == "pending_recycle"
                        and p_ref["runtime"]["active_sessions"] == 0
                        and p_ref["runtime"]["active_tasks"] == 0
                    ):
                        # Drain complete -> recycle immediately
                        self._pid_counter += 1
                        p_ref["runtime"]["pid"] = self._pid_counter
                        p_ref["runtime"]["status"] = "running"
                        p_ref["runtime"]["pending_config_change"] = False

        try:
            while True:
                raw = await websocket.receive_text()
                frame = json.loads(raw)
                ftype = frame.get("type")
                if ftype == "ping":
                    await websocket.send_json({"seq": conv["last_seq"], "type": "pong"})
                elif ftype == "cancel":
                    self._cancel_flags[conv_id] = True
                    if active_turn and not active_turn.done():
                        active_turn.cancel()
                elif ftype == "send_message":
                    text = (frame.get("text") or "").strip()
                    if text:
                        active_turn = asyncio.create_task(run_turn(text))
        except WebSocketDisconnect:
            if active_turn and not active_turn.done():
                active_turn.cancel()

    # ==================== Single-Shot Task Executor (v1.2 §3.2 / §3.4) ====================

    def submit_task(
        self, payload: Dict[str, Any], user: CurrentUser
    ) -> Tuple[int, Dict[str, Any]]:
        idem_key = (payload.get("idempotency_key") or "").strip()
        if idem_key and idem_key in self._idempotency_index:
            existing_id = self._idempotency_index[idem_key]
            existing = self.tasks[existing_id]
            return 200, {**existing, "deduplicated": True}

        agent_name = payload["agent"]
        p = self.get_profile(agent_name)
        if not p["enabled"]:
            raise_api_error(
                503,
                ErrorCode.AGENT_UNAVAILABLE,
                f"智能体 [{agent_name}] 已停用，无法执行任务",
            )

        running_for_agent = [
            t
            for t in self.tasks.values()
            if t["agent"] == agent_name and t["status"] in ("running", "queued")
        ]
        limit = p["task_concurrency_limit"]
        queued = len(running_for_agent) >= limit
        queue_pos = (len(running_for_agent) - limit + 1) if queued else 0

        task_id = f"task-{int(time.time() * 1000) % 1000000}-{uuid.uuid4().hex[:4]}"
        clamped_timeout = min(3600, max(5, int(payload.get("timeout_sec") or DEFAULT_SINGLE_TASK_TIMEOUT_SEC)))
        clean_goal = str(payload.get("goal") or payload["input"]).strip()
        clean_title = str(payload.get("title") or "").strip()[:120] or clean_goal.splitlines()[0][:60]
        task = {
            "task_id": task_id,
            "idempotency_key": idem_key or f"auto-{task_id}",
            "agent": agent_name,
            "caller": str(payload.get("caller") or f"debug_console:{user.user_id}"),
            "title": clean_title,
            "goal": clean_goal,
            "boundaries": str(payload.get("boundaries") or "").strip(),
            "acceptance_criteria": list(payload.get("acceptance_criteria") or []),
            "criteria_results": [],
            "template_id": payload.get("template_id"),
            "variables": dict(payload.get("variables") or {}),
            "trigger_source": str(payload.get("trigger_source") or "manual"),
            "schedule_id": payload.get("schedule_id"),
            "duration_ms": None,
            "input": payload["input"],
            "output_schema": payload.get("output_schema") or {},
            "timeout_sec": clamped_timeout,
            "status": "queued" if queued else "running",
            "queue_position": queue_pos,
            "result_text": None,
            "result_json": None,
            "error_code": None,
            "error_message": None,
            "created_at": _now_iso(),
            "finished_at": None,
            "deduplicated": False,
        }
        self.tasks[task_id] = task
        self._idempotency_index[task["idempotency_key"]] = task_id

        # Launch async background execution
        asyncio.create_task(self._execute_task_bg(task_id, user))
        return 202, task

    async def _execute_task_bg(self, task_id: str, user: CurrentUser) -> None:
        task = self.tasks.get(task_id)
        if not task:
            return
        started_ts = time.monotonic()
        agent_name = task["agent"]
        p = self.profiles.get(agent_name)
        if not p:
            task["status"] = "failed"
            task["error_code"] = ErrorCode.AGENT_UNAVAILABLE
            task["error_message"] = "Profile 不存在"
            task["finished_at"] = _now_iso()
            task["duration_ms"] = int((time.monotonic() - started_ts) * 1000)
            return

        try:
            if task["status"] == "queued":
                await asyncio.sleep(0.8)
                if task["status"] == "cancelled":
                    return
                task["status"] = "running"
                task["queue_position"] = 0

            _, rt = self._ensure_process_started(agent_name)
            rt["active_tasks"] += 1

            self.permission_logs.insert(
                0,
                {
                    "id": f"perm-{_short_hash(task_id)}",
                    "target_type": "task_run",
                    "target_id": task_id,
                    "profile": agent_name,
                    "user_id": user.user_id,
                    "tool_name": p["enabled_toolsets"][0] if p["enabled_toolsets"] else "openviking_search",
                    "args_summary": f"task={task_id}, input={task['input'][:40]}",
                    "decision": "tool_invoked",
                    "risk_level": "low",
                    "timestamp": _now_iso(),
                },
            )

            await asyncio.sleep(0.6)
            if task["status"] == "cancelled":
                return

            lower_in = task["input"].lower()
            if "simulate_schema_error" in lower_in:
                task["status"] = "failed"
                task["error_code"] = ErrorCode.SCHEMA_PARSE_FAILED
                task["error_message"] = "模型最终文本未能通过约定 output_schema 校验"
            elif "simulate_timeout" in lower_in:
                task["status"] = "timeout"
                task["error_code"] = ErrorCode.EXECUTION_TIMEOUT
                task["error_message"] = f"任务超过总超时阈值（{task['timeout_sec']}s）并已触发 session/cancel"
            else:
                task["status"] = "succeeded"
                task["result_text"] = (
                    f"[{p['display_name']}] 已围绕目标「{task.get('title') or task['goal'][:40]}」完成单智能体研判执行，"
                    "已完成关键证据对齐并输出只读建议。"
                )
                task["result_json"] = {
                    "verdict": "suspicious" if "误报" in task["input"] else "malicious",
                    "confidence": 0.91,
                    "iocs": ["185.220.101.42", "prod-app-07.corp.local"],
                    "suggested_action": "review_and_execute_block_in_w5_playbook",
                    "agent_profile": agent_name,
                }
                task["criteria_results"] = evaluate_criteria_results(
                    task["result_text"],
                    task["result_json"],
                    task.get("acceptance_criteria") or [],
                )
            task["finished_at"] = _now_iso()
            task["duration_ms"] = int((time.monotonic() - started_ts) * 1000)
        except Exception as exc:
            task["status"] = "failed"
            task["error_code"] = getattr(exc, "code", ErrorCode.EXECUTION_FAILED)
            task["error_message"] = getattr(exc, "message", str(exc))
            task["finished_at"] = _now_iso()
            task["duration_ms"] = int((time.monotonic() - started_ts) * 1000)
        finally:
            if p["runtime"]["active_tasks"] > 0:
                p["runtime"]["active_tasks"] -= 1

    def cancel_task(self, task_id: str) -> Dict[str, Any]:
        task = self.tasks.get(task_id)
        if not task:
            raise_api_error(404, ErrorCode.NOT_FOUND, "任务不存在")
        if task["status"] in ("queued", "running"):
            task["status"] = "cancelled"
            task["queue_position"] = 0
            task["finished_at"] = _now_iso()
        return task

    # ==================== Single-Shot Templates & Sync API (v3.0) ====================

    def list_single_task_templates(self) -> List[Dict[str, Any]]:
        return copy.deepcopy(BUILTIN_SINGLE_TASK_TEMPLATES) + copy.deepcopy(
            self._custom_single_templates
        )

    def get_single_task_template(self, template_id: str) -> Dict[str, Any]:
        tid = (template_id or "").strip().lower()
        for t in self.list_single_task_templates():
            if t["id"] == tid:
                return t
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到单次任务模板 [{template_id}]")

    def save_single_task_template(
        self, template_id: str, payload: Dict[str, Any], *, is_create: bool = False
    ) -> Dict[str, Any]:
        slug = (template_id or "").strip().lower() or f"tpl-st-{uuid.uuid4().hex[:6]}"
        if any(t["id"] == slug for t in BUILTIN_SINGLE_TASK_TEMPLATES):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "系统内置基准模板不可直接覆盖修改")
        existing_idx = next(
            (i for i, item in enumerate(self._custom_single_templates) if item["id"] == slug),
            -1,
        )
        if is_create and existing_idx != -1:
            raise_api_error(409, ErrorCode.CONFLICT, f"单次任务模板 [{slug}] 已存在")
        if not is_create and existing_idx == -1:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义单次任务模板 [{slug}]")

        merged = dict(self._custom_single_templates[existing_idx]) if existing_idx != -1 else {}
        for k, v in (payload or {}).items():
            if v is not None:
                merged[k] = v

        default_goal = str(merged.get("default_goal") or "").strip()
        if not default_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "模板默认任务目标不能为空")
        default_title = str(merged.get("default_title") or "").strip()
        default_boundaries = str(merged.get("default_boundaries") or "").strip()
        clean_criteria = [
            {"id": str(c.get("id") or f"c{idx + 1}"), "title": str(c.get("title") or "").strip()}
            for idx, c in enumerate(merged.get("default_criteria") or [])
            if isinstance(c, dict) and str(c.get("title") or "").strip()
        ]
        variables = normalize_variable_defs(
            merged.get("variables") if isinstance(merged.get("variables"), list) else None,
            [default_title, default_goal, default_boundaries, *(c["title"] for c in clean_criteria)],
        )
        record = {
            "id": slug,
            "name": str(merged.get("name") or slug).strip(),
            "category": str(merged.get("category") or "通用任务").strip(),
            "description": str(merged.get("description") or "").strip(),
            "is_builtin": False,
            "default_agent": str(merged.get("default_agent") or "incident-triage").strip(),
            "default_title": default_title,
            "default_goal": default_goal,
            "default_boundaries": default_boundaries,
            "default_criteria": clean_criteria,
            "default_output_schema": dict(merged.get("default_output_schema") or {}),
            "default_timeout_sec": max(5, min(3600, int(merged.get("default_timeout_sec") or DEFAULT_SINGLE_TASK_TIMEOUT_SEC))),
            "variables": variables,
            "updated_at": _now_iso(),
        }
        if existing_idx == -1:
            self._custom_single_templates.append(record)
        else:
            self._custom_single_templates[existing_idx] = record
        return copy.deepcopy(record)

    def delete_single_task_template(self, template_id: str) -> bool:
        slug = (template_id or "").strip().lower()
        if any(t["id"] == slug for t in BUILTIN_SINGLE_TASK_TEMPLATES):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "系统内置基准模板不可删除")
        kept = [item for item in self._custom_single_templates if item["id"] != slug]
        if len(kept) == len(self._custom_single_templates):
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义单次任务模板 [{slug}]")
        self._custom_single_templates = kept
        return True

    def list_single_tasks(
        self,
        *,
        status: Optional[str] = None,
        agent: Optional[str] = None,
        trigger_source: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 80,
    ) -> List[Dict[str, Any]]:
        items = list(self.tasks.values())
        items.sort(key=lambda x: x["created_at"], reverse=True)
        if status and status.strip():
            items = [x for x in items if x.get("status") == status.strip()]
        if agent and agent.strip():
            items = [x for x in items if x.get("agent") == agent.strip()]
        if trigger_source and trigger_source.strip():
            items = [x for x in items if x.get("trigger_source") == trigger_source.strip()]
        if q and q.strip():
            needle = q.strip().lower()
            items = [
                x
                for x in items
                if needle in str(x.get("task_id") or "").lower()
                or needle in str(x.get("title") or "").lower()
                or needle in str(x.get("goal") or "").lower()
                or needle in str(x.get("input") or "").lower()
            ]
        return items[:limit]

    def prepare_single_task_spec(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        tid = (payload.get("template_id") or "").strip().lower() or None
        trigger_source = str(payload.get("trigger_source") or "manual")
        tpl: Optional[Dict[str, Any]] = None
        resolved_vars: Dict[str, str] = {}
        if tid:
            tpl = self.get_single_task_template(tid)
            resolved_vars = resolve_template_variables(
                tpl.get("variables") or [],
                payload.get("variables"),
                expand_macros=(trigger_source == "schedule"),
                template_id=tid,
            )

        agent = str(payload.get("agent") or (tpl.get("default_agent") if tpl else "") or "").strip()
        if not agent:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "agent（目标智能体）为必填项")

        raw_goal = payload.get("goal") if str(payload.get("goal") or "").strip() else (tpl.get("default_goal") if tpl else "")
        final_goal = render_single_pass(str(raw_goal or "").strip(), resolved_vars).strip()
        if not final_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "goal（任务目标）为必填项")

        raw_title = payload.get("title") if str(payload.get("title") or "").strip() else (tpl.get("default_title") if tpl else "")
        final_title = render_single_pass(str(raw_title or "").strip(), resolved_vars).strip()

        raw_boundaries = (
            payload.get("boundaries")
            if payload.get("boundaries") is not None
            else (tpl.get("default_boundaries") if tpl else "")
        )
        final_boundaries = render_single_pass(str(raw_boundaries or "").strip(), resolved_vars).strip()

        raw_criteria = (
            payload.get("acceptance_criteria")
            if payload.get("acceptance_criteria") is not None
            else (tpl.get("default_criteria") if tpl else [])
        )
        final_criteria: List[Dict[str, str]] = []
        for idx, c in enumerate(raw_criteria or []):
            if not isinstance(c, dict):
                continue
            ct = render_single_pass(str(c.get("title") or "").strip(), resolved_vars).strip()
            if ct:
                final_criteria.append({"id": str(c.get("id") or f"c{idx + 1}"), "title": ct})

        final_schema = payload.get("output_schema")
        if final_schema is None and tpl:
            final_schema = tpl.get("default_output_schema") or {}

        final_timeout = int(
            payload.get("timeout_sec")
            or (tpl.get("default_timeout_sec") if tpl else None)
            or DEFAULT_SINGLE_TASK_TIMEOUT_SEC
        )
        final_timeout = max(5, min(3600, final_timeout))

        prompt = compose_single_task_prompt(
            goal=final_goal,
            boundaries=final_boundaries,
            acceptance_criteria=final_criteria,
        )
        return {
            "agent": agent,
            "title": final_title or final_goal.splitlines()[0][:60],
            "goal": final_goal,
            "boundaries": final_boundaries,
            "acceptance_criteria": final_criteria,
            "template_id": tid,
            "variables": resolved_vars,
            "output_schema": final_schema or {},
            "timeout_sec": final_timeout,
            "input": prompt,
        }

    def submit_single_task(
        self, payload: Dict[str, Any], user: CurrentUser, *, trigger_source: str = "manual"
    ) -> Tuple[int, Dict[str, Any]]:
        spec = self.prepare_single_task_spec({**payload, "trigger_source": trigger_source})
        submit_payload = {
            **spec,
            "idempotency_key": payload.get("idempotency_key"),
            "caller": f"{'schedule' if trigger_source == 'schedule' else 'single_console'}:{user.user_id}",
            "trigger_source": trigger_source,
            "schedule_id": payload.get("schedule_id"),
        }
        return self.submit_task(submit_payload, user)

    async def execute_single_task_sync(
        self, payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        spec = self.prepare_single_task_spec({**payload, "trigger_source": "api"})
        idem = (payload.get("idempotency_key") or "").strip()
        if idem and idem in self._idempotency_index:
            return {**self.tasks[self._idempotency_index[idem]], "deduplicated": True}

        async with self._single_sync_sem:
            submit_payload = {
                **spec,
                "idempotency_key": idem or None,
                "caller": f"api_single_sync:{user.user_id}",
                "trigger_source": "api",
            }
            _code, task = self.submit_task(submit_payload, user)
            task_id = task["task_id"]
            deadline = time.monotonic() + float(spec["timeout_sec"]) + 5.0
            while time.monotonic() < deadline:
                cur = self.tasks.get(task_id)
                if cur and cur["status"] in ("succeeded", "failed", "timeout", "cancelled"):
                    return cur
                await asyncio.sleep(0.15)
            return self.tasks[task_id]

    # ==================== Kanban Swarm Templates & Sync Mock (v2.2 / v3.0) ====================

    _BUILTIN_SWARM_TEMPLATES: List[Dict[str, Any]] = [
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
        custom = getattr(self, "_custom_swarm_templates", [])
        return copy.deepcopy(self._BUILTIN_SWARM_TEMPLATES) + copy.deepcopy(custom)

    def get_swarm_template(self, template_id: str) -> Dict[str, Any]:
        tid = (template_id or "").strip().lower()
        for t in self.list_swarm_templates():
            if t["id"] == tid:
                return t
        raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到协作任务模板 [{template_id}]")

    def save_swarm_template(
        self, template_id: str, payload: Dict[str, Any], *, is_create: bool = False
    ) -> Dict[str, Any]:
        slug = (template_id or "").strip().lower() or f"tpl-custom-{_short_hash(payload.get('name', 'tpl'))}"
        if any(t["id"] == slug for t in self._BUILTIN_SWARM_TEMPLATES):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "系统内置基准模板不可直接覆盖修改")
        if not hasattr(self, "_custom_swarm_templates"):
            self._custom_swarm_templates: List[Dict[str, Any]] = []
        existing_idx = next(
            (i for i, item in enumerate(self._custom_swarm_templates) if item["id"] == slug),
            -1,
        )
        if is_create and existing_idx != -1:
            raise_api_error(409, ErrorCode.CONFLICT, f"任务模板 [{slug}] 已存在")
        if not is_create and existing_idx == -1:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义任务模板 [{slug}]")
        default_goal = str(payload.get("default_goal") or "").strip()
        default_bg = str(payload.get("default_background") or "").strip()
        variables = normalize_variable_defs(
            payload.get("variables") if isinstance(payload.get("variables"), list) else None,
            [default_goal, default_bg],
        )
        record = {
            "id": slug,
            "name": str(payload.get("name") or slug).strip(),
            "label": str(payload.get("category") or "事件研判").strip(),
            "category": str(payload.get("category") or "事件研判").strip(),
            "mission_type": str(payload.get("mission_type") or "incident_triage").strip(),
            "description": str(payload.get("description") or "").strip(),
            "is_builtin": False,
            "default_goal": default_goal,
            "default_background": default_bg,
            "default_scope": dict(payload.get("default_scope") or {}),
            "default_criteria": list(payload.get("default_criteria") or []),
            "default_workers": list(payload.get("default_workers") or []),
            "default_verifier": str(payload.get("default_verifier") or "biz-consult"),
            "default_synthesizer": str(payload.get("default_synthesizer") or "incident-triage"),
            "default_timeout_sec": int(payload.get("default_timeout_sec") or DEFAULT_SWARM_TIMEOUT_SEC),
            "variables": variables,
            "updated_at": _now_iso(),
        }
        if existing_idx == -1:
            self._custom_swarm_templates.append(record)
        else:
            self._custom_swarm_templates[existing_idx] = record
        return copy.deepcopy(record)

    def delete_swarm_template(self, template_id: str) -> bool:
        slug = (template_id or "").strip().lower()
        if any(t["id"] == slug for t in self._BUILTIN_SWARM_TEMPLATES):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "系统内置基准模板不可删除")
        custom = getattr(self, "_custom_swarm_templates", [])
        kept = [item for item in custom if item["id"] != slug]
        if len(kept) == len(custom):
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到自定义任务模板 [{slug}]")
        self._custom_swarm_templates = kept
        return True

    def list_mock_swarms(self, view: str = "active", q: Optional[str] = None) -> Dict[str, Any]:
        items = list(self.swarms.values())
        if view == "archived":
            items = [s for s in items if s.get("archived_at")]
        elif view == "active":
            items = [s for s in items if not s.get("archived_at")]
        if q and q.strip():
            needle = q.strip().lower()
            items = [
                s
                for s in items
                if needle in str(s.get("title") or "").lower()
                or needle in str(s.get("original_goal") or "").lower()
            ]
        items.sort(key=lambda x: x.get("updated_at") or "", reverse=True)
        return {"items": items, "total": len(items), "page": 1, "page_size": 20}

    def create_mock_swarm(
        self, payload: Dict[str, Any], user: CurrentUser, *, status: str = "running"
    ) -> Dict[str, Any]:
        tpl: Optional[Dict[str, Any]] = None
        resolved_vars: Dict[str, str] = {}
        tid = (payload.get("template_id") or "").strip().lower() or None
        if tid:
            tpl = self.get_swarm_template(tid)
            resolved_vars = resolve_template_variables(
                tpl.get("variables") or [],
                payload.get("variables"),
                expand_macros=(payload.get("source_type") == "schedule"),
                template_id=tid,
            )

        raw_goal = payload.get("goal") if str(payload.get("goal") or "").strip() else (tpl.get("default_goal") if tpl else "")
        final_goal = render_single_pass(str(raw_goal or "").strip(), resolved_vars).strip()
        if not final_goal:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "goal（协作任务目标）为必填项")

        raw_bg = payload.get("background") if str(payload.get("background") or "").strip() else (tpl.get("default_background") if tpl else "")
        final_bg = render_single_pass(str(raw_bg or "").strip(), resolved_vars).strip()

        raw_title = str(payload.get("title") or "").strip()
        if not raw_title and tpl:
            ev = resolved_vars.get("event_name") or resolved_vars.get("event_id") or ""
            raw_title = f"{tpl['name']} · {ev}" if ev else tpl["name"]
        final_title = render_single_pass(raw_title or final_goal[:40], resolved_vars)

        criteria = [
            {"id": str(c.get("id") or f"c{i + 1}"), "title": render_single_pass(str(c.get("title") or ""), resolved_vars)}
            for i, c in enumerate(payload.get("criteria") or (tpl.get("default_criteria") if tpl else []) or [])
            if isinstance(c, dict) and str(c.get("title") or "").strip()
        ]
        workers = payload.get("workers") or (tpl.get("default_workers") if tpl else None) or [
            {"profile": "incident-triage", "title": "身份与告警时间线核查"},
            {"profile": "sec-product-ops", "title": "终端与安全策略核查"},
        ]
        verifier = str(payload.get("verifier") or (tpl.get("default_verifier") if tpl else None) or "biz-consult")
        synthesizer = str(payload.get("synthesizer") or (tpl.get("default_synthesizer") if tpl else None) or "incident-triage")
        timeout_sec = int(payload.get("timeout_sec") or (tpl.get("default_timeout_sec") if tpl else None) or DEFAULT_SWARM_TIMEOUT_SEC)

        swarm_id = f"swarm-{uuid.uuid4().hex[:8]}"
        now = _now_iso()
        criteria_results = [
            {"id": c["id"], "title": c["title"], "status": "satisfied" if status == "completed" else "pending", "evidence_refs": ["siem_query:matched=14"], "gap_note": ""}
            for c in criteria
        ]
        nodes: List[Dict[str, Any]] = []
        w_ids: List[str] = []
        for idx, w in enumerate(workers):
            nid = f"node-w{idx + 1}"
            w_ids.append(nid)
            nodes.append({
                "id": nid,
                "role_kind": "worker",
                "profile": w.get("profile") or "incident-triage",
                "title": w.get("title") or f"子任务 {idx + 1}",
                "status": "completed" if status == "completed" else "running",
                "dependencies": [],
                "attempt": 1,
                "started_at": now,
                "finished_at": now if status == "completed" else None,
                "error_message": None,
                "result_summary": f"[{w.get('profile')}] 已完成核查并提交原始证据引用。",
                "is_critical_path": idx == 0,
            })
        v_id = "node-verifier"
        nodes.append({
            "id": v_id,
            "role_kind": "verifier",
            "profile": verifier,
            "title": "跨智能体合规与证据链复核",
            "status": "completed" if status == "completed" else "blocked",
            "dependencies": w_ids,
            "attempt": 1,
            "started_at": now,
            "finished_at": now if status == "completed" else None,
            "error_message": None,
            "result_summary": "已对逐条验收条件进行交叉核对。",
            "is_critical_path": True,
        })
        nodes.append({
            "id": "node-synthesizer",
            "role_kind": "synthesizer",
            "profile": synthesizer,
            "title": "最终协作结论归并输出",
            "status": "completed" if status == "completed" else "blocked",
            "dependencies": [v_id],
            "attempt": 1,
            "started_at": now,
            "finished_at": now if status == "completed" else None,
            "error_message": None,
            "result_summary": f"围绕「{final_title}」已完成多智能体联合研判与证据收敛。",
            "is_critical_path": True,
        })
        detail: Dict[str, Any] = {
            "id": swarm_id,
            "title": final_title,
            "board_id": f"msn-{swarm_id[-6:]}",
            "mission_type": str(payload.get("mission_type") or (tpl.get("mission_type") if tpl else "incident_triage")),
            "status": status,
            "original_goal": final_goal,
            "background": final_bg,
            "source_type": str(payload.get("source_type") or "manual"),
            "source_id": payload.get("source_id"),
            "source_url": payload.get("source_url"),
            "related_objects": list(payload.get("related_objects") or []),
            "parent_swarm_ids": list(payload.get("parent_swarm_ids") or []),
            "scope": dict(payload.get("scope") or (tpl.get("default_scope") if tpl else {})),
            "criteria": criteria,
            "timeout_sec": timeout_sec,
            "creator_id": user.user_id,
            "created_at": now,
            "updated_at": now,
            "cancelled_at": None,
            "archived_at": None,
            "node_counts": {
                "total": len(nodes),
                "completed": len(nodes) if status == "completed" else 0,
                "running": 0 if status == "completed" else len(w_ids),
                "blocked": 0 if status == "completed" else 2,
                "failed": 0,
            },
            "progress_pct": 100 if status == "completed" else 20,
            "criteria_summary": {
                "total": len(criteria_results),
                "satisfied": len(criteria_results) if status == "completed" else 0,
                "gap": 0,
                "unsatisfied": 0,
                "pending": 0 if status == "completed" else len(criteria_results),
            },
            "nodes": nodes,
            "edges": [{"from": w_id, "to": v_id} for w_id in w_ids] + [{"from": v_id, "to": "node-synthesizer"}],
            "timeline": [{"ts": now, "kind": "swarm_created", "actor": user.user_id, "message": f"创建协作任务 {final_title}"}],
            "final_result": {
                "verdict": "已完成联合核查：存在高置信度异常链路，建议经人工审核后按只读清单处置。",
                "summary": f"多智能体（{', '.join(w['profile'] for w in workers)} → {verifier} → {synthesizer}）已完成协同研判与证据交叉验证。",
                "criteria_results": criteria_results,
                "unresolved_items": [],
                "evidence_refs": ["siem_query:matched=14", "threat_intel_lookup:185.220.101.42"],
                "raw_markdown": f"## 协作任务最终报告 · {final_title}\n\n- **目标**：{final_goal}\n- **状态**：已完成协作闭环与逐项验收。\n",
            }
            if status == "completed"
            else None,
            "degraded_notes": [],
        }
        self.swarms[swarm_id] = detail
        return copy.deepcopy(detail)

    async def execute_swarm_sync(
        self, payload: Dict[str, Any], user: CurrentUser
    ) -> Dict[str, Any]:
        async with self._swarm_sync_sem:
            await asyncio.sleep(0.5)
            detail = self.create_mock_swarm(
                {**payload, "source_type": "api" if payload.get("source_type", "manual") == "manual" else payload.get("source_type")},
                user,
                status="completed",
            )
            final_res = detail.get("final_result") or {}
            return {
                "swarm_id": detail["id"],
                "status": detail["status"],
                "verdict": final_res.get("verdict"),
                "summary": final_res.get("summary"),
                "criteria_results": final_res.get("criteria_results") or [],
                "unresolved_items": final_res.get("unresolved_items") or [],
                "evidence_refs": final_res.get("evidence_refs") or [],
                "swarm": detail,
            }

    # ==================== Scheduled Tasks Mock Parity (v3.0) ====================

    def _mock_parse_cron_field(
        self, raw: str, min_val: int, max_val: int, field_name: str, *, normalize_dow: bool = False
    ) -> Set[int]:
        token = (raw or "").strip()
        if not token:
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 不能为空")
        values: Set[int] = set()
        for part in token.split(","):
            part = part.strip()
            step = 1
            if "/" in part:
                base, s_val = part.split("/", 1)
                if not s_val.isdigit() or int(s_val) <= 0:
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 步长非法：{part}")
                step = int(s_val)
            else:
                base = part
            if base == "*":
                start, end = min_val, max_val
            elif "-" in base:
                a, b = base.split("-", 1)
                if not (a.isdigit() and b.isdigit()):
                    raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 区间非法：{part}")
                start, end = int(a), int(b)
            elif base.isdigit():
                start = int(base)
                end = max_val if "/" in part else start
            else:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 数值非法：{part}")
            upper = 7 if normalize_dow else max_val
            if start < min_val or end > upper or start > end:
                raise_api_error(400, ErrorCode.BAD_REQUEST, f"Cron {field_name} 取值越界：{part}")
            for v in range(start, end + 1, step):
                values.add(0 if (normalize_dow and v == 7) else v)
        return values

    def preview_cron(self, cron_expr: str, tz_name: str = "Asia/Shanghai", count: int = 3) -> List[str]:
        parts = (cron_expr or "").strip().split()
        if len(parts) != 5:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "Cron 表达式必须为 5 段格式：分 时 日 月 周")
        minutes = self._mock_parse_cron_field(parts[0], 0, 59, "分钟")
        hours = self._mock_parse_cron_field(parts[1], 0, 23, "小时")
        doms = self._mock_parse_cron_field(parts[2], 1, 31, "日期")
        months = self._mock_parse_cron_field(parts[3], 1, 12, "月份")
        dows = self._mock_parse_cron_field(parts[4], 0, 6, "星期", normalize_dow=True)
        dom_wild = parts[2].strip() == "*"
        dow_wild = parts[4].strip() == "*"
        try:
            tz = ZoneInfo(tz_name or "Asia/Shanghai")
        except Exception:
            tz = ZoneInfo("Asia/Shanghai")
        cursor = datetime.now(tz).replace(second=0, microsecond=0) + timedelta(minutes=1)
        limit_dt = cursor + timedelta(days=366)
        out: List[str] = []
        while cursor <= limit_dt and len(out) < count:
            if cursor.month not in months:
                nm = cursor.month + 1
                ny = cursor.year + (1 if nm > 12 else 0)
                cursor = cursor.replace(year=ny, month=1 if nm > 12 else nm, day=1, hour=0, minute=0)
                continue
            cron_dow = (cursor.weekday() + 1) % 7
            day_ok = (
                True
                if (dom_wild and dow_wild)
                else (cron_dow in dows if dom_wild else (cursor.day in doms if dow_wild else (cursor.day in doms or cron_dow in dows)))
            )
            if not day_ok:
                cursor = (cursor + timedelta(days=1)).replace(hour=0, minute=0)
                continue
            if cursor.hour not in hours:
                cursor = (cursor + timedelta(hours=1)).replace(minute=0)
                continue
            if cursor.minute not in minutes:
                cursor = cursor + timedelta(minutes=1)
                continue
            out.append(cursor.strftime("%Y-%m-%d %H:%M:%S"))
            cursor = cursor + timedelta(minutes=1)
        return out

    def create_scheduled_task(self, payload: Dict[str, Any], user: CurrentUser) -> Dict[str, Any]:
        target_type = payload["target_type"]
        source_mode = payload.get("source_mode") or "template"
        upcoming = self.preview_cron(payload["cron_expr"], payload.get("timezone") or "Asia/Shanghai", count=1)
        sid = f"sch-{uuid.uuid4().hex[:8]}"
        now = _now_iso()
        default_timeout = DEFAULT_SINGLE_TASK_TIMEOUT_SEC if target_type == "single" else DEFAULT_SWARM_TIMEOUT_SEC
        record = {
            "id": sid,
            "name": str(payload["name"]).strip(),
            "description": str(payload.get("description") or "").strip(),
            "enabled": bool(payload.get("enabled", True)),
            "target_type": target_type,
            "source_mode": source_mode,
            "template_id": (payload.get("template_id") or "").strip().lower() or None,
            "variables": dict(payload.get("variables") or {}),
            "custom_payload": dict(payload.get("custom_payload") or {}),
            "cron_expr": str(payload["cron_expr"]).strip(),
            "timezone": str(payload.get("timezone") or "Asia/Shanghai"),
            "overlap_policy": str(payload.get("overlap_policy") or "skip"),
            "timeout_sec": int(payload.get("timeout_sec") or default_timeout),
            "last_run_at": None,
            "last_status": None,
            "last_target_id": None,
            "next_run_at": upcoming[0] if (upcoming and payload.get("enabled", True)) else None,
            "creator_id": user.user_id,
            "created_at": now,
            "updated_at": now,
        }
        self.scheduled_tasks[sid] = record
        self.schedule_runs[sid] = []
        return copy.deepcopy(record)

    def update_scheduled_task(self, schedule_id: str, patch: Dict[str, Any]) -> Dict[str, Any]:
        sched = self.scheduled_tasks.get(schedule_id)
        if not sched:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
        for k, v in patch.items():
            if v is not None:
                sched[k] = v
        upcoming = self.preview_cron(sched["cron_expr"], sched.get("timezone") or "Asia/Shanghai", count=1)
        sched["next_run_at"] = upcoming[0] if (upcoming and sched.get("enabled", True)) else None
        sched["updated_at"] = _now_iso()
        return copy.deepcopy(sched)

    def delete_scheduled_task(self, schedule_id: str) -> bool:
        if schedule_id not in self.scheduled_tasks:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
        self.scheduled_tasks.pop(schedule_id, None)
        self.schedule_runs.pop(schedule_id, None)
        return True

    async def trigger_scheduled_task(self, schedule_id: str, user: CurrentUser) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        sched = self.scheduled_tasks.get(schedule_id)
        if not sched:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到定时任务 [{schedule_id}]")
        rendered_vars = expand_time_macros_in_vars(sched.get("variables") or {}, tz_name=sched.get("timezone") or "Asia/Shanghai")
        now = _now_iso()
        if sched["target_type"] == "single":
            if sched["source_mode"] == "template":
                _code, task = self.submit_single_task(
                    {
                        "template_id": sched.get("template_id"),
                        "variables": rendered_vars,
                        "timeout_sec": sched.get("timeout_sec"),
                        "schedule_id": sched["id"],
                    },
                    user,
                    trigger_source="schedule",
                )
            else:
                cp = dict(sched.get("custom_payload") or {})
                for key in ("title", "goal", "boundaries"):
                    if isinstance(cp.get(key), str):
                        cp[key] = expand_time_macros_in_text(cp[key], tz_name=sched.get("timezone") or "Asia/Shanghai")
                _code, task = self.submit_single_task(
                    {
                        **cp,
                        "timeout_sec": sched.get("timeout_sec"),
                        "schedule_id": sched["id"],
                    },
                    user,
                    trigger_source="schedule",
                )
            target_id = task["task_id"]
        elif sched["target_type"] == "playbook":
            pb_id = str(sched.get("template_id") or (sched.get("custom_payload") or {}).get("playbook_id") or "tpl-pb-high-risk-triage")
            run = self.start_mock_playbook_run(
                pb_id,
                variables=rendered_vars,
                trigger_source="schedule",
                operator=f"schedule:{sched['id']}",
            )
            target_id = run["id"]
        else:
            if sched["source_mode"] == "template":
                swarm = self.create_mock_swarm(
                    {
                        "template_id": sched.get("template_id"),
                        "variables": rendered_vars,
                        "source_type": "schedule",
                        "source_id": sched["id"],
                        "timeout_sec": sched.get("timeout_sec"),
                    },
                    user,
                    status="completed",
                )
            else:
                cp = dict(sched.get("custom_payload") or {})
                for key in ("title", "goal", "background"):
                    if isinstance(cp.get(key), str):
                        cp[key] = expand_time_macros_in_text(cp[key], tz_name=sched.get("timezone") or "Asia/Shanghai")
                swarm = self.create_mock_swarm(
                    {
                        **cp,
                        "source_type": "schedule",
                        "source_id": sched["id"],
                        "timeout_sec": sched.get("timeout_sec"),
                    },
                    user,
                    status="completed",
                )
            target_id = swarm["id"]

        run_rec = {
            "id": f"srun-{uuid.uuid4().hex[:10]}",
            "schedule_id": sched["id"],
            "trigger_mode": "manual",
            "status": "triggered",
            "target_type": sched["target_type"],
            "target_id": target_id,
            "rendered_variables": rendered_vars,
            "error_message": None,
            "triggered_at": now,
        }
        self.schedule_runs.setdefault(sched["id"], []).insert(0, run_rec)
        sched["last_run_at"] = now
        sched["last_status"] = "triggered"
        sched["last_target_id"] = target_id
        return copy.deepcopy(run_rec), copy.deepcopy(sched)

    # ==================== Playbook Orchestration Mock Parity (v4.0) ====================

    def _ensure_mock_playbooks(self) -> None:
        if hasattr(self, "playbooks") and self.playbooks:
            return
        from backend.workflow.playbook_dsl import get_builtin_playbook_templates

        now = _now_iso()
        self.playbooks: Dict[str, Dict[str, Any]] = {}
        self.playbook_versions: Dict[str, List[Dict[str, Any]]] = {}
        self.playbook_runs: Dict[str, Dict[str, Any]] = {}
        self.playbook_step_logs: Dict[str, List[Dict[str, Any]]] = {}
        self.playbook_approvals: Dict[str, Dict[str, Any]] = {}
        for tpl in get_builtin_playbook_templates():
            dsl = copy.deepcopy(tpl["dsl"])
            self.playbooks[tpl["id"]] = {
                "id": tpl["id"],
                "name": tpl["name"],
                "category": tpl["category"],
                "description": tpl["description"],
                "is_builtin": bool(tpl.get("is_builtin", True)),
                "status": tpl.get("status", "published"),
                "current_version": 1,
                "dsl": dsl,
                "node_count": len(dsl.get("nodes") or []),
                "edge_count": len(dsl.get("edges") or []),
                "creator_id": "system",
                "created_at": now,
                "updated_at": now,
            }
            self.playbook_versions[tpl["id"]] = [
                {
                    "id": f"pbv-{tpl['id']}-v1",
                    "playbook_id": tpl["id"],
                    "version": 1,
                    "dsl": copy.deepcopy(dsl),
                    "change_note": "系统内置标准 SOC 剧本基线 v1",
                    "published_by": "system",
                    "published_at": now,
                }
            ]

    def get_playbook_capabilities(self) -> Dict[str, Any]:
        from backend.workflow.playbook_dsl import NODE_CATALOG

        mcp_list: List[Dict[str, Any]] = []
        seen_mcp: set[str] = set()
        for prof in self.profiles.values():
            for m in prof.get("mcp_servers") or []:
                mid = str(m.get("id") or "")
                if mid and mid not in seen_mcp:
                    seen_mcp.add(mid)
                    mcp_list.append(
                        {
                            "id": mid,
                            "name": m.get("name") or mid,
                            "target": m.get("target") or "",
                            "status": m.get("status") or "connected",
                        }
                    )

        return {
            "node_catalog": NODE_CATALOG,
            "agents": [
                {
                    "id": p.get("name"),
                    "name": p.get("name"),
                    "display_name": p.get("display_name") or p.get("name"),
                    "description": p.get("description") or "",
                    "enabled_toolsets": p.get("enabled_toolsets", []),
                    "gateway_tools": p.get("gateway_tools", []),
                }
                for p in self.list_enabled_agents()
            ],
            "gateway_tools": [
                {
                    "name": t.get("id") or t.get("name"),
                    "desc": t.get("description") or t.get("desc") or "",
                    "risk_level": t.get("risk_level") or "low",
                }
                for t in self.toolsets_metadata
            ],
            "mcp_servers": mcp_list,
        }

    def ai_assist_playbook(
        self, payload: Dict[str, Any], user: Optional[Any] = None
    ) -> Dict[str, Any]:
        from backend.workflow.playbook_ai_tools import _synthesize_playbook_dsl
        from backend.workflow.playbook_dsl import validate_playbook_dsl

        synthesized = _synthesize_playbook_dsl(
            str(payload.get("prompt") or ""),
            payload.get("current_dsl"),
        )
        parsed, errors = validate_playbook_dsl(synthesized["dsl"])
        valid = len(errors) == 0 and parsed is not None
        dsl_out = parsed.model_dump() if parsed else synthesized["dsl"]
        return {
            **synthesized,
            "dsl": dsl_out,
            "valid": valid,
            "errors": errors,
            "validation": {
                "valid": valid,
                "errors": errors,
                "node_count": len(dsl_out.get("nodes") or []),
                "edge_count": len(dsl_out.get("edges") or []),
            },
        }

    def list_playbooks(
        self,
        *,
        category: Optional[str] = None,
        status: Optional[str] = None,
        q: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        self._ensure_mock_playbooks()
        items = list(self.playbooks.values())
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
        return copy.deepcopy(items)

    def get_playbook(self, playbook_id: str) -> Dict[str, Any]:
        self._ensure_mock_playbooks()
        slug = (playbook_id or "").strip().lower()
        pb = self.playbooks.get(slug)
        if not pb:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本 [{slug}]")
        return copy.deepcopy(pb)

    def save_playbook(
        self,
        payload: Dict[str, Any],
        *,
        playbook_id: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        from backend.workflow.playbook_dsl import validate_playbook_dsl

        self._ensure_mock_playbooks()
        slug = (playbook_id or payload.get("id") or f"pb-{uuid.uuid4().hex[:8]}").strip().lower()
        existing = self.playbooks.get(slug)
        merged = {**(existing or {}), **payload}
        name = str(merged.get("name") or "").strip()[:80]
        if not name:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "剧本名称不能为空")
        raw_dsl = merged.get("dsl")
        if not isinstance(raw_dsl, dict):
            raise_api_error(400, ErrorCode.BAD_REQUEST, "剧本 DSL 必须为 JSON 对象")
        parsed, errors = validate_playbook_dsl(raw_dsl)
        if errors or parsed is None:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                f"剧本 DSL 拓扑校验未通过：{'; '.join(errors[:3])}",
                detail={"errors": errors},
            )
        norm_dsl = parsed.model_dump()
        now = _now_iso()
        rec = {
            "id": slug,
            "name": name,
            "category": str(merged.get("category") or "事件处置"),
            "description": str(merged.get("description") or ""),
            "is_builtin": bool(existing["is_builtin"]) if existing else False,
            "status": str(merged.get("status") or (existing["status"] if existing else "draft")),
            "current_version": int(existing["current_version"]) if existing else 1,
            "dsl": norm_dsl,
            "node_count": len(norm_dsl.get("nodes") or []),
            "edge_count": len(norm_dsl.get("edges") or []),
            "creator_id": existing["creator_id"] if existing else operator,
            "created_at": existing["created_at"] if existing else now,
            "updated_at": now,
        }
        self.playbooks[slug] = rec
        if slug not in self.playbook_versions:
            self.playbook_versions[slug] = [
                {
                    "id": f"pbv-{slug}-v1",
                    "playbook_id": slug,
                    "version": 1,
                    "dsl": copy.deepcopy(norm_dsl),
                    "change_note": str(payload.get("change_note") or "初始版本创建"),
                    "published_by": operator,
                    "published_at": now,
                }
            ]
        return copy.deepcopy(rec)

    def publish_playbook(
        self, playbook_id: str, *, change_note: str = "", operator: str = "admin"
    ) -> Dict[str, Any]:
        self._ensure_mock_playbooks()
        pb = self.playbooks.get((playbook_id or "").strip().lower())
        if not pb:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本 [{playbook_id}]")
        next_v = int(pb.get("current_version") or 1) + 1
        now = _now_iso()
        pb["status"] = "published"
        pb["current_version"] = next_v
        pb["updated_at"] = now
        self.playbook_versions.setdefault(pb["id"], []).insert(
            0,
            {
                "id": f"pbv-{pb['id']}-v{next_v}",
                "playbook_id": pb["id"],
                "version": next_v,
                "dsl": copy.deepcopy(pb["dsl"]),
                "change_note": change_note or f"发布版本 v{next_v}",
                "published_by": operator,
                "published_at": now,
            },
        )
        return copy.deepcopy(pb)

    def delete_playbook(self, playbook_id: str) -> bool:
        self._ensure_mock_playbooks()
        slug = (playbook_id or "").strip().lower()
        pb = self.playbooks.get(slug)
        if not pb:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到剧本 [{slug}]")
        if pb.get("is_builtin"):
            raise_api_error(400, ErrorCode.BAD_REQUEST, f"系统内置基准剧本 [{slug}] 不可删除")
        self.playbooks.pop(slug, None)
        self.playbook_versions.pop(slug, None)
        return True

    def start_mock_playbook_run(
        self,
        playbook_id: str,
        *,
        variables: Optional[Dict[str, Any]] = None,
        trigger_source: str = "manual",
        idempotency_key: Optional[str] = None,
        operator: str = "admin",
    ) -> Dict[str, Any]:
        self._ensure_mock_playbooks()
        if idempotency_key:
            for r in self.playbook_runs.values():
                if r.get("idempotency_key") == idempotency_key:
                    return copy.deepcopy(r)
        pb = self.get_playbook(playbook_id)
        run_id = f"pbrun-{uuid.uuid4().hex[:10]}"
        now = _now_iso()
        nodes = pb["dsl"].get("nodes") or []
        steps: List[Dict[str, Any]] = []
        has_approval = any(n.get("type") == "logic_approval" for n in nodes)
        status = "waiting_approval" if has_approval else "succeeded"
        curr_node: Optional[str] = None
        for idx, n in enumerate(nodes, start=1):
            ntype = n.get("type")
            if ntype == "logic_approval":
                curr_node = n["id"]
                steps.append(
                    {
                        "id": f"pbsl-{run_id}-{idx}-{n['id']}",
                        "run_id": run_id,
                        "step_seq": idx,
                        "node_id": n["id"],
                        "node_type": ntype,
                        "node_label": n.get("label") or n["id"],
                        "status": "waiting_approval",
                        "input": n.get("config") or {},
                        "output": {},
                        "error_message": None,
                        "duration_ms": 12,
                        "started_at": now,
                        "finished_at": None,
                    }
                )
                apr_id = f"pbapr-{run_id}-{n['id']}"
                self.playbook_approvals[apr_id] = {
                    "id": apr_id,
                    "run_id": run_id,
                    "playbook_id": pb["id"],
                    "playbook_name": pb["name"],
                    "node_id": n["id"],
                    "node_label": n.get("label") or n["id"],
                    "action_summary": str((n.get("config") or {}).get("action_summary") or "请确认高危安全处置动作"),
                    "evidence": {"variables": variables or {}},
                    "status": "pending",
                    "assignee_role": "platform_admin",
                    "sla_timeout_sec": 1800,
                    "decided_by": None,
                    "decision_comment": None,
                    "created_at": now,
                    "decided_at": None,
                }
                break
            steps.append(
                {
                    "id": f"pbsl-{run_id}-{idx}-{n['id']}",
                    "run_id": run_id,
                    "step_seq": idx,
                    "node_id": n["id"],
                    "node_type": ntype,
                    "node_label": n.get("label") or n["id"],
                    "status": "succeeded",
                    "input": n.get("config") or {},
                    "output": {"status": "ok", "node_id": n["id"]},
                    "error_message": None,
                    "duration_ms": 35,
                    "started_at": now,
                    "finished_at": now,
                }
            )
        run_rec = {
            "id": run_id,
            "playbook_id": pb["id"],
            "playbook_name": pb["name"],
            "version": pb["current_version"],
            "trigger_source": trigger_source,
            "trigger_payload": variables or {},
            "status": status,
            "current_node_id": curr_node,
            "context": {"vars": variables or {}, "steps": {}},
            "error_code": None,
            "error_message": None,
            "forked_from_run_id": None,
            "forked_from_step": None,
            "idempotency_key": idempotency_key,
            "creator_id": operator,
            "started_at": now,
            "finished_at": None if status == "waiting_approval" else now,
            "last_seq": len(steps),
        }
        self.playbook_runs[run_id] = run_rec
        self.playbook_step_logs[run_id] = steps
        return copy.deepcopy(run_rec)

    def decide_mock_playbook_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        operator: str = "admin",
        comment: str = "",
    ) -> Dict[str, Any]:
        self._ensure_mock_playbooks()
        apr = self.playbook_approvals.get(approval_id)
        if not apr:
            raise_api_error(404, ErrorCode.NOT_FOUND, f"未找到审批单 [{approval_id}]")
        if apr["status"] != "pending":
            raise_api_error(409, ErrorCode.CONFLICT, f"审批单 [{approval_id}] 已处理")
        norm = "approved" if decision in ("approve", "approved") else "rejected"
        now = _now_iso()
        apr["status"] = norm
        apr["decided_by"] = operator
        apr["decision_comment"] = comment
        apr["decided_at"] = now
        run = self.playbook_runs.get(apr["run_id"])
        if run:
            run["status"] = "succeeded"
            run["current_node_id"] = None
            run["finished_at"] = now
        self._sync_mock_approval_to_incidents(apr)
        if getattr(self, "_incident_svc", None) is not None:
            self._incident_svc.on_playbook_approval_decided(apr["run_id"], apr)
            self._incident_svc.on_playbook_run_finished(
                apr["run_id"], "succeeded", apr.get("playbook_name") or ""
            )
        return copy.deepcopy(apr)

    # ==================== Alert & Incident Hub (v5.0, 1:1 Mock Parity) ====================

    def _ensure_mock_incidents(self) -> IncidentService:
        if not hasattr(self, "_incident_svc") or self._incident_svc is None:
            conn = sqlite3.connect(":memory:", check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.executescript(
                """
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
                """
            )

            class _MemStorageAdapter:
                def __init__(self, c: sqlite3.Connection) -> None:
                    self._c = c

                def _conn(self) -> sqlite3.Connection:
                    return self._c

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

            self._incident_mem_conn = conn
            self._incident_svc = IncidentService(_MemStorageAdapter(conn))
        return self._incident_svc

    def _sync_mock_approval_to_incidents(self, apr: Dict[str, Any]) -> None:
        svc = self._ensure_mock_incidents()
        with svc._conn() as conn:
            conn.execute(
                """
                INSERT INTO playbook_approvals (
                    id, run_id, playbook_id, playbook_name, node_id, node_label,
                    action_summary, evidence_json, status, assignee_role,
                    sla_timeout_sec, decided_by, decision_comment, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    decided_by = excluded.decided_by,
                    decision_comment = excluded.decision_comment,
                    decided_at = excluded.decided_at
                """,
                (
                    apr["id"],
                    apr["run_id"],
                    apr["playbook_id"],
                    apr["playbook_name"],
                    apr["node_id"],
                    apr["node_label"],
                    apr["action_summary"],
                    json.dumps(apr.get("evidence") or {}, ensure_ascii=False),
                    apr["status"],
                    apr.get("assignee_role") or "platform_admin",
                    int(apr.get("sla_timeout_sec") or 1800),
                    apr.get("decided_by"),
                    apr.get("decision_comment"),
                    apr["created_at"],
                    apr.get("decided_at"),
                ),
            )

    def build_incident_deeplink_context(self, incident_id: str) -> Dict[str, str]:
        return self._ensure_mock_incidents().build_deeplink_context(incident_id)

    def trigger_mock_incident_triage(
        self,
        incident_id: str,
        *,
        mode: str,
        agent: str,
        note: str,
        user: CurrentUser,
    ) -> Dict[str, Any]:
        svc = self._ensure_mock_incidents()
        detail = svc.get_incident_detail(incident_id)
        inc = detail["incident"]
        ctx_block = svc.build_deeplink_context(incident_id)["context_markdown"]
        extra_note = f"\n\n### 值班补充要求\n{note.strip()}" if note.strip() else ""
        if mode == "swarm":
            swarm = self.create_swarm(
                {
                    "title": f"事件会诊 · {inc['title']}"[:80],
                    "goal": f"围绕安全事件 {inc['id']} 开展多智能体联合研判",
                    "background": ctx_block + extra_note,
                    "mission_type": "incident_triage",
                    "source_type": "incident",
                    "source_id": inc["id"],
                },
                user,
            )
            link = svc.add_link(
                incident_id,
                link_type="swarm",
                target_id=swarm["id"],
                title=swarm.get("title") or swarm["id"],
                meta={"mode": "swarm"},
                operator=user.user_id,
                auto_advance_status="triaging",
                timeline_summary=f"发起多智能体联合会诊（Swarm: {swarm['id']}）",
            )
            return {"mode": "swarm", "swarm": swarm, "link": link}

        _, task = self.submit_task(
            {
                "agent": agent or "incident-triage",
                "title": f"事件研判 · {inc['title']}"[:80],
                "goal": ctx_block + extra_note,
                "input": ctx_block + extra_note,
                "output_schema": VERDICT_OUTPUT_SCHEMA,
                "trigger_source": "incident",
            },
            user,
        )
        link = svc.add_link(
            incident_id,
            link_type="task",
            target_id=task["task_id"],
            title=task.get("title") or task["task_id"],
            meta={"mode": "single", "agent": agent or "incident-triage"},
            operator=user.user_id,
            auto_advance_status="triaging",
            timeline_summary=f"发起单次 AI 研判任务（智能体：{agent or 'incident-triage'}，任务 {task['task_id']}）",
        )
        svc.update_verdict(
            incident_id,
            {
                "verdict": "true_positive" if inc["severity"] in ("critical", "high") else "suspicious",
                "confidence": 0.91,
                "recommended_severity": inc["severity"],
                "summary": f"智能体 {agent or 'incident-triage'} 完成事件初步研判，建议结合剧本执行受控处置。",
                "evidence": [f"来源单次任务 {task['task_id']} 结构化输出"],
                "recommended_actions": ["核查受影响资产与 IOC 关联关系", "触发 DBOS 处置剧本进行审批处置"],
                "source_type": "task",
                "source_id": task["task_id"],
                "agent": agent or "incident-triage",
            },
            operator=agent or "incident-triage",
            actor_type="agent",
        )
        return {"mode": "single", "task": task, "link": link}

    def trigger_mock_incident_playbook(
        self,
        incident_id: str,
        *,
        playbook_id: str,
        variables: Dict[str, Any],
        selected_iocs: List[str],
        operator: str,
    ) -> Dict[str, Any]:
        svc = self._ensure_mock_incidents()
        detail = svc.get_incident_detail(incident_id)
        inc = detail["incident"]
        arts = detail["artifacts"]
        pb = self.get_playbook(playbook_id)
        ext_ips = [a["value"] for a in arts if a["artifact_type"] == "ipv4" and not a["is_internal"]]
        ioc_list = selected_iocs or [a["value"] for a in arts if not a["is_internal"]][:10] or [a["value"] for a in arts][:10]
        merged_vars = {
            "incident_id": inc["id"],
            "alert_id": inc["source_id"] or inc["id"],
            "severity": inc["severity"].upper(),
            "src_ip": ext_ips[0] if ext_ips else "185.220.101.42",
            "host": inc["affected_assets"][0] if inc["affected_assets"] else "prod-app-07.corp.local",
            "ioc_list": ioc_list,
            **(variables or {}),
        }
        run = self.start_mock_playbook_run(
            pb["id"],
            variables=merged_vars,
            trigger_source="incident",
            operator=operator,
        )
        link = svc.add_link(
            incident_id,
            link_type="playbook_run",
            target_id=run["id"],
            title=f"{pb['name']} ({run['id']})",
            meta={"playbook_id": pb["id"], "playbook_name": pb["name"]},
            operator=operator,
            auto_advance_status="containing",
            timeline_summary=f"触发处置剧本 [{pb['name']}]（运行 ID：{run['id']}）",
        )
        for apr in self.playbook_approvals.values():
            if apr.get("run_id") == run["id"]:
                self._sync_mock_approval_to_incidents(apr)
                svc.on_playbook_approval_created(run["id"], apr)
        return {"run": run, "link": link}

    def archive_mock_incident_kb(
        self, incident_id: str, *, kb_id: str, operator: str
    ) -> Dict[str, Any]:
        svc = self._ensure_mock_incidents()
        filename, md_content = svc.build_kb_archive_markdown(incident_id)
        doc = self.add_kb_document(kb_id, filename, md_content.encode("utf-8"))
        doc_uri = str(doc.get("uri") or doc.get("id") or filename)
        link = svc.add_link(
            incident_id,
            link_type="kb_doc",
            target_id=doc_uri,
            title=f"复盘报告：{filename}",
            meta={"kb_id": kb_id, "filename": filename},
            operator=operator,
            timeline_summary=f"事件复盘报告已归档至知识库 [{kb_id}]（{filename}）",
        )
        return {"document": doc, "link": link}

    def enrich_mock_incident_artifacts(
        self,
        incident_id: str,
        *,
        artifact_ids: List[str],
        value: Optional[str],
        artifact_type: Optional[str],
        operator: str,
    ) -> Dict[str, Any]:
        svc = self._ensure_mock_incidents()
        detail = svc.get_incident_detail(incident_id)
        arts = detail["artifacts"]
        if value and value.strip():
            targets = [{"id": "", "value": value.strip(), "artifact_type": (artifact_type or "").strip()}]
        elif artifact_ids:
            id_set = set(artifact_ids)
            targets = [a for a in arts if a["id"] in id_set]
        else:
            targets = list(arts)
        if not targets:
            raise_api_error(400, ErrorCode.BAD_REQUEST, "当前事件没有可供富化的 IOC 指标")
        records: List[Dict[str, Any]] = []
        for tgt in targets[:25]:
            val = str(tgt.get("value") or "").strip()
            atype = str(tgt.get("artifact_type") or "").strip()
            if not val:
                continue
            out = simulate_ioc_enrichment(val, ioc_type=atype)
            records.append(
                {
                    "artifact_id": tgt.get("id") or "",
                    "value": val,
                    "artifact_type": atype or out.get("ioc_type") or "",
                    "reputation": out.get("reputation") or "unknown",
                    "enrichment": out,
                }
            )
        return svc.apply_artifact_enrichments(
            incident_id, records, operator=operator, actor_type="user", gateway_used=False
        )

    def execute_mock_incident_command(
        self,
        incident_id: str,
        *,
        command_text: str,
        user: CurrentUser,
    ) -> Dict[str, Any]:
        svc = self._ensure_mock_incidents()
        svc.get_incident_detail(incident_id)
        cmd, arg = svc.parse_followup_command(command_text)
        tool_used = ""
        result_data: Any = {}
        note_lines: List[str] = []
        created_task: Optional[Dict[str, Any]] = None

        if cmd == "enrich":
            tool_used = "ti/enrich_ioc"
            out = simulate_ioc_enrichment(arg)
            enr_res = svc.apply_artifact_enrichments(
                incident_id,
                [{"value": arg, "reputation": out.get("reputation") or "unknown", "enrichment": out}],
                operator=user.user_id,
                actor_type="user",
                gateway_used=False,
            )
            result_data = {"enrichment": out, "applied": enr_res}
            note_lines = [
                f"指令 `/enrich {arg}` 执行完成（`{tool_used}`）",
                f"- **信誉定级**：`{out.get('reputation', 'unknown')}`（威胁分：{out.get('threat_score', '-')}）",
                f"- **摘要**：{out.get('summary') or '无'}",
            ]
        elif cmd == "whois":
            tool_used = "out-net/ti/whois_lookup"
            out = simulate_whois_lookup(arg)
            result_data = out
            note_lines = [
                f"指令 `/whois {arg}` 执行完成（`{tool_used}`）",
                f"- **ASN / 组织**：{out.get('asn', '-')} / {out.get('org', '-')}",
                f"- **国家 / 网段**：{out.get('country', '-')} / {out.get('cidr', out.get('registrar', '-'))}",
            ]
        elif cmd == "asset":
            tool_used = "cmdb/lookup_asset"
            out = simulate_asset_lookup(arg)
            result_data = out
            note_lines = [
                f"指令 `/asset {arg}` CMDB 资产反查完成（`{tool_used}`）",
                f"- **资产主机**：`{out.get('hostname', '-')}`（{out.get('tier', '-')} · {out.get('owner', '-')}）",
            ]
        elif cmd == "waf":
            tool_used = "out-net/waf/getlogs"
            result_data = {
                "tool": tool_used,
                "total": 1,
                "logs": [
                    {
                        "domain": "portal.corp.example",
                        "src_ip": arg,
                        "uri": "/api/v2/auth/login",
                        "rule_id": "942100",
                        "action": "blocked",
                    }
                ],
            }
            note_lines = [
                f"指令 `/waf {arg}` 外网 WAF 日志检索完成（命中 1 条阻断日志）",
            ]
        elif cmd == "lookup":
            tool_used = "incident/lookup_tables"
            matches = svc.match_lookup_tables([arg])
            result_data = {"target": arg, "matches": matches}
            note_lines = (
                [f"指令 `/lookup {arg}` 命中 {len(matches)} 条查找表记录："]
                + [f"- 表《{m['table_name']}》：{m['entry_value']} — {m['note']}" for m in matches]
                if matches
                else [f"指令 `/lookup {arg}` 未命中任何内置查找表。"]
            )
        elif cmd == "triage":
            tool_used = "agent/incident-triage"
            tri = self.trigger_mock_incident_triage(
                incident_id, mode="single", agent="incident-triage", note=arg, user=user
            )
            created_task = tri.get("task")
            result_data = tri
            note_lines = [f"已通过 `/triage` 指令发起 AI 研判任务 {created_task['task_id'] if created_task else ''}。"]

        note_res = svc.add_followup_note(
            incident_id,
            content="\n".join(note_lines),
            note_type="triage_result",
            title=f"快捷指令 /{cmd} {arg}".strip(),
            operator=user.user_id,
            actor_type="agent" if cmd != "triage" else "user",
            metadata={"command": cmd, "arg": arg, "tool_used": tool_used, "gateway_used": False},
        )
        return {
            "command": cmd,
            "arg": arg,
            "tool_used": tool_used,
            "gateway_used": False,
            "result": result_data,
            "timeline_entry": note_res["timeline_entry"],
            "extracted_iocs_added": note_res["extracted_iocs_added"],
            "task": created_task,
        }


mock_bridge = MockBridgeStore()
