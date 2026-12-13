from __future__ import annotations

import time
from typing import Any, Dict, Optional

from backend.services import storage
from backend.runtime_client import runtime_client, gateway
from backend.tools.policy import policy
from backend.workflow.playbook_dsl import NODE_CATALOG, validate_playbook_dsl


async def get_playbook_capabilities() -> Dict[str, Any]:
    """
    Return the unified capabilities catalog for the Playbook Studio and AI authoring:
    - 14 node types with default_config
    - Available Agno Agent profiles
    - Gateway deterministic security tools
    - Registered MCP servers
    """
    profiles = await runtime_client.profiles()
    if policy().state("legacy_imported"):
        for profile in profiles:
            policy().project(profile)
    agents = [
        {
            "id": p.get("name") or p.get("id"),
            "name": p.get("name") or p.get("id"),
            "display_name": p.get("display_name") or p.get("name") or p.get("id"),
            "description": p.get("description") or "",
            "enabled_toolsets": p.get("enabled_toolsets") or [],
            "gateway_tools": p.get("gateway_tools") or [],
        }
        for p in profiles
    ]

    gateway_tools = [
        {
            "name": "query_threat_intel",
            "label": "威胁情报查询 (TI Lookup)",
            "description": "查询 IP/域名/文件 Hash 的恶意信誉评分、关联攻击组织与命中规则。",
            "parameters": ["indicator"],
        },
        {
            "name": "block_ip_firewall",
            "label": "边界防火墙封禁 IP",
            "description": "向核心防火墙网关下发源 IP 封禁策略并返回策略 ID。",
            "parameters": ["ip", "duration_minutes", "reason"],
        },
        {
            "name": "isolate_edr_host",
            "label": "EDR 终端网络隔离",
            "description": "通过 EDR 控制面对失陷主机执行微隔离，仅保留安全管控通道。",
            "parameters": ["hostname", "agent_id", "reason"],
        },
        {
            "name": "search_siem_events",
            "label": "SIEM 关联日志检索",
            "description": "按时间窗口与攻击源 IP 检索关联认证失败、横向移动与外联告警日志。",
            "parameters": ["src_ip", "lookback_minutes"],
        },
    ]

    if gateway.cfg.mcp_gateway_url:
        catalog = policy().catalog()
        for tool in catalog.get("tools", []):
            gateway_tools.append({
                "name": tool["name"], "label": tool.get("label") or tool["name"],
                "description": tool.get("description") or "",
                "parameters": list((tool.get("input_schema") or {}).get("properties") or {}),
            })
    servers = {"secops-gateway": {
        "id": "secops-gateway", "name": "SecOps 安全能力网关",
        "tools": [t["name"] for t in gateway_tools],
    }}
    for profile in profiles:
        for item in profile.get("mcp_servers") or []:
            if isinstance(item, dict) and item.get("id"):
                servers.setdefault(item["id"], {
                    "id": item["id"], "name": item.get("name") or item["id"],
                    "tools": item.get("tools") or [],
                })
    mcp_servers = list(servers.values())

    return {
        "node_catalog": NODE_CATALOG,
        "agents": agents,
        "gateway_tools": gateway_tools,
        "mcp_servers": mcp_servers,
    }


def _synthesize_playbook_dsl(
    prompt: str,
    current_dsl: Optional[Dict[str, Any]] = None,
    preferred_agent: str = "incident-triage",
) -> Dict[str, Any]:
    """
    Synthesize or refine a validated PlaybookDSL from natural language intent.
    """
    p_lower = (prompt or "").lower()
    is_batch_hunt = any(
        kw in p_lower
        for kw in ("批量", "foreach", "狩猎", "hunt", "ioc列表", "多智能体", "会诊", "swarm")
    )
    is_scheduled = any(kw in p_lower for kw in ("定时", "周期", "巡检", "cron", "每日", "每小时"))

    if is_batch_hunt and not current_dsl:
        name = "AI 编排：批量 IoC 威胁狩猎与联合研判剧本"
        category = "威胁狩猎"
        description = f"基于自然语言需求「{prompt[:80]}」自动生成的批量 IoC 并发情报富化与多智能体协同会诊剧本。"
        dsl: Dict[str, Any] = {
            "schema_version": "1.0",
            "variables": [
                {
                    "name": "hunt_batch_id",
                    "type": "string",
                    "required": True,
                    "default": "HUNT-AI-001",
                    "description": "威胁狩猎批次号",
                },
                {
                    "name": "ioc_list",
                    "type": "array",
                    "required": True,
                    "default": ["198.51.100.77", "203.0.113.88"],
                    "description": "待狩猎的 IoC 指标列表",
                },
            ],
            "nodes": [
                {
                    "id": "n_trigger",
                    "type": "trigger_schedule" if is_scheduled else "trigger_manual",
                    "label": "定时狩猎触发" if is_scheduled else "手动狩猎触发",
                    "position": {"x": 80, "y": 160},
                    "config": {"cron_expr": "0 */4 * * *", "timezone": "Asia/Shanghai"}
                    if is_scheduled
                    else {"input_schema": {}},
                },
                {
                    "id": "n_foreach_ioc",
                    "type": "logic_foreach",
                    "label": "ForEach 并发情报富化",
                    "position": {"x": 330, "y": 160},
                    "config": {
                        "items_expr": "variables.ioc_list",
                        "item_var": "ioc",
                        "max_concurrency": 4,
                        "action_type": "enrich_ioc",
                    },
                },
                {
                    "id": "n_swarm_triage",
                    "type": "agent_swarm",
                    "label": "多智能体协同会诊",
                    "position": {"x": 600, "y": 160},
                    "config": {
                        "leader_agent": preferred_agent or "incident-triage",
                        "worker_agents": ["sec-product-ops", "biz-consult"],
                        "objective": f"围绕用户需求（{prompt[:60]}）对批量 IoC 富化结果进行联合研判。",
                        "timeout_seconds": 120,
                    },
                },
                {
                    "id": "n_report",
                    "type": "custom_script",
                    "label": "汇总狩猎报告",
                    "position": {"x": 880, "y": 160},
                    "config": {
                        "script": "result = {'batch_id': variables.get('hunt_batch_id'), 'ioc_count': len(variables.get('ioc_list', [])), 'status': 'COMPLETED'}",
                    },
                },
            ],
            "edges": [
                {"id": "e1", "source": "n_trigger", "target": "n_foreach_ioc"},
                {"id": "e2", "source": "n_foreach_ioc", "target": "n_swarm_triage"},
                {"id": "e3", "source": "n_swarm_triage", "target": "n_report"},
            ],
        }
        explanation = (
            "已为您生成「批量 IoC 威胁狩猎与联合研判」剧本：\n"
            "1. 触发器接收 `ioc_list` 数组；\n"
            "2. 使用 `logic_foreach` 在 DBOS 子队列中并发查询威胁情报；\n"
            "3. 通过 `agent_swarm` 协调多个安全智能体会诊并输出最终狩猎简报。"
        )
        return {
            "name": name,
            "category": category,
            "description": description,
            "dsl": dsl,
            "explanation": explanation,
        }

    # Default / SOAR Triage + HITL Approval + Firewall/EDR response playbook
    name = "AI 编排：高危告警研判与人机协同处置剧本"
    category = "事件处置"
    description = f"基于自然语言需求「{prompt[:80]}」自动编排的告警富化、Agno 智能体研判、人工审批挂起（HITL）与自动封禁闭环剧本。"
    trig_type = "trigger_schedule" if is_scheduled else "trigger_webhook"
    trig_label = "定时巡检触发" if is_scheduled else "告警 Webhook 触发"

    dsl = {
        "schema_version": "1.0",
        "variables": [
            {
                "name": "alert_id",
                "type": "string",
                "required": True,
                "default": "ALT-AI-1001",
                "description": "告警事件 ID（幂等键）",
            },
            {
                "name": "alert_title",
                "type": "string",
                "required": True,
                "default": prompt[:48] or "高危外联与异常登录告警",
                "description": "告警标题",
            },
            {
                "name": "src_ip",
                "type": "string",
                "required": True,
                "default": "198.51.100.77",
                "description": "可疑源 IP",
            },
            {
                "name": "severity",
                "type": "string",
                "required": False,
                "default": "CRITICAL",
                "description": "告警等级 (LOW/MEDIUM/HIGH/CRITICAL)",
            },
        ],
        "nodes": [
            {
                "id": "n_trigger",
                "type": trig_type,
                "label": trig_label,
                "position": {"x": 60, "y": 170},
                "config": {"idempotency_key_path": "variables.alert_id", "source": "siem"},
            },
            {
                "id": "n_ti_lookup",
                "type": "custom_mcp",
                "label": "威胁情报网关查询",
                "position": {"x": 300, "y": 170},
                "config": {
                    "server": "secops-gateway",
                    "tool_name": "query_threat_intel",
                    "arguments": {"indicator": "{{variables.src_ip}}"},
                },
            },
            {
                "id": "n_agent_triage",
                "type": "agent_single",
                "label": "Agno 智能体深度研判",
                "position": {"x": 550, "y": 170},
                "config": {
                    "agent": preferred_agent or "incident-triage",
                    "prompt": f"请针对需求「{prompt[:60]}」研判告警 {{{{variables.alert_title}}}} (IP: {{{{variables.src_ip}}}})，输出 JSON 决策。",
                    "timeout_seconds": 90,
                    "expected_fields": ["decision", "severity", "confidence", "summary"],
                },
            },
            {
                "id": "n_cond_risk",
                "type": "logic_condition",
                "label": "判定是否为高危？",
                "position": {"x": 800, "y": 170},
                "config": {
                    "expression": "variables.severity == 'CRITICAL' or nodes.n_agent_triage.severity == 'CRITICAL'",
                },
            },
            {
                "id": "n_approval",
                "type": "logic_approval",
                "label": "值班专家审批挂起 (HITL)",
                "position": {"x": 1050, "y": 80},
                "config": {
                    "title": "高危 IP 自动封禁人工审批",
                    "approver_role": "platform_admin",
                    "timeout_seconds": 3600,
                    "on_timeout": "reject",
                    "summary_template": "AI 研判建议封禁源 IP {{variables.src_ip}}，请审批确认。",
                },
            },
            {
                "id": "n_fw_block",
                "type": "custom_http",
                "label": "防火墙自动封禁",
                "position": {"x": 1300, "y": 80},
                "config": {
                    "method": "POST",
                    "url": "https://soc-gateway.internal/api/v1/firewall/block",
                    "body_template": {"ip": "{{variables.src_ip}}", "alert_id": "{{variables.alert_id}}"},
                    "mock_response": {"status": "blocked", "rule_id": "FW-AI-9001"},
                },
            },
            {
                "id": "n_close",
                "type": "custom_script",
                "label": "工单归档与通知",
                "position": {"x": 1300, "y": 260},
                "config": {
                    "script": "result = {'closed': True, 'alert_id': variables.get('alert_id')}",
                },
            },
        ],
        "edges": [
            {"id": "e1", "source": "n_trigger", "target": "n_ti_lookup"},
            {"id": "e2", "source": "n_ti_lookup", "target": "n_agent_triage"},
            {"id": "e3", "source": "n_agent_triage", "target": "n_cond_risk"},
            {
                "id": "e4-true",
                "source": "n_cond_risk",
                "target": "n_approval",
                "source_handle": "true",
                "label": "高危 (True)",
            },
            {
                "id": "e4-false",
                "source": "n_cond_risk",
                "target": "n_close",
                "source_handle": "false",
                "label": "低危 (False)",
            },
            {
                "id": "e5-approved",
                "source": "n_approval",
                "target": "n_fw_block",
                "source_handle": "approved",
                "label": "审批通过",
            },
            {
                "id": "e5-rejected",
                "source": "n_approval",
                "target": "n_close",
                "source_handle": "rejected",
                "label": "审批驳回",
            },
            {"id": "e6", "source": "n_fw_block", "target": "n_close"},
        ],
    }

    explanation = (
        "已基于 DBOS Transact 架构为您编排 SOAR 剧本：\n"
        "1. **告警接入与情报富化**：通过 Webhook 接收告警并调用威胁情报网关；\n"
        "2. **Agno 智能体研判**：调用 `incident-triage` 进行上下文推理并输出结构化风险评级；\n"
        "3. **条件分流与 HITL 审批挂起**：高危告警进入 `logic_approval`（底层 `DBOS.recv_async` 零资源挂起），审批通过后自动下发防火墙封禁并归档。"
    )

    return {
        "name": name,
        "category": category,
        "description": description,
        "dsl": dsl,
        "explanation": explanation,
    }


async def ai_assist_playbook(
    *,
    prompt: str,
    agent: str = "incident-triage",
    current_dsl: Optional[Dict[str, Any]] = None,
    playbook_id: Optional[str] = None,
    auto_save: bool = False,
    playbook_name: Optional[str] = None,
    category: str = "事件处置",
    operator: str = "admin",
) -> Dict[str, Any]:
    """
    Generate or refine a Playbook DSL from natural language prompt, validate its DAG & AST expressions,
    and optionally persist it as a draft or updated playbook in SQLite.
    """
    synthesized = _synthesize_playbook_dsl(
        prompt=prompt,
        current_dsl=current_dsl,
        preferred_agent=agent,
    )
    final_name = (playbook_name or synthesized["name"]).strip()
    final_category = (category or synthesized["category"] or "事件处置").strip()
    final_desc = synthesized["description"]
    dsl_dict = synthesized["dsl"]

    parsed_dsl, errors = validate_playbook_dsl(dsl_dict)
    valid = parsed_dsl is not None and len(errors) == 0
    normalized_dsl = parsed_dsl.model_dump() if parsed_dsl else dsl_dict

    saved_playbook: Optional[Dict[str, Any]] = None
    if valid and auto_save:
        target_id = playbook_id or f"pb-ai-{int(time.time() * 1000) % 100000000}"
        saved_playbook = storage.save_playbook(
            {
                "id": target_id,
                "name": final_name,
                "description": final_desc,
                "category": final_category,
                "dsl": normalized_dsl,
                "status": "draft",
            },
            playbook_id=target_id,
            operator=operator,
        )

    return {
        "name": final_name,
        "category": final_category,
        "description": final_desc,
        "dsl": normalized_dsl,
        "valid": valid,
        "errors": errors,
        "validation": {
            "valid": valid,
            "errors": errors,
            "node_count": len(normalized_dsl.get("nodes", [])),
            "edge_count": len(normalized_dsl.get("edges", [])),
        },
        "explanation": synthesized["explanation"],
        "saved_playbook": saved_playbook,
    }
