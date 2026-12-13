"""
Unified Task Template Variable Engine & Built-in Single-Shot Templates (v3.0).

Provides:
- Safe single-pass non-recursive `{{var_name}}` variable extraction & rendering
- Scheduled task time macro expansion (`{{today}}`, `{{yesterday}}`, `{{run_time}}`, `{{week_start}}`)
- Prompt builder for Single-Shot Tasks (goal + optional boundaries + optional acceptance criteria)
- Built-in single-shot task templates (featuring "事件研判")
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional
from zoneinfo import ZoneInfo

from shared.errors import ErrorCode, raise_api_error

VARIABLE_KEY_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,47}$")
VARIABLE_TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]{0,47})\s*\}\}")
TIME_MACRO_NAMES = frozenset({"today", "yesterday", "run_time", "week_start"})

DEFAULT_SINGLE_TASK_TIMEOUT_SEC = 600
DEFAULT_SWARM_TIMEOUT_SEC = 1800
DEFAULT_TASK_CONCURRENCY_LIMIT = 3


def extract_variable_keys(texts: Iterable[str]) -> List[str]:
    """Scan strings and return unique `{{var_name}}` keys in order of appearance."""
    seen: set[str] = set()
    ordered: List[str] = []
    for text in texts:
        if not text:
            continue
        for match in VARIABLE_TOKEN_RE.finditer(str(text)):
            key = match.group(1)
            if key not in seen and key not in TIME_MACRO_NAMES:
                seen.add(key)
                ordered.append(key)
    return ordered


def normalize_variable_defs(
    raw_defs: Optional[List[Dict[str, Any]]],
    texts: Iterable[str],
) -> List[Dict[str, Any]]:
    """
    Merge explicit variable definitions with auto-discovered `{{var}}` tokens.
    Preserves declared metadata (label, required, default_value, placeholder) while
    guaranteeing every token referenced in template texts has a schema entry.
    """
    explicit_map: Dict[str, Dict[str, Any]] = {}
    explicit_order: List[str] = []
    for item in raw_defs or []:
        if not isinstance(item, dict):
            continue
        key = str(item.get("key") or "").strip()
        if not key or not VARIABLE_KEY_RE.match(key):
            continue
        if key not in explicit_map:
            explicit_order.append(key)
        explicit_map[key] = {
            "key": key,
            "label": str(item.get("label") or key).strip()[:48] or key,
            "required": bool(item.get("required", True)),
            "default_value": str(item.get("default_value") or "").strip()[:300],
            "placeholder": str(item.get("placeholder") or "").strip()[:160],
        }

    discovered = extract_variable_keys(texts)
    final_keys: List[str] = []
    for k in explicit_order:
        if k not in final_keys:
            final_keys.append(k)
    for k in discovered:
        if k not in final_keys:
            final_keys.append(k)

    result: List[Dict[str, Any]] = []
    for k in final_keys:
        if k in explicit_map:
            result.append(explicit_map[k])
        else:
            result.append(
                {
                    "key": k,
                    "label": k,
                    "required": True,
                    "default_value": "",
                    "placeholder": f"请输入 {k}",
                }
            )
    return result


def build_time_macro_map(
    now: Optional[datetime] = None, tz_name: str = "Asia/Shanghai"
) -> Dict[str, str]:
    try:
        tz = ZoneInfo(tz_name or "Asia/Shanghai")
    except Exception:
        tz = ZoneInfo("Asia/Shanghai")
    current = now.astimezone(tz) if now and now.tzinfo else (now or datetime.now(tz))
    monday = current - timedelta(days=current.weekday())
    return {
        "today": current.strftime("%Y-%m-%d"),
        "yesterday": (current - timedelta(days=1)).strftime("%Y-%m-%d"),
        "run_time": current.strftime("%Y-%m-%d %H:%M"),
        "week_start": monday.strftime("%Y-%m-%d"),
    }


def render_single_pass(text: str, mapping: Dict[str, str]) -> str:
    """
    Strictly single-pass non-recursive variable substitution.
    Values containing `{{other}}` are never re-expanded (prevents template injection).
    """
    if not text or "{{" not in text:
        return text

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key in mapping:
            return mapping[key]
        return match.group(0)

    return VARIABLE_TOKEN_RE.sub(_replace, text)


def expand_time_macros_in_text(
    text: str, now: Optional[datetime] = None, tz_name: str = "Asia/Shanghai"
) -> str:
    if not text or "{{" not in text:
        return text
    return render_single_pass(text, build_time_macro_map(now=now, tz_name=tz_name))


def expand_time_macros_in_vars(
    variables: Optional[Dict[str, Any]],
    *,
    now: Optional[datetime] = None,
    tz_name: str = "Asia/Shanghai",
) -> Dict[str, Any]:
    macros = build_time_macro_map(now=now, tz_name=tz_name)
    resolved: Dict[str, Any] = {}
    for k, v in (variables or {}).items():
        if v is None:
            continue
        key = str(k).strip()
        if isinstance(v, str):
            resolved[key] = render_single_pass(v, macros)
        elif isinstance(v, list):
            resolved[key] = [
                render_single_pass(item, macros) if isinstance(item, str) else item
                for item in v
            ]
        else:
            resolved[key] = v
    return resolved


def resolve_template_variables(
    variable_defs: List[Dict[str, Any]],
    provided_vars: Optional[Dict[str, Any]],
    *,
    expand_macros: bool = False,
    tz_name: str = "Asia/Shanghai",
    template_id: Optional[str] = None,
) -> Dict[str, str]:
    """
    Validate & normalize provided variable values against template variable definitions.
    Missing optional vars fall back to `default_value`; missing required vars raise 400.
    For incident-triage templates (`tpl-single-incident-triage` / `tpl-incident-triage`),
    supplying either `event_name` or `event_id` is sufficient.
    """
    raw = provided_vars or {}
    if not isinstance(raw, dict):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "variables 必须为键值对对象")

    macros = build_time_macro_map(tz_name=tz_name) if expand_macros else {}
    resolved: Dict[str, str] = {}
    missing: List[str] = []

    def _clean(val: Any) -> str:
        text = "" if val is None else str(val).strip()
        if expand_macros and text and "{{" in text:
            text = render_single_pass(text, macros)
        return text

    for vdef in variable_defs or []:
        key = str(vdef.get("key") or "").strip()
        if not key:
            continue
        provided_val = _clean(raw.get(key))
        default_val = _clean(vdef.get("default_value"))
        final_val = provided_val if provided_val != "" else default_val
        if final_val == "" and bool(vdef.get("required", True)):
            label = vdef.get("label") or key
            missing.append(f"{label} ({key})")
        resolved[key] = final_val

    # Preserve extra user-provided keys if referenced directly in custom text
    for k, v in raw.items():
        ks = str(k).strip()
        if ks and ks not in resolved and VARIABLE_KEY_RE.match(ks):
            resolved[ks] = _clean(v)

    if template_id in ("tpl-single-incident-triage", "tpl-incident-triage"):
        ev_name = resolved.get("event_name", "").strip()
        ev_id = resolved.get("event_id", "").strip()
        if not ev_name and not ev_id:
            raise_api_error(
                400,
                ErrorCode.BAD_REQUEST,
                "事件研判模板至少需要提供事件名称 (event_name) 或事件编号 (event_id)",
                {"missing_variables": ["event_name | event_id"]},
            )
        if not ev_name and ev_id:
            resolved["event_name"] = f"安全事件 {ev_id}"
        if not ev_id and ev_name:
            resolved["event_id"] = "待补充编号"

    if missing:
        raise_api_error(
            400,
            ErrorCode.BAD_REQUEST,
            f"缺少模板必填预设变量：{', '.join(missing)}",
            {"missing_variables": missing},
        )
    return resolved


def compose_single_task_prompt(
    *,
    goal: str,
    boundaries: str = "",
    acceptance_criteria: Optional[List[Dict[str, str]]] = None,
) -> str:
    """Assemble structured execution prompt from goal, optional boundaries, and acceptance criteria."""
    sections: List[str] = [f"【任务目标】\n{goal.strip()}"]
    cleaned_boundaries = (boundaries or "").strip()
    if cleaned_boundaries:
        sections.append(f"【执行边界与约束】\n{cleaned_boundaries}")

    valid_criteria = [
        c for c in (acceptance_criteria or []) if isinstance(c, dict) and str(c.get("title") or "").strip()
    ]
    if valid_criteria:
        lines = ["【验收条件（请在结论中逐条明确核验结果与依据）】"]
        for idx, c in enumerate(valid_criteria):
            cid = str(c.get("id") or f"c{idx + 1}").strip()
            ctitle = str(c.get("title") or "").strip()
            lines.append(f"- [{cid}] {ctitle}")
        sections.append("\n".join(lines))

    return "\n\n".join(sections)


def evaluate_criteria_results(
    raw_text: str,
    result_json: Optional[Dict[str, Any]],
    acceptance_criteria: Optional[List[Dict[str, str]]],
) -> List[Dict[str, Any]]:
    """
    Extract or synthesize per-criterion acceptance status for UI display & sync API output.
    """
    valid = [
        {
            "id": str(c.get("id") or f"c{i + 1}").strip(),
            "title": str(c.get("title") or "").strip(),
        }
        for i, c in enumerate(acceptance_criteria or [])
        if isinstance(c, dict) and str(c.get("title") or "").strip()
    ]
    if not valid:
        return []

    # If structured JSON already includes criteria_results, normalize directly
    if isinstance(result_json, dict) and isinstance(result_json.get("criteria_results"), list):
        by_id = {
            str(item.get("id") or "").strip(): item
            for item in result_json["criteria_results"]
            if isinstance(item, dict)
        }
        out: List[Dict[str, Any]] = []
        for c in valid:
            matched = by_id.get(c["id"])
            if matched:
                out.append(
                    {
                        "id": c["id"],
                        "title": c["title"],
                        "status": str(matched.get("status") or "satisfied"),
                        "note": str(matched.get("note") or matched.get("gap_note") or "").strip(),
                    }
                )
            else:
                out.append(
                    {
                        "id": c["id"],
                        "title": c["title"],
                        "status": "satisfied" if (raw_text or "").strip() else "pending",
                        "note": "",
                    }
                )
        return out

    # Lightweight text presence check when agent returned Markdown/prose
    has_output = bool((raw_text or "").strip())
    return [
        {
            "id": c["id"],
            "title": c["title"],
            "status": "satisfied" if has_output else "pending",
            "note": "智能体已在执行报告中回应" if has_output else "",
        }
        for c in valid
    ]


BUILTIN_SINGLE_TASK_TEMPLATES: List[Dict[str, Any]] = [
    {
        "id": "tpl-single-incident-triage",
        "name": "事件研判",
        "category": "事件研判",
        "description": "面向安全事件的标准化单智能体快速研判模板。只需替换事件名称或事件编号即可触发完整研判流程，输出风险定性、证据依据与人工处置建议。",
        "is_builtin": True,
        "default_agent": "incident-triage",
        "default_title": "事件研判 · {{event_name}} {{event_id}}",
        "default_goal": (
            "围绕安全事件「{{event_name}}」（事件编号：{{event_id}}），"
            "结合 {{time_window}} 内的告警上下文与关联日志开展完整研判，"
            "确认攻击链路、受影响资产与风险定性，并给出可执行的人工处置建议。"
        ),
        "default_boundaries": (
            "仅针对事件 {{event_id}} / {{event_name}} 在 {{time_window}} 内涉及的主机、账号与外联指标执行只读核查；"
            "严禁自动执行主机隔离、账号禁用或防火墙阻断等高危变更动作。"
        ),
        "default_criteria": [
            {"id": "c1", "title": "还原事件 {{event_id}} 的关键时间线与初始触发源头"},
            {"id": "c2", "title": "明确受影响资产清单及威胁定性（真实入侵 / 可疑待跟进 / 误报）"},
            {"id": "c3", "title": "列出关键证据引用、数据缺口说明及下一步人工处置建议"},
        ],
        "default_output_schema": {},
        "default_timeout_sec": DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
        "variables": [
            {
                "key": "event_name",
                "label": "事件名称",
                "required": False,
                "default_value": "",
                "placeholder": "例如：生产主机异常外连可疑 C2 告警（名称与编号二选一或同时填写）",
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
        "id": "tpl-single-ioc-enrichment",
        "name": "IOC 指标核查与影响面排查",
        "category": "威胁排查",
        "description": "针对可疑 IP、域名或文件哈希执行单智能体快速情报关联与内网命中排查。",
        "is_builtin": True,
        "default_agent": "incident-triage",
        "default_title": "IOC 核查 · {{ioc_value}}",
        "default_goal": (
            "核查可疑指标 {{ioc_value}} 在 {{time_window}} 内的内网访问与命中记录，"
            "评估其恶意可信度与潜在横向扩散影响面。"
        ),
        "default_boundaries": "仅做只读情报与日志检索，不对网关或终端下发封禁策略。",
        "default_criteria": [
            {"id": "c1", "title": "确认 {{ioc_value}} 的威胁情报属性与首次/末次活跃时间"},
            {"id": "c2", "title": "盘点命中该指标的内部主机与业务账号"},
        ],
        "default_output_schema": {},
        "default_timeout_sec": DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
        "variables": [
            {
                "key": "ioc_value",
                "label": "IOC 指标（IP/域名/Hash）",
                "required": True,
                "default_value": "",
                "placeholder": "例如：185.220.101.42",
            },
            {
                "key": "time_window",
                "label": "核查时间窗",
                "required": False,
                "default_value": "近 7 天",
                "placeholder": "例如：近 7 天",
            },
        ],
        "updated_at": "2026-12-05 08:00:00",
    },
    {
        "id": "tpl-single-policy-check",
        "name": "安全策略巡检与异常核对",
        "category": "策略巡检",
        "description": "面向周期性或变更后的安全策略只读核检，快速识别高危放行或防护策略失效项。",
        "is_builtin": True,
        "default_agent": "sec-product-ops",
        "default_title": "策略巡检 · {{asset_target}}",
        "default_goal": (
            "对目标范围「{{asset_target}}」的 {{policy_scope}} 开展安全策略巡检，"
            "识别高危放行规则、过期例外白名单或防护盲区。"
        ),
        "default_boundaries": "仅读取配置与策略命中统计，严禁直接修改在线防护规则。",
        "default_criteria": [
            {"id": "c1", "title": "核对 {{asset_target}} 当前核心防护策略启用状态"},
            {"id": "c2", "title": "列出风险策略项、影响评估与收敛整改建议"},
        ],
        "default_output_schema": {},
        "default_timeout_sec": DEFAULT_SINGLE_TASK_TIMEOUT_SEC,
        "variables": [
            {
                "key": "asset_target",
                "label": "巡检资产/业务域",
                "required": True,
                "default_value": "核心生产对外业务",
                "placeholder": "例如：核心支付网关 / prod-app-07",
            },
            {
                "key": "policy_scope",
                "label": "核查策略范围",
                "required": False,
                "default_value": "WAF 与终端基线策略",
                "placeholder": "例如：WAF 规则与边界防火墙策略",
            },
        ],
        "updated_at": "2026-12-05 08:00:00",
    },
]


def get_builtin_single_templates() -> List[Dict[str, Any]]:
    return copy.deepcopy(BUILTIN_SINGLE_TASK_TEMPLATES)
