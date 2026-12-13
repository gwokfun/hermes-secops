from __future__ import annotations

import ast
import re
from typing import Any, Dict, List, Literal, Optional, Set, Tuple, Union

from pydantic import BaseModel, Field, model_validator

_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}")


def _resolve_path_in_ctx(path_str: str, ctx: Dict[str, Any]) -> Any:
    parts = [p for p in path_str.strip().split(".") if p]
    curr: Any = ctx
    for p in parts:
        if isinstance(curr, dict):
            curr = curr.get(p)
        else:
            return None
    return curr


def render_template_value(val: Any, ctx: Dict[str, Any]) -> Any:
    if isinstance(val, str):
        def _repl(match: re.Match) -> str:
            resolved = _resolve_path_in_ctx(match.group(1), ctx)
            return "" if resolved is None else str(resolved)

        return _TEMPLATE_VAR_RE.sub(_repl, val)
    if isinstance(val, dict):
        return {k: render_template_value(v, ctx) for k, v in val.items()}
    if isinstance(val, list):
        return [render_template_value(item, ctx) for item in val]
    return val


PLAYBOOK_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,63}$")

NodeTypeLiteral = Literal[
    "trigger_manual",
    "trigger_webhook",
    "trigger_schedule",
    "logic_condition",
    "logic_parallel",
    "logic_foreach",
    "logic_approval",
    "logic_delay",
    "logic_transform",
    "custom_http",
    "custom_mcp",
    "custom_script",
    "agent_single",
    "agent_swarm",
]

TRIGGER_NODE_TYPES: Set[str] = {
    "trigger_manual",
    "trigger_webhook",
    "trigger_schedule",
}

ALL_NODE_TYPES: Set[str] = {
    "trigger_manual",
    "trigger_webhook",
    "trigger_schedule",
    "logic_condition",
    "logic_parallel",
    "logic_foreach",
    "logic_approval",
    "logic_delay",
    "logic_transform",
    "custom_http",
    "custom_mcp",
    "custom_script",
    "agent_single",
    "agent_swarm",
}

NODE_CATALOG: List[Dict[str, Any]] = [
    {
        "type": "trigger_manual",
        "category": "trigger",
        "label": "手动触发",
        "description": "在控制台手动输入初始变量或告警载荷并立即启动剧本。",
        "default_config": {"input_schema": {}},
    },
    {
        "type": "trigger_webhook",
        "category": "trigger",
        "label": "告警 Webhook 触发",
        "description": "接收 SIEM / EDR / Alerta 告警推送，支持幂等键（alert_id）去重。",
        "default_config": {"idempotency_key_path": "variables.alert_id", "source": "siem"},
    },
    {
        "type": "trigger_schedule",
        "category": "trigger",
        "label": "定时巡检触发",
        "description": "由统一任务中心定时调度器按 Cron 周期拉起剧本实例。",
        "default_config": {"cron_expr": "0 * * * *", "timezone": "Asia/Shanghai"},
    },
    {
        "type": "logic_condition",
        "category": "logic",
        "label": "条件分支 (If/Else)",
        "description": "使用安全表达式判断上下文状态，决定走 true 或 false 分支。",
        "default_config": {"expression": "variables.severity == 'CRITICAL'"},
    },
    {
        "type": "logic_parallel",
        "category": "logic",
        "label": "并发扇出 (Parallel)",
        "description": "通过 DBOS 子队列并发执行多条下游分析链路并汇聚结果。",
        "default_config": {"max_concurrency": 3, "fail_fast": False},
    },
    {
        "type": "logic_foreach",
        "category": "logic",
        "label": "批量遍历 (ForEach)",
        "description": "对 IoC 列表或资产列表并发迭代执行动作，支持并发度限制。",
        "default_config": {
            "items_expr": "variables.ioc_list",
            "item_var": "ioc",
            "max_concurrency": 4,
            "action_type": "enrich_ioc",
        },
    },
    {
        "type": "logic_approval",
        "category": "logic",
        "label": "人工审批挂起 (HITL)",
        "description": "调用 DBOS.recv_async 零资源休眠，等待值班专家审批通过/驳回或 SLA 超时。",
        "default_config": {
            "title": "高危封禁/隔离动作审批",
            "approver_role": "platform_admin",
            "timeout_seconds": 3600,
            "on_timeout": "reject",
            "summary_template": "请确认是否对目标执行高危处置动作",
        },
    },
    {
        "type": "logic_delay",
        "category": "logic",
        "label": "持久化等待 (Sleep)",
        "description": "基于 DBOS.sleep_async 持久化休眠指定秒数，进程重启后自动恢复计时。",
        "default_config": {"seconds": 1, "reason": "等待防火墙策略生效"},
    },
    {
        "type": "logic_transform",
        "category": "logic",
        "label": "数据提取与清洗",
        "description": "从上游节点输出提取关键字段（IoC、风险分、封禁列表）并写入上下文。",
        "default_config": {
            "mappings": {
                "normalized_ip": "variables.src_ip",
                "is_high_risk": "True",
            }
        },
    },
    {
        "type": "custom_http",
        "category": "custom",
        "label": "外部 API / 防火墙调用",
        "description": "调用防火墙、EDR、CMDB 或威胁情报 REST 接口（带 DBOS 步级重试）。",
        "default_config": {
            "method": "POST",
            "url": "https://soc-gateway.internal/api/v1/firewall/block",
            "headers": {"X-SOC-Action": "block-ip"},
            "body_template": {"ip": "{{variables.src_ip}}", "reason": "Playbook automated block"},
            "timeout_seconds": 15,
            "mock_response": {"status": "blocked", "rule_id": "fw-rule-9012"},
        },
    },
    {
        "type": "custom_mcp",
        "category": "custom",
        "label": "MCP / 安全网关工具",
        "description": "直接调用平台注册的 MCP Server 或内置安全网关确定性工具。",
        "default_config": {
            "server": "secops-gateway",
            "tool_name": "query_threat_intel",
            "arguments": {"indicator": "{{variables.src_ip}}"},
        },
    },
    {
        "type": "custom_script",
        "category": "custom",
        "label": "Python 沙箱脚本",
        "description": "在受控沙箱内执行数据转换、告警聚合或签名校验逻辑。",
        "default_config": {
            "script": "result = {'ioc_count': len(variables.get('ioc_list', [])), 'verified': True}",
            "timeout_seconds": 10,
        },
    },
    {
        "type": "agent_single",
        "category": "agent",
        "label": "单智能体研判 (Agno)",
        "description": "调用指定 Agno Profile 智能体执行多轮工具调用研判，并输出结构化 JSON 结论。",
        "default_config": {
            "agent": "incident-triage",
            "prompt": "请研判告警 {{variables.alert_title}}（源 IP: {{variables.src_ip}}），给出处置建议与置信度。",
            "timeout_seconds": 120,
            "expected_fields": ["decision", "confidence", "severity", "summary", "recommended_action"],
        },
    },
    {
        "type": "agent_swarm",
        "category": "agent",
        "label": "多智能体协同会诊 (Swarm)",
        "description": "由主控智能体协调多个专家 Profile 联合研判复杂 APT 攻击链。",
        "default_config": {
            "leader_agent": "incident-triage",
            "worker_agents": ["sec-product-ops", "biz-consult"],
            "objective": "联合评估高危入侵事件的技术处置方案与业务影响面，输出会诊结论。",
            "timeout_seconds": 180,
        },
    },
]


class PlaybookNodePosition(BaseModel):
    x: float = 0.0
    y: float = 0.0


class PlaybookVariableDef(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    type: Literal["string", "number", "boolean", "array", "object"] = "string"
    required: bool = False
    default: Optional[Any] = None
    description: str = ""


class PlaybookNode(BaseModel):
    id: str = Field(..., min_length=1, max_length=64)
    type: NodeTypeLiteral
    label: str = Field(..., min_length=1, max_length=120)
    position: PlaybookNodePosition = Field(default_factory=PlaybookNodePosition)
    config: Dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if not d.get("label") and d.get("name"):
                d["label"] = str(d["name"])
            if not d.get("label"):
                d["label"] = str(d.get("id") or "节点")
            return d
        return data

    @property
    def name(self) -> str:
        return self.label


class PlaybookEdge(BaseModel):
    id: str = Field(default="", max_length=96)
    source: str = Field(..., min_length=1, max_length=64)
    target: str = Field(..., min_length=1, max_length=64)
    source_handle: Optional[str] = Field(default=None, max_length=32)
    label: Optional[str] = Field(default=None, max_length=64)

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_edge(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if not d.get("source_handle") and d.get("branch"):
                branch_val = str(d["branch"])
                if branch_val not in ("default", ""):
                    d["source_handle"] = branch_val
            if not d.get("id"):
                sh = d.get("source_handle") or "default"
                d["id"] = f"e-{d.get('source', 'src')}-{d.get('target', 'dst')}-{sh}"
            return d
        return data


class PlaybookDSL(BaseModel):
    schema_version: str = Field(default="1.0")
    variables: List[PlaybookVariableDef] = Field(default_factory=list)
    nodes: List[PlaybookNode] = Field(default_factory=list)
    edges: List[PlaybookEdge] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_dsl(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if "schema_version" not in d and "version" in d:
                d["schema_version"] = str(d.get("version") or "1.0")
            if "variables" not in d and isinstance(d.get("inputs_schema"), dict):
                vars_list: List[Dict[str, Any]] = []
                for k, v in d["inputs_schema"].items():
                    if isinstance(v, dict):
                        v_type = str(v.get("type") or "string")
                        if v_type not in ("string", "number", "boolean", "array", "object"):
                            v_type = "string"
                        vars_list.append(
                            {
                                "name": str(k),
                                "type": v_type,
                                "required": bool(v.get("required", False)),
                                "default": v.get("default"),
                                "description": str(v.get("description") or ""),
                            }
                        )
                    else:
                        vars_list.append(
                            {
                                "name": str(k),
                                "type": "string",
                                "required": False,
                                "default": v,
                                "description": "",
                            }
                        )
                d["variables"] = vars_list
            return d
        return data


PlaybookDsl = PlaybookDSL


# ---------------------------------------------------------------------------
# Safe Expression Sandbox (No eval / No dunder / Whitelisted AST nodes only)
# ---------------------------------------------------------------------------

_ALLOWED_AST_NODES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.USub,
    ast.UAdd,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Is,
    ast.IsNot,
    ast.BinOp,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.Mod,
    ast.Constant,
    ast.Name,
    ast.Load,
    ast.Subscript,
    ast.Attribute,
    ast.List,
    ast.Tuple,
    ast.Set,
    ast.Dict,
    ast.Call,
)

_SAFE_FUNCTIONS = {
    "len": len,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "min": min,
    "max": max,
    "abs": abs,
    "any": any,
    "all": all,
}


def validate_safe_expression(expr: str) -> Optional[str]:
    """Validate an expression AST. Returns None if safe, or an error string."""
    cleaned = (expr or "").strip()
    if not cleaned:
        return "表达式不能为空"
    if len(cleaned) > 1000:
        return "表达式长度不能超过 1000 字符"
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError as exc:
        return f"表达式语法错误: {exc.msg}"

    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_AST_NODES):
            return f"不允许的语法节点: {type(node).__name__}"
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return f"禁止访问私有/魔术属性: {node.attr}"
        if isinstance(node, ast.Name):
            if node.id.startswith("_"):
                return f"禁止访问私有标识符: {node.id}"
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id not in _SAFE_FUNCTIONS:
                    return f"禁止调用未授权函数: {node.func.id}"
            elif isinstance(node.func, ast.Attribute):
                if node.func.attr not in ("get", "lower", "upper", "strip", "startswith", "endswith"):
                    return f"禁止调用未授权方法: {node.func.attr}"
            else:
                return "禁止复杂函数调用表达式"
    return None


def evaluate_safe_expression(expr: str, context: Dict[str, Any]) -> Any:
    """Safely evaluate a validated AST expression against a dictionary context."""
    err = validate_safe_expression(expr)
    if err:
        raise ValueError(err)
    tree = ast.parse(expr.strip(), mode="eval")
    return _eval_ast_node(tree.body, context)


def _eval_ast_node(node: ast.AST, context: Dict[str, Any]) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in context:
            return context[node.id]
        if node.id in ("True", "true"):
            return True
        if node.id in ("False", "false"):
            return False
        if node.id in ("None", "null"):
            return None
        return None
    if isinstance(node, ast.List):
        return [_eval_ast_node(elt, context) for elt in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_ast_node(elt, context) for elt in node.elts)
    if isinstance(node, ast.Set):
        return {_eval_ast_node(elt, context) for elt in node.elts}
    if isinstance(node, ast.Dict):
        return {
            _eval_ast_node(k, context): _eval_ast_node(v, context)
            for k, v in zip(node.keys, node.values)
            if k is not None
        }
    if isinstance(node, ast.Attribute):
        base = _eval_ast_node(node.value, context)
        if isinstance(base, dict):
            return base.get(node.attr)
        return None
    if isinstance(node, ast.Subscript):
        base = _eval_ast_node(node.value, context)
        key = _eval_ast_node(node.slice, context)
        if isinstance(base, dict):
            return base.get(key)
        if isinstance(base, (list, tuple)) and isinstance(key, int):
            if 0 <= key < len(base):
                return base[key]
        return None
    if isinstance(node, ast.UnaryOp):
        val = _eval_ast_node(node.operand, context)
        if isinstance(node.op, ast.Not):
            return not bool(val)
        if isinstance(node.op, ast.USub):
            return -(val or 0)
        if isinstance(node.op, ast.UAdd):
            return +(val or 0)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            for v in node.values:
                if not bool(_eval_ast_node(v, context)):
                    return False
            return True
        if isinstance(node.op, ast.Or):
            for v in node.values:
                if bool(_eval_ast_node(v, context)):
                    return True
            return False
    if isinstance(node, ast.BinOp):
        left = _eval_ast_node(node.left, context)
        right = _eval_ast_node(node.right, context)
        if isinstance(node.op, ast.Add):
            return (left or 0) + (right or 0)
        if isinstance(node.op, ast.Sub):
            return (left or 0) - (right or 0)
        if isinstance(node.op, ast.Mult):
            return (left or 0) * (right or 0)
        if isinstance(node.op, ast.Div):
            return (left or 0) / (right or 1)
        if isinstance(node.op, ast.Mod):
            return (left or 0) % (right or 1)
    if isinstance(node, ast.Compare):
        left = _eval_ast_node(node.left, context)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval_ast_node(comp, context)
            ok = False
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = (left is not None and right is not None) and (left < right)
            elif isinstance(op, ast.LtE):
                ok = (left is not None and right is not None) and (left <= right)
            elif isinstance(op, ast.Gt):
                ok = (left is not None and right is not None) and (left > right)
            elif isinstance(op, ast.GtE):
                ok = (left is not None and right is not None) and (left >= right)
            elif isinstance(op, ast.In):
                ok = right is not None and left in right
            elif isinstance(op, ast.NotIn):
                ok = right is None or left not in right
            elif isinstance(op, ast.Is):
                ok = left is right
            elif isinstance(op, ast.IsNot):
                ok = left is not right
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        args = [_eval_ast_node(a, context) for a in node.args]
        if isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCTIONS:
            fn = _SAFE_FUNCTIONS[node.func.id]
            if node.func.id == "len" and args and args[0] is None:
                return 0
            return fn(*args)
        if isinstance(node.func, ast.Attribute):
            target = _eval_ast_node(node.func.value, context)
            attr = node.func.attr
            if isinstance(target, dict) and attr == "get":
                return target.get(*args)
            if isinstance(target, str) and attr in ("lower", "upper", "strip", "startswith", "endswith"):
                return getattr(target, attr)(*args)
    return None


# ---------------------------------------------------------------------------
# DAG & Topological Validation
# ---------------------------------------------------------------------------

def validate_playbook_dsl(
    raw_dsl: Union[Dict[str, Any], PlaybookDSL],
) -> Tuple[Optional[PlaybookDSL], List[str]]:
    """
    Validate a Playbook DSL for schema correctness, trigger existence,
    duplicate IDs, edge integrity, DAG acyclicity, and safe condition expressions.
    Returns (parsed_dsl_or_none, errors_list).
    """
    errors: List[str] = []

    if isinstance(raw_dsl, PlaybookDSL):
        dsl = raw_dsl
    elif isinstance(raw_dsl, dict):
        try:
            dsl = PlaybookDSL.model_validate(raw_dsl)
        except Exception as exc:
            return None, [f"DSL Schema 校验失败: {exc}"]
    else:
        return None, ["DSL 必须是 JSON 对象"]

    if not dsl.nodes:
        errors.append("剧本至少需要包含 1 个节点")
        return None, errors

    node_map: Dict[str, PlaybookNode] = {}
    trigger_nodes: List[PlaybookNode] = []

    for node in dsl.nodes:
        if not PLAYBOOK_ID_RE.match(node.id):
            errors.append(f"节点 ID 非法: '{node.id}'（仅允许字母、数字、下划线与连字符）")
        if node.id in node_map:
            errors.append(f"存在重复的节点 ID: '{node.id}'")
        node_map[node.id] = node
        if node.type in TRIGGER_NODE_TYPES:
            trigger_nodes.append(node)

        if node.type == "logic_condition":
            expr = str(node.config.get("expression") or "").strip()
            expr_err = validate_safe_expression(expr)
            if expr_err:
                errors.append(f"条件节点 '{node.id}' 表达式不安全或语法错误: {expr_err}")

        if node.type == "logic_foreach":
            items_expr = str(node.config.get("items_expr") or "").strip()
            if items_expr:
                expr_err = validate_safe_expression(items_expr)
                if expr_err:
                    errors.append(f"ForEach 节点 '{node.id}' items_expr 错误: {expr_err}")

    if not trigger_nodes:
        errors.append("剧本必须包含至少 1 个触发器节点（trigger_manual / trigger_webhook / trigger_schedule）")

    adj: Dict[str, List[str]] = {nid: [] for nid in node_map}
    in_degree: Dict[str, int] = {nid: 0 for nid in node_map}

    for edge in dsl.edges:
        if edge.source not in node_map:
            errors.append(f"连线起点节点不存在: '{edge.source}'")
            continue
        if edge.target not in node_map:
            errors.append(f"连线终点节点不存在: '{edge.target}'")
            continue
        if edge.source == edge.target:
            errors.append(f"禁止自环连线: '{edge.source}' -> '{edge.target}'")
            continue
        adj[edge.source].append(edge.target)
        in_degree[edge.target] += 1

    # Cycle detection (Kahn's algorithm)
    q = [nid for nid, deg in in_degree.items() if deg == 0]
    visited_count = 0
    temp_in = dict(in_degree)
    while q:
        curr = q.pop(0)
        visited_count += 1
        for nxt in adj.get(curr, []):
            temp_in[nxt] -= 1
            if temp_in[nxt] == 0:
                q.append(nxt)

    if visited_count < len(node_map):
        errors.append("剧本拓扑存在有向环路（Cycle），请确保工作流为有向无环图（DAG）")

    # Reachability check from trigger nodes
    if trigger_nodes and not errors:
        reachable: Set[str] = set()
        stack = [t.id for t in trigger_nodes]
        while stack:
            curr = stack.pop()
            if curr in reachable:
                continue
            reachable.add(curr)
            for nxt in adj.get(curr, []):
                if nxt not in reachable:
                    stack.append(nxt)
        unreachable = [nid for nid in node_map if nid not in reachable]
        if unreachable:
            errors.append(f"存在从触发器不可达的孤立节点: {', '.join(unreachable)}")

    if errors:
        return None, errors
    return dsl, []


def topological_layers(dsl: PlaybookDSL) -> List[List[str]]:
    """Return topological layers of node IDs for execution planning."""
    node_map = {n.id: n for n in dsl.nodes}
    adj: Dict[str, List[str]] = {nid: [] for nid in node_map}
    in_degree: Dict[str, int] = {nid: 0 for nid in node_map}
    for edge in dsl.edges:
        if edge.source in node_map and edge.target in node_map:
            adj[edge.source].append(edge.target)
            in_degree[edge.target] += 1

    current_layer = [nid for nid, deg in in_degree.items() if deg == 0]
    layers: List[List[str]] = []
    while current_layer:
        layers.append(list(current_layer))
        next_layer: List[str] = []
        for nid in current_layer:
            for nxt in adj.get(nid, []):
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    next_layer.append(nxt)
        current_layer = next_layer
    return layers


# ---------------------------------------------------------------------------
# Built-in Seed Playbook Templates
# ---------------------------------------------------------------------------

BUILTIN_PLAYBOOK_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "id": "tpl-pb-high-risk-triage",
        "name": "高危告警研判与封禁审批剧本",
        "description": "接收 SIEM/EDR 高危告警，提取源 IP 并调用威胁情报网关与 incident-triage 智能体深度研判；若判定为 CRITICAL 则挂起等待安全专家人工审批，审批通过后自动下发防火墙封禁并归档。",
        "category": "事件处置",
        "is_builtin": True,
        "is_template": True,
        "status": "published",
        "current_version": 1,
        "creator_id": "system",
        "dsl": {
            "schema_version": "1.0",
            "variables": [
                {
                    "name": "alert_id",
                    "type": "string",
                    "required": True,
                    "default": "ALT-2026-9001",
                    "description": "安全告警唯一标识（用于幂等去重）",
                },
                {
                    "name": "alert_title",
                    "type": "string",
                    "required": True,
                    "default": "核心生产网关疑似遭受 C2 远控外联与暴力破解",
                    "description": "告警标题",
                },
                {
                    "name": "src_ip",
                    "type": "string",
                    "required": True,
                    "default": "198.51.100.77",
                    "description": "攻击源或可疑外联 IP",
                },
                {
                    "name": "severity",
                    "type": "string",
                    "required": False,
                    "default": "CRITICAL",
                    "description": "初始告警级别 (LOW/MEDIUM/HIGH/CRITICAL)",
                },
            ],
            "nodes": [
                {
                    "id": "n_trigger",
                    "type": "trigger_webhook",
                    "label": "告警 Webhook 接入",
                    "position": {"x": 60, "y": 180},
                    "config": {
                        "idempotency_key_path": "variables.alert_id",
                        "source": "siem-alerta",
                    },
                },
                {
                    "id": "n_transform",
                    "type": "logic_transform",
                    "label": "IoC 标准化清洗",
                    "position": {"x": 280, "y": 180},
                    "config": {
                        "mappings": {
                            "normalized_ip": "variables.src_ip",
                            "alert_severity": "variables.severity",
                        }
                    },
                },
                {
                    "id": "n_ti_lookup",
                    "type": "custom_mcp",
                    "label": "威胁情报网关富化",
                    "position": {"x": 500, "y": 180},
                    "config": {
                        "server": "secops-gateway",
                        "tool_name": "query_threat_intel",
                        "arguments": {"indicator": "{{variables.src_ip}}"},
                    },
                },
                {
                    "id": "n_agent_triage",
                    "type": "agent_single",
                    "label": "AI 告警深度研判",
                    "position": {"x": 720, "y": 180},
                    "config": {
                        "agent": "incident-triage",
                        "prompt": "结合威胁情报对告警 {{variables.alert_title}} (源 IP: {{variables.src_ip}}) 进行研判，输出 JSON 结论（decision/severity/confidence/summary）。",
                        "timeout_seconds": 90,
                        "expected_fields": ["decision", "severity", "confidence", "summary"],
                    },
                },
                {
                    "id": "n_cond_critical",
                    "type": "logic_condition",
                    "label": "是否高危需封禁？",
                    "position": {"x": 950, "y": 180},
                    "config": {
                        "expression": "variables.severity == 'CRITICAL' or nodes.n_agent_triage.severity == 'CRITICAL'",
                    },
                },
                {
                    "id": "n_hitl_approval",
                    "type": "logic_approval",
                    "label": "人工封禁审批 (HITL)",
                    "position": {"x": 1190, "y": 90},
                    "config": {
                        "title": "高危源 IP 边界防火墙封禁审批",
                        "approver_role": "platform_admin",
                        "timeout_seconds": 3600,
                        "on_timeout": "reject",
                        "summary_template": "AI 研判建议封禁高危 IP {{variables.src_ip}}（告警: {{variables.alert_title}}），请值班专家确认。",
                    },
                },
                {
                    "id": "n_fw_block",
                    "type": "custom_http",
                    "label": "下发防火墙封禁指令",
                    "position": {"x": 1430, "y": 90},
                    "config": {
                        "method": "POST",
                        "url": "https://soc-gateway.internal/api/v1/firewall/block",
                        "body_template": {
                            "ip": "{{variables.src_ip}}",
                            "alert_id": "{{variables.alert_id}}",
                            "action": "DROP",
                        },
                        "mock_response": {
                            "status": "blocked",
                            "firewall_rule_id": "FW-BLK-2026-901",
                            "target_ip": "198.51.100.77",
                        },
                    },
                },
                {
                    "id": "n_archive_ ticket",
                    "id": "n_archive",
                    "type": "custom_script",
                    "label": "事件工单闭环归档",
                    "position": {"x": 1430, "y": 280},
                    "config": {
                        "script": "result = {'archived': True, 'alert_id': variables.get('alert_id'), 'final_status': 'CLOSED'}",
                    },
                },
            ],
            "edges": [
                {"id": "e1", "source": "n_trigger", "target": "n_transform"},
                {"id": "e2", "source": "n_transform", "target": "n_ti_lookup"},
                {"id": "e3", "source": "n_ti_lookup", "target": "n_agent_triage"},
                {"id": "e4", "source": "n_agent_triage", "target": "n_cond_critical"},
                {
                    "id": "e5-true",
                    "source": "n_cond_critical",
                    "target": "n_hitl_approval",
                    "source_handle": "true",
                    "label": "高危 (True)",
                },
                {
                    "id": "e5-false",
                    "source": "n_cond_critical",
                    "target": "n_archive",
                    "source_handle": "false",
                    "label": "中低危 (False)",
                },
                {
                    "id": "e6-approved",
                    "source": "n_hitl_approval",
                    "target": "n_fw_block",
                    "source_handle": "approved",
                    "label": "审批通过",
                },
                {
                    "id": "e6-rejected",
                    "source": "n_hitl_approval",
                    "target": "n_archive",
                    "source_handle": "rejected",
                    "label": "审批驳回",
                },
                {"id": "e7", "source": "n_fw_block", "target": "n_archive"},
            ],
        },
    },
    {
        "id": "tpl-pb-batch-ioc-hunt",
        "name": "批量 IoC 威胁狩猎与多智能体会诊剧本",
        "description": "针对批量可疑 IP/域名/Hash 指标，通过 ForEach 并发富化威胁情报，并调用多智能体协同会诊（incident-triage + sec-product-ops）输出综合狩猎报告。",
        "category": "威胁狩猎",
        "is_builtin": True,
        "is_template": True,
        "status": "published",
        "current_version": 1,
        "creator_id": "system",
        "dsl": {
            "schema_version": "1.0",
            "variables": [
                {
                    "name": "hunt_batch_id",
                    "type": "string",
                    "required": True,
                    "default": "HUNT-2026-042",
                    "description": "狩猎批次编号",
                },
                {
                    "name": "ioc_list",
                    "type": "array",
                    "required": True,
                    "default": ["198.51.100.77", "203.0.113.88", "malicious-c2.example.org"],
                    "description": "待排查的 IoC 列表",
                },
            ],
            "nodes": [
                {
                    "id": "n_trig_sched",
                    "type": "trigger_schedule",
                    "label": "定时/手动狩猎触发",
                    "position": {"x": 80, "y": 160},
                    "config": {"cron_expr": "0 */4 * * *", "timezone": "Asia/Shanghai"},
                },
                {
                    "id": "n_foreach_ioc",
                    "type": "logic_foreach",
                    "label": "并发 IoC 情报富化",
                    "position": {"x": 340, "y": 160},
                    "config": {
                        "items_expr": "variables.ioc_list",
                        "item_var": "ioc",
                        "max_concurrency": 4,
                        "action_type": "enrich_ioc",
                    },
                },
                {
                    "id": "n_swarm_review",
                    "type": "agent_swarm",
                    "label": "多智能体联合狩猎会诊",
                    "position": {"x": 620, "y": 160},
                    "config": {
                        "leader_agent": "incident-triage",
                        "worker_agents": ["sec-product-ops", "biz-consult"],
                        "objective": "汇总批量 IoC 情报富化结果，评估潜在 APT 攻击面与防护策略加固建议。",
                        "timeout_seconds": 120,
                    },
                },
                {
                    "id": "n_report_out",
                    "type": "custom_script",
                    "label": "生成威胁狩猎简报",
                    "position": {"x": 900, "y": 160},
                    "config": {
                        "script": "result = {'batch_id': variables.get('hunt_batch_id'), 'ioc_total': len(variables.get('ioc_list', [])), 'report_ready': True}",
                    },
                },
            ],
            "edges": [
                {"id": "e1", "source": "n_trig_sched", "target": "n_foreach_ioc"},
                {"id": "e2", "source": "n_foreach_ioc", "target": "n_swarm_review"},
                {"id": "e3", "source": "n_swarm_review", "target": "n_report_out"},
            ],
        },
    },
]


def get_builtin_playbook_templates() -> List[Dict[str, Any]]:
    import copy

    return copy.deepcopy(BUILTIN_PLAYBOOK_DEFINITIONS)
