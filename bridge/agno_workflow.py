"""Durable, bounded Agno plans. DBOS owns dispatch, SQLite stores the UI projection."""

import asyncio
import json
import time
import uuid
from dbos import DBOS, SetWorkflowID
from bridge.storage import storage
from bridge.agno_runtime import execute

ROOT, VERIFY, FINAL = "t_root", "t_verify", "t_final"
active = {}


def load(sid):
    return storage._get_kv("agno_board:" + sid)


def save(sid, board):
    storage._set_kv("agno_board:" + sid, board)


def card(tid, title, profile, deps=()):
    return dict(
        id=tid, title=title, assignee=profile, status="todo", depends_on=list(deps)
    )


def new_board(goal, workers, verifier, synthesizer, planner, candidates, timeout):
    return dict(
        goal=goal,
        workers=workers,
        verifier=verifier,
        synthesizer=synthesizer,
        planner=planner,
        candidates=candidates,
        generation=1,
        deadline=time.time() + timeout,
        tasks=[
            card(ROOT, "自动规划" if planner else "固定分工", planner or "platform")
        ],
        links=[],
        runs=[],
        comments=[],
    )


def validate_plan(plan, candidates, criteria):
    nodes = plan["nodes"]
    if not isinstance(nodes, list) or not 2 <= len(nodes) <= 8:
        raise ValueError("需要 2 至 8 个节点")
    ids = {n["id"] for n in nodes}
    if len(ids) != len(nodes) or not all(isinstance(i, str) and i for i in ids):
        raise ValueError("节点标识无效")
    if len({n["profile"] for n in nodes}) < 2:
        raise ValueError("至少需要两个不同执行者")
    covered = set()
    for n in nodes:
        if (
            n["profile"] not in candidates
            or not n["title"].strip()
            or len(n["title"]) > 500
        ):
            raise ValueError("执行者或目标无效")
        if not isinstance(n["depends_on"], list) or not set(n["depends_on"]) <= ids:
            raise ValueError("依赖无效")
        if not isinstance(n["criteria"], list) or not n["criteria"]:
            raise ValueError("缺少验收项")
        covered.update(n["criteria"])
    if covered != criteria:
        raise ValueError("验收项不匹配")
    done = set()
    while done != ids:
        ready = {n["id"] for n in nodes if set(n["depends_on"]) <= done} - done
        if not ready:
            raise ValueError("循环依赖")
        done.update(ready)
    return nodes


async def plan_board(b, criteria):
    if not b["planner"]:
        return [
            card(f"t_work{i}", title, profile, [ROOT])
            for i, (profile, title) in enumerate(b["workers"])
        ]
    descriptions = {
        p: storage.get_profile_config(p).get("description") for p in b["candidates"]
    }
    prompt = (
        b["goal"].split("Synthesizer 最终")[0]
        + "\n可用执行者 "
        + json.dumps(descriptions, ensure_ascii=False)
        + "\n仅输出 JSON，2 至 8 个节点，至少两个不同执行者，覆盖全部验收项，无环依赖。"
        '{"nodes":[{"id":"a","profile":"角色标识","title":"子目标","depends_on":[],"criteria":["c1"]}]}'
    )
    for attempt in range(2):
        text = await execute(b["planner"], prompt, planning=True)
        try:
            nodes = validate_plan(json.loads(text), b["candidates"], criteria)
            break
        except (KeyError, ValueError, TypeError, AttributeError):
            if attempt:
                raise ValueError("规划结果未通过校验")
            prompt += "\n上次计划不合法，请检查 JSON、依赖、角色和全部验收项。"
    ids = {n["id"]: f"t_work{i}" for i, n in enumerate(nodes)}
    return [
        card(
            ids[n["id"]],
            n["title"],
            n["profile"],
            [ids[d] for d in n["depends_on"]] or [ROOT],
        )
        for n in nodes
    ]


def expand(b, workers):
    b["tasks"].extend(
        workers
        + [
            card(VERIFY, "交叉核验", b["verifier"], [w["id"] for w in workers]),
            card(FINAL, "汇总报告", b["synthesizer"], [VERIFY]),
        ]
    )
    b["links"] = [
        dict(parent_id=d, child_id=n["id"]) for n in b["tasks"] for d in n["depends_on"]
    ]
    b["tasks"][0].update(status="done", result="分工已确认")


@DBOS.step()
async def wave(sid: str, generation: int):
    from bridge.swarm_service import validate_synthesizer_result

    b = load(sid)
    if not b or b["generation"] != generation or b.get("cancelled"):
        return False
    index = storage.get_swarm_index(sid)
    final_id = index["synthesizer_task_id"]
    criteria = {c["id"] for c in index["criteria_spec"]}
    done = {t["id"]: t.get("result", "") for t in b["tasks"] if t["status"] == "done"}
    ready = [
        t
        for t in b["tasks"]
        if t["status"] in ("todo", "running") and set(t["depends_on"]) <= set(done)
    ]
    if not ready or any(t["status"] == "blocked" for t in b["tasks"]):
        return False

    async def run(t):
        tid = t["id"]
        interrupted = t["status"] == "running"
        t.update(status="running", started_at=int(time.time()))
        attempt = dict(
            task_id=tid,
            id=len(b["runs"]) + 1,
            profile=t["assignee"],
            started_at=t["started_at"],
            status="running",
        )
        b["runs"].append(attempt)
        live = load(sid)
        if not live or live.get("cancelled") or live["generation"] != generation:
            return
        b["comments"] = live["comments"]
        save(sid, b)
        try:
            if interrupted and tid != ROOT:
                raise RuntimeError("上次调用状态未知，需人工核对")
            async with asyncio.timeout(max(0, b["deadline"] - time.time())):
                if tid == ROOT:
                    workers = await plan_board(b, criteria)
                    expand(b, workers)
                    result = "分工已确认"
                else:
                    inputs = {
                        k: v[:6000]
                        for k, v in done.items()
                        if k in t["depends_on"] or tid == final_id
                    }
                    goal = (
                        b["goal"]
                        if tid == final_id
                        else b["goal"].split("Synthesizer 最终")[0]
                    )
                    prompt = (
                        goal
                        + "\n本节点职责 "
                        + t["title"]
                        + "\n前序资料 "
                        + json.dumps(inputs, ensure_ascii=False)
                    )
                    if tid == final_id and generation > 1:
                        prompt += "\nRETRY_SYNTHESIZER 请修正输出并严格按格式提交。"
                    result = await execute(t["assignee"], prompt)
                    if tid == final_id:
                        ok, report, _ = validate_synthesizer_result(result)
                        rows = report["criteria_results"] if ok else []
                        if (
                            len(rows) != len(criteria)
                            or {r["id"] for r in rows} != criteria
                        ):
                            t["invalid_report"] = True
            t.update(status="done", result=result)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            reason = (
                "执行超时"
                if isinstance(exc, TimeoutError)
                else "节点执行失败，请检查模型、授权和输出格式"
            )
            if interrupted:
                reason = "上次调用状态未知，需人工核对"
            t.update(status="blocked", last_failure_error=reason)
        finally:
            t["completed_at"] = int(time.time())
            attempt.update(status=t["status"], ended_at=t["completed_at"])
            live = load(sid)
            if live and live["generation"] == generation and not live.get("cancelled"):
                b["comments"] = live["comments"]
                save(sid, b)

    tasks = [asyncio.create_task(run(t)) for t in ready]
    active[sid] = tasks
    try:
        await asyncio.gather(*tasks)
    finally:
        active.pop(sid, None)
    return all(t["status"] == "done" for t in ready) and final_id not in [
        t["id"] for t in ready
    ]


@DBOS.workflow()
async def dispatch(sid: str, generation: int):
    while await wave(sid, generation):
        pass


def workflow_id(sid, b):
    return f"agno-{sid}-{b['generation']}"


async def launch(sid, b):
    with SetWorkflowID(workflow_id(sid, b)):
        await DBOS.start_workflow_async(dispatch, sid, b["generation"])
