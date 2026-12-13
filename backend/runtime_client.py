"""Backend calls the agent runtime exclusively through authenticated HTTP."""

import asyncio
from urllib.parse import quote

import httpx

from backend.config import settings
from shared.errors import ErrorCode, raise_api_error
from shared.mcp_gateway import McpGatewayClient

gateway = McpGatewayClient()


class RuntimeClient:
    async def _request(self, path, payload=None, user_id="secops"):
        headers = {
            "X-Bridge-Token": settings.bridge_service_token,
            "X-User-Id": user_id,
        }
        try:
            async with httpx.AsyncClient(
                base_url=settings.bridge_base_url, headers=headers, timeout=60
            ) as client:
                response = await client.request(
                    "GET" if payload is None else "POST", path, json=payload
                )
                data = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise_api_error(
                502,
                ErrorCode.BRIDGE_UNREACHABLE,
                f"智能体服务不可用 ({type(exc).__name__})",
            )
        if response.is_error:
            raise_api_error(
                response.status_code,
                data.get("code", ErrorCode.EXECUTION_FAILED),
                data.get("message") or "智能体请求失败",
                data.get("detail"),
            )
        return data

    async def submit_single_task(self, **params):
        user_id = params.pop("user_id")
        return await self._request("/internal/v1/single", params, user_id)

    async def get_task(self, task_id):
        return (await self._request("/api/v1/single-tasks/" + quote(task_id, safe="")))[
            "task"
        ]

    async def create_swarm(self, payload=None, *, creator_id, **kwargs):
        params = {
            k: v for k, v in {**(payload or {}), **kwargs}.items() if v is not None
        }
        return (await self._request("/api/v1/swarms", params, creator_id))["swarm"]

    async def get_swarm_detail(self, swarm_id):
        return (await self._request("/api/v1/swarms/" + quote(swarm_id, safe="")))[
            "swarm"
        ]

    async def _wait(self, fetch, task_id, seconds):
        async with asyncio.timeout(seconds):
            while True:
                record = await fetch(task_id)
                if record["status"] not in (
                    "queued",
                    "running",
                    "pending",
                    "planning",
                    "verifying",
                    "synthesizing",
                ):
                    return record
                await asyncio.sleep(1)

    async def wait_for_run(self, task_id, timeout_sec):
        return await self._wait(self.get_task, task_id, timeout_sec)

    async def wait_for_swarm(self, swarm_id, timeout_sec):
        return await self._wait(self.get_swarm_detail, swarm_id, timeout_sec)

    async def check_template(self, kind, tid):
        resource = "single-tasks" if kind == "single" else "swarms"
        data = await self._request(f"/api/v1/{resource}/templates")
        if not any(t.get("id") == tid for t in data["items"]):
            raise_api_error(404, ErrorCode.NOT_FOUND, "任务模板不存在")

    async def profiles(self):
        return (await self._request("/api/v1/profiles"))["items"]

    async def upload_document(self, kb_id, filename, raw_bytes):
        path = f"/api/v1/knowledge-bases/{quote(kb_id, safe='')}/documents"
        return (
            await self._request(
                path, {"filename": filename, "content": raw_bytes.decode()}
            )
        )["document"]


class MockRuntimeClient(RuntimeClient):
    """Keep business workflows usable without an external Bridge in mock mode."""

    def __init__(self):
        from backend.mock_bridge import mock_bridge

        self.mock = mock_bridge

    @staticmethod
    def _user(user_id):
        from backend.platform_deps import CurrentUser

        return CurrentUser(user_id=user_id, username=user_id, role="platform_admin")

    async def submit_single_task(self, *, user_id, trigger_source, **params):
        _, task = self.mock.submit_single_task(
            params, self._user(user_id), trigger_source=trigger_source
        )
        return {**task, "run_id": task["task_id"], "runtime_protocol": "agno"}

    async def get_task(self, task_id):
        if task_id not in self.mock.tasks:
            raise_api_error(404, ErrorCode.NOT_FOUND, "单次任务不存在")
        return self.mock.tasks[task_id]

    async def create_swarm(self, payload=None, *, creator_id, **kwargs):
        return self.mock.create_mock_swarm(
            {**(payload or {}), **kwargs}, self._user(creator_id), status="completed"
        )

    async def get_swarm_detail(self, swarm_id):
        if swarm_id not in self.mock.swarms:
            raise_api_error(404, ErrorCode.NOT_FOUND, "协作任务不存在")
        return self.mock.swarms[swarm_id]

    async def check_template(self, kind, tid):
        if kind == "single":
            self.mock.get_single_task_template(tid)
        else:
            self.mock.get_swarm_template(tid)

    async def profiles(self):
        return self.mock.list_profiles()

    async def upload_document(self, kb_id, filename, raw_bytes):
        return self.mock.add_kb_document(
            kb_id, filename, len(raw_bytes), self._user("secops")
        )


runtime_client = (
    RuntimeClient() if settings.bridge_mode == "remote" else MockRuntimeClient()
)
