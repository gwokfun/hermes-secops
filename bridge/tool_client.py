"""Acquire a single-turn Backend MCP capability. No upstream Gateway credential."""

import os
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx
from agno.tools.mcp import MCPTools

from bridge.config import bridge_settings


@asynccontextmanager
async def authorized_tools(profile, external_servers=None):
    backend = os.getenv("BACKEND_INTERNAL_URL", "http://127.0.0.1:18080").rstrip("/")
    async with httpx.AsyncClient(
        base_url=backend, timeout=10, trust_env=False
    ) as client:
        hosts = {
            srv["id"]: urlsplit(srv["target"]).hostname or ""
            for srv in external_servers or []
            if srv.get("target")
        }
        response = await client.post(
            "/internal/mcp-token",
            json={"profile": profile, "external_hosts": hosts},
            headers={"X-Bridge-Token": bridge_settings.service_token},
        )
        response.raise_for_status()
        data = response.json()
        if external_servers:
            external_servers[:] = [
                s for s in external_servers if s["id"] not in data["blocked"]
            ]
        token = data["token"]
        if not token:
            yield None
            return
        headers = {"Authorization": f"Bearer {token}"}
        try:
            async with MCPTools(
                url=backend + "/internal/mcp/",
                transport="streamable-http",
                headers=headers,
                timeout_seconds=35,
            ) as toolkit:
                yield toolkit
        finally:
            try:
                await client.delete("/internal/mcp-token", headers=headers)
            except httpx.HTTPError:
                pass  # Backend also enforces expiry.
