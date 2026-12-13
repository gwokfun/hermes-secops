"""Combine runtime profile data with the authoritative Backend tool policy."""

import asyncio
import json

from fastapi.responses import JSONResponse

from backend.remote_bridge import proxy_rest
from backend.tools.policy import policy

writes = asyncio.Lock()


async def profile_request(request, path, user, body=None):
    store = policy()
    await store.bootstrap()
    if request.method == "GET" or body is None and request.method != "DELETE":
        response = await proxy_rest(request, path, user)
        if response.status_code >= 300:
            return response
        data = json.loads(response.body)
    else:
        async with writes:
            payload = body.model_dump(exclude_unset=True) if body else None
            name = (
                (getattr(body, "name", None) or path.rsplit("/", 1)[1]).lower().strip()
            )
            names = payload.pop("gateway_tools", None) if payload is not None else None
            if request.method == "POST":
                names = names or []
            store.validate(name, names)
            response = await proxy_rest(request, path, user, override_json=payload)
            if response.status_code >= 300:
                return response
            data = json.loads(response.body)
            if request.method == "DELETE":
                store.save(name, [], False, user.user_id)
                return response
            profile = data["profile"]
            store.save(
                profile["name"], names, profile.get("enabled", True), user.user_id
            )
    if "profile" in data:
        store.project(data["profile"])
    for item in data.get("items", []):
        if "name" in item:
            store.project(item)
    return JSONResponse(content=data, status_code=response.status_code)
