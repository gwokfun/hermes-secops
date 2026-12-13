"""Backend-owned gateway catalog, per-profile grants, and audit records."""

import asyncio
import hashlib
import json
import re
import sqlite3
from contextlib import closing
from functools import lru_cache

from backend.config import settings
from backend.errors import ErrorCode, raise_api_error
from backend.runtime_client import gateway, runtime_client
from backend.storage import DATA_DIR
from shared.mcp_gateway import TOOL_NAME_RE, build_catalog_view

DEMO_GRANTS = {
    "incident-triage": [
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
    "sec-product-ops": [
        "waf/list_rules",
        "waf/get_hit_logs",
        "out-net/waf/getlogs",
        "out-net/waf/get_attack_stats",
        "dmz/fw/query_nat_sessions",
    ],
    "biz-consult": [],
}


def alias(name):
    # Preserve the original ID for grants and dispatch. The model sees a portable name.
    slug = re.sub(r"[^a-zA-Z0-9_-]", "_", name)[:44]
    return f"gw_{slug}_{hashlib.sha256(name.encode()).hexdigest()[:12]}"


class ToolPolicy:
    def __init__(self, path):
        self.path = path
        self.lock = asyncio.Lock()
        with self.db() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS agent_tool_permissions(
              profile TEXT PRIMARY KEY, tools TEXT NOT NULL, version INTEGER NOT NULL, enabled INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS gateway_state(key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS gateway_audit(
              id INTEGER PRIMARY KEY, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
              actor TEXT, profile TEXT, run_id TEXT, tool TEXT, decision TEXT, latency_ms INTEGER);
            """)

    def db(self):
        return closing(sqlite3.connect(self.path, timeout=5, isolation_level=None))

    def state(self, key):
        with self.db() as db:
            row = db.execute(
                "SELECT value FROM gateway_state WHERE key=?", (key,)
            ).fetchone()
            return json.loads(row[0]) if row else None

    async def bootstrap(self):
        if self.state("legacy_imported"):
            return
        async with self.lock:
            if self.state("legacy_imported"):
                return
            profiles = await runtime_client.profiles()
            with self.db() as db:
                db.execute("BEGIN IMMEDIATE")
                defaults = DEMO_GRANTS if settings.auth_mode == "dev" else {}
                for profile in profiles:
                    names = [
                        t
                        for t in profile.get(
                            "gateway_tools", defaults.get(profile["name"], [])
                        )
                        if TOOL_NAME_RE.fullmatch(t)
                    ]
                    db.execute(
                        "INSERT OR IGNORE INTO agent_tool_permissions VALUES(?,?,1,?)",
                        (
                            profile["name"],
                            json.dumps(names),
                            profile.get("enabled", True),
                        ),
                    )
                db.execute(
                    "INSERT OR IGNORE INTO gateway_state VALUES('legacy_imported','true')"
                )
                db.commit()

    async def sync(self):
        async with self.lock:
            catalog = await gateway.fetch_tools()
            if catalog["status"] == "degraded":
                previous = self.state("catalog") or {}
                catalog.update(
                    tools=previous.get("tools", []), synced_at=previous.get("synced_at")
                )
            with self.db() as db:
                db.execute(
                    "INSERT OR REPLACE INTO gateway_state VALUES('catalog',?)",
                    (json.dumps(catalog),),
                )
            return catalog

    def grants(self, profile):
        with self.db() as db:
            row = db.execute(
                "SELECT tools,version,enabled FROM agent_tool_permissions WHERE profile=?",
                (profile,),
            ).fetchone()
        return (json.loads(row[0]), row[1], bool(row[2])) if row else ([], 0, False)

    def audit(self, actor, profile, run_id, tool, decision, latency=0):
        with self.db() as db:
            db.execute(
                "INSERT INTO gateway_audit(actor,profile,run_id,tool,decision,latency_ms) VALUES(?,?,?,?,?,?)",
                (actor, profile, run_id, tool, decision, latency),
            )

    def save(self, profile, names, enabled, actor):
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT tools,enabled FROM agent_tool_permissions WHERE profile=?",
                (profile,),
            ).fetchone()
            before = json.loads(row[0]) if row else []
            after = list(dict.fromkeys(names)) if names is not None else before
            if row and after == before and bool(row[1]) == enabled:
                db.commit()
                return
            db.execute(
                """INSERT INTO agent_tool_permissions VALUES(?,?,1,?)
                          ON CONFLICT(profile) DO UPDATE SET tools=excluded.tools,enabled=excluded.enabled,
                          version=version+1""",
                (profile, json.dumps(after), enabled),
            )
            for decision, changed in (
                ("grant", set(after) - set(before)),
                ("revoke", set(before) - set(after)),
            ):
                db.executemany(
                    "INSERT INTO gateway_audit(actor,profile,tool,decision) VALUES(?,?,?,?)",
                    [(actor, profile, t, decision) for t in changed],
                )
            db.commit()

    def catalog(self):
        catalog = self.state("catalog") or {"tools": [], "status": "unconfigured"}
        catalog["tools"] = [
            t for t in catalog["tools"] if TOOL_NAME_RE.fullmatch(t["name"])
        ]
        return catalog

    def disabled(self):
        return set(self.state("disabled") or [])

    def toggle(self, name, enabled, actor):
        if not any(t["name"] == name for t in self.catalog()["tools"]):
            raise_api_error(404, ErrorCode.NOT_FOUND, "工具不存在")
        disabled = self.disabled()
        if enabled:
            disabled.discard(name)
        else:
            disabled.add(name)
        with self.db() as db:
            db.execute(
                "INSERT OR REPLACE INTO gateway_state VALUES('disabled',?)",
                (json.dumps(sorted(disabled)),),
            )
        self.audit(actor, "global", "", name, "enable" if enabled else "disable")

    def view(self, **filters):
        with self.db() as db:
            profiles = [
                {"name": name, "gateway_tools": json.loads(tools)}
                for name, tools in db.execute(
                    "SELECT profile,tools FROM agent_tool_permissions"
                )
            ]
        view = build_catalog_view(self.catalog(), profiles, **filters)
        disabled = self.disabled()
        for tool in view["tools"]:
            tool["agent_enabled"] = tool["name"] not in disabled
        return view

    def validate(self, name, names):
        if names is None:
            return
        known = {t["name"] for t in self.catalog()["tools"]} - self.disabled()
        if set(names) - known - set(self.grants(name)[0]) or any(
            not TOOL_NAME_RE.fullmatch(t) for t in names
        ):
            raise_api_error(
                400, ErrorCode.BAD_REQUEST, "请从已同步的 Gateway 目录选择有效工具"
            )

    def project(self, profile):
        profile["gateway_tools"] = self.grants(profile["name"])[0]
        return profile


@lru_cache
def policy():
    return ToolPolicy(DATA_DIR / "business.db")
