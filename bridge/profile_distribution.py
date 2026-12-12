"""
Agno Profile Distribution Catalog Loader & Per-Module 3-Way Diff / Sync Engine.

Implements Option 3 (Distribution + Manual Per-Module Diff Synchronization):
- Reads static repo Distribution packages from `profiles_catalog/<slug>/`
  (`distribution.yaml`, `AGENTS.md`, `SOUL.md`, `mcp.json`, `skills/*/SKILL.md`)
  without ever mounting or mutating the catalog at runtime.
- Computes 3-way per-module diffs (last synced baseline vs current runtime vs upstream):
  1. Prompts (`AGENTS.md` / `SOUL.md`) with structured line-level unified diffs.
  2. Built-in tools & upstream MCP entries (`origin == "upstream"`), preserving
     all runtime local MCPs (`origin != "upstream"`) untouched.
  3. Built-in skills (`skills/<id>/SKILL.md`), preserving local-only and shared skills.
- Supports both strong-linked managed profiles and weak-lineage derived profiles.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.errors import ErrorCode, raise_api_error

try:
    import yaml as _pyyaml  # type: ignore
except Exception:  # pragma: no cover - optional fallback
    _pyyaml = None

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_INTERNAL_SWARM_SKILLS = frozenset({"requesting-code-review", "humanizer"})


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:16]


def sha256_json(obj: Any) -> str:
    canonical = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _parse_simple_yaml(raw: str) -> Dict[str, Any]:
    """Minimal safe YAML subset parser used only if PyYAML is unavailable."""
    if _pyyaml is not None:
        loaded = _pyyaml.safe_load(raw)
        return loaded if isinstance(loaded, dict) else {}

    out: Dict[str, Any] = {}
    cur_list_key: Optional[str] = None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and cur_list_key:
            out.setdefault(cur_list_key, []).append(stripped[2:].strip().strip('"').strip("'"))
            continue
        cur_list_key = None
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            key = k.strip()
            val = v.strip().strip('"').strip("'")
            if val == "":
                out[key] = []
                cur_list_key = key
            elif val.isdigit():
                out[key] = int(val)
            else:
                out[key] = val
    return out


def _normalize_upstream_mcp(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize an upstream MCP entry (stripping any secret material, stamping origin=upstream)."""
    mid = str(raw.get("id") or raw.get("name") or "").strip()
    return {
        "id": mid,
        "name": str(raw.get("name") or mid),
        "category": str(raw.get("category") or "General"),
        "transport": str(raw.get("transport") or "http"),
        "target": str(raw.get("target") or ""),
        "status": str(raw.get("status") or "connected"),
        "origin": "upstream",
        "secret_configured": False,
        "secret_masked": "",
        "tools": [str(t) for t in (raw.get("tools") or [])],
    }


def _mcp_fingerprint(entry: Dict[str, Any]) -> str:
    return sha256_json(
        {
            "id": entry.get("id"),
            "name": entry.get("name"),
            "category": entry.get("category"),
            "transport": entry.get("transport"),
            "target": entry.get("target"),
            "tools": sorted(str(t) for t in (entry.get("tools") or [])),
        }
    )


def _read_profile_skills_map(pdir: Path, *, include_shared_mirrors: bool = False) -> Dict[str, str]:
    """Return {skill_id: markdown_content} for real non-symlink profile-local skills."""
    skills_dir = pdir / "skills"
    if not skills_dir.is_dir() or skills_dir.is_symlink():
        return {}
    result: Dict[str, str] = {}
    for item in sorted(skills_dir.iterdir()):
        if item.is_symlink() or item.name.startswith("."):
            continue
        if item.is_dir():
            sid = item.name
            if sid in _INTERNAL_SWARM_SKILLS:
                continue
            skill_md = item / "SKILL.md"
            if skill_md.is_file() and not skill_md.is_symlink():
                result[sid] = skill_md.read_text(encoding="utf-8", errors="ignore")
        elif item.is_file() and item.suffix.lower() == ".md":
            if not include_shared_mirrors and item.name.startswith("shared-"):
                continue
            sid = item.stem
            if sid in _INTERNAL_SWARM_SKILLS:
                continue
            result[sid] = item.read_text(encoding="utf-8", errors="ignore")
    return result


def _build_diff_lines(local_text: str, upstream_text: str, label: str) -> List[Dict[str, str]]:
    """Build structured unified diff lines for UI rendering."""
    diff_iter = difflib.unified_diff(
        (local_text or "").splitlines(),
        (upstream_text or "").splitlines(),
        fromfile=f"runtime/{label}",
        tofile=f"upstream/{label}",
        lineterm="",
        n=2,
    )
    rows: List[Dict[str, str]] = []
    for line in diff_iter:
        if line.startswith(("---", "+++")):
            continue
        if line.startswith("@@"):
            rows.append({"type": "hunk", "text": line})
        elif line.startswith("+"):
            rows.append({"type": "add", "text": line[1:]})
        elif line.startswith("-"):
            rows.append({"type": "remove", "text": line[1:]})
        else:
            rows.append({"type": "context", "text": line[1:] if line.startswith(" ") else line})
        if len(rows) >= 160:
            rows.append({"type": "hunk", "text": "... (diff truncated)"})
            break
    return rows


def load_catalog_distribution(catalog_dir: Optional[Path], slug: str) -> Optional[Dict[str, Any]]:
    """Safely load one static repo Distribution package from `profiles_catalog/<slug>/`."""
    if not catalog_dir or not catalog_dir.is_dir():
        return None
    if not SLUG_RE.match(slug):
        return None
    base = catalog_dir.resolve()
    pdir = (base / slug).resolve()
    if not str(pdir).startswith(str(base) + os.sep) or not pdir.is_dir() or pdir.is_symlink():
        return None

    manifest_path = pdir / "distribution.yaml"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return None

    manifest = _parse_simple_yaml(manifest_path.read_text(encoding="utf-8", errors="ignore"))
    agents_md = (
        (pdir / "AGENTS.md").read_text(encoding="utf-8", errors="ignore")
        if (pdir / "AGENTS.md").is_file() and not (pdir / "AGENTS.md").is_symlink()
        else ""
    )
    soul_md = (
        (pdir / "SOUL.md").read_text(encoding="utf-8", errors="ignore")
        if (pdir / "SOUL.md").is_file() and not (pdir / "SOUL.md").is_symlink()
        else ""
    )
    mcps: List[Dict[str, Any]] = []
    mcp_path = pdir / "mcp.json"
    if mcp_path.is_file() and not mcp_path.is_symlink():
        try:
            raw_mcps = json.loads(mcp_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw_mcps, list):
                mcps = [_normalize_upstream_mcp(m) for m in raw_mcps if isinstance(m, dict) and m.get("id")]
        except Exception:
            mcps = []

    skills = _read_profile_skills_map(pdir)
    version = str(manifest.get("version") or "1.0.0")
    return {
        "name": slug,
        "source_id": f"catalog:{slug}",
        "source_scope": "repo_catalog",
        "version": version,
        "category": str(manifest.get("category") or "安全运营"),
        "display_name": str(manifest.get("display_name") or slug),
        "description": str(manifest.get("description") or ""),
        "tier": str(manifest.get("tier") or "on_demand"),
        "task_concurrency_limit": int(manifest.get("task_concurrency_limit") or 4),
        "model": str(manifest.get("model") or "qwen3-72b-secops"),
        "provider_id": str(manifest.get("provider_id") or "prov-internal-gateway"),
        "reasoning_effort": str(manifest.get("reasoning_effort") or "Medium"),
        "enabled_toolsets": [str(x) for x in (manifest.get("enabled_toolsets") or ["openviking_search"])],
        "shared_skills": [str(x) for x in (manifest.get("shared_skills") or [])],
        "bound_kb_ids": [str(x) for x in (manifest.get("bound_kb_ids") or [])],
        "agents_md": agents_md,
        "soul_md": soul_md,
        "mcp_servers": mcps,
        "skills": skills,
        "catalog_path": str(pdir),
    }


def list_catalog_distributions(catalog_dir: Optional[Path]) -> List[Dict[str, Any]]:
    if not catalog_dir or not catalog_dir.is_dir():
        return []
    items: List[Dict[str, Any]] = []
    for child in sorted(catalog_dir.iterdir()):
        if not child.is_dir() or child.is_symlink() or child.name.startswith("."):
            continue
        pkg = load_catalog_distribution(catalog_dir, child.name.lower())
        if pkg:
            items.append(pkg)
    order = {"incident-triage": 0, "sec-product-ops": 1, "biz-consult": 2}
    items.sort(key=lambda x: (order.get(x["name"], 99), x["name"]))
    return items


def build_upstream_package_from_dir(
    pdir: Path,
    *,
    name: str,
    source_id: str,
    source_scope: str,
    cfg: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a normalized upstream package snapshot from a native/runtime profile directory."""
    agents_md = (
        (pdir / "AGENTS.md").read_text(encoding="utf-8", errors="ignore")
        if (pdir / "AGENTS.md").is_file() and not (pdir / "AGENTS.md").is_symlink()
        else (cfg or {}).get("agents_md", "")
    )
    soul_md = (
        (pdir / "SOUL.md").read_text(encoding="utf-8", errors="ignore")
        if (pdir / "SOUL.md").is_file() and not (pdir / "SOUL.md").is_symlink()
        else (cfg or {}).get("soul_md", "")
    )
    skills = _read_profile_skills_map(pdir)
    mcps: List[Dict[str, Any]] = []
    if cfg and isinstance(cfg.get("mcp_servers"), list):
        mcps = [
            _normalize_upstream_mcp(m)
            for m in cfg["mcp_servers"]
            if isinstance(m, dict) and m.get("id")
        ]
    toolsets = list((cfg or {}).get("enabled_toolsets") or ["openviking_search"])
    fingerprint = sha256_json(
        {
            "agents_md": sha256_text(agents_md),
            "soul_md": sha256_text(soul_md),
            "tools": sorted(toolsets),
            "mcps": {m["id"]: _mcp_fingerprint(m) for m in mcps},
            "skills": {k: sha256_text(v) for k, v in skills.items()},
        }
    )[:8]
    return {
        "name": name,
        "source_id": source_id,
        "source_scope": source_scope,
        "version": f"live-{fingerprint}",
        "category": "原生 Profile",
        "display_name": (cfg or {}).get("display_name") or name,
        "description": (cfg or {}).get("description") or "",
        "tier": (cfg or {}).get("tier") or "on_demand",
        "task_concurrency_limit": int((cfg or {}).get("task_concurrency_limit") or 4),
        "model": (cfg or {}).get("model") or "qwen3-72b-secops",
        "provider_id": (cfg or {}).get("provider_id") or "prov-internal-gateway",
        "reasoning_effort": (cfg or {}).get("reasoning_effort") or "Medium",
        "enabled_toolsets": toolsets,
        "shared_skills": list((cfg or {}).get("shared_skills") or []),
        "bound_kb_ids": list((cfg or {}).get("bound_kb_ids") or []),
        "agents_md": agents_md,
        "soul_md": soul_md,
        "mcp_servers": mcps,
        "skills": skills,
    }


def build_baseline_revisions(upstream_pkg: Dict[str, Any]) -> Dict[str, Any]:
    """Capture per-module SHA-256 baseline hashes at adopt/derive/sync time."""
    return {
        "version": str(upstream_pkg.get("version") or "1.0.0"),
        "hashes": {
            "agents_md": sha256_text(upstream_pkg.get("agents_md") or ""),
            "soul_md": sha256_text(upstream_pkg.get("soul_md") or ""),
            "tools": sha256_json(sorted(str(x) for x in (upstream_pkg.get("enabled_toolsets") or []))),
            "toolsets_snapshot": sorted(str(x) for x in (upstream_pkg.get("enabled_toolsets") or [])),
            "mcps": {
                str(m["id"]): _mcp_fingerprint(m)
                for m in (upstream_pkg.get("mcp_servers") or [])
                if isinstance(m, dict) and m.get("id")
            },
            "skills": {
                sid: sha256_text(body)
                for sid, body in (upstream_pkg.get("skills") or {}).items()
            },
        },
    }


def compute_upstream_diff(
    runtime_cfg: Dict[str, Any],
    runtime_dir: Path,
    upstream_pkg: Dict[str, Any],
    *,
    high_risk_tool_ids: Optional[set[str]] = None,
) -> Dict[str, Any]:
    """Compute 3-way per-module diff between runtime profile and upstream Distribution/native source."""
    hr_ids = high_risk_tool_ids or {"terminal", "execute_code"}
    lineage_mode = str(runtime_cfg.get("lineage_mode") or "standalone")
    synced_rev = runtime_cfg.get("synced_revisions") or {}
    synced_version = str(synced_rev.get("version") or "0.0.0")
    base_hashes = synced_rev.get("hashes") or {}
    upstream_version = str(upstream_pkg.get("version") or "1.0.0")
    ignored_ver = str(runtime_cfg.get("ignored_upstream_version") or "")

    # 1. Prompts module (AGENTS.md & SOUL.md)
    def _prompt_diff(key: str, filename: str) -> Dict[str, Any]:
        local_val = str(runtime_cfg.get(key) or "")
        up_val = str(upstream_pkg.get(key) or "")
        local_h = sha256_text(local_val)
        up_h = sha256_text(up_val)
        base_h = str(base_hashes.get(key) or "")
        if local_h == up_h:
            status = "unchanged"
        elif base_h and local_h == base_h:
            status = "upstream_updated"
        elif base_h and up_h == base_h:
            status = "local_only_modified"
        else:
            status = "conflict_both_modified"
        has_change = status in ("upstream_updated", "conflict_both_modified")
        return {
            "key": key,
            "filename": filename,
            "status": status,
            "has_change": has_change,
            "local_content": local_val,
            "upstream_content": up_val,
            "local_hash": local_h,
            "upstream_hash": up_h,
            "base_hash": base_h,
            "diff_lines": _build_diff_lines(local_val, up_val, filename) if has_change else [],
        }

    agents_diff = _prompt_diff("agents_md", "AGENTS.md")
    soul_diff = _prompt_diff("soul_md", "SOUL.md")

    # 2. Built-in Tools & Upstream MCP module (preserving local runtime MCPs)
    cur_tools = [str(x) for x in (runtime_cfg.get("enabled_toolsets") or [])]
    up_tools = [str(x) for x in (upstream_pkg.get("enabled_toolsets") or [])]
    base_tools = [str(x) for x in (base_hashes.get("toolsets_snapshot") or [])]
    added_tools = [t for t in up_tools if t not in cur_tools]
    removed_tools = [t for t in base_tools if t in cur_tools and t not in up_tools]
    tools_has_change = bool(added_tools or removed_tools)

    cur_mcps = runtime_cfg.get("mcp_servers") or []
    cur_upstream_mcps = {
        str(m["id"]): m
        for m in cur_mcps
        if isinstance(m, dict) and m.get("id") and m.get("origin") == "upstream"
    }
    protected_local_mcps = [
        {"id": str(m.get("id") or ""), "name": str(m.get("name") or m.get("id") or "")}
        for m in cur_mcps
        if isinstance(m, dict) and m.get("origin") != "upstream"
    ]
    up_mcps_map = {
        str(m["id"]): m
        for m in (upstream_pkg.get("mcp_servers") or [])
        if isinstance(m, dict) and m.get("id")
    }
    base_mcp_hashes = base_hashes.get("mcps") or {}

    mcp_diffs: List[Dict[str, Any]] = []
    for mid, um in up_mcps_map.items():
        uh = _mcp_fingerprint(um)
        cm = cur_upstream_mcps.get(mid)
        if cm is None:
            # Check if a local MCP already exists with the same ID (avoid collision)
            local_same = next((m for m in cur_mcps if isinstance(m, dict) and m.get("id") == mid), None)
            if local_same is not None:
                ch = _mcp_fingerprint(local_same)
                status = "unchanged" if ch == uh else "update"
            else:
                status = "add"
        else:
            ch = _mcp_fingerprint(cm)
            bh = str(base_mcp_hashes.get(mid) or "")
            if ch == uh:
                status = "unchanged"
            elif bh and uh == bh:
                status = "local_only_modified"
            else:
                status = "update"
        mcp_diffs.append(
            {
                "id": mid,
                "name": um["name"],
                "category": um["category"],
                "transport": um["transport"],
                "target": um["target"],
                "tools": um["tools"],
                "status": status,
                "has_change": status in ("add", "update"),
                "upstream_entry": um,
            }
        )
    for mid, cm in cur_upstream_mcps.items():
        if mid not in up_mcps_map:
            mcp_diffs.append(
                {
                    "id": mid,
                    "name": str(cm.get("name") or mid),
                    "category": str(cm.get("category") or "General"),
                    "transport": str(cm.get("transport") or "http"),
                    "target": str(cm.get("target") or ""),
                    "tools": [str(t) for t in (cm.get("tools") or [])],
                    "status": "remove",
                    "has_change": True,
                    "upstream_entry": None,
                }
            )

    # 3. Built-in Skills module (per-skill diff, preserving local-only & shared skills)
    cur_skills = _read_profile_skills_map(runtime_dir)
    up_skills = upstream_pkg.get("skills") or {}
    base_skill_hashes = base_hashes.get("skills") or {}

    skill_diffs: List[Dict[str, Any]] = []
    for sid, up_body in sorted(up_skills.items()):
        uh = sha256_text(up_body)
        local_body = cur_skills.get(sid)
        bh = str(base_skill_hashes.get(sid) or "")
        if local_body is None:
            status = "add"
        else:
            lh = sha256_text(local_body)
            if lh == uh:
                status = "unchanged"
            elif bh and lh == bh:
                status = "update"
            elif bh and uh == bh:
                status = "local_only_modified"
            else:
                status = "conflict"
        has_change = status in ("add", "update", "conflict")
        skill_diffs.append(
            {
                "skill_id": sid,
                "status": status,
                "has_change": has_change,
                "local_content": local_body or "",
                "upstream_content": up_body,
                "upstream_hash": uh,
                "diff_lines": _build_diff_lines(local_body or "", up_body, f"skills/{sid}/SKILL.md")
                if has_change
                else [],
            }
        )

    local_only_skills = sorted(sid for sid in cur_skills if sid not in up_skills)

    pending_count = (
        int(agents_diff["has_change"])
        + int(soul_diff["has_change"])
        + int(tools_has_change)
        + sum(1 for m in mcp_diffs if m["has_change"])
        + sum(1 for s in skill_diffs if s["has_change"])
    )
    has_updates = pending_count > 0
    ignored = bool(ignored_ver and ignored_ver == upstream_version)

    return {
        "profile": runtime_cfg["name"],
        "lineage_mode": lineage_mode,
        "upstream_ref": upstream_pkg["name"],
        "upstream_source_id": upstream_pkg["source_id"],
        "upstream_source_scope": upstream_pkg["source_scope"],
        "upstream_version": upstream_version,
        "synced_version": synced_version,
        "has_updates": has_updates,
        "pending_count": pending_count,
        "ignored": ignored,
        "ignored_upstream_version": ignored_ver or None,
        "prompts": {
            "agents_md": agents_diff,
            "soul_md": soul_diff,
        },
        "tools_mcp": {
            "tools": {
                "has_change": tools_has_change,
                "added": added_tools,
                "removed": removed_tools,
                "current_toolsets": cur_tools,
                "upstream_toolsets": up_tools,
                "high_risk_added": [t for t in added_tools if t in hr_ids],
            },
            "mcps": mcp_diffs,
            "protected_local_mcps": protected_local_mcps,
        },
        "skills": {
            "items": skill_diffs,
            "local_only_skills": local_only_skills,
        },
    }


def apply_upstream_sync(
    storage: Any,
    slug: str,
    upstream_pkg: Dict[str, Any],
    *,
    sync_agents_md: bool,
    sync_soul_md: bool,
    sync_tools: bool,
    mcp_ids: List[str],
    skill_ids: List[str],
    operator: str,
) -> Dict[str, Any]:
    """
    Create a pre-sync Git snapshot, apply ONLY user-selected modules/items,
    update per-module `synced_revisions`, and commit a post-sync snapshot.
    """
    cfg = storage.get_profile_config(slug)
    pdir = storage.profile_dir(slug)
    high_risk_ids = {
        t["id"] for t in storage.list_toolsets_metadata() if t.get("risk_level") == "high"
    }
    diff = compute_upstream_diff(cfg, pdir, upstream_pkg, high_risk_tool_ids=high_risk_ids)

    if not (sync_agents_md or sync_soul_md or sync_tools or mcp_ids or skill_ids):
        raise_api_error(400, ErrorCode.BAD_REQUEST, "请至少勾选一项要同步的上游差异模块")

    # Step 1: Mandatory automatic Git snapshot BEFORE mutation
    pre_snapshot_id = storage.commit_snapshot(
        operator=operator,
        profile=slug,
        endpoint=f"POST /api/v1/profiles/{slug}/upstream-sync",
        summary=f"上游同步前自动快照 [{slug}]（源 {upstream_pkg['name']}@{upstream_pkg['version']}）",
    )

    synced_rev = dict(cfg.get("synced_revisions") or {})
    hashes = dict(synced_rev.get("hashes") or {})
    mcp_hashes = dict(hashes.get("mcps") or {})
    skill_hashes = dict(hashes.get("skills") or {})

    applied: Dict[str, Any] = {
        "agents_md": False,
        "soul_md": False,
        "tools": False,
        "mcp_ids": [],
        "skill_ids": [],
    }
    high_risk_granted = False

    # Module 1: Prompts
    if sync_agents_md:
        cfg["agents_md"] = upstream_pkg.get("agents_md") or ""
        hashes["agents_md"] = sha256_text(cfg["agents_md"])
        applied["agents_md"] = True
    if sync_soul_md:
        cfg["soul_md"] = upstream_pkg.get("soul_md") or ""
        hashes["soul_md"] = sha256_text(cfg["soul_md"])
        applied["soul_md"] = True

    # Module 2a: Built-in tools (additive/subtractive diff against upstream, preserving local custom extras)
    if sync_tools:
        tinfo = diff["tools_mcp"]["tools"]
        next_tools = [t for t in (cfg.get("enabled_toolsets") or []) if t not in tinfo["removed"]]
        for t in tinfo["added"]:
            if t not in next_tools:
                next_tools.append(t)
                if t in high_risk_ids:
                    high_risk_granted = True
        cfg["enabled_toolsets"] = next_tools
        hashes["tools"] = sha256_json(sorted(str(x) for x in (upstream_pkg.get("enabled_toolsets") or [])))
        hashes["toolsets_snapshot"] = sorted(str(x) for x in (upstream_pkg.get("enabled_toolsets") or []))
        applied["tools"] = True

    # Module 2b: Entry-level upstream MCP sync (NEVER touches origin != "upstream" local MCPs)
    if mcp_ids:
        selected_mcp_set = set(mcp_ids)
        diff_mcp_by_id = {m["id"]: m for m in diff["tools_mcp"]["mcps"]}
        existing_mcps = list(cfg.get("mcp_servers") or [])
        for mid in mcp_ids:
            mitem = diff_mcp_by_id.get(mid)
            if not mitem:
                continue
            status = mitem["status"]
            if status == "remove":
                existing_mcps = [
                    m for m in existing_mcps if not (m.get("id") == mid and m.get("origin") == "upstream")
                ]
                mcp_hashes.pop(mid, None)
                applied["mcp_ids"].append(mid)
            elif status in ("add", "update") and mitem.get("upstream_entry"):
                up_entry = dict(mitem["upstream_entry"])
                replaced = False
                for idx, cur in enumerate(existing_mcps):
                    if cur.get("id") == mid:
                        # Preserve any existing runtime secret flags on update
                        up_entry["secret_configured"] = bool(cur.get("secret_configured", False))
                        up_entry["secret_masked"] = str(cur.get("secret_masked") or "")
                        existing_mcps[idx] = up_entry
                        replaced = True
                        break
                if not replaced:
                    existing_mcps.append(up_entry)
                mcp_hashes[mid] = _mcp_fingerprint(up_entry)
                applied["mcp_ids"].append(mid)
        cfg["mcp_servers"] = existing_mcps
        _ = selected_mcp_set

    # Module 3: Per-skill sync (strict path confinement, never removes local-only or shared skills)
    if skill_ids:
        up_skills = upstream_pkg.get("skills") or {}
        skills_root = (pdir / "skills").resolve()
        skills_root.mkdir(parents=True, exist_ok=True)
        prof_skills = list(cfg.get("profile_skills") or [])
        for sid in skill_ids:
            if sid not in up_skills or not SLUG_RE.match(sid):
                continue
            sdir = (skills_root / sid).resolve()
            if not str(sdir).startswith(str(skills_root) + os.sep):
                continue
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "SKILL.md").write_text(up_skills[sid], encoding="utf-8")
            skill_hashes[sid] = sha256_text(up_skills[sid])
            if sid not in prof_skills:
                prof_skills.append(sid)
            applied["skill_ids"].append(sid)
        cfg["profile_skills"] = prof_skills

    hashes["mcps"] = mcp_hashes
    hashes["skills"] = skill_hashes
    synced_rev["hashes"] = hashes

    # Re-evaluate remaining diff to decide whether version cursor advances completely
    cfg["synced_revisions"] = synced_rev
    post_diff = compute_upstream_diff(cfg, pdir, upstream_pkg, high_risk_tool_ids=high_risk_ids)
    if not post_diff["has_updates"]:
        synced_rev["version"] = str(upstream_pkg.get("version") or "1.0.0")
        cfg["ignored_upstream_version"] = None
    elif not synced_rev.get("version"):
        synced_rev["version"] = str(upstream_pkg.get("version") or "1.0.0")
    cfg["synced_revisions"] = synced_rev

    storage._write_profile_files(cfg)
    applied_parts: List[str] = []
    if applied["agents_md"]:
        applied_parts.append("AGENTS.md")
    if applied["soul_md"]:
        applied_parts.append("SOUL.md")
    if applied["tools"]:
        applied_parts.append("内置工具")
    if applied["mcp_ids"]:
        applied_parts.append(f"上游MCP({len(applied['mcp_ids'])})")
    if applied["skill_ids"]:
        applied_parts.append(f"内置技能({len(applied['skill_ids'])})")

    post_snapshot_id = storage.commit_snapshot(
        operator=operator,
        profile=slug,
        endpoint=f"POST /api/v1/profiles/{slug}/upstream-sync",
        summary=f"同步上游 [{upstream_pkg['name']}@{upstream_pkg['version']}] 至 [{slug}]：{' / '.join(applied_parts)}",
        high_risk=high_risk_granted,
    )
    return {
        "profile_cfg": storage.get_profile_config(slug),
        "pre_snapshot_id": pre_snapshot_id,
        "post_snapshot_id": post_snapshot_id,
        "applied": applied,
        "remaining_diff": compute_upstream_diff(
            storage.get_profile_config(slug),
            pdir,
            upstream_pkg,
            high_risk_tool_ids=high_risk_ids,
        ),
    }
