#!/usr/bin/env python3
"""
SecOps Knowledge Base Import & Incremental Update CLI.

Synchronizes versioned SecOps Markdown documents from `knowledge-base/` into:
  1. `openviking` : Direct OpenViking HTTP API (`/api/v1/fs/mkdir`, `DELETE /api/v1/fs`,
                    2-step `/api/v1/resources/temp_upload` + `/api/v1/resources`)
  2. `platform`   : SecOps Studio REST API (`/api/v1/knowledge-bases/{kb_id}/documents`),
                    keeping platform KB metadata and embedded/remote OpenViking in sync.

All modes support SHA-256 content diffing (create / update / skip), `--dry-run`,
`--force`, `--direction`, and `--kb-id` filters.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse

import httpx

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS_DIR = REPO_ROOT / "knowledge-base"
DEFAULT_STATE_DIR = REPO_ROOT / ".runtime_data" / "kb_sync_state"

INDEX_START_MARKER = "<!-- BEGIN:SECOPS_CORPUS_INDEX -->"
INDEX_END_MARKER = "<!-- END:SECOPS_CORPUS_INDEX -->"

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.md$")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n.*?\n---\s*\n+", re.DOTALL)


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def strip_frontmatter(raw_text: str) -> str:
    """Strip leading YAML frontmatter block so exported documents start cleanly with `# Title`."""
    cleaned = _FRONTMATTER_RE.sub("", raw_text or "", count=1)
    return cleaned.lstrip("\n")


def _safe_resolve_under(base_dir: Path, rel_path: str) -> Path:
    raw = (rel_path or "").strip()
    if not raw or raw.startswith(("/", "\\")) or "\x00" in raw:
        raise ValueError(f"Illegal relative path: {rel_path!r}")
    if ".." in Path(raw).parts:
        raise ValueError(f"Path traversal rejected: {rel_path!r}")
    root = base_dir.resolve()
    candidate = root / raw
    if candidate.is_symlink():
        raise ValueError(f"Symlink path rejected: {rel_path!r}")
    resolved = candidate.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f"Path escapes base directory: {rel_path!r}")
    return resolved


def _validate_http_url(url: str, label: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid {label} URL (must be http:// or https://): {url!r}")
    return cleaned


@dataclass(frozen=True)
class CorpusKB:
    id: str
    name: str
    description: str


@dataclass(frozen=True)
class CorpusDocument:
    doc_id: str
    source_rel: str
    direction: str
    title: str
    kb_id: str
    openviking_filename: str
    tags: List[str]
    raw_content: str
    body_content: str
    sha256: str


@dataclass(frozen=True)
class CorpusBundle:
    corpus_dir: Path
    knowledge_bases: List[CorpusKB]
    documents: List[CorpusDocument]


def load_corpus(
    corpus_dir: Path = DEFAULT_CORPUS_DIR,
    *,
    directions: Optional[Sequence[str]] = None,
    kb_ids: Optional[Sequence[str]] = None,
    keep_frontmatter: bool = False,
) -> CorpusBundle:
    root = Path(corpus_dir).resolve()
    manifest_path = root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing corpus manifest: {manifest_path}")

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    dir_filter = {d.strip() for d in (directions or []) if d and d.strip()}
    kb_filter = {k.strip() for k in (kb_ids or []) if k and k.strip()}

    kbs: List[CorpusKB] = []
    for item in data.get("knowledge_bases") or []:
        kid = str(item.get("id") or "").strip()
        if not _SLUG_RE.match(kid):
            raise ValueError(f"Invalid kb_id in manifest: {kid!r}")
        kbs.append(
            CorpusKB(
                id=kid,
                name=str(item.get("name") or kid),
                description=str(item.get("description") or ""),
            )
        )

    docs: List[CorpusDocument] = []
    seen_ids: set[str] = set()
    for entry in data.get("documents") or []:
        doc_id = str(entry.get("id") or "").strip()
        if not doc_id or doc_id in seen_ids:
            raise ValueError(f"Missing or duplicate document id: {doc_id!r}")
        seen_ids.add(doc_id)

        direction = str(entry.get("direction") or "").strip()
        kb_id = str(entry.get("kb_id") or "").strip()
        if not _SLUG_RE.match(kb_id):
            raise ValueError(f"Invalid kb_id for document {doc_id}: {kb_id!r}")
        if dir_filter and direction not in dir_filter:
            continue
        if kb_filter and kb_id not in kb_filter:
            continue

        source_rel = str(entry.get("source") or "").strip()
        ov_filename = str(entry.get("openviking_filename") or Path(source_rel).name).strip()
        if not _SAFE_FILENAME_RE.match(ov_filename):
            raise ValueError(f"Invalid openviking_filename for {doc_id}: {ov_filename!r}")

        src_file = _safe_resolve_under(root, source_rel)
        if not src_file.is_file():
            raise FileNotFoundError(f"Corpus source document missing: {src_file}")

        raw_text = src_file.read_text(encoding="utf-8")
        body_text = raw_text if keep_frontmatter else strip_frontmatter(raw_text)
        if not body_text.strip():
            raise ValueError(f"Corpus source document is empty: {src_file}")

        docs.append(
            CorpusDocument(
                doc_id=doc_id,
                source_rel=source_rel,
                direction=direction,
                title=str(entry.get("title") or doc_id).strip(),
                kb_id=kb_id,
                openviking_filename=ov_filename,
                tags=[str(t) for t in (entry.get("tags") or [])],
                raw_content=raw_text,
                body_content=body_text,
                sha256=_sha256_text(body_text),
            )
        )

    return CorpusBundle(corpus_dir=root, knowledge_bases=kbs, documents=docs)


def _read_state_file(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"docs": {}}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            loaded.setdefault("docs", {})
            return loaded
    except Exception:
        pass
    return {"docs": {}}


def _write_state_file(path: Path, state: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(path)


# ==================== Target 1: Direct OpenViking HTTP ====================


def _build_openviking_headers(
    *,
    auth_mode: str,
    api_key: str,
    account: str,
) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if auth_mode == "api_key":
        if api_key:
            headers["X-API-Key"] = api_key
        return headers
    headers["X-OpenViking-Account"] = account or "default"
    headers["X-OpenViking-User"] = "admin"
    headers["X-OpenViking-Role"] = "admin"
    if api_key:
        headers["X-API-Key"] = api_key
    return headers


def sync_to_openviking(
    bundle: CorpusBundle,
    openviking_url: str,
    *,
    api_key: str = "",
    auth_mode: str = "trusted",
    account: str = "default",
    state_file: Optional[Path] = None,
    force: bool = False,
    dry_run: bool = False,
    timeout_sec: float = 30.0,
    client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    base_url = _validate_http_url(openviking_url, "OpenViking")
    headers = _build_openviking_headers(auth_mode=auth_mode, api_key=api_key, account=account)
    st_path = (
        Path(state_file).resolve()
        if state_file
        else (DEFAULT_STATE_DIR / f"openviking_{hashlib.sha256(base_url.encode()).hexdigest()[:10]}.json")
    )
    state = _read_state_file(st_path)
    docs_state: Dict[str, Any] = state.setdefault("docs", {})

    owns_client = client is None
    http = client or httpx.Client(base_url=base_url, timeout=timeout_sec)

    created: List[str] = []
    updated: List[str] = []
    skipped: List[str] = []
    actions: List[Dict[str, str]] = []

    try:
        # 1. Ensure each referenced KB directory exists & inspect existing filenames
        needed_kb_ids = sorted({d.kb_id for d in bundle.documents})
        remote_files_by_kb: Dict[str, set[str]] = {}
        for kb_id in needed_kb_ids:
            kb_uri = f"viking://resources/{kb_id}/"
            if not dry_run:
                mk = http.post("/api/v1/fs/mkdir", headers=headers, json={"uri": kb_uri})
                if mk.status_code >= 400 and mk.status_code not in (409,):
                    # Verify whether directory already exists via ls before failing
                    ls_check = http.get("/api/v1/fs/ls", headers=headers, params={"uri": kb_uri})
                    if ls_check.status_code >= 400:
                        raise RuntimeError(
                            f"OpenViking mkdir/ls failed for {kb_uri}: mkdir={mk.status_code} ls={ls_check.status_code}"
                        )
            ls_res = http.get("/api/v1/fs/ls", headers=headers, params={"uri": kb_uri})
            names: set[str] = set()
            if ls_res.status_code == 200:
                payload = ls_res.json()
                entries = (
                    payload.get("result")
                    if isinstance(payload, dict) and isinstance(payload.get("result"), list)
                    else (payload.get("items") if isinstance(payload, dict) else [])
                )
                for entry in entries or []:
                    if isinstance(entry, dict):
                        nm = str(entry.get("name") or str(entry.get("uri") or "").rstrip("/").split("/")[-1])
                    else:
                        nm = str(entry).rstrip("/").split("/")[-1]
                    if nm and not nm.startswith("."):
                        names.add(nm)
            remote_files_by_kb[kb_id] = names

        # 2. Import or update documents incrementally
        for doc in bundle.documents:
            target_uri = f"viking://resources/{doc.kb_id}/{doc.openviking_filename}"
            exists_remote = doc.openviking_filename in remote_files_by_kb.get(doc.kb_id, set())
            prev_rec = docs_state.get(doc.doc_id) if isinstance(docs_state.get(doc.doc_id), dict) else {}
            prev_sha = str(prev_rec.get("sha256") or "")

            if not exists_remote:
                action = "created"
                created.append(target_uri)
            elif force or prev_sha != doc.sha256:
                action = "updated"
                updated.append(target_uri)
            else:
                action = "skipped"
                skipped.append(target_uri)

            actions.append({"doc_id": doc.doc_id, "target": target_uri, "action": action})
            if dry_run or action == "skipped":
                continue

            if action == "updated":
                # Remove old resource URI before re-ingesting updated content
                del_res = http.delete("/api/v1/fs", headers=headers, params={"uri": target_uri})
                if del_res.status_code >= 400 and del_res.status_code != 404:
                    raise RuntimeError(
                        f"OpenViking delete failed before update for {target_uri}: HTTP {del_res.status_code} {del_res.text[:200]}"
                    )

            raw_bytes = doc.body_content.encode("utf-8")
            up_res = http.post(
                "/api/v1/resources/temp_upload",
                headers=headers,
                files={"file": (doc.openviking_filename, raw_bytes, "text/markdown")},
            )
            if up_res.status_code >= 400:
                raise RuntimeError(
                    f"OpenViking temp_upload failed for {target_uri}: HTTP {up_res.status_code} {up_res.text[:200]}"
                )
            up_data = up_res.json()
            up_result = up_data.get("result") if isinstance(up_data.get("result"), dict) else {}
            temp_file_id = str(up_result.get("temp_file_id") or up_data.get("temp_file_id") or "").strip()
            if not temp_file_id:
                raise RuntimeError(f"OpenViking temp_upload did not return temp_file_id for {target_uri}")

            ingest_res = http.post(
                "/api/v1/resources",
                headers=headers,
                json={
                    "temp_file_id": temp_file_id,
                    "to": target_uri,
                    "reason": f"Sync SecOps corpus {doc.doc_id}",
                    "wait": True,
                },
            )
            if ingest_res.status_code >= 400:
                raise RuntimeError(
                    f"OpenViking resource ingest failed for {target_uri}: HTTP {ingest_res.status_code} {ingest_res.text[:200]}"
                )

            docs_state[doc.doc_id] = {
                "uri": target_uri,
                "kb_id": doc.kb_id,
                "filename": doc.openviking_filename,
                "sha256": doc.sha256,
                "updated_at": _now_iso(),
            }

        if not dry_run:
            state["last_sync_at"] = _now_iso()
            state["openviking_url"] = base_url
            _write_state_file(st_path, state)

        return {
            "target": "openviking",
            "openviking_url": base_url,
            "dry_run": dry_run,
            "total": len(bundle.documents),
            "created": len(created),
            "updated": len(updated),
            "skipped": len(skipped),
            "actions": actions,
        }
    finally:
        if owns_client:
            http.close()


# ==================== Target 2: Platform KB API ====================


def sync_to_platform(
    bundle: CorpusBundle,
    platform_url: str,
    *,
    gateway_secret: str = "",
    state_file: Optional[Path] = None,
    force: bool = False,
    dry_run: bool = False,
    timeout_sec: float = 30.0,
    client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    base_url = _validate_http_url(platform_url, "Platform")
    headers: Dict[str, str] = {
        "X-User-Id": "kb-sync-cli",
        "X-User-Role": "platform_admin",
    }
    if gateway_secret:
        headers["X-Platform-Gateway-Secret"] = gateway_secret

    st_path = (
        Path(state_file).resolve()
        if state_file
        else (DEFAULT_STATE_DIR / f"platform_{hashlib.sha256(base_url.encode()).hexdigest()[:10]}.json")
    )
    state = _read_state_file(st_path)
    docs_state: Dict[str, Any] = state.setdefault("docs", {})

    owns_client = client is None
    http = client or httpx.Client(base_url=base_url, timeout=timeout_sec)

    created: List[str] = []
    updated: List[str] = []
    skipped: List[str] = []
    actions: List[Dict[str, str]] = []

    try:
        r_list = http.get("/api/v1/knowledge-bases", headers=headers)
        if r_list.status_code >= 400:
            raise RuntimeError(f"Failed to list platform KBs: HTTP {r_list.status_code} {r_list.text[:200]}")
        kb_items = r_list.json().get("items") or []
        kb_by_id: Dict[str, Dict[str, Any]] = {str(k["id"]): k for k in kb_items if isinstance(k, dict)}

        for doc in bundle.documents:
            kb = kb_by_id.get(doc.kb_id)
            if not kb:
                raise RuntimeError(
                    f"Target platform KB [{doc.kb_id}] not found; available KBs: {sorted(kb_by_id.keys())}"
                )
            existing_docs = [
                d
                for d in (kb.get("documents") or [])
                if str(d.get("filename") or "") == doc.openviking_filename
            ]
            prev_rec = docs_state.get(doc.doc_id) if isinstance(docs_state.get(doc.doc_id), dict) else {}
            prev_sha = str(prev_rec.get("sha256") or "")

            target_label = f"{doc.kb_id}/{doc.openviking_filename}"
            if not existing_docs:
                action = "created"
                created.append(target_label)
            else:
                # If no local sync state exists yet, read remote content once to verify true diff
                remote_matches = False
                if not force:
                    if prev_sha == doc.sha256:
                        remote_matches = True
                    else:
                        uri = f"viking://resources/{doc.kb_id}/{doc.openviking_filename}"
                        r_read = http.post(
                            "/api/v1/knowledge-bases/read",
                            headers=headers,
                            json={"uri": uri},
                        )
                        if r_read.status_code == 200:
                            r_text = str(r_read.json().get("content") or "")
                            if _sha256_text(r_text) == doc.sha256:
                                remote_matches = True
                if remote_matches:
                    action = "skipped"
                    skipped.append(target_label)
                else:
                    action = "updated"
                    updated.append(target_label)

            actions.append({"doc_id": doc.doc_id, "target": target_label, "action": action})
            if dry_run or action == "skipped":
                continue

            if action == "updated":
                for old_doc in existing_docs:
                    old_id = str(old_doc.get("id") or "")
                    if not old_id:
                        continue
                    r_del = http.delete(
                        f"/api/v1/knowledge-bases/{doc.kb_id}/documents/{old_id}",
                        headers=headers,
                    )
                    if r_del.status_code >= 400 and r_del.status_code != 404:
                        raise RuntimeError(
                            f"Failed deleting old doc {old_id} in {doc.kb_id}: HTTP {r_del.status_code} {r_del.text[:200]}"
                        )

            r_up = http.post(
                f"/api/v1/knowledge-bases/{doc.kb_id}/documents",
                headers=headers,
                json={"filename": doc.openviking_filename, "content": doc.body_content},
            )
            if r_up.status_code >= 400:
                raise RuntimeError(
                    f"Failed uploading {target_label}: HTTP {r_up.status_code} {r_up.text[:200]}"
                )
            uploaded_doc = r_up.json().get("document") or {}
            docs_state[doc.doc_id] = {
                "kb_id": doc.kb_id,
                "filename": doc.openviking_filename,
                "doc_id": uploaded_doc.get("id"),
                "sha256": doc.sha256,
                "updated_at": _now_iso(),
            }

        if not dry_run:
            state["last_sync_at"] = _now_iso()
            state["platform_url"] = base_url
            _write_state_file(st_path, state)

        return {
            "target": "platform",
            "platform_url": base_url,
            "dry_run": dry_run,
            "total": len(bundle.documents),
            "created": len(created),
            "updated": len(updated),
            "skipped": len(skipped),
            "actions": actions,
        }
    finally:
        if owns_client:
            http.close()


def _resolve_openviking_api_key(explicit: str) -> str:
    if explicit:
        return explicit.strip()
    env_key = os.getenv("OPENVIKING_API_KEY", "").strip()
    if env_key:
        return env_key
    key_file = os.getenv("OPENVIKING_KEY_FILE", "").strip()
    if key_file and Path(key_file).is_file():
        return Path(key_file).read_text(encoding="utf-8").strip()
    return ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Import or incrementally update repository SecOps knowledge-base/ into OpenViking, or Platform KB."
    )
    parser.add_argument(
        "--target",
        required=True,
        choices=["openviking", "platform"],
        help="Destination knowledge backend",
    )
    parser.add_argument(
        "--source-dir",
        default=str(DEFAULT_CORPUS_DIR),
        help="Path to corpus directory containing manifest.json (default: knowledge-base/)",
    )
    parser.add_argument(
        "--direction",
        default="",
        help="Optional comma-separated direction filter (e.g. 01-incident-response,04-environment-context)",
    )
    parser.add_argument(
        "--kb-id",
        default="",
        help="Optional comma-separated kb_id filter (e.g. kb-soc-runbooks,kb-sec-products)",
    )
    parser.add_argument("--force", action="store_true", help="Force overwrite even when content SHA-256 is unchanged")
    parser.add_argument("--dry-run", action="store_true", help="Preview create/update/skip plan without mutating target")
    parser.add_argument("--keep-frontmatter", action="store_true", help="Preserve YAML frontmatter in exported docs")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON summary")

    # openviking options
    parser.add_argument(
        "--openviking-url",
        default=os.getenv("OPENVIKING_URL", "http://127.0.0.1:1933"),
        help="[openviking] Direct OpenViking server URL",
    )
    parser.add_argument(
        "--openviking-auth-mode",
        default=os.getenv("OPENVIKING_AUTH_MODE", "trusted"),
        choices=["trusted", "api_key"],
        help="[openviking] Auth mode",
    )
    parser.add_argument(
        "--openviking-account",
        default=os.getenv("OPENVIKING_ACCOUNT", "default"),
        help="[openviking] Account header in trusted mode",
    )
    parser.add_argument("--openviking-api-key", default="", help="[openviking] API key (or env OPENVIKING_API_KEY)")

    # platform options
    parser.add_argument(
        "--platform-url",
        default=os.getenv("PLATFORM_URL", "http://127.0.0.1:3000"),
        help="[platform] SecOps Studio base URL",
    )
    parser.add_argument(
        "--gateway-secret",
        default=os.getenv("PLATFORM_GATEWAY_SECRET", ""),
        help="[platform] Optional X-Platform-Gateway-Secret header value",
    )
    parser.add_argument("--state-file", default="", help="Optional custom sync state JSON file path")

    args = parser.parse_args(argv)
    directions = [x.strip() for x in args.direction.split(",") if x.strip()]
    kb_ids = [x.strip() for x in args.kb_id.split(",") if x.strip()]

    bundle = load_corpus(
        Path(args.source_dir),
        directions=directions or None,
        kb_ids=kb_ids or None,
        keep_frontmatter=args.keep_frontmatter,
    )

    if args.target == "openviking":
        result = sync_to_openviking(
            bundle,
            args.openviking_url,
            api_key=_resolve_openviking_api_key(args.openviking_api_key),
            auth_mode=args.openviking_auth_mode,
            account=args.openviking_account,
            state_file=Path(args.state_file) if args.state_file else None,
            force=args.force,
            dry_run=args.dry_run,
        )
    else:
        result = sync_to_platform(
            bundle,
            args.platform_url,
            gateway_secret=args.gateway_secret,
            state_file=Path(args.state_file) if args.state_file else None,
            force=args.force,
            dry_run=args.dry_run,
        )

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        mode_tag = " [DRY-RUN]" if result.get("dry_run") else ""
        print(
            f"[kb-sync:{result['target']}]{mode_tag} total={result['total']} "
            f"created={result['created']} updated={result['updated']} skipped={result['skipped']}"
        )
        for item in result.get("actions") or []:
            print(f"  - {item['action']:7s} | {item['doc_id']} -> {item['target']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
