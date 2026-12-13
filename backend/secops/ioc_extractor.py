"""
FIR-inspired Automatic IOC / Artifact Extractor (pure Python stdlib, zero dependencies).

Features:
- Defang restoration (`hxxp://`, `[.]`, `(.)`, `{.}`, `[:]`, `[@]`)
- Strict validation via `ipaddress` for IPv4/IPv6 with internal/private tagging
- False-positive suppression for software version strings (`v1.2.3.4`) and common code/file extensions
- Exact-length hash classification (SHA256 / SHA1 / MD5) avoiding substring duplication
- CVE, URL, Email, and Domain extraction with deterministic deduplication
"""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urlparse

# Defang normalization patterns
_DEFANG_SCHEME_RE = re.compile(r"\bhxxps?://", re.IGNORECASE)
_DEFANG_FTP_RE = re.compile(r"\bfxp://", re.IGNORECASE)
_DEFANG_DOT_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}")
_DEFANG_COLON_RE = re.compile(r"\[:\]|\(:\)")
_DEFANG_AT_RE = re.compile(r"\[@\]|\(@\)|\[at\]", re.IGNORECASE)

# IOC regexes
_URL_RE = re.compile(r"https?://[^\s\"'<>()\[\]{}]+", re.IGNORECASE)
_EMAIL_RE = re.compile(
    r"(?<![a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}(?![a-zA-Z0-9._%+-])"
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SHA256_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])")
_SHA1_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])")
_MD5_RE = re.compile(r"(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])")

# IPv4: reject version prefix like v1.2.3.4 or trailing version suffix like 1.2.3.4.5
_IPV4_RE = re.compile(
    r"(?<![a-zA-Z0-9._-])(?:\d{1,3}\.){3}\d{1,3}(?![a-zA-Z0-9._-])"
)
# IPv6 candidate (must contain at least two colons)
_IPV6_RE = re.compile(
    r"(?<![a-fA-F0-9:])(?:[a-fA-F0-9]{0,4}:){2,7}[a-fA-F0-9]{0,4}(?![a-fA-F0-9:])"
)
# Domain candidate
_DOMAIN_RE = re.compile(
    r"(?<![a-zA-Z0-9@._/-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![a-zA-Z0-9_-])"
)

_IGNORED_FILE_EXTS: Set[str] = {
    "py",
    "pyc",
    "js",
    "mjs",
    "cjs",
    "ts",
    "tsx",
    "jsx",
    "vue",
    "json",
    "yaml",
    "yml",
    "toml",
    "ini",
    "cfg",
    "conf",
    "env",
    "log",
    "txt",
    "md",
    "rst",
    "csv",
    "tsv",
    "xml",
    "html",
    "htm",
    "css",
    "scss",
    "svg",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
    "ico",
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "zip",
    "gz",
    "tgz",
    "tar",
    "rar",
    "7z",
    "exe",
    "dll",
    "sys",
    "so",
    "dylib",
    "bin",
    "sh",
    "bash",
    "zsh",
    "ps1",
    "bat",
    "cmd",
    "msi",
    "apk",
    "ipa",
    "jar",
    "war",
    "class",
    "sqlite",
    "db",
    "sql",
    "bak",
    "tmp",
    "lock",
}

_INTERNAL_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".local",
    ".internal",
    ".corp",
    ".lan",
    ".home",
    ".intranet",
    ".arpa",
    ".svc",
    ".cluster",
)

_TIMESTAMP_LIKE_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}$")


def refang_text(text: str) -> str:
    """Restore defanged indicators (hxxp://, [.], [:], [@]) to canonical form."""
    if not text:
        return ""

    def _scheme_repl(match: re.Match) -> str:
        raw = match.group(0).lower()
        return "https://" if raw.startswith("hxxps") else "http://"

    out = _DEFANG_SCHEME_RE.sub(_scheme_repl, text)
    out = _DEFANG_FTP_RE.sub("ftp://", out)
    out = _DEFANG_DOT_RE.sub(".", out)
    out = _DEFANG_COLON_RE.sub(":", out)
    out = _DEFANG_AT_RE.sub("@", out)
    return out


def _flatten_to_text(payload: Any, max_chars: int = 80_000) -> str:
    if payload is None:
        return ""
    if isinstance(payload, str):
        return payload[:max_chars]
    try:
        dumped = json.dumps(payload, ensure_ascii=False)
        return dumped[:max_chars]
    except Exception:
        return str(payload)[:max_chars]


_INTERNAL_IP_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_internal_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip_obj.version == net.version and ip_obj in net for net in _INTERNAL_IP_NETWORKS)


def is_internal_domain(domain: str) -> bool:
    low = (domain or "").strip().lower().rstrip(".")
    return any(low.endswith(sfx) for sfx in _INTERNAL_DOMAIN_SUFFIXES)


def normalize_artifact_value(artifact_type: str, value: str) -> Tuple[str, bool]:
    """Normalize an artifact value and determine whether it represents an internal asset."""
    atype = (artifact_type or "").strip().lower()
    raw = refang_text((value or "").strip())
    if atype == "url":
        norm = raw.rstrip(".,;:")
        try:
            host = (urlparse(norm).hostname or "").lower()
            is_int = is_internal_domain(host)
            if not is_int and host:
                try:
                    ip_obj = ipaddress.ip_address(host)
                    is_int = is_internal_ip(ip_obj)
                except ValueError:
                    pass
            return norm, is_int
        except Exception:
            return norm, False
    if atype == "cve":
        return raw.upper(), False
    if atype in ("ipv4", "ipv6"):
        try:
            ip_obj = ipaddress.ip_address(raw)
            is_int = is_internal_ip(ip_obj)
            return str(ip_obj), is_int
        except ValueError:
            return raw.lower(), False
    if atype in ("domain", "hostname"):
        norm = raw.lower().rstrip(".")
        return norm, is_internal_domain(norm)
    if atype == "email":
        norm = raw.lower()
        domain_part = norm.split("@", 1)[1] if "@" in norm else ""
        return norm, is_internal_domain(domain_part)
    return raw.lower(), False


def _strip_url_trailing_punct(url: str) -> str:
    return url.rstrip(".,;:!?'\"`")


def extract_iocs(
    text_or_obj: Any,
    *,
    source: str = "auto_extracted",
    default_reputation: str = "unknown",
) -> List[Dict[str, Any]]:
    """
    Extract deduplicated IOCs/Artifacts from raw text or nested JSON payloads.
    Returns items with keys:
      artifact_type, value, normalized_value, is_internal, source, reputation
    """
    raw_text = _flatten_to_text(text_or_obj)
    if not raw_text.strip():
        return []

    text = refang_text(raw_text)
    seen: Set[Tuple[str, str]] = set()
    results: List[Dict[str, Any]] = []

    def _add(artifact_type: str, value: str, *, is_internal: bool = False) -> None:
        norm, detected_internal = normalize_artifact_value(artifact_type, value)
        if not norm:
            return
        key = (artifact_type, norm)
        if key in seen:
            return
        seen.add(key)
        results.append(
            {
                "artifact_type": artifact_type,
                "value": value.strip(),
                "normalized_value": norm,
                "is_internal": bool(is_internal or detected_internal),
                "source": source,
                "reputation": default_reputation,
            }
        )

    # 1. URLs
    url_hosts: Set[str] = set()
    for match in _URL_RE.finditer(text):
        cleaned_url = _strip_url_trailing_punct(match.group(0))
        if len(cleaned_url) < 10:
            continue
        _add("url", cleaned_url)
        try:
            parsed = urlparse(cleaned_url)
            host = (parsed.hostname or "").strip().lower().rstrip(".")
            if host:
                url_hosts.add(host)
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    if "." in host and host.rsplit(".", 1)[-1] not in _IGNORED_FILE_EXTS:
                        is_int = is_internal_domain(host)
                        _add("hostname" if is_int and host.endswith(".local") else "domain", host, is_internal=is_int)
        except Exception:
            pass

    # 2. Emails
    email_domains: Set[str] = set()
    for match in _EMAIL_RE.finditer(text):
        email = match.group(0).strip()
        domain_part = email.split("@", 1)[1].lower()
        tld = domain_part.rsplit(".", 1)[-1]
        if tld in _IGNORED_FILE_EXTS:
            continue
        _add("email", email)
        email_domains.add(domain_part)

    # 3. CVEs
    for match in _CVE_RE.finditer(text):
        _add("cve", match.group(0).upper())

    # 4. Hashes (longest first; prevent lower-length matches inside longer hashes)
    sha256_vals: List[str] = []
    for match in _SHA256_RE.finditer(text):
        val = match.group(0).lower()
        sha256_vals.append(val)
        _add("sha256", val)

    sha1_vals: List[str] = []
    for match in _SHA1_RE.finditer(text):
        val = match.group(0).lower()
        if any(val in h for h in sha256_vals):
            continue
        sha1_vals.append(val)
        _add("sha1", val)

    for match in _MD5_RE.finditer(text):
        val = match.group(0).lower()
        if any(val in h for h in sha256_vals) or any(val in h for h in sha1_vals):
            continue
        _add("md5", val)

    # 5. IPv4
    for match in _IPV4_RE.finditer(text):
        cand = match.group(0)
        start_idx = match.start()
        # Reject software version prefixes such as v1.2.3.4 or /v1.2.3.4
        if start_idx > 0 and text[start_idx - 1].lower() == "v":
            continue
        try:
            ip_obj = ipaddress.IPv4Address(cand)
        except ValueError:
            continue
        if str(ip_obj) in ("0.0.0.0", "255.255.255.255"):
            continue
        is_int = is_internal_ip(ip_obj)
        _add("ipv4", str(ip_obj), is_internal=is_int)

    # 6. IPv6
    for match in _IPV6_RE.finditer(text):
        cand = match.group(0).strip()
        if _TIMESTAMP_LIKE_RE.match(cand):
            continue
        if cand.count(":") < 2 or cand in ("::", ":::"):
            continue
        # Reject short numeric-only hh:mm:ss-like sequences unless contains hex letters or ::
        if "::" not in cand and not re.search(r"[a-fA-F]", cand) and cand.count(":") <= 3:
            continue
        try:
            ip_obj = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        is_int = is_internal_ip(ip_obj)
        _add("ipv6", str(ip_obj), is_internal=is_int)

    # 7. Domains & internal FQDNs
    for match in _DOMAIN_RE.finditer(text):
        cand = match.group(0).strip().rstrip(".")
        low = cand.lower()
        # Skip if it's purely an IPv4 address
        try:
            ipaddress.IPv4Address(low)
            continue
        except ValueError:
            pass
        parts = low.split(".")
        if len(parts) < 2:
            continue
        tld = parts[-1]
        if tld in _IGNORED_FILE_EXTS:
            continue
        # Skip email domains already extracted as emails unless also seen in URL hosts
        if low in email_domains and low not in url_hosts:
            continue
        # Reject all-numeric labels like 1.2.3.local? Allow hostnames with alpha chars
        if not any(ch.isalpha() for ch in parts[0]):
            continue
        is_int = is_internal_domain(low)
        atype = "hostname" if is_int and low.endswith(".local") else "domain"
        _add(atype, low, is_internal=is_int)

    return results
