import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class BridgeSettings:
    host: str
    port: int
    service_token: str
    data_dir: Path
    profiles_dir: Path
    openviking_dir: Path
    db_path: Path
    acp_command: str
    acp_mode: str  # "fake" | "hermes"
    max_processes: int
    idle_timeout_min: int
    cold_start_timeout_sec: float
    hermes_version: str
    openviking_url: str
    openviking_api_key: str
    openviking_account: str
    openviking_auth_mode: str = "trusted"
    openviking_key_file: str = ""
    openviking_locked_version: str = "0.5.6.2"
    openviking_strict_remote: bool = False
    hermes_bin: str = ""
    swarm_dispatch_interval_sec: float = 3.0
    swarm_default_timeout_sec: int = 1800
    swarm_default_concurrency: int = 3
    single_task_default_timeout_sec: int = 600
    single_task_default_concurrency: int = 3
    hermes_native_home: Optional[Path] = None
    profiles_catalog_dir: Optional[Path] = None
    hermes_dashboard_url: str = ""
    hermes_dashboard_token: str = ""
    hermes_dashboard_autostart: bool = True
    mcp_gateway_url: str = ""
    mcp_gateway_token: str = ""
    mcp_gateway_timeout_sec: float = 15.0
    mcp_gateway_key_file: str = ""


def _resolve_hermes_bin(raw_acp_cmd: str) -> str:
    explicit = os.getenv("HERMES_BIN", "").strip()
    if explicit:
        return explicit
    if raw_acp_cmd:
        first_token = raw_acp_cmd.split()[0]
        if "hermes" in Path(first_token).name:
            return first_token
    for candidate in (
        "/tmp/hermes-venv/bin/hermes",
        "/opt/hermes/.venv/bin/hermes",
        "/opt/hermes-venv/bin/hermes",
    ):
        if Path(candidate).exists():
            return candidate
    return "hermes"


def load_bridge_settings() -> BridgeSettings:
    host = os.getenv("BRIDGE_HOST", "127.0.0.1")
    port = int(os.getenv("BRIDGE_PORT", "19000"))
    service_token = os.getenv("BRIDGE_SERVICE_TOKEN", "dev-bridge-token")

    data_dir = Path(os.getenv("BRIDGE_DATA_DIR", ".runtime_data/bridge")).resolve()
    profiles_dir = data_dir / "profiles"
    openviking_dir = data_dir / "openviking"
    db_path = data_dir / "bridge.db"

    raw_acp_cmd = ""
    acp_command = "in-process"
    acp_mode = "agno"
    max_processes = max(1, int(os.getenv("AGNO_CONCURRENCY", "3")))
    idle_timeout_min = max(1, int(os.getenv("IDLE_TIMEOUT_MIN", "30")))
    cold_start_timeout_sec = max(5.0, float(os.getenv("ACP_COLD_START_TIMEOUT_SEC", "30")))
    hermes_version = os.getenv("HERMES_LOCKED_VERSION", "0.23.1").strip() or "0.23.1"
    openviking_url = os.getenv("OPENVIKING_URL", "").strip().rstrip("/")
    openviking_api_key = os.getenv("OPENVIKING_API_KEY", "").strip()
    openviking_account = os.getenv("OPENVIKING_ACCOUNT", "default").strip() or "default"
    raw_ov_auth_mode = os.getenv("OPENVIKING_AUTH_MODE", "trusted").strip().lower()
    openviking_auth_mode = raw_ov_auth_mode if raw_ov_auth_mode in ("trusted", "api_key") else "trusted"
    default_ov_key_file = str(
        (Path(tempfile.gettempdir()) / f"hermes-ov-gateway-{port}.key").resolve()
    )
    openviking_key_file = (
        os.getenv("OPENVIKING_KEY_FILE", default_ov_key_file).strip() or default_ov_key_file
    )
    openviking_locked_version = (
        os.getenv("OPENVIKING_LOCKED_VERSION", "0.5.6.2").strip() or "0.5.6.2"
    )
    openviking_strict_remote = os.getenv("OPENVIKING_STRICT_REMOTE", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    hermes_bin = _resolve_hermes_bin(raw_acp_cmd)
    swarm_dispatch_interval_sec = max(
        1.0, float(os.getenv("SWARM_DISPATCH_INTERVAL_SEC", "3.0"))
    )
    swarm_default_timeout_sec = max(
        60, min(3600, int(os.getenv("SWARM_DEFAULT_TIMEOUT_SEC", "1800")))
    )
    swarm_default_concurrency = max(
        1, int(os.getenv("SWARM_CONCURRENCY_LIMIT", "3"))
    )
    single_task_default_timeout_sec = max(
        5, min(3600, int(os.getenv("SINGLE_TASK_DEFAULT_TIMEOUT_SEC", "600")))
    )
    single_task_default_concurrency = max(
        1, int(os.getenv("SINGLE_TASK_CONCURRENCY_LIMIT", "3"))
    )

    raw_native_home = os.getenv("HERMES_NATIVE_HOME", "").strip()
    hermes_native_home = (
        Path(raw_native_home).expanduser().resolve()
        if raw_native_home
        else (Path.home() / ".hermes").resolve()
    )
    raw_catalog_dir = os.getenv("PROFILES_CATALOG_DIR", "").strip()
    profiles_catalog_dir = (
        Path(raw_catalog_dir).expanduser().resolve()
        if raw_catalog_dir
        else (Path(__file__).resolve().parent.parent / "profiles_catalog").resolve()
    )
    hermes_dashboard_url = os.getenv("HERMES_DASHBOARD_URL", "").strip().rstrip("/")
    hermes_dashboard_token = os.getenv("HERMES_DASHBOARD_SESSION_TOKEN", "").strip()
    hermes_dashboard_autostart = os.getenv("HERMES_DASHBOARD_AUTOSTART", "true").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
    mcp_gateway_url = os.getenv("MCP_GATEWAY_URL", "").strip()
    mcp_gateway_token = os.getenv("MCP_GATEWAY_TOKEN", "").strip()
    mcp_gateway_timeout_sec = max(2.0, float(os.getenv("MCP_GATEWAY_TIMEOUT_SEC", "15")))
    default_gw_key_file = str(
        (Path(tempfile.gettempdir()) / f"hermes-mcp-gateway-{port}.key").resolve()
    )
    mcp_gateway_key_file = (
        os.getenv("MCP_GATEWAY_KEY_FILE", default_gw_key_file).strip() or default_gw_key_file
    )

    return BridgeSettings(
        host=host,
        port=port,
        service_token=service_token,
        data_dir=data_dir,
        profiles_dir=profiles_dir,
        openviking_dir=openviking_dir,
        db_path=db_path,
        acp_command=acp_command,
        acp_mode=acp_mode,
        max_processes=max_processes,
        idle_timeout_min=idle_timeout_min,
        cold_start_timeout_sec=cold_start_timeout_sec,
        hermes_version=hermes_version,
        openviking_url=openviking_url,
        openviking_api_key=openviking_api_key,
        openviking_account=openviking_account,
        openviking_auth_mode=openviking_auth_mode,
        openviking_key_file=openviking_key_file,
        openviking_locked_version=openviking_locked_version,
        openviking_strict_remote=openviking_strict_remote,
        hermes_bin=hermes_bin,
        swarm_dispatch_interval_sec=swarm_dispatch_interval_sec,
        swarm_default_timeout_sec=swarm_default_timeout_sec,
        swarm_default_concurrency=swarm_default_concurrency,
        single_task_default_timeout_sec=single_task_default_timeout_sec,
        single_task_default_concurrency=single_task_default_concurrency,
        hermes_native_home=hermes_native_home,
        profiles_catalog_dir=profiles_catalog_dir,
        hermes_dashboard_url=hermes_dashboard_url,
        hermes_dashboard_token=hermes_dashboard_token,
        hermes_dashboard_autostart=hermes_dashboard_autostart,
        mcp_gateway_url=mcp_gateway_url,
        mcp_gateway_token=mcp_gateway_token,
        mcp_gateway_timeout_sec=mcp_gateway_timeout_sec,
        mcp_gateway_key_file=mcp_gateway_key_file,
    )


bridge_settings = load_bridge_settings()


def sync_openviking_key_file(settings: Optional[BridgeSettings] = None) -> Optional[Path]:
    """Persist OPENVIKING_API_KEY to a 0600 temp file outside profile dirs for Swarm MCP children."""
    cfg = settings or bridge_settings
    if not cfg.openviking_key_file:
        return None
    key_path = Path(cfg.openviking_key_file)
    if cfg.openviking_auth_mode == "trusted" and cfg.openviking_api_key:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(cfg.openviking_api_key, encoding="utf-8")
        os.chmod(key_path, 0o600)
        return key_path
    try:
        key_path.unlink(missing_ok=True)
    except Exception:
        pass
    return None


def cleanup_openviking_key_file(settings: Optional[BridgeSettings] = None) -> None:
    cfg = settings or bridge_settings
    if not cfg.openviking_key_file:
        return
    try:
        Path(cfg.openviking_key_file).unlink(missing_ok=True)
    except Exception:
        pass


def sync_mcp_gateway_key_file(settings: Optional[BridgeSettings] = None) -> Optional[Path]:
    """Persist MCP_GATEWAY_TOKEN to a 0600 temp file outside profile dirs for gateway proxy children."""
    cfg = settings or bridge_settings
    if not cfg.mcp_gateway_key_file:
        return None
    key_path = Path(cfg.mcp_gateway_key_file)
    if cfg.mcp_gateway_token:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(cfg.mcp_gateway_token, encoding="utf-8")
        os.chmod(key_path, 0o600)
        return key_path
    try:
        key_path.unlink(missing_ok=True)
    except Exception:
        pass
    return None


def cleanup_mcp_gateway_key_file(settings: Optional[BridgeSettings] = None) -> None:
    cfg = settings or bridge_settings
    if not cfg.mcp_gateway_key_file:
        return
    try:
        Path(cfg.mcp_gateway_key_file).unlink(missing_ok=True)
    except Exception:
        pass


_HERMES_SUBPROCESS_ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TMP",
    "TEMP",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "VIRTUAL_ENV",
    "UV_PYTHON_INSTALL_DIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "HERMES_WRITE_SAFE_ROOT",
)


def build_hermes_subprocess_env(
    extra: Optional[dict[str, str]] = None,
    *,
    source_env: Optional[dict[str, str]] = None,
) -> dict[str, str]:
    """
    Build a minimal allowlisted environment for Hermes child processes so
    Bridge/Platform service secrets (BRIDGE_SERVICE_TOKEN, OPENVIKING_API_KEY,
    PLATFORM_GATEWAY_SECRET, ALERT_API_TOKEN, etc.) are never inherited.
    """
    src = os.environ if source_env is None else source_env
    clean: dict[str, str] = {}
    for key in _HERMES_SUBPROCESS_ENV_ALLOWLIST:
        val = src.get(key)
        if val is not None:
            clean[key] = val
    if extra:
        clean.update(extra)
    return clean
