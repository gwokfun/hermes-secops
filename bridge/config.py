import os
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
    max_processes: int
    idle_timeout_min: int
    openviking_url: str
    openviking_api_key: str
    openviking_account: str
    openviking_auth_mode: str = "trusted"
    openviking_locked_version: str = "0.5.6.2"
    openviking_strict_remote: bool = False
    swarm_dispatch_interval_sec: float = 3.0
    swarm_default_timeout_sec: int = 1800
    swarm_default_concurrency: int = 3
    single_task_default_timeout_sec: int = 600
    single_task_default_concurrency: int = 3
    profiles_catalog_dir: Optional[Path] = None
    mcp_gateway_url: str = ""
    mcp_gateway_token: str = ""
    mcp_gateway_timeout_sec: float = 15.0


def load_bridge_settings() -> BridgeSettings:
    host = os.getenv("BRIDGE_HOST", "127.0.0.1")
    port = int(os.getenv("BRIDGE_PORT", "19000"))
    service_token = os.getenv("BRIDGE_SERVICE_TOKEN", "dev-bridge-token")

    data_dir = Path(os.getenv("BRIDGE_DATA_DIR", ".runtime_data/bridge")).resolve()
    profiles_dir = data_dir / "profiles"
    openviking_dir = data_dir / "openviking"
    db_path = data_dir / "bridge.db"

    max_processes = max(1, int(os.getenv("AGNO_CONCURRENCY", "3")))
    idle_timeout_min = max(1, int(os.getenv("IDLE_TIMEOUT_MIN", "30")))
    openviking_url = os.getenv("OPENVIKING_URL", "").strip().rstrip("/")
    openviking_api_key = os.getenv("OPENVIKING_API_KEY", "").strip()
    openviking_account = os.getenv("OPENVIKING_ACCOUNT", "default").strip() or "default"
    raw_ov_auth_mode = os.getenv("OPENVIKING_AUTH_MODE", "trusted").strip().lower()
    openviking_auth_mode = raw_ov_auth_mode if raw_ov_auth_mode in ("trusted", "api_key") else "trusted"
    openviking_locked_version = (
        os.getenv("OPENVIKING_LOCKED_VERSION", "0.5.6.2").strip() or "0.5.6.2"
    )
    openviking_strict_remote = os.getenv("OPENVIKING_STRICT_REMOTE", "false").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )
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

    raw_catalog_dir = os.getenv("PROFILES_CATALOG_DIR", "").strip()
    profiles_catalog_dir = (
        Path(raw_catalog_dir).expanduser().resolve()
        if raw_catalog_dir
        else (Path(__file__).resolve().parent.parent / "profiles_catalog").resolve()
    )
    mcp_gateway_url = os.getenv("MCP_GATEWAY_URL", "").strip()
    mcp_gateway_token = os.getenv("MCP_GATEWAY_TOKEN", "").strip()
    mcp_gateway_timeout_sec = max(2.0, float(os.getenv("MCP_GATEWAY_TIMEOUT_SEC", "15")))
    return BridgeSettings(
        host=host,
        port=port,
        service_token=service_token,
        data_dir=data_dir,
        profiles_dir=profiles_dir,
        openviking_dir=openviking_dir,
        db_path=db_path,
        max_processes=max_processes,
        idle_timeout_min=idle_timeout_min,
        openviking_url=openviking_url,
        openviking_api_key=openviking_api_key,
        openviking_account=openviking_account,
        openviking_auth_mode=openviking_auth_mode,
        openviking_locked_version=openviking_locked_version,
        openviking_strict_remote=openviking_strict_remote,
        swarm_dispatch_interval_sec=swarm_dispatch_interval_sec,
        swarm_default_timeout_sec=swarm_default_timeout_sec,
        swarm_default_concurrency=swarm_default_concurrency,
        single_task_default_timeout_sec=single_task_default_timeout_sec,
        single_task_default_concurrency=single_task_default_concurrency,
        profiles_catalog_dir=profiles_catalog_dir,
        mcp_gateway_url=mcp_gateway_url,
        mcp_gateway_token=mcp_gateway_token,
        mcp_gateway_timeout_sec=mcp_gateway_timeout_sec,
    )


bridge_settings = load_bridge_settings()
