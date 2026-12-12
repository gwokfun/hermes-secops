import os
from dataclasses import dataclass
from typing import Tuple


@dataclass(frozen=True)
class PlatformSettings:
    bridge_mode: str
    bridge_base_url: str
    bridge_ws_base_url: str
    bridge_service_token: str
    auth_mode: str
    max_upload_mb: int
    gateway_shared_secret: str = ""
    alert_api_url: str = ""
    alert_api_token: str = ""
    cors_allowed_origins: Tuple[str, ...] = ()
    openviking_locked_version: str = "0.5.6.2"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


def load_settings() -> PlatformSettings:
    bridge_mode = os.getenv("BRIDGE_MODE", "mock").strip().lower()
    if bridge_mode not in ("mock", "remote"):
        bridge_mode = "mock"

    bridge_base_url = os.getenv("BRIDGE_BASE_URL", "http://127.0.0.1:18081").rstrip("/")
    default_ws = (
        bridge_base_url.replace("https://", "wss://", 1)
        if bridge_base_url.startswith("https://")
        else bridge_base_url.replace("http://", "ws://", 1)
    )
    bridge_ws_base_url = os.getenv("BRIDGE_WS_BASE_URL", default_ws).rstrip("/")
    bridge_service_token = os.getenv("BRIDGE_SERVICE_TOKEN", "dev-bridge-token")

    is_prod_env = (
        os.getenv("NODE_ENV", "").strip().lower() == "production"
        or os.getenv("APP_ENV", "").strip().lower() == "production"
    )
    default_auth_mode = "platform" if is_prod_env else "dev"
    auth_mode = os.getenv("AUTH_MODE", default_auth_mode).strip().lower()
    if auth_mode not in ("dev", "platform"):
        auth_mode = "platform" if is_prod_env else "dev"

    try:
        max_upload_mb = max(1, int(os.getenv("MAX_UPLOAD_MB", "50")))
    except ValueError:
        max_upload_mb = 50

    gateway_shared_secret = os.getenv("PLATFORM_GATEWAY_SECRET", "").strip()
    alert_api_url = os.getenv("ALERT_API_URL", "").strip()
    alert_api_token = os.getenv("ALERT_API_TOKEN", "").strip()
    cors_raw = os.getenv("CORS_ALLOWED_ORIGINS", "")
    cors_allowed_origins = tuple(
        origin.strip().rstrip("/") for origin in cors_raw.split(",") if origin.strip()
    )
    openviking_locked_version = (
        os.getenv("OPENVIKING_LOCKED_VERSION", "0.5.6.2").strip() or "0.5.6.2"
    )

    return PlatformSettings(
        bridge_mode=bridge_mode,
        bridge_base_url=bridge_base_url,
        bridge_ws_base_url=bridge_ws_base_url,
        bridge_service_token=bridge_service_token,
        auth_mode=auth_mode,
        max_upload_mb=max_upload_mb,
        gateway_shared_secret=gateway_shared_secret,
        alert_api_url=alert_api_url,
        alert_api_token=alert_api_token,
        cors_allowed_origins=cors_allowed_origins,
        openviking_locked_version=openviking_locked_version,
    )


settings = load_settings()

