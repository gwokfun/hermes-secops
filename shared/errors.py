from typing import Any, Dict, Optional
from fastapi.responses import JSONResponse


class ErrorCode:
    # 6 locked core runtime error codes (v1.2 §3.4)
    AGENT_UNAVAILABLE = "AGENT_UNAVAILABLE"
    COLD_START_TIMEOUT = "COLD_START_TIMEOUT"
    EXECUTION_TIMEOUT = "EXECUTION_TIMEOUT"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    SCHEMA_PARSE_FAILED = "SCHEMA_PARSE_FAILED"
    POOL_EXHAUSTED = "POOL_EXHAUSTED"

    # Platform / HTTP common codes
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    BAD_REQUEST = "BAD_REQUEST"
    CONFLICT = "CONFLICT"
    FILE_TOO_LARGE = "FILE_TOO_LARGE"
    BRIDGE_UNREACHABLE = "BRIDGE_UNREACHABLE"


class PlatformApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        detail: Optional[Dict[str, Any]] = None,
    ):
        self.status_code = status_code
        self.code = code
        self.message = message
        self.detail = detail or {}
        super().__init__(message)


def error_response(
    status_code: int,
    code: str,
    message: str,
    detail: Optional[Dict[str, Any]] = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "code": code,
            "message": message,
            "detail": detail or {},
        },
    )


def raise_api_error(
    status_code: int,
    code: str,
    message: str,
    detail: Optional[Dict[str, Any]] = None,
) -> None:
    raise PlatformApiError(status_code=status_code, code=code, message=message, detail=detail)
