"""
Application error types and exception mapping.

Purpose:
- Defines domain-specific exceptions (AuthError, NotFound, PermissionDenied, etc.).
- Provides consistent error responses from API endpoints.
"""
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

# ── Exception classes ──────────────────────────────────────────────────────────


class VemirixError(Exception):
    """Base class for all Vemirix-specific errors."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code: str = "internal_error"

    def __init__(self, message: str, detail: Any = None) -> None:
        self.message = message
        self.detail = detail
        super().__init__(message)


class NotFoundError(VemirixError):
    status_code = status.HTTP_404_NOT_FOUND
    error_code = "not_found"


class UnauthorizedError(VemirixError):
    status_code = status.HTTP_401_UNAUTHORIZED
    error_code = "unauthorized"


class ForbiddenError(VemirixError):
    status_code = status.HTTP_403_FORBIDDEN
    error_code = "forbidden"


class GitHubAuthError(VemirixError):
    """
    The user's GitHub grant no longer works: expired, revoked, or never made.

    Deliberately not 401. A 401 tells the browser app its own Vemirix session
    is over, and it signs the person out. Here the Vemirix session is fine;
    only the GitHub side needs a fresh sign-in, and the client keys off
    `error_code` to offer exactly that.
    """

    status_code = status.HTTP_403_FORBIDDEN
    error_code = "github_reauth_required"


class ConflictError(VemirixError):
    status_code = status.HTTP_409_CONFLICT
    error_code = "conflict"


class ValidationError(VemirixError):
    status_code = 422  # Unprocessable Content
    error_code = "validation_error"


class RateLimitError(VemirixError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    error_code = "rate_limit_exceeded"


class PlanLimitError(VemirixError):
    """
    The request is valid but exceeds what this plan allows.

    402 rather than 403: the caller is not forbidden, they are under-provisioned.
    The distinction matters to the client, which should offer an upgrade rather
    than an access error.
    """

    status_code = status.HTTP_402_PAYMENT_REQUIRED
    error_code = "plan_limit_exceeded"


class ScanError(VemirixError):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    error_code = "scan_error"


class AIProviderError(VemirixError):
    status_code = status.HTTP_502_BAD_GATEWAY
    error_code = "ai_provider_error"


# ── Response helpers ───────────────────────────────────────────────────────────


def _error_response(
    status_code: int, error_code: str, message: str, detail: Any = None
) -> JSONResponse:
    body: dict[str, Any] = {"error": error_code, "message": message}
    if detail is not None:
        body["detail"] = detail
    return JSONResponse(status_code=status_code, content=body)


# ── Handler registration ───────────────────────────────────────────────────────


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(VemirixError)
    async def vemirix_error_handler(request: Request, exc: VemirixError) -> JSONResponse:
        response = _error_response(exc.status_code, exc.error_code, exc.message, exc.detail)
        if isinstance(exc, RateLimitError) and isinstance(exc.detail, dict):
            retry_after = exc.detail.get("retry_after_seconds")
            if isinstance(retry_after, int):
                response.headers["Retry-After"] = str(retry_after)
        return response

    @app.exception_handler(404)
    async def not_found_handler(request: Request, exc: Exception) -> JSONResponse:
        return _error_response(404, "not_found", "The requested resource was not found.")

    @app.exception_handler(405)
    async def method_not_allowed_handler(request: Request, exc: Exception) -> JSONResponse:
        return _error_response(405, "method_not_allowed", "Method not allowed.")
