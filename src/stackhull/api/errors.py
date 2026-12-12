"""The one error body, the closed code list and the exception handlers (SECURITY S1)."""

from __future__ import annotations

import logging
import re
import secrets
from enum import StrEnum
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from stackhull.apps.registry import RegistryError
from stackhull.core import logctx
from stackhull.core.jobs import JobConflict
from stackhull.core.redaction import redact
from stackhull.docker.controller import DockerUnavailable

log = logging.getLogger(__name__)


class ErrorCode(StrEnum):
    """Every ``code`` an error answer may carry; later WPs add members."""

    VALIDATION_ERROR = "validation_error"
    BAD_HOST = "bad_host"
    UNAUTHORIZED = "unauthorized"
    FORBIDDEN = "forbidden"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    JOB_CONFLICT = "job_conflict"
    DRYRUN_RUNNING = "dryrun_running"
    MIGRATION_RUNNING = "migration_running"
    REQUIRES_MISSING = "requires_missing"
    HAS_DEPENDENTS = "has_dependents"
    BUILTIN_APP = "builtin_app"
    READ_ONLY = "read_only"
    NOT_CANCELLABLE = "not_cancellable"
    NOT_RETRIABLE = "not_retriable"  # a finished job of a one-shot kind, or one that did not fail
    CSRF_FAILED = "csrf_failed"
    REAUTH_REQUIRED = "reauth_required"
    SHELL_DISABLED = "shell_disabled"
    INVALID_SETUP_TOKEN = "invalid_setup_token"
    ALREADY_SET_UP = "already_set_up"
    ALREADY_CONFIGURED = "already_configured"
    RATE_LIMITED = "rate_limited"
    APP_LOGIN_OFF = "app_login_off"
    NOT_ROTATABLE = "not_rotatable"
    DERIVED_SECRET = "derived_secret"
    GUARDRAIL_CONFIRMATION_REQUIRED = "guardrail_confirmation_required"
    GROUP_CONFLICT = "group_conflict"  # WP-217: a second member of an exclusive switch group
    PREVIEW_STALE = "preview_stale"  # WP-220b: a switch confirm against a changed preview
    DNS_OFF = "dns_off"  # WP-214: a Cloudflare read was asked for while dns.mode is off
    UNAVAILABLE = "unavailable"
    INTERNAL = "internal"


STATUS: dict[ErrorCode, int] = {
    ErrorCode.VALIDATION_ERROR: 422, ErrorCode.BAD_HOST: 400, ErrorCode.UNAUTHORIZED: 401,
    ErrorCode.FORBIDDEN: 403, ErrorCode.NOT_FOUND: 404, ErrorCode.CONFLICT: 409,
    ErrorCode.JOB_CONFLICT: 409, ErrorCode.DRYRUN_RUNNING: 409, ErrorCode.MIGRATION_RUNNING: 409,
    ErrorCode.REQUIRES_MISSING: 409, ErrorCode.HAS_DEPENDENTS: 409, ErrorCode.BUILTIN_APP: 409,
    ErrorCode.READ_ONLY: 409, ErrorCode.NOT_CANCELLABLE: 409, ErrorCode.NOT_RETRIABLE: 409,
    ErrorCode.UNAVAILABLE: 503,
    ErrorCode.INTERNAL: 500, ErrorCode.CSRF_FAILED: 403, ErrorCode.REAUTH_REQUIRED: 403,
    ErrorCode.SHELL_DISABLED: 403,
    ErrorCode.INVALID_SETUP_TOKEN: 403, ErrorCode.ALREADY_SET_UP: 409,
    ErrorCode.ALREADY_CONFIGURED: 409, ErrorCode.APP_LOGIN_OFF: 409,
    ErrorCode.NOT_ROTATABLE: 409, ErrorCode.DERIVED_SECRET: 409, ErrorCode.RATE_LIMITED: 429,
    ErrorCode.GUARDRAIL_CONFIRMATION_REQUIRED: 409, ErrorCode.DNS_OFF: 409, ErrorCode.GROUP_CONFLICT: 409,
    ErrorCode.PREVIEW_STALE: 409,
}  # fmt: skip
_BY_HTTP = {401: ErrorCode.UNAUTHORIZED, 403: ErrorCode.FORBIDDEN, 404: ErrorCode.NOT_FOUND,
            405: ErrorCode.NOT_FOUND}  # fmt: skip


class ErrorBody(BaseModel):
    """The body of every non-2xx answer; the panel branches on ``code`` only."""

    code: ErrorCode
    message: str
    detail: dict[str, Any] | None = None


class ApiError(Exception):
    """Raise from a route to answer with ``code`` (status from ``STATUS``)."""

    def __init__(self, code: ErrorCode, message: str, detail: dict[str, Any] | None = None,
                 headers: dict[str, str] | None = None):
        super().__init__(message)
        self.code, self.message, self.detail, self.headers = code, message, detail, headers


_PATH = re.compile(r"[^.\[\]]+")


def field_errors(errors: dict[str, list[str]], what: str) -> ApiError:
    """Build the 422 for ``{field path: [messages]}``; ``loc`` items are strings, as in every 422."""
    return ApiError(ErrorCode.VALIDATION_ERROR, what,
                    {"errors": [{"loc": _PATH.findall(path), "msg": msg, "type": "value_error"}
                                for path, msgs in errors.items() for msg in msgs]})  # fmt: skip


def lan_risk_error(exc: Any) -> ApiError:
    """Build the 422 of a ``LanRiskUnacknowledged``: the apps, the risk codes of each and the sentence of each (WP-261c)."""
    return ApiError(ErrorCode.VALIDATION_ERROR, str(exc),
                    {"apps": exc.apps, "risks": exc.risks, "messages": exc.messages})  # fmt: skip


# domain exception -> (code, message); the first matching class in the MRO wins
DOMAIN_ERRORS: dict[type[BaseException], tuple[ErrorCode, str | None]] = {
    JobConflict: (ErrorCode.JOB_CONFLICT, None),
    DockerUnavailable: (ErrorCode.UNAVAILABLE, "Docker is not reachable"),
    RegistryError: (ErrorCode.NOT_FOUND, "unknown app"),
    ValueError: (ErrorCode.VALIDATION_ERROR, None),
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}


# RFC 6797 7.2: only over a secure transport, so it is not in SECURITY_HEADERS (see auth.hsts_headers).
HSTS = {"Strict-Transport-Security": "max-age=31536000"}


def error_response(
    code: ErrorCode, message: str, detail: dict[str, Any] | None = None, *,
    status: int | None = None, headers: dict[str, str] | None = None,
) -> JSONResponse:  # fmt: skip
    """Build the one error answer; ``message`` is redacted."""
    body = ErrorBody(code=code, message=redact(message), detail=detail)
    return JSONResponse(body.model_dump(mode="json"), status_code=status or STATUS[code],
                        headers=headers)  # fmt: skip


async def _api_error(request: Request, exc: ApiError) -> JSONResponse:
    return error_response(exc.code, exc.message, exc.detail, headers=exc.headers)


async def _validation(request: Request, exc: RequestValidationError) -> JSONResponse:
    # never echo `input` or `ctx`: a body may carry a password
    errors = [{k: e.get(k) for k in ("loc", "msg", "type")} for e in exc.errors()]
    errors = [{**e, "loc": [str(p) for p in e["loc"]]} for e in errors]
    return error_response(ErrorCode.VALIDATION_ERROR, "request validation failed",
                          {"errors": errors})  # fmt: skip


async def _http(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = _BY_HTTP.get(exc.status_code,
                        ErrorCode.INTERNAL if exc.status_code >= 500 else ErrorCode.NOT_FOUND)
    message = {404: "not found", 405: "method not allowed"}.get(exc.status_code, "request failed")
    return error_response(code, message, status=exc.status_code, headers=dict(exc.headers or {}))


def _raised_by_us(exc: BaseException) -> bool:
    """Tell whether the frame that raised ``exc`` is Stackhull code (not a library's)."""
    tb = exc.__traceback__
    if tb is None:
        return False
    while tb.tb_next is not None:
        tb = tb.tb_next
    return str(tb.tb_frame.f_globals.get("__name__", "")).startswith("stackhull")


async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
    for cls in type(exc).__mro__:
        if cls in DOMAIN_ERRORS:
            code, message = DOMAIN_ERRORS[cls]
            if cls is ValueError and message is None and not _raised_by_us(exc):
                error_id = secrets.token_hex(6)  # a library's text is not an operator message
                log.warning("foreign %s error_id=%s: %s", type(exc).__name__, error_id, exc,
                            exc_info=exc)  # fmt: skip
                return error_response(code, "invalid value", {"error_id": error_id})
            return error_response(code, message or str(exc))
    error_id = secrets.token_hex(6)
    log.error("unhandled %s error_id=%s", type(exc).__name__, error_id, exc_info=exc)
    from stackhull.api.auth import hsts_headers  # deferred: auth imports this module at load time

    headers = {**SECURITY_HEADERS, **hsts_headers(request)}  # the outer ServerErrorMiddleware skips our middleware
    if (req := logctx.current("req")) is not None:  # WP-338: RequestId does not reset on this path
        headers["X-Request-Id"] = str(req)
    if request.url.path.startswith("/api/"):
        headers["Cache-Control"] = "no-store"
    return error_response(ErrorCode.INTERNAL, "internal error", {"error_id": error_id},
                          headers=headers)


def register_error_handlers(app: FastAPI) -> None:
    """Install every handler so all errors share ``ErrorBody``."""
    app.add_exception_handler(ApiError, _api_error)
    app.add_exception_handler(RequestValidationError, _validation)
    app.add_exception_handler(StarletteHTTPException, _http)
    for cls in DOMAIN_ERRORS:
        app.add_exception_handler(cls, _unhandled)
    app.add_exception_handler(Exception, _unhandled)
