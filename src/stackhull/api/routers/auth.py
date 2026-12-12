"""``auth`` routes: setup, login, logout, session, reauth, password, verify (ARCH section 21)."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Annotated, Any, Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field, model_validator

from stackhull.api import auth as web
from stackhull.api.auth import require_recent_reauth
from stackhull.api.deps import get_runtime
from stackhull.api.errors import ApiError, ErrorCode
from stackhull.backups import keys
from stackhull.core import activity
from stackhull.core import auth as core
from stackhull.core import totp
from stackhull.core.secrets import SecretNotFound

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api")  # the full path lives on the router; see app.ROUTERS
Runtime = Annotated[Any, Depends(get_runtime)]
Username = Annotated[str, Field(max_length=64)]
Password = Annotated[str, Field(max_length=core.MAX_PASSWORD)]
Code = Annotated[str, Field(max_length=16)]  # six digits; the slack covers a typed space
RecoveryCode = Annotated[str, Field(max_length=64)]  # ten characters plus grouping
SENSITIVE = {"x-sensitive": True}  # the route walk checks this against require_recent_reauth
REAUTH = [Depends(require_recent_reauth)]
_NO_STORE = {"Cache-Control": "no-store"}


class SetupState(BaseModel):
    """Whether the panel still needs its first admin."""

    setup_required: bool


class SetupBody(BaseModel):
    """The one-time token plus the new admin's credentials."""

    token: Annotated[str, Field(max_length=200)]
    username: Username
    password: Password


class LoginBody(BaseModel):
    """A login; ``rd`` is the forwardAuth return address (WP-14 validates it)."""

    username: Username
    password: Password
    rd: Annotated[str | None, Field(max_length=2048)] = None


class LoginResult(BaseModel):
    """Where the panel should go next: a validated ``rd`` after an SSO login, else ``null``.

    ``next`` is ``"totp"`` when the password was right and the second factor is still owed; the
    panel then shows the code step. The answer omits a field the route did not set, so a login
    without a second factor keeps its old body exactly.
    """

    redirect: str | None = None
    next: Literal["totp"] | None = None


class TotpLoginBody(BaseModel):
    """The second step of a login: one code or one recovery code, never both."""

    code: Code | None = None
    recovery_code: RecoveryCode | None = None
    rd: Annotated[str | None, Field(max_length=2048)] = None

    @model_validator(mode="after")
    def _exactly_one(self) -> TotpLoginBody:
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("give exactly one of code or recovery_code")
        return self


class SessionInfo(BaseModel):
    """The caller's session."""

    username: str
    reauth_valid_until: str | None
    totp_enabled: bool


class ReauthBody(BaseModel):
    """The password that opens the re-auth window, plus a code once TOTP is enabled."""

    password: Password
    code: Code | None = None
    recovery_code: RecoveryCode | None = None


class ReauthResult(BaseModel):
    """When the re-auth window closes."""

    reauth_valid_until: str


class PasswordBody(BaseModel):
    """A password change; once TOTP is enabled it also takes a code or a recovery code, as re-auth does."""

    current_password: Password
    new_password: Password
    code: Code | None = None
    recovery_code: RecoveryCode | None = None


class TotpConfirmBody(BaseModel):
    """The code that proves the authenticator holds the pending secret."""

    code: Code


class TotpEnrollResult(BaseModel):
    """The pending secret and the ``otpauth://`` URI: the only time either leaves the server."""

    secret: str
    otpauth_uri: str


class TotpConfirmResult(BaseModel):
    """The ten recovery codes: shown once, never again (S1)."""

    recovery_codes: list[str]


class TotpStatus(BaseModel):
    """Whether the admin has a second factor, and how many recovery codes are left."""

    enabled: bool
    enrolled_at: str | None
    recovery_codes_left: int


def _session(request: Request) -> core.Session:
    """Return the caller's admin session; the local token has none."""
    session = getattr(request.state, "session", None)
    if session is None:
        raise ApiError(ErrorCode.UNAUTHORIZED, "authentication required")
    return session


def _locked(request: Request) -> str:
    """Return the caller's IP, or answer 429 if it is locked (before any password check)."""
    ip = web.client_ip(request)
    wait = request.app.state.limiter.check(ip)
    if wait:
        raise ApiError(ErrorCode.RATE_LIMITED, "too many attempts", headers={"Retry-After": str(wait)})
    return ip


def _failed(request: Request, rt: Any, ip: str, via: str) -> None:
    """Count a failure and log it with the IP only."""
    request.app.state.limiter.fail(ip)
    activity.record(rt.db, actor="operator", action="auth.login_failed", detail={"ip": ip, "via": via})


def _ok(rt: Any, action: str, ip: str) -> None:
    activity.record(rt.db, actor="operator", action=action, detail={"ip": ip})


def _use_code(rt: Any, code: str | None) -> bool:
    """Accept a TOTP code for the live secret and claim its step (the replay guard)."""
    if not code:
        return False
    try:
        secret = rt.secrets.get(core.TOTP_SECRET).reveal()
    except SecretNotFound:
        log.warning("TOTP is enabled but the secret %s is missing", core.TOTP_SECRET)
        return False
    row = core.totp_row(rt.db)
    if row is None:
        return False
    step = totp.match_step(secret, code, last_step=row["last_step"])
    return step is not None and core.accept_step(rt.db, step)


def _use_recovery(rt: Any, code: str | None, ip: str) -> bool:
    """Burn one recovery code; the success writes the one row that names it (never the code)."""
    if not code or not core.use_recovery_code(rt.db, code):
        return False
    activity.record(rt.db, actor="operator", action="auth.recovery_code_used",
                    detail={"ip": ip, "left": core.recovery_codes_left(rt.db)})  # fmt: skip
    return True


def _second_factor(rt: Any, code: str | None, recovery_code: str | None, ip: str) -> bool:
    """Accept either kind of second factor, in the order the body asked for."""
    if recovery_code is not None:
        return _use_recovery(rt, recovery_code, ip)
    return _use_code(rt, code)


@router.get("/auth/setup", response_model=SetupState)
def setup_state(rt: Runtime) -> dict[str, bool]:
    """Tell the panel whether to show the wizard or the login."""
    return {"setup_required": core.admin_row(rt.db) is None}


@router.post("/auth/setup", response_model=LoginResult, response_model_exclude_unset=True)
def setup(body: SetupBody, request: Request, response: Response, rt: Runtime) -> dict[str, None]:
    """Create the admin with the setup token and sign in."""
    web.check_origin(request)
    ip = _locked(request)
    if core.admin_row(rt.db) is not None:
        raise ApiError(ErrorCode.ALREADY_SET_UP, "setup is already complete")
    core.check_policy(body.username, body.password)
    pw_hash = core.hash_password(body.password)
    try:
        with rt.db.transaction():
            core.consume_setup_token(rt.db, body.token, body.username, pw_hash)
            web.start_session(request, response, rt)
    except core.AdminExists:
        raise ApiError(ErrorCode.ALREADY_SET_UP, "setup is already complete") from None
    except core.InvalidSetupToken:
        _failed(request, rt, ip, "setup")
        raise ApiError(ErrorCode.INVALID_SETUP_TOKEN, "invalid setup token") from None
    request.app.state.limiter.success(ip)
    _ok(rt, "auth.setup", ip)
    _eager_backup_key(rt)
    _fresh_host_networks(rt)
    return {"redirect": None}


def _fresh_host_networks(rt: Any) -> None:
    """Create a fresh host's stack networks and mark the migration ``done`` before its first install (WP-291)."""
    from stackhull.lifecycle import segment  # the lifecycle tree imports the API's deps

    segment.fresh_install(rt)


def _eager_backup_key(rt: Any) -> None:
    """Create ``secrets/backups.key`` once the admin row has committed (ADR-067).

    A fresh install encrypts from its first set, so the key must exist before the first scheduled
    backup. A failure is logged without key material and leaves setup successful;
    ``backups.recovery_key_unsaved`` reports it.
    """
    if not rt.settings.backups.encrypt:
        return
    try:
        keys.ensure(rt.paths.root)
    except (OSError, ValueError) as exc:
        log.warning("setup: secrets/%s was not created (%s); cs doctor reports it", keys.NAME,
                    type(exc).__name__)  # fmt: skip


@router.post("/auth/login", response_model=LoginResult, response_model_exclude_unset=True)
def login(body: LoginBody, request: Request, response: Response, rt: Runtime) -> dict[str, str | None]:
    """Sign in; a wrong username and a wrong password look the same.

    With a second factor enabled the password only earns a challenge: no session cookie is set
    and the IP's failure record is kept until the code passes (ADR-066).
    """
    web.check_origin(request)
    ip = _locked(request)
    if not core.verify_login(rt.db, body.username, body.password):
        _failed(request, rt, ip, "login")
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    if core.totp_enabled(rt.db):
        web.set_challenge_cookie(response, core.create_challenge(rt.db))
        return {"redirect": None, "next": "totp"}
    request.app.state.limiter.success(ip)
    issued = web.start_session(request, response, rt)
    _ok(rt, "auth.login", ip)
    return {"redirect": web.safe_rd(body.rd, rt.settings) if issued else None}


@router.post("/auth/login/totp", response_model=LoginResult, response_model_exclude_unset=True)
def login_totp(body: TotpLoginBody, request: Request, response: Response, rt: Runtime) -> dict[str, str | None]:
    """Second login step: one current code or one recovery code, with the challenge cookie.

    Every failure answers exactly as a wrong password does (401 ``invalid credentials``); the
    only difference is the challenge cookie being cleared when the challenge is gone for good.
    """
    web.check_origin(request)
    ip = _locked(request)
    raw = request.cookies.get(web.CHALLENGE_COOKIE)
    if core.load_challenge(rt.db, raw) is None:
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials",
                       headers=web.challenge_cookie_reset())  # fmt: skip
    via = "recovery" if body.recovery_code is not None else "totp"
    if not _second_factor(rt, body.code, body.recovery_code, ip):
        _failed(request, rt, ip, via)
        if core.fail_challenge(rt.db, raw) is None:  # the fifth wrong code kills the challenge
            raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials",
                           headers=web.challenge_cookie_reset())  # fmt: skip
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    core.delete_challenge(rt.db, raw)
    web.clear_challenge_cookie(response)
    request.app.state.limiter.success(ip)
    issued = web.start_session(request, response, rt)
    activity.record(rt.db, actor="operator", action="auth.login", detail={"ip": ip, "via": via})
    return {"redirect": web.safe_rd(body.rd, rt.settings) if issued else None, "next": None}


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response, rt: Runtime) -> None:
    """Revoke the caller's login (both cookies) and clear the cookies."""
    web.store(rt).revoke_login(_session(request).login_id)
    web.clear_cookies(response, rt)
    _ok(rt, "auth.logout", web.client_ip(request))


@router.get("/auth/session", response_model=SessionInfo)
def session_info(request: Request, rt: Runtime) -> dict[str, Any]:
    """Describe the caller's session, including whether a code is owed at the next re-auth."""
    until = web.reauth_valid_until(_session(request), rt)
    return {"username": core.admin_row(rt.db)["username"], "reauth_valid_until": until and core.iso(until),
            "totp_enabled": core.totp_enabled(rt.db)}  # fmt: skip


@router.post("/auth/reauth", response_model=ReauthResult)
def reauth(body: ReauthBody, request: Request, rt: Runtime) -> dict[str, str]:
    """Open the re-auth window by confirming the password, and the code once TOTP is on."""
    session, ip = _session(request), _locked(request)
    if not core.verify_login(rt.db, core.admin_row(rt.db)["username"], body.password):
        _failed(request, rt, ip, "reauth")
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    if core.totp_enabled(rt.db):
        via = "reauth_recovery" if body.recovery_code is not None else "reauth_totp"
        if not _second_factor(rt, body.code, body.recovery_code, ip):
            _failed(request, rt, ip, via)
            raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    request.app.state.limiter.success(ip)
    _ok(rt, "auth.reauth", ip)
    return {"reauth_valid_until": core.iso(web.store(rt).reauth(session) + timedelta(seconds=rt.settings.auth.reauth_window))}


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordBody, request: Request, rt: Runtime) -> None:
    """Replace the password and revoke every other login; with TOTP on it needs a code too (S8)."""
    session, ip = _session(request), _locked(request)
    username = core.admin_row(rt.db)["username"]
    if not core.verify_login(rt.db, username, body.current_password):
        _failed(request, rt, ip, "password")
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    if core.totp_enabled(rt.db) and not _second_factor(rt, body.code, body.recovery_code, ip):
        _failed(request, rt, ip, "password_recovery" if body.recovery_code is not None else "password_totp")
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    core.check_policy(username, body.new_password)
    core.set_password(rt.db, core.hash_password(body.new_password))
    web.store(rt).revoke_others(session.login_id)
    _ok(rt, "auth.password_changed", ip)


# --- the second factor: status, enrol, confirm, disable (WP-53a, ADR-066) -------------------


@router.get("/auth/totp", response_model=TotpStatus)
def totp_status(rt: Runtime) -> dict[str, Any]:
    """Report the second factor; the local token may read this, ``/auth/session`` refuses it."""
    return {"enabled": core.totp_enabled(rt.db), "enrolled_at": core.totp_enrolled_at(rt.db),
            "recovery_codes_left": core.recovery_codes_left(rt.db)}  # fmt: skip


@router.post("/auth/totp/enroll", response_model=TotpEnrollResult,
             dependencies=REAUTH, openapi_extra=SENSITIVE)  # fmt: skip
def totp_enroll(request: Request, response: Response, rt: Runtime) -> dict[str, str]:
    """Start an enrolment: a fresh pending secret and its ``otpauth://`` URI, shown once (S1)."""
    _session(request)  # the panel only: the local token has no admin session, as on /auth/logout
    if core.totp_enabled(rt.db):
        raise ApiError(ErrorCode.CONFLICT, "the second factor is already enabled")
    secret = totp.new_secret()
    rt.secrets.set(core.TOTP_PENDING, secret, kind="token")
    activity.record(rt.db, actor="operator", action="auth.totp_enroll_started",
                    detail={"ip": web.client_ip(request)})  # fmt: skip
    response.headers.update(_NO_STORE)
    return {"secret": secret,
            "otpauth_uri": totp.otpauth_uri(secret, core.admin_row(rt.db)["username"])}  # fmt: skip


@router.post("/auth/totp/confirm", response_model=TotpConfirmResult,
             dependencies=REAUTH, openapi_extra=SENSITIVE)  # fmt: skip
def totp_confirm(body: TotpConfirmBody, request: Request, response: Response,
                 rt: Runtime) -> dict[str, Any]:  # fmt: skip
    """Turn the factor on with a code from the pending secret and return the recovery codes once."""
    session = _session(request)
    if core.totp_enabled(rt.db):
        raise ApiError(ErrorCode.CONFLICT, "the second factor is already enabled")
    try:
        pending = rt.secrets.get(core.TOTP_PENDING).reveal()
    except SecretNotFound:
        raise ApiError(ErrorCode.CONFLICT, "no enrolment is in progress") from None
    step = totp.match_step(pending, body.code)
    if step is None:
        raise ApiError(ErrorCode.UNAUTHORIZED, "invalid credentials")
    codes = core.new_recovery_codes()
    rt.secrets.set(core.TOTP_SECRET, pending, kind="token")
    core.enable_totp(rt.db, step, codes)  # last_step = the confirming code's step
    rt.secrets.delete(core.TOTP_PENDING)
    web.store(rt).revoke_others(session.login_id)  # every other login now owes a code it never had
    activity.record(rt.db, actor="operator", action="auth.totp_enabled",
                    detail={"ip": web.client_ip(request), "recovery_codes": len(codes)})  # fmt: skip
    response.headers.update(_NO_STORE)
    return {"recovery_codes": codes}


@router.delete("/auth/totp", status_code=204, dependencies=REAUTH, openapi_extra=SENSITIVE)  # fmt: skip
def totp_disable(request: Request, rt: Runtime) -> None:
    """Turn the factor off and forget its secrets, codes and challenges (the R50 host path)."""
    core.disable_totp(rt.db)
    rt.secrets.delete(core.TOTP_SECRET)
    rt.secrets.delete(core.TOTP_PENDING)
    activity.record(rt.db, actor="operator", action="auth.totp_disabled",
                    detail={"ip": web.client_ip(request)})  # fmt: skip


def _verify_ok(request: Request, extra: dict[str, str]) -> Response:
    cookie = web.filter_cookie_header(request.headers.getlist("cookie"))
    return Response(status_code=200, headers={**_NO_STORE, **extra, **({"Cookie": cookie} if cookie else {})})


def _login_redirect(request: Request, rt: Any) -> Response:
    """Send a browser without ``cs_sso`` to the panel login, carrying where it was going (S6)."""
    edge, h = rt.settings.edge, request.headers
    if h.get("x-forwarded-method", "").upper() not in ("GET", "HEAD"):
        raise ApiError(ErrorCode.UNAUTHORIZED, "authentication required", headers=_NO_STORE)
    port = "" if edge.https_port == 443 else f":{edge.https_port}"
    target = f"{h.get('x-forwarded-proto', '')}://{h.get('x-forwarded-host', '')}{h.get('x-forwarded-uri', '')}"
    rd = web.safe_rd(target, rt.settings)
    query = f"?rd={quote(rd, safe='')}" if rd else ""
    location = f"https://{edge.panel_host}.{edge.domain}{port}/login{query}"
    return Response(status_code=302, headers={**_NO_STORE, "Location": location})


@router.get("/auth/verify", response_class=Response)
def verify(request: Request, rt: Runtime, mode: str | None = None) -> Response:
    """Answer forwardAuth: 200 plus the filtered ``Cookie`` or a 302 to the panel login (S5, S6).

    ``mode=strip`` only filters the cookies. Forwarded headers are read from the edge alone.
    """
    if mode == "strip":
        return _verify_ok(request, {})
    policy = rt.settings.auth
    sso = web.store(rt).validate(request.cookies.get(web.SSO_COOKIE), "sso", policy.session_idle, policy.session_ttl)
    if sso is not None:
        return _verify_ok(request, {}) if web.trusted_peer(request) else Response(status_code=200, headers=_NO_STORE)
    if web.trusted_peer(request) and rt.settings.edge.domain:
        return _login_redirect(request, rt)
    raise ApiError(ErrorCode.UNAUTHORIZED, "authentication required", headers=_NO_STORE)
