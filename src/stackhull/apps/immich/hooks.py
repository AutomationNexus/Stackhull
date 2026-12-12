"""Immich hooks: claim the admin and create the API key Stackhull stores (WP-271, LINKS section 3).

Notes
-----
Verified on the pinned image (WP-271 smoke, v3.4.2): ``GET /api/server/config`` carries ``isInitialized``;
``POST /api/auth/admin-sign-up`` takes ``{email, name, password}`` and is the only unauthenticated write before an
admin exists; ``POST /api/auth/login`` answers 201 with ``{accessToken, ...}``; ``POST /api/api-keys`` takes
``{name, permissions}`` (v3.4.2 validates the list) and answers the key once (``secret`` on current releases,
``key`` on older ones), and a caller sends it as ``x-api-key``.

The hook claims the admin, so Immich is never ``first_visitor_admin``: the first visitor cannot become the
administrator while Stackhull is creating it. The fixed address is ``admin@cs.invalid`` (Immich validates an address, not a
mailbox); it is not a secret and not configurable, so a re-harvest can log in again. A run where the stored
``admin_password`` is refused (an operator changed it) keeps the value and creates no key: it never fails a redeploy of
a working app. The password and the key it makes are handed to the secret store; only their presence is ever logged.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import LinkFailed

API = "/api"
CONFIG = f"{API}/server/config"
SIGN_UP = f"{API}/auth/admin-sign-up"
LOGIN = f"{API}/auth/login"
KEYS = f"{API}/api-keys"
ME = f"{API}/users/me"  # login_check's no-password proof: 401 without a session or key (v3.4.2 user.controller.ts:55)
EMAIL = "admin@cs.invalid"  # Immich wants an address, not a mailbox; fixed so Stackhull can log in again
NAME = "admin"
KEY_NAME = "stackhull"
KEY_PERMISSIONS = ("all",)  # v3.4.2 makes a key for its permission list; the stored key is the operator's own


def _initialized(ctx):
    """Return ``isInitialized``, or ``None`` when the public config does not answer 200 (nothing is guessed).

    A server that keeps ``/api/server/config`` behind a 401/403 is not assumed initialised: the sign-up (400/409 once
    an admin exists) and the login decide instead, so a fresh hardened server still gets its admin claimed.
    """
    r = ctx.http.get(CONFIG)
    if r.status != 200:
        return None
    try:
        body = r.json()
    except ValueError:
        return None
    return body.get("isInitialized") if isinstance(body, dict) else None


def _sign_up(ctx, password):
    """Make the admin with Stackhull's password; ``False`` when it already exists (400/409), so a retry resumes on it."""
    ctx.remember(password)
    r = ctx.http.post(SIGN_UP, json={"email": EMAIL, "name": NAME, "password": password})
    if r.status in (200, 201):
        ctx.secrets.applied("admin_password")
        return True
    if r.status in (400, 409):  # already initialized: the account is there
        return False
    raise LinkFailed(f"immich: the admin sign-up returned {r.status}", r.status)


def _login(ctx, password):
    """Return the access token, or ``None`` when the stored password is refused."""
    ctx.remember(password)
    r = ctx.http.post(LOGIN, json={"email": EMAIL, "password": password}, auth=True)
    if r.status in (401, 403):
        return None
    if r.status not in (200, 201):  # v3.4.2 answers 201 Created with the token
        raise LinkFailed(f"immich: the login returned {r.status}", r.status)
    token = (r.json() or {}).get("accessToken")
    if not token:
        raise LinkFailed("immich: the login answered without an access token")
    ctx.remember(token)
    return token


def harvest(ctx):
    """Claim the admin on a fresh install and store the API key (stage ``readback`` only)."""
    if ctx.stage != "readback":
        return
    try:
        ctx.secrets.get("api_key")
        return  # made by an earlier run: a re-harvest keeps the one key Immich already knows
    except KeyError:  # SecretNotFound
        pass
    password = ctx.secrets.get("admin_password").reveal()
    state = _initialized(ctx)
    if state is not True and not _sign_up(ctx, password) and state is False:
        raise LinkFailed("immich: the server says it is not initialized but refused the admin sign-up")
    token = _login(ctx, password)
    if token is None:
        ctx.secrets.kept("admin_password")  # the operator's own password: Stackhull does not know it
        ctx.progress("immich: the stored admin password was refused; the API key was not created")
        return
    ctx.secrets.applied("admin_password")  # the login just worked: the stored password is Immich's
    ctx.http.headers["Authorization"] = f"Bearer {token}"
    r = ctx.http.post(KEYS, json={"name": KEY_NAME, "permissions": list(KEY_PERMISSIONS)})
    if r.status not in (200, 201):
        raise LinkFailed(f"immich: creating the API key returned {r.status}", r.status)
    body = r.json() or {}
    key = body.get("secret") or body.get("key")  # current releases answer `secret`, older ones `key`
    if not key:
        raise LinkFailed("immich: the API key answer carried no key")
    ctx.secrets.put("api_key", key)


def login_check(ctx):
    """Return ``on`` when the login is proven, ``off`` while the server has no admin, ``unknown`` otherwise.

    The declared ``/api/users/me`` probe answers 401 with or without an admin, so only the server config can say
    ``off``; with an admin, Stackhull's own is proven by signing in with the stored password. A refusal means somebody else
    claimed it, and the Stackhull sign-in then stays in front (``unknown``); the checklist names the step for the operator.

    With no stored password (WP-300: an admin made outside Stackhull, e.g. restored data) there is nothing to sign in with,
    and Immich cannot run without a login once its admin exists, so "a login is required" is the proof: an
    initialised server whose unauthenticated ``GET /api/users/me`` answers 401 is ``on``. That is the guard's own
    answer for a request with no session or key (Immich v3.4.2: ``UserController`` ``@Get('me')`` under
    ``RouteKey.User = 'users'``, ``@Authenticated({ permission: Permission.UserRead })``, ``server/src/controllers/
    user.controller.ts`` lines 37 and 55-56; ``AuthService`` raises ``UnauthorizedException('Authentication required')``,
    ``server/src/services/auth.service.ts`` line 267). Any other answer, or a server not known to be initialised,
    stays ``unknown``. The probe carries no credential.
    """
    try:
        state = _initialized(ctx)
        if state is False:
            return "off"
        try:
            password = ctx.secrets.get("admin_password").reveal()
        except KeyError:  # SecretNotFound: no account Stackhull can prove, so the proof is "a login is required"
            return "on" if state is True and ctx.http.get(ME).status == 401 else "unknown"
        return "on" if _login(ctx, password) is not None else "unknown"
    except Exception:  # no answer is "unknown", never a claim that the login is on
        return "unknown"
