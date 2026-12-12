"""Jellyfin hooks: close the first-run wizard with StackHull's admin, make the API key StackHull uses, create the first libraries.

Notes
-----
Verified on a throwaway 12.4 container (smoke test):

* The image runs two processes: the setup one answers ``/health`` and ``/System/Info/Public`` 200 a few seconds after
  start, with a camelCase body (``startupWizardCompleted``), while every other endpoint answers 503 with its loading
  page. When the main app takes over (~45-60 s cold) the body turns PascalCase (``StartupWizardCompleted``) and the
  API opens. ``/health`` alone is therefore not a readiness gate: the hook waits for the PascalCase body.
* ``POST /Startup/User`` only *updates* the first user; it answers 404 while no user exists (12.4
  ``StartupController.UpdateStartupUser``). ``GET /Startup/User`` runs ``UserManager.InitializeAsync``, which creates
  the first user (named after the container's user) and returns it. So the claim is ``GET /Startup/User``, then
  ``POST /Startup/User`` with StackHull's name and password, then ``POST /Startup/Complete``; the wizard's config call sets the
  language first. Once complete, the ``/Startup/*`` calls answer 401: nobody can claim twice.
* ``POST /Users/AuthenticateByName`` (an ``Authorization: MediaBrowser Client=..`` header, ``{"Username", "Pw"}``) returns
  an ``AccessToken``. With it ``POST /Auth/Keys?app=<name>`` makes an API key (204, no body) and ``GET /Auth/Keys`` lists
  the keys, each with its ``AccessToken`` and ``AppName``, at any time: the key is read back, never lost.
* A key is accepted only as ``Authorization: MediaBrowser Token="<key>"`` (``X-Emby-Token``, ``Bearer`` and ``?api_key=``
  all answer 401), which is why ``provides.auth`` carries a ``value`` template.
* The session token the login made is logged out again: one login per readback must not leave one device row each.
* A refused login never repeats: Jellyfin counts failed logins toward a lockout, so a password that is not StackHull's ends
  the run with ``kept`` and a clear message.
* ``GET /Library/VirtualFolders`` is ``[]`` on a fresh server; ``POST /Library/VirtualFolders?name=&collectionType=&
  paths=&refreshLibrary=true`` creates one (204) and the next GET lists it with its paths.
"""

from __future__ import annotations

import stackhull.core.naming as naming
from stackhull.lifecycle.hooks import LinkFailed
from stackhull.links.formats import poll_until
from stackhull.links.harvest import ensure_secret
from stackhull.links.markers import CURRENT, NAMES

USER = "admin"
KEY_NAME = CURRENT  # the AppName of the key StackHull makes (written under the current spelling), and finds again
CLIENT = f'MediaBrowser Client="Stackhull", Device="{naming.TAG}", DeviceId="stackhull", Version="1"'
DATA = "/homeserver/data"  # the ``data`` mount of the container
READY_WAIT_S = 300.0  # the manifest's health timeout: the main app takes over ~45-60 s after start on a cold host
# media.libraries name -> (title, collectionType); a fresh Jellyfin has no libraries
LIBRARIES = {"movies": ("Movies", "movies"), "tvshows": ("TV Shows", "tvshows")}  # fmt: skip
# what the wizard asks first; the values are Jellyfin's own defaults for an English install
WIZARD_CONFIG = {"UICulture": "en-US", "MetadataCountryCode": "US", "PreferredMetadataLanguage": "en"}
REFUSED = (
    "Jellyfin's first-run wizard was already done with another admin: make an API key named {name} under "
    "Dashboard > Advanced > API Keys and enter it as the api_key credential"
)


def _token_header(token):
    return {"Authorization": f'MediaBrowser Token="{token}"'}


def _need(ctx, got, what, ok=(200, 204)):
    if got.status not in ok:
        raise LinkFailed(f"jellyfin: {what} answered {got.status}")
    return got


def _public(ctx):
    """``GET /System/Info/Public`` as a dict once the main app answers it, else None (the setup process, or 503)."""
    got = ctx.http.get("/System/Info/Public")
    if got.status != 200:
        return None
    try:
        body = got.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) and "StartupWizardCompleted" in body else None


def _claim(ctx, pw):
    """Close the open wizard with StackHull's admin; safe to repeat (a run that stopped half way resumes here)."""
    _need(ctx, ctx.http.post("/Startup/Configuration", json=WIZARD_CONFIG), "POST /Startup/Configuration")
    # GET creates the first user (12.4: POST 404s while none exists) and returns its name, which POST replaces
    _need(ctx, ctx.http.get("/Startup/User"), "GET /Startup/User")
    ctx.remember(pw)  # the plain password is in the request body
    _need(ctx, ctx.http.post("/Startup/User", json={"Name": USER, "Password": pw}), "POST /Startup/User")
    _need(ctx, ctx.http.post("/Startup/Complete"), "POST /Startup/Complete")


def _login(ctx, pw):
    """Return a session token for StackHull's admin, or ``None`` when Jellyfin refuses the password (once, never retried)."""
    ctx.remember(pw)
    got = ctx.http.post("/Users/AuthenticateByName", headers={"Authorization": CLIENT}, auth=True,
                        json={"Username": USER, "Pw": pw})  # fmt: skip
    if got.status in (400, 401, 403):
        return None
    body = _need(ctx, got, "POST /Users/AuthenticateByName", (200,)).json()
    token = body.get("AccessToken") if isinstance(body, dict) else None
    if not token:
        raise LinkFailed("jellyfin: the login answer has no AccessToken")
    ctx.remember(token)
    return token


def _find_key(ctx, token):
    """Return the AccessToken of the key StackHull made, or ``None``."""
    got = _need(ctx, ctx.http.get("/Auth/Keys", headers=_token_header(token)), "GET /Auth/Keys", (200,))
    items = (got.json() or {}).get("Items") or []
    return next((i["AccessToken"] for i in items if i.get("AppName") in NAMES and i.get("AccessToken")), None)


def _make_key(ctx, token):
    """Find the StackHull key, else make it; the one source of the ``api_key`` secret."""
    key = _find_key(ctx, token)
    if key is None:
        _need(ctx, ctx.http.post(f"/Auth/Keys?app={KEY_NAME}", headers=_token_header(token)), "POST /Auth/Keys")
        key = _find_key(ctx, token)
    if key is None:
        raise LinkFailed("jellyfin: the API key was made but is not listed")
    ctx.remember(key)
    return key


def _stored_key_works(ctx):
    """Return whether the stored key still opens ``/System/Info`` (no login needed, nothing to read back)."""
    try:
        key = ctx.secrets.get("api_key").reveal()
    except KeyError:
        return False
    ctx.remember(key)
    got = ctx.http.get("/System/Info", headers=_token_header(key))
    if got.status == 503:  # the main app is not up yet: not an answer about the key
        return False
    return got.status == 200


def harvest(ctx):
    """Preseed ``admin_password``; on readback close an open wizard with it, then find or make the API key."""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "admin_password", kind="password")
        return
    if ctx.stage != "readback":
        return
    body = poll_until(lambda: _public(ctx), timeout=READY_WAIT_S)
    if body is None:
        raise LinkFailed(f"jellyfin: the main app did not take over within {READY_WAIT_S:g} s")
    claimed = False
    if body.get("StartupWizardCompleted") is False:
        _claim(ctx, ctx.secrets.get("admin_password").reveal())
        claimed = True
    elif _stored_key_works(ctx):  # nothing changed since the last run
        ctx.secrets.applied("admin_password")
        return
    token = _login(ctx, ctx.secrets.get("admin_password").reveal())
    if token is None:
        ctx.secrets.kept("admin_password")  # another login: not ours, never counted as in use
        raise LinkFailed(REFUSED.format(name=KEY_NAME))
    ctx.secrets.applied("admin_password")
    try:
        key = _make_key(ctx, token)
    finally:
        ctx.http.post("/Sessions/Logout", headers=_token_header(token), auth=True)  # the session was only for this
    ctx.secrets.put("api_key", key)
    if claimed:
        ctx.progress("jellyfin: closed the first-run wizard with the StackHull admin")


def _folders(ctx):
    """``GET /Library/VirtualFolders`` once the API answers it (None while the setup process holds the port)."""
    got = ctx.http.get("/Library/VirtualFolders")
    return None if got.status == 503 else got


def configure(ctx):
    """Create the ``movies``/``tvshows`` libraries on a Jellyfin that has none; never touch an existing one."""
    try:
        key = ctx.secrets.get("api_key").reveal()
    except KeyError:  # not set up yet: nothing to do
        return
    ctx.remember(key)
    ctx.http.headers.update(_token_header(key))
    got = poll_until(lambda: _folders(ctx), timeout=READY_WAIT_S)
    if got is None:
        raise LinkFailed(f"jellyfin: GET /Library/VirtualFolders still answers 503 after {READY_WAIT_S:g} s")
    if got.status != 200:
        raise LinkFailed(f"jellyfin: GET /Library/VirtualFolders answered {got.status}; re-harvest api_key")
    if not got.json():
        _create_libraries(ctx)


def _create_libraries(ctx):
    for lib in ctx.settings.libraries:
        if lib in LIBRARIES:
            name, kind = LIBRARIES[lib]
            query = {"name": name, "collectionType": kind, "paths": f"{DATA}/media/{lib}", "refreshLibrary": "true"}
            got = ctx.http.post("/Library/VirtualFolders?" + "&".join(f"{k}={_q(v)}" for k, v in query.items()))
            _need(ctx, got, f"POST /Library/VirtualFolders ({name})")


def _q(value):
    return "".join(c if c.isalnum() or c in "-._~/" else f"%{ord(c):02X}" for c in value)
