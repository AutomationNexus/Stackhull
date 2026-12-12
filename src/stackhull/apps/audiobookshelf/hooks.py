"""Audiobookshelf hooks: claim the root account, make the API key once, create the first two libraries (WP-270).

Notes
-----
Verified on the pinned image (WP-270 smoke, 2.38.0, run as uid 911):

* A fresh server has no account: ``GET /status`` answers ``isInit: false``, and ``POST /init`` with
  ``{"newRoot": {"username", "password"}}`` makes the root account (200). Once it exists ``/status`` says
  ``isInit: true`` and a second ``/init`` is a 500, so a claim is never repeated or taken over. ``GET /api/libraries``
  is 401 both before and after the first account, so only ``/status`` tells the two states apart.
* ``POST /login`` with ``{"username", "password"}`` answers ``{"user": {"id", "accessToken", ...}}`` (401 for a wrong
  password); ``accessToken`` goes in ``Authorization: Bearer``. Nothing here depends on the cookie it also sets.
* ``POST /api/api-keys`` with ``{"name", "isActive": true, "userId"}`` answers ``{"apiKey": {"id", "apiKey", ...}}``:
  the clear key (a JWT) is in that one answer only, ``GET /api/api-keys`` lists the rest without it. The key works as
  ``Authorization: Bearer`` on ``/api``. ``DELETE /api/api-keys/<id>`` removes one (200, and the key is a 401 at once).
* ``POST /api/libraries`` with ``{"name", "folders": [{"fullPath"}], "mediaType": "book"|"podcast", "icon"}`` creates a
  library and the folder when it is missing, but it is NOT idempotent: the same name and folder twice make two
  libraries. So the hook creates the two only on a server that has no library, and never again.

The account is Stackhull's (``admin`` and the stored ``admin_password``); if Audiobookshelf already has one Stackhull cannot sign in
to (somebody claimed it first), the hooks leave it alone: the password is marked not in use and nothing else is done.
"""

from __future__ import annotations

from stackhull.lifecycle.hooks import LinkFailed
from stackhull.links.markers import CURRENT, NAMES

USER = "admin"  # the account Stackhull claims; its password is under Credentials
KEY_NAME = CURRENT  # the API key's name in Audiobookshelf, written under the current spelling
DATA = "/homeserver/data"  # where the data mount lands in the container
# (name, mediaType, folder under media/): the folders are in the manifest's media.libraries, so the layout job made them
LIBRARIES = (("Audiobooks", "book", "audiobooks"), ("Podcasts", "podcast", "podcasts"))
SIGNIN_REFUSED = (400, 401, 403)  # a wrong password is 401; the others are a refusal all the same


def _ok(resp, what):
    """Return ``resp`` when it is a 200, else raise ``LinkFailed`` naming the call (never a body: it may hold a token)."""
    if resp.status != 200:
        raise LinkFailed(f"Audiobookshelf answered {resp.status} on {what}", http_status=resp.status)
    return resp


def _json(resp, what):
    try:
        body = resp.json()
    except ValueError:
        raise LinkFailed(f"Audiobookshelf's answer on {what} is not JSON") from None
    return body if isinstance(body, dict) else {}


def _initialised(ctx):
    """Return whether the root account exists (``/status.isInit``)."""
    return _json(_ok(ctx.http.get("/status"), "/status"), "/status").get("isInit") is True


def _password(ctx):
    """Return Stackhull's admin password, or None when this app has none stored."""
    try:
        return ctx.secrets.get("admin_password").reveal()
    except KeyError:  # SecretNotFound
        return None


def _claim(ctx, password):
    """Make the root account. A 500 is the answer when somebody was first: the sign-in that follows tells whose it is."""
    ctx.remember(password)
    made = ctx.http.post("/init", json={"newRoot": {"username": USER, "password": password}})
    if made.status != 200 and not _initialised(ctx):
        raise LinkFailed(f"Audiobookshelf answered {made.status} on /init", http_status=made.status)


def _signin(ctx, password):
    """Sign in as Stackhull's admin and keep the token for the next calls; return the user id, or None when refused."""
    ctx.remember(password)
    # auth=True: a sign-in changes nothing in the app, so the login check may make one
    resp = ctx.http.post("/login", json={"username": USER, "password": password}, auth=True,
                         headers={"x-return-tokens": "true"})  # fmt: skip
    if resp.status in SIGNIN_REFUSED:
        return None
    user = _json(_ok(resp, "/login"), "/login").get("user")
    user = user if isinstance(user, dict) else {}
    token = user.get("accessToken") or user.get("token")
    if not token or not user.get("id"):
        raise LinkFailed("Audiobookshelf's sign-in answer has no token")
    ctx.remember(token)
    ctx.http.headers["Authorization"] = f"Bearer {token}"
    return str(user["id"])


def _libraries(ctx):
    """Create Audiobooks and Podcasts on a server with no library; a server that has any is the operator's."""
    listed = _json(_ok(ctx.http.get("/api/libraries"), "/api/libraries"), "/api/libraries").get("libraries")
    if listed:
        return
    for name, kind, folder in LIBRARIES:
        body = {"name": name, "folders": [{"fullPath": f"{DATA}/media/{folder}"}], "mediaType": kind, "icon": "database"}
        made = ctx.http.post("/api/libraries", json=body)
        if made.status != 200:  # not worth failing an install for: the operator adds a library in the app
            ctx.progress(f"Audiobookshelf: the {name} library was not created (HTTP {made.status}); add it under "
                         "Settings, Libraries")  # fmt: skip
            continue
        ctx.progress(f"Audiobookshelf: the {name} library is created ({DATA}/media/{folder})")


def _drop_stale(ctx, keep):
    """Delete every key Stackhull made earlier except ``keep``: their clear values are gone, so they only clutter the list."""
    listed = ctx.http.get("/api/api-keys")
    if listed.status != 200:
        ctx.progress(f"Audiobookshelf: could not list the API keys (HTTP {listed.status}); old Stackhull keys stay")
        return
    for item in _json(listed, "/api/api-keys").get("apiKeys") or []:
        if isinstance(item, dict) and item.get("name") in NAMES and str(item.get("id")) != keep:
            gone = ctx.http.request("DELETE", f"/api/api-keys/{item['id']}")
            if gone.status != 200:
                ctx.progress(f"Audiobookshelf: an old Stackhull API key was not deleted (HTTP {gone.status})")


def _has_key(ctx):
    try:
        return bool(ctx.secrets.get("api_key").reveal())
    except KeyError:  # SecretNotFound
        return False


def _account(ctx):
    """Make sure Stackhull's account exists and sign in; return the user id, or None for an account that is not Stackhull's."""
    password = _password(ctx)
    if password is None:
        # no crash and no claim: the operator signs in themselves, and nothing here can prove whose account it is
        try:
            state = "already has a root account" if _initialised(ctx) else "has no root account yet"
        except LinkFailed:
            state = "could not be asked for its state"
        ctx.progress(f"Audiobookshelf {state} and Stackhull holds no admin password for it; sign in to it as "
                     "your own admin, or re-add the admin password under Credentials")  # fmt: skip
        return None
    if not _initialised(ctx):
        _claim(ctx, password)
        ctx.progress("Audiobookshelf: the root account is claimed by Stackhull")
    uid = _signin(ctx, password)
    if uid is None:
        ctx.secrets.kept("admin_password")  # WP-190: the stored password is not the app's
        ctx.progress("Audiobookshelf: it already has a root account Stackhull cannot sign in to; "
                     "its libraries and API key are left to you")  # fmt: skip
    else:
        ctx.secrets.applied("admin_password")
    return uid


def post_install(ctx):
    """Claim the root account with Stackhull's password and create the first libraries (install only, never on an app with one)."""
    if ctx.dry_run:
        ctx.progress("Audiobookshelf: would claim the root account and create the Audiobooks and Podcasts libraries")
        return
    if _account(ctx) is not None:
        _libraries(ctx)


def configure(ctx):
    """Make the API key once: with a stored key nothing is asked of Audiobookshelf, a lost key is replaced by a new one."""
    if _has_key(ctx):
        return
    if ctx.dry_run:
        ctx.progress("Audiobookshelf: would create the Stackhull API key")
        return
    uid = _account(ctx)
    if uid is None:
        return
    resp = _ok(ctx.http.post("/api/api-keys", json={"name": KEY_NAME, "isActive": True, "userId": uid}), "/api/api-keys")
    made = _json(resp, "/api/api-keys").get("apiKey")
    made = made if isinstance(made, dict) else {}
    if not made.get("apiKey") or not made.get("id"):
        raise LinkFailed("Audiobookshelf did not return the API key it was asked to create")
    ctx.secrets.put("api_key", made["apiKey"])  # at once: the key is shown only in this answer
    ctx.progress("Audiobookshelf: the Stackhull API key is created")
    _drop_stale(ctx, str(made["id"]))


def login_check(ctx):
    """Return ``on`` when the login stands, ``off`` while there is no account, ``unknown`` when not provable.

    ``GET /api/libraries`` is 401 with or without an account, so only ``/status.isInit`` can say ``off``. With an
    account, Stackhull's own admin is proven by signing in with the stored password: a refusal means somebody else made the
    account, and the Stackhull login then stays in front (``unknown``). An account with no stored password (none Stackhull made) is
    ``on`` when the API refuses an anonymous call.
    """
    try:
        if not _initialised(ctx):
            return "off"
        password = _password(ctx)
        if password is None:
            return "on" if ctx.http.get("/api/libraries").status == 401 else "unknown"
        return "on" if _signin(ctx, password) is not None else "unknown"
    except Exception:  # no answer is "unknown", never a claim that the login is on
        return "unknown"
