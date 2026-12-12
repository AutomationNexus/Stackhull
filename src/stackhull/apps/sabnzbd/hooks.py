"""SABnzbd hooks: the preseeded ``sabnzbd.ini``, the host whitelist, a seeded login, one category per ``media.categories`` entry.

Notes
-----
``sabnzbd.ini`` is the one source of truth, written before the first start (``harvest`` preseed) and kept right by
``configure`` (``edit_config``: stop, edit, start, only when the text really changes). ``[misc]`` carries ``api_key``,
``username``, ``password`` (plain, SABnzbd's own form), ``host_whitelist``, ``download_dir``, ``complete_dir`` and
``inet_exposure`` (preseeded when the ini has none; ``configure`` repairs the stock ``0`` an older install never
replaced, and any other value is the operator's or SABnzbd's own and stays); every key name and value shape here was
proved against the pinned image (the smoke test).

A stock ``inet_exposure`` of 0 is raised to 4 on the next ``configure``: at 0 a local client gets the UI without
signing in (a 200, which the login probe reads as "no login"). An operator who deliberately wants no external web
UI sets the app's exposure to ``lan`` or ``internal`` in StackHull; a value edited back to 0 in SABnzbd's own
settings is raised again at the next redeploy.

The login: SABnzbd lets anyone in while the account is empty, so ``admin`` and the stored ``ui_password`` are seeded
while the ini has no password; an operator's own account is left alone (the stored value then counts as kept). The
login is required from a local address too: ``local_ranges`` does not skip it (a range that held the client still
answered 303 to ``/login/``), so Traefik's address gets no pass and the manifest's ``login_check`` is the runtime guard.

``host_whitelist`` is not a nicety. While a login is set SABnzbd skips its hostname check (every ``Host`` passed in the
smoke); the moment the login is off the list is enforced, and an empty one refuses even ``sabnzbd`` with a 403 "Hostname
verification failed" (a bare IP still passes). Every arr reaches SABnzbd as ``sabnzbd``, so the list always holds the StackHull
alias, the alias with its port and the public host (``ctx.app.host``, ``None`` without a domain). Entries are only ever
added, never removed: the operator's own names stay, and an old FQDN stays after a domain change. A domain change with no
linked consumer reaches the whitelist at the next ``configure``.

The API key is SABnzbd's own: a key made in its Config > General is read back at the next ``configure`` and stored. The
arrs hold it masked, so it cannot be compared; storing it moves the secret's ``rotated_at`` past the link's
``last_sync`` and the next sync therefore forces the secret fields (``force_secrets``), which is how the arrs move to it.
A wrong key is a plain-text 403 "API Key Incorrect", not a JSON answer.
"""

from __future__ import annotations

import re

from stackhull.lifecycle.hooks import LinkFailed
from stackhull.links.usenet import COMPLETE, INCOMPLETE, SUBDIR, ensure_dirs
from stackhull.links.formats import edit_config, form_encode, ini_get, ini_set, wait_for_config
from stackhull.links.harvest import ensure_secret
import stackhull.links.verify as cv

CFG = "sabnzbd.ini"  # relative to the /config mount
SECTION = "misc"
ADMIN = "admin"
PORT = 8080
VERSION = "/api?mode=version&output=json"  # needs no API key
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
CATEGORY = re.compile(r"[A-Za-z0-9._-]+")
# the ini holds the UI password and the API key: 0660 (owner + media group) instead of the config default 0664, and
# SABnzbd writes it as 911:911 itself
MODE = 0o660
# SABnzbd's own default (0) denies the web UI to any request whose ``X-Forwarded-For`` names a public address, and Traefik
# always sets that header, so a domain exposure would answer 403 "External internet access denied" before the login page.
# 4 is "web UI, login required for local clients too": external traffic is admitted and every client must sign in. 5 would
# let a local client in without the sign-in (Traefik's own address is local), so the login probe would see an open UI
INET_EXPOSURE = "4"


def _bare(value):
    """Return an ini value without the quotes configobj puts around some of them."""
    return (value or "").strip("\"' ")


def _names(ctx):
    """Return the host names the whitelist must hold: the StackHull alias, the alias with its port, the public host."""
    out = ["sabnzbd", f"sabnzbd:{PORT}"]
    if ctx.app.host:
        out.append(ctx.app.host.lower())
    return out


def _whitelist(ctx, text):
    """Return ``text`` with every wanted name in ``host_whitelist``; names already there stay, as they are."""
    have = [x for x in (_bare(p) for p in (ini_get(text, SECTION, "host_whitelist") or "").split(",")) if x]
    known = {x.lower() for x in have}
    add = [n for n in _names(ctx) if n not in known]
    return ini_set(text, SECTION, "host_whitelist", ", ".join(have + add)) if add else text


def _login(text, password, seen):
    """Seed the admin account while the ini has no password (SABnzbd lets anyone in without one).

    ``seen['ours']`` says the password now in the ini is the stored one: seeded here, or already equal.
    """
    have = _bare(ini_get(text, SECTION, "password"))
    seen["ours"] = not have or have == password
    if have:
        return text
    text = ini_set(text, SECTION, "username", ADMIN)
    return ini_set(text, SECTION, "password", password)


def _text(ctx):
    raw = ctx.files.read("config", CFG)
    return raw.decode("utf-8", "replace") if raw else ""


def _follow_key(ctx, text):
    """Return the API key in use: the stored one, unless SABnzbd holds another (it owns it): that one is stored."""
    key = ensure_secret(ctx, "api_key", kind="api_key")
    disk = _bare(ini_get(text, SECTION, "api_key"))
    if disk and disk != key:
        ctx.secrets.put("api_key", disk)  # its live value (Config > General > Generate New API Key)
        return disk
    return key


def _rotate(ctx, text):
    """Write the rotated password (the app is stopped); the account name is made when it is missing."""
    text = ini_set(text, SECTION, "password", ctx.secrets.get("ui_password").reveal())
    if not _bare(ini_get(text, SECTION, "username")):
        text = ini_set(text, SECTION, "username", ADMIN)
    ctx.files.write("config", CFG, text.encode("utf-8"), secret=False, mode=MODE)


def _folders(ctx):
    """Make the usenet folders under the data root when they are absent (an older host has none)."""
    ctx.writable("sabnzbd: create the download folders")
    try:
        ensure_dirs(ctx.settings.data_root, ctx.settings.puid, ctx.settings.pgid)
    except (OSError, ValueError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise LinkFailed(
            f"sabnzbd's download folders under {ctx.settings.data_root.rstrip('/')}/{SUBDIR} could not be "
            f"created as {ctx.settings.puid}:{ctx.settings.pgid}: {reason}"
        ) from None


def _preseed(ctx, text):
    """Write the first ``sabnzbd.ini``: key, login, folders, whitelist; a key or a setting already there stays.

    ``inet_exposure`` is written at 4 ("login required for local clients too"); ``configure`` repairs a stock 0 on an
    install that predates this preseed.
    """
    key = _follow_key(ctx, text)
    if not _bare(ini_get(text, SECTION, "api_key")):
        text = ini_set(text, SECTION, "api_key", key)
    text = _login(text, ensure_secret(ctx, "ui_password", kind="password"), {})
    for name, value in (("download_dir", INCOMPLETE), ("complete_dir", COMPLETE), ("inet_exposure", INET_EXPOSURE)):
        if not _bare(ini_get(text, SECTION, name)):
            text = ini_set(text, SECTION, name, value)
    _folders(ctx)
    ctx.files.write("config", CFG, _whitelist(ctx, text).encode("utf-8"), secret=False, mode=MODE)


def harvest(ctx):
    """Preseed ``sabnzbd.ini`` before the first start, read the key back, or write a rotated password."""
    text = _text(ctx)
    if ctx.stage == "readback":
        _follow_key(ctx, text)
    elif ctx.stage == "rotate":
        _rotate(ctx, text)
    else:
        _preseed(ctx, text)


def _api(ctx, mode, key, *, read=False, **params):
    """Call ``/api?mode=<mode>`` (a POST: the key stays out of the URL) and return the JSON answer.

    ``read=True`` says the call changes nothing (``get_cats``): it is then not counted as a write, so a sync that
    changes nothing reports zero writes.
    """
    body = form_encode({"mode": mode, "output": "json", "apikey": key, **params})
    r = ctx.http.post("/api", headers=FORM, data=body, auth=read)
    if r.status != 200:
        raise RuntimeError(f"SABnzbd answered {r.status} to mode={mode}")
    try:
        answer = r.json()
    except ValueError:
        raise RuntimeError(f"SABnzbd's answer to mode={mode} is not JSON") from None
    if isinstance(answer, dict) and answer.get("status") is False:  # an API error: 200 with status false
        raise RuntimeError(f"SABnzbd refused mode={mode}: {answer.get('error') or 'no reason given'}")
    return answer


def configure(ctx):
    """Whitelist, login and categories; each is idempotent, and the app restarts only when ``sabnzbd.ini`` changes."""
    key = _follow_key(ctx, wait_for_config(ctx, CFG).decode("utf-8", "replace"))
    password = ctx.secrets.get("ui_password").reveal()
    seen = {}

    def edit(text):
        text = _whitelist(ctx, text)
        if not _bare(ini_get(text, SECTION, "api_key")):
            text = ini_set(text, SECTION, "api_key", key)
        if _bare(ini_get(text, SECTION, "inet_exposure")) == "0":
            # an older install never preseeded this, so it runs the stock 0 (a 403 to every routed request): repair it
            # here, on the upgrade's redeploy. Any other value is the operator's or SABnzbd's own and stays as it is
            text = ini_set(text, SECTION, "inet_exposure", INET_EXPOSURE)
        return _login(text, password, seen)

    changed = edit_config(ctx, CFG, edit)
    if seen.get("ours", True):  # ours, or seeded now
        ctx.secrets.applied("ui_password")
    else:
        ctx.secrets.kept("ui_password")
    ctx.secrets.applied("api_key")  # _follow_key stored the key the ini holds
    if changed:  # the app was cycled
        ctx.http.wait_ready(VERSION)
    have = {str(c).lower() for c in _api(ctx, "get_cats", key, read=True).get("categories", [])}
    for cat in ctx.settings.categories:  # create what is missing; never edit or delete one
        if cat.lower() not in have and CATEGORY.fullmatch(cat):
            _api(ctx, "set_config", key, section="categories", name=cat, dir=cat)


def verify_credentials(ctx):
    """One API call with the stored key, one sign-in with the stored password; never a retry."""

    def run():
        out = {}
        key, pw = cv.stored(ctx, "api_key"), cv.stored(ctx, "ui_password")
        if key is not None:
            r = ctx.http.post("/api", headers=FORM, auth=True, data=form_encode(
                {"mode": "queue", "output": "json", "limit": "1", "apikey": key}))  # fmt: skip
            body = cv.json_or_none(r) if r.status == 200 else None
            if isinstance(body, dict) and "queue" in body:
                out["api_key"] = cv.accepted(r.status, "api key accepted")
            elif r.status == 403 and "api key incorrect" in r.text.lower():  # SABnzbd's own wording, as plain text
                out["api_key"] = cv.rejected(r.status, "api key refused")
            else:
                out["api_key"] = cv.other(r.status)
        if pw is not None:
            raw = ctx.files.read("config", CFG)
            text = raw.decode("utf-8", "replace") if raw else ""
            user = _bare(ini_get(text, SECTION, "username"))
            if not raw:
                out["ui_password"] = cv.unknown("config unreadable")
            elif not _bare(ini_get(text, SECTION, "password")) or not user:
                out["ui_password"] = cv.unknown("auth disabled")
            else:
                out["ui_password"] = _sign_in(ctx, user, pw)
        return out

    return cv.guard(("api_key", "ui_password"), run)


def _sign_in(ctx, user, password):
    """Post the login form once: a redirect with a new session cookie is a success, the login page again a refusal."""
    before = set(ctx.http.cookies)
    r = ctx.http.post("/login/", headers=FORM, auth=True,
                      data=form_encode({"username": user, "password": password}))  # fmt: skip
    if 300 <= r.status < 400 and "/login" not in r.headers.get("location", "") and set(ctx.http.cookies) - before:
        return cv.accepted(r.status)
    if r.status == 200 or (300 <= r.status < 400 and "/login" in r.headers.get("location", "")):
        return cv.rejected(r.status)
    return cv.other(r.status)
