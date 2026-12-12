"""Tautulli hooks: key readback, the seeded login and the Plex slot in ``config.ini``.

Notes
-----
Expected, unverified (not yet proven): the ``[General] api_key`` / ``http_password`` /
``http_hashed_password`` and ``[PMS]`` keys of ``config.ini`` and the ``PBKDF2$sha256$600000$...`` hash form
(Tautulli ``plexpy/config.py`` and ``plexpy/webauth.py``, v2.14+). An older image writes
``http_username = ""`` and ``http_password = ""`` (quoted), which still count as no login.

since v2.19 a fresh start runs ``plexpy.generate_first_run_password()``: ``http_username = tautulli``, a random
hashed ``http_password`` and the same hash copied into ``http_generated_password``. That password is nobody's
login (the plain text only reaches the container log), so a ``http_password`` equal to ``http_generated_password`` is
unclaimed and gets ours; a different one is the operator's.

The hash itself is also fixed: Tautulli's ``check_hash`` feeds PBKDF2 the base64 *text* of the salt, which StackHull
had hashed as decoded bytes, so no StackHull-written password ever logged in. A hash in that old form still verifies as ours
and is rewritten in Tautulli's form.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET  # noqa: S405 - Plex's own /identity answer on the bridge

from stackhull.lifecycle.hooks import ChecklistPending, LinkFailed, ManagedRef, SlotConflict
from stackhull.links.formats import edit_config, ini_get, ini_set, wait_for_config
from stackhull.links.harvest import ensure_secret, tautulli_pbkdf2, tautulli_verify, tautulli_verify_legacy
import stackhull.links.verify as cv

_META = re.compile(r"<meta[^>]*>", re.IGNORECASE)
_NAME = re.compile(r"""name\s*=\s*["']csrf-token["']""", re.IGNORECASE)
_CONTENT = re.compile(r"""content\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
CFG = "config.ini"  # relative to the /config mount
FREE_IPS = ("", "127.0.0.1", "localhost")


def _bare(value):
    """Return an ini value without the quotes Tautulli writes around an empty one (``pms_ip = ""``)."""
    return (value or "").strip("\"' ")


def _csrf_token(html):
    """Return the login page's ``csrf-token`` meta value, or None (older Tautulli has none)."""
    for tag in _META.findall(html or ""):
        if _NAME.search(tag):
            m = _CONTENT.search(tag)
            return m.group(1) if m else None
    return None


def _text(ctx):
    return wait_for_config(ctx, CFG).decode("utf-8", "replace")


def harvest(ctx):
    """Preseed ``admin_password``, read ``api_key`` back, or write the rotated password hash."""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "admin_password", kind="password")
    elif ctx.stage == "readback":
        key = _bare(ini_get(_text(ctx), "General", "api_key"))
        if not key:
            raise LinkFailed(f"{CFG} has no api_key yet")
        ctx.secrets.put("api_key", key)
    elif ctx.stage == "rotate":  # the app is already stopped
        pw = tautulli_pbkdf2(ctx.secrets.get("admin_password").reveal())
        text = ini_set(_text(ctx), "General", "http_password", pw)
        if _bare(ini_get(text, "General", "http_generated_password")):  # drop the "temporary password" notice
            text = ini_set(text, "General", "http_generated_password", "")
        ctx.files.write("config", CFG, text.encode("utf-8"))


def configure(ctx):
    """Enable the API and seed the login while none is claimed (one stop/start, none when nothing changes)."""
    pw = ctx.secrets.get("admin_password").reveal()

    seen = {}

    def edit(text):
        text = ini_set(text, "General", "api_enabled", "1")
        have = _bare(ini_get(text, "General", "http_password"))
        generated = _bare(ini_get(text, "General", "http_generated_password"))
        # unclaimed: an older image writes "", a current one a random hash it also keeps as http_generated_password;
        # a hash StackHull wrote earlier is ours but Tautulli never accepted it (wrong salt form), so it is redone
        unclaimed = not have or have == generated or (tautulli_verify_legacy(pw, have) and not tautulli_verify(pw, have))
        seen["ours"] = unclaimed or tautulli_verify(pw, have)
        if unclaimed:
            text = ini_set(text, "General", "http_username", "admin")
            text = ini_set(text, "General", "http_password", tautulli_pbkdf2(pw))
            text = ini_set(text, "General", "http_hashed_password", "1")
            if generated:
                text = ini_set(text, "General", "http_generated_password", "")
        return text

    edit_config(ctx, CFG, edit)
    if seen.get("ours", True):  # ours, or seeded now
        ctx.secrets.applied("admin_password")
    else:
        ctx.secrets.kept("admin_password")


PLEX_ONLY = "media-server-plex-only"


def link_media_server(ctx, provider):
    """Fill the ``[PMS]`` slot with the provider; a slot that points elsewhere is the operator's."""
    if provider.id != "plex":
        # the slot and the token StackHull writes are Plex's (Jellyfin has no ``token`` secret here); the operator
        # points Tautulli at another server by hand, and this note says so instead of crashing on that secret
        raise ChecklistPending(PLEX_ONLY, f"Tautulli works with Plex only: point it at {provider.name} by hand under "
                                          "Settings > Plex Media Server")  # fmt: skip
    token = provider.secret("token").reveal()
    ctx.remember(token)
    resp = provider.http.get("/identity")
    if resp.status != 200:
        raise LinkFailed(f"{provider.name} /identity answered {resp.status}")
    try:
        ident = ET.fromstring(resp.text).get("machineIdentifier") or ""  # noqa: S314  # nosec B314
    except ET.ParseError:
        ident = ""
    if not ident:
        raise LinkFailed(f"{provider.name} /identity has no machineIdentifier")

    def edit(text):
        raw = ini_get(text, "PMS", "pms_ip") or ""
        ip = _bare(raw).lower()  # an unlink of ours that Tautulli saved again reads ""
        if ip not in FREE_IPS + (provider.alias.lower(),):
            raise SlotConflict(f"tautulli's Plex slot points at {raw}")
        fresh = ip == ""
        for k, v in (("pms_ip", provider.alias), ("pms_port", str(provider.port)), ("pms_ssl", "0"),
                     ("pms_is_remote", "0"), ("pms_url", provider.url), ("pms_token", token),
                     ("pms_identifier", ident)):  # fmt: skip
            text = ini_set(text, "PMS", k, v)
        return ini_set(text, "General", "first_run_complete", "1") if fresh else text

    edit_config(ctx, CFG, edit)
    return [ManagedRef("config", "pms", "pms")]


def unlink_media_server(ctx, provider):
    """Clear the slot if it still names the provider."""

    def edit(text):
        if _bare(ini_get(text, "PMS", "pms_ip")).lower() != provider.alias.lower():
            return text
        for k in ("pms_ip", "pms_url", "pms_token", "pms_identifier"):
            text = ini_set(text, "PMS", k, "")
        return text

    edit_config(ctx, CFG, edit)


def verify_credentials(ctx):
    """One ``/auth/signin`` with the stored password; an empty ``http_password`` means no login."""

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        raw = ctx.files.read("config", CFG)
        if raw is None:
            return {"admin_password": cv.unknown("config unreadable")}
        text = raw.decode("utf-8", "replace")
        user = _bare(ini_get(text, "General", "http_username"))
        if not _bare(ini_get(text, "General", "http_password")):
            return {"admin_password": cv.unknown("auth disabled")}
        if not user:
            return {"admin_password": cv.unknown("no username")}
        root = _bare(ini_get(text, "General", "http_root")).strip("/")
        prefix = "/" + root if root else ""
        # current Tautulli rejects a sign-in without the CSRF token of the session that loaded the login page; the
        # cookie jar of ctx.http carries that session. The token is never logged or returned.
        page = ctx.http.get(f"{prefix}/auth/login")
        if page.status != 200:
            return {"admin_password": cv.unknown("login page unavailable", page.status)}
        token = _csrf_token(page.text)
        headers = {**cv.FORM, **({"X-CSRF-Token": token} if token else {})}
        r = ctx.http.post(f"{prefix}/auth/signin", headers=headers, auth=True,
                          data=cv.form({"username": user, "password": pw, "remember_me": "0"}))  # fmt: skip
        if r.status == 200:
            body = cv.json_or_none(r)
            ok = isinstance(body, dict) and body.get("status") == "success"
            return {"admin_password": cv.accepted(r.status) if ok else cv.unknown("unexpected reply", r.status)}
        return {"admin_password": cv.by_status(r.status, refused=(401,))}

    return cv.guard(("admin_password",), run)
