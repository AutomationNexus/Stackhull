"""Bazarr hooks: key readback, the seeded login and the Sonarr/Radarr slots in ``config.yaml``."""

from __future__ import annotations

import hashlib

from stackhull.lifecycle.hooks import LinkFailed, ManagedRef, SlotConflict
from stackhull.links.formats import edit_config, wait_for_config, yaml_edit, yaml_load
from stackhull.links.harvest import ensure_secret
import stackhull.links.verify as cv

CFG = "config/config.yaml"
EMPTY_IPS = ("", "127.0.0.1", "localhost")


def _md5(password):
    # bazarr stores the login as the MD5 hex of the password; the hash is the app's format, not our choice
    return hashlib.md5(password.encode("utf-8"), usedforsecurity=False).hexdigest()


def _seed(text, password):
    data = yaml_load(text)
    auth = data.get("auth") or {}
    if auth.get("type") and auth.get("password"):
        return text  # the operator's own login stays
    return yaml_edit(text, lambda d: d.setdefault("auth", {}).update(type="form", username="admin", password=password))


def harvest(ctx):
    """Preseed ``admin_password``, read ``api_key`` back from the file, or write the rotated password."""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "admin_password", kind="password")
        return
    raw = wait_for_config(ctx, CFG)
    if ctx.stage == "readback":
        key = (yaml_load(raw.decode("utf-8", "replace")).get("auth") or {}).get("apikey")
        if not key:
            raise LinkFailed(f"{CFG} has no auth.apikey")
        ctx.secrets.put("api_key", str(key))
    elif ctx.stage == "rotate":  # the app is already stopped
        pw = _md5(ctx.secrets.get("admin_password").reveal())
        text = yaml_edit(raw.decode("utf-8", "replace"), lambda d: d.setdefault("auth", {}).update(password=pw))
        ctx.files.write("config", CFG, text.encode("utf-8"))


def configure(ctx):
    """Seed the login while none is set (file-consumer rule)."""
    pw = _md5(ctx.secrets.get("admin_password").reveal())
    seen = {}

    def seed(text):
        out = _seed(text, pw)
        seen["applied"] = (yaml_load(out).get("auth") or {}).get("password") == pw
        return out

    edit_config(ctx, CFG, seed)
    # applied when the file now carries StackHull's value (seeded, or already ours); else the app kept its own
    if seen.get("applied"):
        ctx.secrets.applied("admin_password")
    else:
        ctx.secrets.kept("admin_password")


def login_check(ctx):
    """Answer ``on``, ``off`` or ``unknown`` from ``auth`` in ``config.yaml``."""
    raw = ctx.files.read("config", CFG)
    try:
        auth = (yaml_load(raw.decode("utf-8", "replace")) if raw is not None else None)
    except ValueError:
        auth = None
    if auth is None:
        return "unknown"
    auth = auth.get("auth") or {}
    return "on" if auth.get("type") in ("form", "basic") and auth.get("password") else "off"


def _link(ctx, provider, block):
    key = provider.secret("api_key").reveal()
    ctx.remember(key)

    def mutate(d):
        slot, general = d.setdefault(block, {}), d.setdefault("general", {})
        ip = str(slot.get("ip") or "")
        free = not general.get(f"use_{block}") and ip in EMPTY_IPS
        if not (free or ip.lower() == provider.alias.lower()):  # v1 aliases differ in case only
            raise SlotConflict(f"bazarr's {block} slot points at {ip}")
        slot.update(ip=provider.alias, port=provider.port, apikey=key, base_url="", ssl=False)
        general[f"use_{block}"] = True

    edit_config(ctx, CFG, lambda t: yaml_edit(t, mutate))
    return [ManagedRef("config", block, block)]


def _unlink(ctx, provider, block):
    def mutate(d):
        slot = d.get(block) or {}
        if str(slot.get("ip") or "").lower() == provider.alias.lower():
            slot.update(ip="127.0.0.1", apikey="")
            d.setdefault("general", {})[f"use_{block}"] = False

    edit_config(ctx, CFG, lambda t: yaml_edit(t, mutate))


def link_arr_tv(ctx, provider):
    """Point bazarr's Sonarr slot at the provider."""
    return _link(ctx, provider, "sonarr")


def unlink_arr_tv(ctx, provider):
    """Clear the Sonarr slot if it still names the provider."""
    _unlink(ctx, provider, "sonarr")


def link_arr_movies(ctx, provider):
    """Point bazarr's Radarr slot at the provider."""
    return _link(ctx, provider, "radarr")


def unlink_arr_movies(ctx, provider):
    """Clear the Radarr slot if it still names the provider."""
    _unlink(ctx, provider, "radarr")


def verify_credentials(ctx):
    """One form login with the stored password; a refusal needs ``config.yaml``'s hash to differ too."""

    def run():
        pw = cv.stored(ctx, "admin_password")
        if pw is None:
            return {}
        raw = ctx.files.read("config", CFG)
        data = yaml_load(raw.decode("utf-8", "replace")) if raw is not None else None
        if not isinstance(data, dict):
            return {"admin_password": cv.unknown("config unreadable")}
        auth, general = data.get("auth") or {}, data.get("general") or {}
        kind, user = auth.get("type"), auth.get("username")
        if kind != "form":
            return {"admin_password": cv.unknown("auth disabled" if not kind else "auth method unsupported")}
        if not isinstance(user, str) or not user:
            return {"admin_password": cv.unknown("no username")}
        base = "/" + str(general.get("base_url") or "").strip("/") if str(general.get("base_url") or "").strip("/") else ""
        r = ctx.http.post(f"{base}/api/system/account?action=login", headers=cv.FORM, auth=True,
                          data=cv.form({"action": "login", "username": user, "password": pw}))  # fmt: skip
        if r.status in (200, 204):
            return {"admin_password": cv.accepted(r.status)}
        # a wrong login answers 401, or 403 "Authentication failed" (current Bazarr); any other 4xx (a CSRF or
        # form error, a rate limit) proves nothing
        if r.status == 401 or (r.status == 403 and r.text.strip().strip("\"").strip().lower() == "authentication failed"):
            same = auth.get("password") == _md5(pw)
            return {"admin_password": cv.unknown("refused but hash matches", r.status) if same else cv.rejected(r.status)}
        return {"admin_password": cv.other(r.status)}

    return cv.guard(("admin_password",), run)
