"""Jackett hooks: key readback, the seeded admin password and the FlareSolverr slot."""

from __future__ import annotations

import hashlib
import json

from stackhull.lifecycle.hooks import LinkFailed, ManagedRef, SlotConflict
from stackhull.links.formats import edit_config, wait_for_config
from stackhull.links.harvest import ensure_secret

CFG = "Jackett/ServerConfig.json"


def _load(text):
    data = json.loads(text.lstrip("﻿"))
    if not isinstance(data, dict):
        raise ValueError("the root is not an object")
    return data


def _hash(password, key):
    """Jackett's format: lowercase hex SHA-512 of UTF-16LE(password + APIKey)."""
    return hashlib.sha512((password + key).encode("utf-16-le")).hexdigest()


def _edit(mutate):
    def edit(text):
        data = _load(text)
        before = json.dumps(data, sort_keys=True)
        mutate(data)
        return text if json.dumps(data, sort_keys=True) == before else json.dumps(data, indent=2)

    return edit


def harvest(ctx):
    """Preseed ``admin_password``, read ``api_key`` back, or rewrite the hash on rotate."""
    if ctx.stage == "preseed":
        ensure_secret(ctx, "admin_password", kind="password")
        return
    raw = wait_for_config(ctx, CFG)
    data = _load(raw.decode("utf-8", "replace"))
    if ctx.stage == "readback":
        if not data.get("APIKey"):
            raise LinkFailed(f"{CFG} has no APIKey")
        ctx.secrets.put("api_key", str(data["APIKey"]))
    elif ctx.stage == "rotate":  # the app is already stopped
        data["AdminPassword"] = _hash(ctx.secrets.get("admin_password").reveal(), str(data.get("APIKey", "")))
        ctx.files.write("config", CFG, json.dumps(data, indent=2).encode("utf-8"))


def configure(ctx):
    """Seed the admin password while none is set."""
    pw = ctx.secrets.get("admin_password").reveal()

    seen = {}

    def mutate(d):
        seen["ours"] = not d.get("AdminPassword") or d.get("AdminPassword") == _hash(pw, str(d.get("APIKey", "")))
        if not d.get("AdminPassword"):
            d["AdminPassword"] = _hash(pw, str(d.get("APIKey", "")))

    edit_config(ctx, CFG, _edit(mutate))
    if seen.get("ours", True):  # ours, or seeded now
        ctx.secrets.applied("admin_password")
    else:
        ctx.secrets.kept("admin_password")


def login_check(ctx):
    """``on`` when an admin password is set, ``off`` when empty, ``unknown`` when the file cannot be read."""
    raw = ctx.files.read("config", CFG)
    try:
        data = _load(raw.decode("utf-8", "replace")) if raw is not None else None
    except ValueError:
        data = None
    if data is None:
        return "unknown"
    return "on" if data.get("AdminPassword") else "off"


def link_cf_solver(ctx, provider):
    """Set ``FlareSolverrUrl`` to the solver when it is empty or already names a solver alias."""
    url = f"http://{provider.alias}:{provider.port or 8191}/"

    def mutate(d):
        cur = str(d.get("FlareSolverrUrl") or "")
        if cur and cur != url and not _solver(cur):
            raise SlotConflict(f"jackett's FlareSolverrUrl is {cur}")
        d["FlareSolverrUrl"] = url

    edit_config(ctx, CFG, _edit(mutate))
    return [ManagedRef("config", "FlareSolverrUrl", provider.alias)]


def _solver(url):
    host = url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    return host in ("flaresolverr", "byparr")


def unlink_cf_solver(ctx, provider):
    """Clear ``FlareSolverrUrl`` if it still names a solver alias."""

    def mutate(d):
        if _solver(str(d.get("FlareSolverrUrl") or "")):
            d["FlareSolverrUrl"] = ""

    edit_config(ctx, CFG, _edit(mutate))
