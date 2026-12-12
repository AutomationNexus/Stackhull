"""Notification channels: validation, ``notify_channels`` rows, and their secrets.

Secret fields live in the secrets store as ``notify.<channel id>.<field>``; ``config_json``
holds their names, never their values. A secret that is omitted on save keeps its value.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from stackhull.core.db import Database
from stackhull.core.secrets import InvalidSecret, SecretNotFound, SecretStore
from stackhull.notify.events import EVENTS

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
SECURITIES = ("starttls", "tls", "none")
# kind -> (secret fields, required secret fields, public config fields)
KINDS: dict[str, tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = {
    "ntfy": (("topic", "token"), ("topic",), ("server",)),
    "discord": (("webhook",), ("webhook",), ()),
    "telegram": (("token",), ("token",), ("chat_id",)),
    "smtp": (("password",), (), ("host", "port", "security", "username", "from", "to")),
}

# the config fields that say where a send goes (and so where a kept secret goes): changing one needs a re-auth
DESTINATION: dict[str, tuple[str, ...]] = {"ntfy": ("server",), "discord": (), "telegram": ("chat_id",),
                                           "smtp": ("host", "port", "security", "to")}  # fmt: skip


class ChannelError(ValueError):
    """A channel definition is not acceptable (the message never includes a secret)."""


@dataclass(frozen=True)
class Channel:
    """One ``notify_channels`` row; ``secrets`` maps field -> secret name."""

    id: str
    kind: str
    config: dict[str, Any]
    secrets: dict[str, str]
    events: tuple[str, ...]
    enabled: bool = True
    last_result: dict[str, Any] | None = field(default=None, compare=False)


def secret_name(channel_id: str, name: str) -> str:
    """Return the secrets-store name of one channel field."""
    return f"notify.{channel_id}.{name}"


def _check_config(kind: str, cfg: dict[str, Any]) -> dict[str, Any]:
    unknown = set(cfg) - set(KINDS[kind][2])
    if unknown:
        raise ChannelError(f"unknown {kind} field(s): {', '.join(sorted(unknown))}")
    if kind == "ntfy" and cfg.get("server"):
        try:
            scheme = urlparse(str(cfg["server"])).scheme
        except ValueError:  # e.g. "http://[::1": the stdlib refuses the URL
            scheme = ""
        if scheme not in ("http", "https"):
            raise ChannelError("server must be an http(s) URL")
    if kind == "telegram" and not re.match(r"^(-?\d{1,20}|@\w{3,64})$", str(cfg.get("chat_id", ""))):
        raise ChannelError("chat_id must be a number or @name")
    if kind == "smtp":
        if not cfg.get("host") or not cfg.get("from") or not cfg.get("to"):
            raise ChannelError("host, from and to are required")
        if cfg.get("security", "starttls") not in SECURITIES:
            raise ChannelError("security must be starttls, tls or none")
        if cfg.get("security") == "none" and cfg.get("username"):
            raise ChannelError("security none is not allowed with a username")
        port = cfg.get("port")
        if port is not None and (isinstance(port, bool) or not (isinstance(port, int) and 0 < port < 65536)):
            raise ChannelError("port must be 1-65535")
    return dict(cfg)


def _cleartext(server: Any) -> bool:
    if not server:
        return False
    try:
        return urlparse(str(server)).scheme != "https"
    except ValueError:
        return True


def _row(r: Any) -> Channel:
    cfg = json.loads(r["config_json"])
    names = dict(cfg.pop("secrets", {}))
    last = json.loads(r["last_result_json"]) if r["last_result_json"] else None
    return Channel(r["id"], r["kind"], cfg, names, tuple(json.loads(r["events_json"])), bool(r["enabled"]), last)


def needs_reauth(store: SecretStore, old: Channel | None, channel_id: str, kind: str, config: dict[str, Any],
                 secret_values: dict[str, str]) -> bool:  # fmt: skip
    """Say whether a save needs a re-auth: it sets a secret, adopts a stored one, or moves a kept one."""
    if secret_values:
        return True
    if old is None:  # a create with no secret: only a leftover secret under this id would be adopted
        return any(store.exists(secret_name(channel_id, f)) for f in KINDS.get(kind, ((),))[0])
    return kind != old.kind or any(config.get(f) != old.config.get(f) for f in DESTINATION.get(kind, ()))


def get(db: Database, channel_id: str) -> Channel | None:
    """Return the channel, or ``None``."""
    r = db.connection().execute("SELECT * FROM notify_channels WHERE id = ?", (channel_id,)).fetchone()
    return _row(r) if r else None


def all_channels(db: Database) -> list[Channel]:
    """Every channel, sorted by id."""
    return [_row(r) for r in db.connection().execute("SELECT * FROM notify_channels ORDER BY id")]


def save(db: Database, store: SecretStore, channel_id: str, kind: str, config: dict[str, Any],
         events: list[str] | tuple[str, ...], *, enabled: bool = True,
         secret_values: dict[str, str] | None = None) -> Channel:  # fmt: skip
    """Create or replace a channel; ``secret_values`` replaces only the fields it names."""
    if not ID_RE.match(channel_id):
        raise ChannelError("channel id must be lowercase letters, digits and dashes (1-32)")
    if kind not in KINDS:
        raise ChannelError(f"kind must be one of {', '.join(KINDS)}")
    bad = [str(e) for e in events if str(e) not in EVENTS]
    if bad:
        raise ChannelError(f"unknown event(s): {', '.join(sorted(bad))}")
    cfg = _check_config(kind, config)
    fields, required, _ = KINDS[kind]
    given = secret_values or {}
    if set(given) - set(fields):
        raise ChannelError(f"unknown secret field(s): {', '.join(sorted(set(given) - set(fields)))}")
    old = get(db, channel_id)
    # a kind change keeps no secret: ntfy's access token is not a Telegram bot token
    stale = list(old.secrets.values()) if old and old.kind != kind else []
    has = {f for f in fields if f in given or (not stale and store.exists(secret_name(channel_id, f)))}
    missing = [f for f in required if f not in has]
    if missing:
        raise ChannelError(f"missing secret field(s): {', '.join(missing)}")
    if kind == "ntfy" and "token" in has and _cleartext(cfg.get("server")):
        raise ChannelError("an ntfy access token needs an https server")
    for name in stale:
        store.delete(name)
    try:
        for name, value in given.items():
            store.set(secret_name(channel_id, name), value, kind="password" if name == "password" else "token")
    except InvalidSecret:
        raise ChannelError("a secret value is not acceptable") from None
    names = {f: secret_name(channel_id, f) for f in fields if store.exists(secret_name(channel_id, f))}
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO notify_channels(id, kind, config_json, events_json, enabled) VALUES (?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, config_json=excluded.config_json, "
            "events_json=excluded.events_json, enabled=excluded.enabled",
            (channel_id, kind, json.dumps({**cfg, "secrets": names}, sort_keys=True),
             json.dumps(sorted(set(events))), int(enabled)))  # fmt: skip
    return get(db, channel_id)  # type: ignore[return-value]


def delete(db: Database, store: SecretStore, channel_id: str) -> bool:
    """Remove the channel and its secrets; return whether it existed."""
    ch = get(db, channel_id)
    with db.transaction() as conn:
        conn.execute("DELETE FROM notify_channels WHERE id = ?", (channel_id,))
    for name in (ch.secrets.values() if ch else ()):
        store.delete(name)
    return ch is not None


def secret_values(store: SecretStore, channel: Channel) -> dict[str, str]:
    """Reveal the channel's secrets for a send; a missing required one is a ``ChannelError``."""
    out = {}
    for fname, sname in channel.secrets.items():
        try:
            out[fname] = store.get(sname).reveal()
        except SecretNotFound:
            continue
    if [f for f in KINDS[channel.kind][1] if f not in out]:
        raise ChannelError("secret_missing")
    return out


def record_result(db: Database, channel_id: str, ts: str, ok: bool, error_class: str | None,
                  status: int | None) -> None:  # fmt: skip
    """Remember the last outcome for the channel list (class and status only)."""
    result = {"ts": ts, "ok": ok, "error_class": error_class, "status": status}
    with db.transaction() as conn:
        conn.execute("UPDATE notify_channels SET last_result_json = ? WHERE id = ?",
                     (json.dumps(result), channel_id))
