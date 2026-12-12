"""The managed ``ntfy-local`` notification channel: StackHull's own alerts to the bundled ntfy.

Notes
-----
When the ``ntfy`` app is installed, exposed on the domain and has a host, StackHull keeps one ``notify_channels`` row for it
(``ntfy-local``: the app's https URL, the topic ``cs-alerts``, the publish-only token of its ``cs-bot`` user), so the
manager's own events reach the operator's phone without a hand-made channel. The manager is a host daemon and reaches
the app the way a phone does, through its domain (the edge needs hairpin or split DNS for that); the channel's
"Send test" and ``last_result`` show whether it works.

The row is core code and not a hook (a hook has no database access) and has no ``managed_by`` column (that would
need a migration and a UI). So it is an ordinary row that a sync keeps correct: it restores a changed server, topic
or token and a deleted row, never changes ``enabled`` or the chosen ``events`` (the operator's mute and tuning), and
removes the row once the app is gone, off the domain or without a host. Never a tokenless channel and never
``http://`` (``channels.save`` refuses a token over cleartext as well).

Nothing here raises: a failure is logged, so the install, the exposure change and the links sync that call it go on.
"""

from __future__ import annotations

import logging
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity, naming
from stackhull.lifecycle import records
from stackhull.notify import channels
from stackhull.notify.events import EVENTS

log = logging.getLogger(__name__)

APP = "ntfy"
CHANNEL = "ntfy-local"
TOPIC = naming.NTFY_ALERTS  # the cs-bot user may publish to cs-* topics only (apps/ntfy/files/server.yml.j2)
ACTION = "notify.managed"
NOT_INSTALLED = "ntfy is not installed"


def _note(rt: Any, change: str, **detail: str) -> None:
    """Record one activity line, unless the newest one for the channel already says the same."""
    body = {"change": change, **detail}
    last = activity.list_recent(rt.db, 1, action=ACTION, target=CHANNEL)
    if not last or last[0].detail != body:
        activity.record(rt.db, actor="system", action=ACTION, target=CHANNEL, detail=body)


def _server(rt: Any) -> tuple[str | None, str]:
    """Return ``(https url, "")`` when the app is reachable on its domain, else ``(None, why not)``."""
    rec = records.get_app(rt.db, APP)
    if rec is None or not rec.installed:
        return None, NOT_INSTALLED
    if rec.exposure != "domain":
        return None, f"ntfy is exposed on {rec.exposure}, not on the domain"
    from stackhull.lifecycle import edge  # edge imports the lifecycle that calls this module

    try:
        host = edge.app_fqdn(rt, rt.registry.get(APP))
    except RegistryError:
        return None, "ntfy is not in the catalog"
    return (f"https://{host}", "") if host else (None, "no domain is set, so ntfy has no host")


def _in_sync(rt: Any, ch: channels.Channel | None, server: str, token: str) -> bool:
    if ch is None or ch.kind != "ntfy" or ch.config.get("server") != server:
        return False
    try:
        return channels.secret_values(rt.secrets, ch) == {"topic": TOPIC, "token": token}
    except channels.ChannelError:
        return False


def _remove(rt: Any, why: str, *, installed: bool = True) -> str:
    """Delete the row; say why in the activity log (once) when it went, or when the app is there and has none."""
    if channels.delete(rt.db, rt.secrets, CHANNEL):
        _note(rt, "removed", why=why)
        return f"{CHANNEL} removed ({why})"
    if installed:
        _note(rt, "none", why=why)
    return f"no {CHANNEL} channel ({why})"


def _sync(rt: Any) -> str:
    server, why = _server(rt)
    if server is None:
        return _remove(rt, why, installed=why != NOT_INSTALLED)
    try:
        token = rt.secrets.get(f"{APP}.token").reveal()
    except KeyError:  # SecretNotFound: never a tokenless channel
        return _remove(rt, "ntfy has no publish token yet")
    old = channels.get(rt.db, CHANNEL)
    if _in_sync(rt, old, server, token):
        return f"{CHANNEL} is current"
    events = old.events if old else tuple(n for n, spec in EVENTS.items() if spec.default_on)
    channels.save(rt.db, rt.secrets, CHANNEL, "ntfy", {"server": server}, events,
                  enabled=old.enabled if old else True, secret_values={"topic": TOPIC, "token": token})  # fmt: skip
    _note(rt, "restored" if old else "created", server=server)
    return f"{CHANNEL} {'restored' if old else 'created'}"


def sync_ntfy(rt: Any) -> str:
    """Make the ``ntfy-local`` row match the app (create, restore, or remove it); return a line for the job log."""
    try:
        return _sync(rt)
    except Exception as exc:  # the caller's install, edge change or sync must not fail on this
        log.warning("managed ntfy channel: %s: %s", type(exc).__name__, exc)
        return f"{CHANNEL} not synced: {type(exc).__name__}"


def drop_ntfy(rt: Any) -> str:
    """Delete the ``ntfy-local`` row and its secrets (the app is being removed); return a line for the job log."""
    try:
        return _remove(rt, "ntfy was removed", installed=False)
    except Exception as exc:  # never fail a removal on a notification row
        log.warning("managed ntfy channel: %s: %s", type(exc).__name__, exc)
        return f"{CHANNEL} not removed: {type(exc).__name__}"
