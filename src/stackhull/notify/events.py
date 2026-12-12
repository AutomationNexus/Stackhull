"""The event catalogue (ARCH section 17) and the ``job_failed`` listener.

``emit`` is the public entry point; it rides the ``notify.SINKS`` seam earlier work packages
already call. Messages are built only from each event's allowlisted fields (S18).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from stackhull import notify
from stackhull.core.jobs import JobEvent
from stackhull.core.redaction import redact
from stackhull.notify.transport import Message

log = logging.getLogger(__name__)

HOUR = 3600
FOREVER = None  # in-memory dedup lasts until the daemon restarts
_CLASS = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,39}$")
_CLASS_FIELDS = ("error", "reason")
SPECIFIC = frozenset({"update_failed", "update_rolled_back", "cert_failed", "backup_failed"})


@dataclass(frozen=True)
class EventSpec:
    """One catalogue entry: how it reads, whether it is on by default, what it may carry."""

    name: str
    severity: str  # info | warning | error
    default_on: bool
    fields: tuple[str, ...]  # the allowlist, in body order
    title: str
    key: tuple[str, ...] = ("job_id",)  # fields that identify "the same" event
    window: float | None = FOREVER  # seconds a key stays suppressed; None = until restart


def _e(name: str, severity: str, default_on: bool, title: str, fields: str, key: str = "job_id",
       window: float | None = FOREVER) -> EventSpec:
    return EventSpec(name, severity, default_on, tuple(fields.split()), title, tuple(key.split()), window)


EVENTS: dict[str, EventSpec] = {s.name: s for s in (
    _e("update_available", "info", False, "Update available: {app}", "app container image tag digest version bump",
       "app container digest version"),
    _e("update_digest", "info", True, "Updates: {available} available, {safe} safe",
       "available safe manual week", "week"),  # Phase 4: the weekly digest is one message a week
    _e("update_applied", "info", True, "Update applied: {app}", "app container old new job_id"),
    _e("update_failed", "error", True, "Update failed: {app}", "app error reason job_id"),
    _e("update_rolled_back", "warning", True, "Update rolled back: {app}", "app reason job_id"),
    _e("cert_renewed", "info", True, "Certificate renewed: {name}", "name version job_id", "name version"),
    _e("cert_failed", "error", True, "Certificate failed: {name}", "name job_id", "name", 6 * HOUR),
    _e("cert_verify_failed", "error", True, "Certificate not served: {name}", "name endpoint version job_id",
       "name version endpoint"),
    _e("backup_failed", "error", True, "Backup failed", "app error job_id"),
    _e("health_failed", "error", True, "App unhealthy: {app}", "app container", "app", HOUR),
    _e("docker_unreachable", "error", True, "Docker daemon is unreachable", "state episode", "episode", HOUR),
    _e("link_error", "warning", True, "Link broken: {consumer} to {provider}",
       "consumer provider capability job_id", "consumer provider capability", HOUR),
    _e("app_login_off", "warning", True, "App login is off: {app}", "app", "app", HOUR),
    _e("app_login_ready", "info", False, "App login ready: {app}", "app", "app", HOUR),
    _e("vpn_ipv6_drop", "warning", True, "Tunnel drops IPv6: {tunnel}", "tunnel app", "tunnel"),
    _e("forward_needed", "warning", True, "Port forward needed: {app} {port}/{proto}", "app port proto need",
       "app port proto", 24 * HOUR),
    _e("forward_broken", "warning", True, "Port forward broken: {app} {port}/{proto}", "app port proto break_id",
       "app port proto break_id"),  # break_id = the forward.broken row: each break is sent once
    _e("job_failed", "error", True, "Job failed: {kind}", "kind app job_id"),
    _e("self_update", "info", True, "Stackhull updated", "version", "version"),
    _e("self_update_available", "info", True, "Stackhull {version} is available", "version current bump",
       "version"),  # WP-234: once per version (selfupdate/notices.state also survives a restart)
    _e("vpn_self_heal", "warning", True, "Shared VPN repair started: {tunnel}", "tunnel stuck job_id", "tunnel",
       HOUR),
    _e("vpn_self_heal_gave_up", "error", True, "Shared VPN self-heal gave up: {tunnel}", "tunnel stuck", "tunnel",
       HOUR),
    _e("switch_parked", "info", True, "Switched: {from_app} to {to_app}", "from_app to_app window_end job_id"),
    _e("role_migration_failed", "warning", True, "Stalwart role permissions could not be migrated: {app}",
       "app attempts", "app", 24 * HOUR),  # WP-348b: one per host per day; the doctor keeps showing it
    _e("credential_rejected", "warning", True, "Stored credential refused: {app} {name}", "app name status",
       "app name", 24 * HOUR),  # #31: an automatic credentials check; the value never travels
)}


def _value(key: str, value: Any) -> str | None:
    """Return a short, redacted scalar, or ``None`` when the value must not be sent."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    text = " ".join(redact(str(value)).split())[:120]
    if key in _CLASS_FIELDS and not _CLASS.match(text):
        return "error"  # free text from an exception or an app never goes out
    if text.startswith("sha256:") and len(text) > 19:
        text = text[:19]
    return text or None


def payload(event: str, data: dict[str, Any]) -> dict[str, str]:
    """Return the allowlisted, cleaned fields of ``data`` for ``event``."""
    spec = EVENTS[event]
    out = {}
    for key in spec.fields:
        if key in data and (v := _value(key, data[key])) is not None:
            out[key] = v
    return out


def dedup_key(event: str, fields: dict[str, str]) -> str:
    """Return the identity of one occurrence; a missing ``version`` falls back to the job id."""
    spec = EVENTS[event]
    parts = [fields.get(k) or (f"job:{fields.get('job_id', '')}" if k == "version" else "") for k in spec.key]
    return "|".join(parts)


def build(event: str, data: dict[str, Any], panel_url: str | None = None) -> Message:
    """Title and body from the allowlisted fields only, run through the redactor."""
    spec = EVENTS[event]
    fields = payload(event, data)
    title = spec.title.format_map({**{k: "?" for k in ("app", "name", "kind", "consumer", "provider", "tunnel", "port", "proto")}, **fields})
    body = "\n".join(f"{k}: {v}" for k, v in fields.items())
    return Message(redact(title), redact(body), spec.severity, panel_url)


def emit(event: str, **fields: Any) -> None:
    """Send ``event`` to the registered sinks; returns at once and never raises."""
    try:
        if event not in EVENTS:
            log.warning("unknown notification event %r dropped", event)
            return
        notify.emit(event, **fields)
    except Exception:
        log.exception("emitting %s failed", event)


def job_listener(runner: Any) -> Callable[[JobEvent], None]:
    """Return a ``JobRunner`` listener: one ``job_failed`` per failed job that had no specific event."""

    def listen(ev: JobEvent) -> None:
        if ev.type != "status" or ev.data.get("status") != "failed":
            return  # cancelled and interrupted jobs are not failures to report
        if SPECIFIC & set(ev.data.get("emitted") or ()):
            return
        extra: dict[str, Any] = {}
        try:
            rec = runner.get(ev.job_id)
            extra = {"kind": rec.kind, "app": rec.app_id}
        except Exception:
            log.debug("job %s: record unavailable for job_failed", ev.job_id)
        emit("job_failed", job_id=ev.job_id, **{k: v for k, v in extra.items() if v})

    return listen
