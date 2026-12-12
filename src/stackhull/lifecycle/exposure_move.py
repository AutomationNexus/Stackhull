"""Moving an installed app between internal, LAN and domain (WP-261j).

One policy for every app, decided here and never taken from the client: which moves the manifest and the host allow,
which sign-in the app ends up behind, and which risks the operator must have been shown. The route (``app_settings``),
the job (``edge.set_app``) and the CLI all answer from ``plan``, so they cannot disagree. Nothing here writes.

The rules, by the exposure the app lands on:

* ``domain``: an app with no login of its own always gets its SSO mode (the only mode it has). An app with one keeps
  the mode it had when it comes from ``internal`` (the mode was kept for exactly this move), and takes its manifest
  default when it comes from ``lan`` (a LAN port skips Stackhull sign-in, so the stored ``app`` was inert there).
* ``lan``: refused for an app with a web page and no login of its own, whatever the manifest says (a LAN port skips Stackhull
  sign-in, so nothing would stand in front of it). An app with a login of its own runs on it (``auth_mode: app``).
* ``internal``: no route and nothing published; the stored mode is kept for a later move back.

A risky landing (``exposure_default.exposure_risks``) needs the 261g acknowledgement, here as in an install.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from stackhull.lifecycle import exposure_default, status

EXPOSURES = ("internal", "lan", "domain")
SIGNIN_CS, SIGNIN_OWN, SIGNIN_NONE = "cs", "own", "none"  # behind Stackhull sign-in / the app's own login / no sign-in to speak of

NOT_ALLOWED, NEEDS_DOMAIN, LAN_NO_LOGIN = "not_allowed", "needs_domain", "lan_no_login"


class MoveRefused(ValueError):
    """The move cannot be made, whatever the operator acknowledges; ``code`` says why (the route answers 422 on ``exposure``)."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


@dataclass(frozen=True)
class MovePlan:
    """What one move does: where the app goes, the mode it will have there and what the operator must acknowledge."""

    app: str
    exposure_from: str
    exposure_to: str
    auth_from: str
    auth_to: str
    risks: tuple[str, ...]
    signin: str
    # WP-323a: the binds the landing would stop publishing (nonzero only on ``internal``, where they are the risk)
    ports: tuple[Any, ...] = ()

    @property
    def changed(self) -> bool:
        """Report whether the app changes exposure (a plan to the exposure it has is a no-op)."""
        return self.exposure_from != self.exposure_to


def refusal(m: Any, settings: Any, exposure_to: str) -> MoveRefused | None:
    """Return why ``m`` cannot go to ``exposure_to`` whatever is acknowledged, or ``None``.

    The LAN rule is this module's own: it reads ``own_login`` and the web port, never an app id or the manifest's
    ``exposure.allowed``, so it holds for an app whose manifest still lists ``lan`` (WP-261i removes it there).
    """
    if exposure_to not in EXPOSURES or exposure_to not in m.exposure.allowed:
        return MoveRefused(NOT_ALLOWED, f"{m.name}: exposure {exposure_to!r} is not allowed "
                           f"(allowed: {', '.join(m.exposure.allowed)})")  # fmt: skip
    if exposure_to == "domain" and not settings.edge.domain:
        return MoveRefused(NEEDS_DOMAIN, exposure_default.needs_domain_message(m))
    if exposure_to == "lan" and m.http_port and not m.own_login:
        return MoveRefused(LAN_NO_LOGIN, f"{m.name} has no login of its own, and a LAN port skips the Stackhull "
                           "sign-in: put it on your domain, or keep it internal.")  # fmt: skip
    return None


def _legal_auth(m: Any, mode: str) -> str:
    """Return a mode the manifest allows: ``mode`` itself, else the safe one it does allow (WP-261j review #3).

    A stored row can carry a mode a later manifest no longer allows (an ``app`` the schema once accepted, or a
    variant ``effective_auth_mode`` cannot resolve). Moving such an app to ``internal`` keeps the stored mode, and
    the job's own check would refuse the move the panel offered. The SSO mode is the safe side, then ``app``.
    """
    if mode in m.auth_allowed:
        return mode
    if (sso := m.sso_mode) is not None and sso in m.auth_allowed:
        return sso
    return "app" if "app" in m.auth_allowed else m.auth.default


def _auth_to(m: Any, exposure_from: str, stored: str, exposure_to: str) -> str:
    """Return the auth mode ``m`` has on ``exposure_to`` (``stored`` is the mode in force now)."""
    sso = m.sso_mode
    if exposure_to == "domain":
        if not m.own_login:
            return sso or stored  # Stackhull sign-in is the only mode it has
        if sso is None:
            return "app" if "app" in m.auth_allowed else stored  # its own login is the only mode it has
        if exposure_from == "internal" and stored in m.auth_allowed:
            return stored  # kept for this move back
        if m.install_auth is not None and stored in m.auth_allowed:
            # D1: a staged app stays on the mode it has until its setup check is on and the policy switches it; the
            # plan cannot probe here, and the stored mode is the one in force (SSO while setup is unproven)
            return stored
        return m.auth.default
    if exposure_to == "lan" and m.own_login and "app" in m.auth_allowed:
        return "app"  # a LAN port skips Stackhull sign-in: the app's own login is what is there
    return stored


def _signin(m: Any, exposure_to: str, auth: str) -> str:
    if exposure_to == "domain":
        return SIGNIN_OWN if auth == "app" else SIGNIN_CS
    return SIGNIN_OWN if exposure_to == "lan" and m.own_login else SIGNIN_NONE


def plan(m: Any, settings: Any, rec: Any, exposure_to: str) -> MovePlan:
    """Return the move of the installed app ``rec`` to ``exposure_to``; raises ``MoveRefused``.

    Moving to the exposure the app has is a no-op plan (nothing refused, no risk, the mode unchanged), so the row
    of a grandfathered exposure (a ``lan`` that WP-261i took off an app's list) never blocks a later auth change.
    """
    stored = m.effective_auth_mode(rec.auth_mode)
    if exposure_to == rec.exposure:
        return MovePlan(m.id, rec.exposure, rec.exposure, stored, stored, (), _signin(m, rec.exposure, stored))
    if (why := refusal(m, settings, exposure_to)) is not None:
        raise why
    auth = _legal_auth(m, _auth_to(m, rec.exposure, stored, exposure_to))
    ports = exposure_default.internal_ports(m, getattr(rec, "options", None), settings, exposure_to)
    return MovePlan(m.id, rec.exposure, exposure_to, stored, auth,
                    exposure_default.exposure_risks(m, exposure_to, auth, publishes=ports),
                    _signin(m, exposure_to, auth), ports)  # fmt: skip


def require_acknowledged(m: Any, move: MovePlan, acknowledge: Iterable[str], *, settings: Any) -> None:
    """Raise ``LanRiskUnacknowledged`` when ``move`` lands somewhere risky and ``acknowledge`` does not name the app.

    The ports the move would close are the plan's own (computed from the row's stored options), not re-derived.
    """
    if move.changed:
        exposure_default.require_acknowledged([(m, move.exposure_to, move.auth_to, None)], acknowledge,
                                              settings=settings, publishes={m.id: move.ports})  # fmt: skip


def _forward(m: Any, container: str, container_port: int, proto: str) -> str | None:
    """Return the manifest ``forward`` of a published port (``None`` for an operator bind the manifest does not list)."""
    spec = getattr(m, "all_containers", {}).get(container)
    for p in getattr(spec, "ports", ()):
        if p.container == container_port and p.proto == proto:
            return p.forward
    return None


def _port_record(m: Any, row: dict[str, Any], *, families: list[str] | None = None) -> dict[str, Any]:
    """Return one port element (``{container, container_port, proto, host_port, forward}``; ``legacy_ports`` adds families)."""
    out = {"container": row["container"], "container_port": row["container_port"], "proto": row["proto"],
           "host_port": row["host_port"],
           "forward": _forward(m, row["container"], row["container_port"], row["proto"])}  # fmt: skip
    if families is not None:
        out["families"] = families
    return out


def _published(m: Any, options: Any, settings: Any, exposure: str, *, publish_legacy: bool) -> list[dict[str, Any]]:
    """Return the ports a landing at ``exposure`` publishes (one per port, not per family); ``[]`` for a bad entry."""
    from stackhull.lifecycle import alloc  # status (imported here) imports alloc

    try:
        binds = alloc.desired_binds(m, options or {}, exposure, settings, publish_legacy=publish_legacy)
    except (alloc.PortError, KeyError, TypeError, ValueError, AttributeError):
        return []
    out: dict[tuple[str, int, str, int], dict[str, Any]] = {}
    for b in binds:  # a bind per address family: the port is listed once
        row = {"container": b.container, "container_port": b.container_port, "proto": b.proto, "host_port": b.host_port}
        out.setdefault((b.container, b.container_port, b.proto, b.host_port), _port_record(m, row))
    return list(out.values())


def _would_close(m: Any, current: list[dict[str, Any]], published: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the current port rows the landing no longer publishes (a row per port, one family listed once)."""
    keep = {(p["container"], p["container_port"], p["proto"]) for p in published}
    out, seen = [], set()
    for row in current:
        key = (row["container"], row["container_port"], row["proto"])
        if key in keep or key in seen:
            continue
        seen.add(key)
        out.append(_port_record(m, row))
    return out


def _legacy_ports(m: Any, current: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the grandfathered published ports of an app, ``families`` grouped (WP-323a)."""
    grouped: dict[tuple[str, int, str, Any], list[str]] = {}
    for row in current:
        grouped.setdefault((row["container"], row["container_port"], row["proto"], row["host_port"]),
                           []).append(row["family"])  # fmt: skip
    return [_port_record(m, {"container": k[0], "container_port": k[1], "proto": k[2], "host_port": k[3]},
                         families=sorted(set(fams))) for k, fams in grouped.items()]  # fmt: skip


def view(rt: Any, m: Any, rec: Any) -> dict[str, Any]:
    """Return what the Address control shows: the app's exposure and, for each exposure it can have, the move's plan.

    A refused option carries ``refusal`` (its ``code`` and sentence) and no plan; the current exposure is always
    listed, even when the manifest no longer allows it, so the control can show where the app is. Each option also
    says which ports it publishes and which of the current ones it would close (WP-323a), so a move to ``internal``
    shows the closed ports before the operator acknowledges them; the top level lists the grandfathered ports.
    """
    from stackhull.lifecycle import alloc  # status (imported here) imports alloc

    stored = m.effective_auth_mode(rec.auth_mode)
    current = alloc.save_rows(rt.db, m.id)["ports"]
    legacy = bool(getattr(rec, "publish_legacy", False))
    shown = [e for e in EXPOSURES if e in m.exposure.allowed or e == rec.exposure]
    options = []
    for exposure in shown:
        out: dict[str, Any] = {"exposure": exposure, "current": exposure == rec.exposure, "refusal": None,
                               "refusal_code": None, "auth_mode": stored, "signin": _signin(m, exposure, stored),
                               "risks": [], "messages": {}, "url": None, "lan_port": None,
                               "published": [], "would_close": []}  # fmt: skip
        try:
            move = plan(m, rt.settings, rec, exposure)
        except MoveRefused as exc:
            out.update(refusal=str(exc), refusal_code=exc.code)
        else:
            out.update(auth_mode=move.auth_to, signin=move.signin, risks=list(move.risks),
                       messages=exposure_default.risk_messages(m, exposure, move.auth_to, publishes=move.ports)
                       if move.changed else {})  # fmt: skip
            # a landing keeps the grandfather flag only where the app already is; a move clears it (ports follow exposure)
            published = _published(m, rec.options, rt.settings, exposure,
                                   publish_legacy=legacy and exposure == rec.exposure)  # fmt: skip
            out.update(published=published, would_close=_would_close(m, current, published))
        out.update(status.app_links(rt, m, exposure, rec.options))
        options.append(out)
    return {"app": m.id, "exposure": rec.exposure, "auth_mode": stored, "domain": bool(rt.settings.edge.domain),
            "publish_legacy": legacy, "legacy_ports": _legacy_ports(m, current) if legacy else [],
            "options": options}  # fmt: skip
