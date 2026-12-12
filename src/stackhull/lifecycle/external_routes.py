"""External routes: operator-managed edge routes to backends that are not StackHull apps.

An external route is one DNS label served as ``<host>.<edge.domain>`` by the built-in Traefik and
proxied to a LAN backend (a router UI, a hypervisor UI, another host). Rows live in the
``external_routes`` table; this module owns their validation, the CRUD the API, the CLI and the
migration share, the ``external`` edge provider that renders ``dynamic/_external.yml``, and the
``edge.external_routes`` doctor check.

A backend URL is never written to the activity log or to check data: activity carries the
host, the login mode, the enabled flag and the source only.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

from stackhull.apps.registry import PANEL_HOST, RegistryError
from stackhull.core.settings import TRAEFIK_DASHBOARD_HOST
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.db import now_iso
from stackhull.lifecycle import records
from stackhull.render.traefik import EXTERNAL_FILE, ExternalEdge, app_hosts, render_external

log = logging.getLogger(__name__)

AUTH_MODES = ("sso", "none")
SOURCES = ("operator", "migrate")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")  # render.traefik's host label rule
_BAD_CHARS = re.compile(r"[\s`\"'\\<>{}|^\x00-\x1f\x7f]")
_URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)", re.DOTALL)
_MAX_URL = 2048
_NUMERIC = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")  # a label inet_aton would read as a number
_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_ZERO_NET = ipaddress.IPv4Network("0.0.0.0/8")
_BROADCAST = ipaddress.IPv4Address("255.255.255.255")
_HINT = "Fix or remove them in Settings > External routes, or with `cs routes list`."


class ExternalRouteError(ValueError):
    """A field failed validation; ``field`` names it (``host``, ``backend_url``, ``auth``, ``source``)."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


class RouteConflict(Exception):
    """The host is already taken by the panel, an installed app or another external route."""


class RouteNotFound(LookupError):
    """No external route has this host."""


@dataclass(frozen=True)
class ExternalRoute:
    """One stored route."""

    host: str
    backend_url: str
    tls_verify: bool
    auth: str
    enabled: bool
    source: str
    created_at: str
    updated_at: str


# -- validation ---------------------------------------------------------------------------------


def validate_host(host: Any) -> str:
    """Return ``host`` lower-cased if it is one DNS label, else raise ``ExternalRouteError``."""
    h = host.lower() if isinstance(host, str) else ""
    if not _LABEL.fullmatch(h):
        raise ExternalRouteError("host", "the host must be one DNS label: a-z, 0-9 and '-', "
                                         "not starting or ending with '-' (at most 63 characters)")  # fmt: skip
    return h


def _embedded_v4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 address an IPv4-mapped, NAT64 (64:ff9b::/96) or 6to4 address carries."""
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.sixtofour


def _check_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """Refuse an address that is no LAN backend; an IPv6 address carrying an IPv4 one is judged on that too."""
    if isinstance(ip, ipaddress.IPv6Address) and (v4 := _embedded_v4(ip)) is not None:
        _check_ip(v4)
        if ip.ipv4_mapped is not None or ip in _NAT64:
            return  # the wrapper itself is reserved space: the embedded address decides
    zero = isinstance(ip, ipaddress.IPv4Address) and ip in _ZERO_NET
    for refused, what in ((ip.is_unspecified or zero, "an unspecified"), (ip.is_loopback, "a loopback"),
                          (ip.is_link_local, "a link-local"), (ip.is_multicast, "a multicast"),
                          (ip == _BROADCAST, "a broadcast"), (ip.is_reserved, "a reserved")):  # fmt: skip
        if refused:
            raise ExternalRouteError("backend_url", f"{what} address is not allowed as a backend")


def _host_part(name: str) -> str:
    if not name:
        raise ExternalRouteError("backend_url", "the backend URL needs a host")
    try:
        ip = ipaddress.IPv4Address(name)
    except ValueError:
        pass
    else:
        _check_ip(ip)
        return str(ip)
    labels = name.split(".")
    # a numeric or hex last label is an IPv4 address in disguise to inet_aton ("0x7f000001", "127.1")
    if len(name) > 253 or not all(_LABEL.fullmatch(p) for p in labels) or _NUMERIC.fullmatch(labels[-1]):
        raise ExternalRouteError("backend_url", "the backend host must be a DNS name, an IPv4 address "
                                                "or a bracketed IPv6 address")  # fmt: skip
    if "localhost" in (labels[0], labels[-1]):
        raise ExternalRouteError("backend_url", "a loopback address is not allowed as a backend")
    return name


def _split_netloc(netloc: str) -> tuple[str, str | None]:
    """Return the normalised host and the port text (``None`` when absent)."""
    if netloc.startswith("["):
        end = netloc.find("]")
        if end < 0:
            raise ExternalRouteError("backend_url", "the IPv6 address has no closing bracket")
        literal, after = netloc[1:end], netloc[end + 1:]
        try:
            if "%" in literal:
                raise ValueError(literal)
            ip = ipaddress.IPv6Address(literal)
        except ValueError:
            raise ExternalRouteError("backend_url", "the bracketed backend host is not an IPv6 address") from None
        _check_ip(ip)
        if after and not after.startswith(":"):
            raise ExternalRouteError("backend_url", "unexpected text after the IPv6 address")
        return f"[{ip.compressed}]", after[1:] if after else None
    if netloc.count(":") > 1:
        raise ExternalRouteError("backend_url", "an IPv6 backend address must be in brackets")
    name, colon, port = netloc.partition(":")
    return _host_part(name.lower()), port if colon else None


def validate_backend(url: Any) -> str:
    """Return the normalised backend URL (``scheme://host[:port]``) or raise ``ExternalRouteError``.

    ``http``/``https`` only; a DNS name, an IPv4 literal or a bracketed IPv6 literal; an optional
    port 1-65535; no user info, path (``/`` alone is dropped), query or fragment; no whitespace,
    quotes or backticks. Loopback, unspecified (and 0.0.0.0/8), link-local, multicast, broadcast and
    reserved addresses are refused, also inside an IPv4-mapped, NAT64 (64:ff9b::/96) or 6to4
    address; so are ``localhost``/``localhost.*`` and a numeric or hex last label.
    Messages never repeat the URL.
    """
    if not isinstance(url, str) or not url:
        raise ExternalRouteError("backend_url", "a backend URL is required")
    if len(url) > _MAX_URL:
        raise ExternalRouteError("backend_url", f"the backend URL is longer than {_MAX_URL} characters")
    if _BAD_CHARS.search(url):
        raise ExternalRouteError("backend_url", "the backend URL must not contain whitespace, quotes, "
                                                "backticks or control characters")  # fmt: skip
    m = _URL.fullmatch(url)
    if not m:
        raise ExternalRouteError("backend_url", "the backend URL must look like http(s)://host[:port]")
    scheme, netloc, rest = m.group(1).lower(), m.group(2), m.group(3)
    if scheme not in ("http", "https"):
        raise ExternalRouteError("backend_url", "the backend URL scheme must be http or https")
    if "@" in netloc:
        raise ExternalRouteError("backend_url", "the backend URL must not carry user info")
    if "?" in rest or "#" in rest:
        raise ExternalRouteError("backend_url", "the backend URL must not have a query or fragment")
    if rest not in ("", "/"):
        raise ExternalRouteError("backend_url", "the backend URL must not have a path")
    host, port = _split_netloc(netloc)
    if port is not None:
        if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
            raise ExternalRouteError("backend_url", "the backend port must be 1-65535")
        return f"{scheme}://{host}:{int(port)}"
    return f"{scheme}://{host}"


def _check_auth(auth: Any) -> str:
    if auth not in AUTH_MODES:
        raise ExternalRouteError("auth", "the login must be sso or none")
    return auth


# -- storage ------------------------------------------------------------------------------------


def _row(r: sqlite3.Row) -> ExternalRoute:
    return ExternalRoute(r["host"], r["backend_url"], bool(r["tls_verify"]), r["auth"], bool(r["enabled"]),
                         r["source"], r["created_at"], r["updated_at"])  # fmt: skip


def list_routes(db: Any) -> list[ExternalRoute]:
    """Every stored route, by host."""
    return [_row(r) for r in db.connection().execute("SELECT * FROM external_routes ORDER BY host")]


def get_route(db: Any, host: str) -> ExternalRoute | None:
    """Return one route, or ``None``."""
    r = db.connection().execute("SELECT * FROM external_routes WHERE host = ?", (host,)).fetchone()
    return _row(r) if r else None


def stored_hosts(db: Any) -> list[str]:
    """Every stored host, enabled or not (the install guard: an app may not take one)."""
    return [r.host for r in list_routes(db)]


def enabled_hosts(db: Any) -> list[str]:
    """Return the enabled hosts, by name."""
    return [r.host for r in list_routes(db) if r.enabled]


def servable_hosts(rt: Any) -> list[str]:
    """Return the enabled hosts the edge serves (no conflict, still valid): the ``default`` cert covers them."""
    routes = [r for r in list_routes(rt.db) if r.enabled]
    owners = host_owners(rt) if routes else {}
    return [r.host for r in routes if problem(r, owners) is None]


def manifest_hosts(manifest: Any) -> list[str]:
    """Return an app's host labels: its HTTP hosts, then each ``routes.tcp`` ``host_sni`` label (not ``*``)."""
    hosts = list(app_hosts(manifest))
    for r in manifest.routes.tcp:
        if r.host_sni != "*" and r.host_sni not in hosts:
            hosts.append(r.host_sni)
    return hosts


def app_owners(db: Any, registry: Any) -> dict[str, str]:
    """Return ``{label: app_id}`` for every host an installed app serves (``manifest_hosts``)."""
    owners: dict[str, str] = {}
    for app_id in records.installed_apps(db):
        try:
            hosts = manifest_hosts(registry.get(app_id))
        except RegistryError:  # a removed custom app holds no host (install's guard does the same)
            continue
        for h in hosts:
            owners.setdefault(h, app_id)
    return owners


def host_owners(rt: Any) -> dict[str, str]:
    """Return ``{label: owner}`` for every host StackHull itself serves: the panel, then each installed app.

    ``rt`` needs ``settings``, ``db`` and ``registry`` (a check context works; without a registry
    only the panel counts). The registry's reserved ``PANEL_HOST`` is always the panel's. An app's
    hosts include its ``routes.tcp`` SNI labels: a TCP router on that name would shadow the route.
    """
    owners = {rt.settings.edge.panel_host: "the panel"}
    owners.setdefault(PANEL_HOST, "the panel")
    if getattr(rt.settings.edge, "traefik_dashboard", False):  # reserved while the dashboard is on
        owners.setdefault(TRAEFIK_DASHBOARD_HOST, "the Traefik dashboard")
    if getattr(rt, "db", None) is None or getattr(rt, "registry", None) is None:
        return owners
    for h, app_id in app_owners(rt.db, rt.registry).items():
        owners.setdefault(h, app_id)
    return owners


def _record(rt: Any, actor: str, verb: str, r: ExternalRoute) -> None:
    activity.record(rt.db, actor=actor, action=f"edge.external_route.{verb}", target=r.host,
                    detail={"host": r.host, "auth": r.auth, "enabled": r.enabled, "source": r.source})  # fmt: skip


def _trigger(rt: Any) -> None:
    from stackhull.lifecycle.edge import trigger_apply  # edge imports this module

    trigger_apply(rt)


def _held_by_group(rt: Any, host: str) -> str | None:
    """Return ``the group <id>`` when ``host`` is a switch group's name or alias."""
    from stackhull.lifecycle.switch_names import held_hosts  # switch_names imports the render layer

    return held_hosts(rt).get(host) if getattr(rt, "db", None) is not None else None


def create_route(rt: Any, host: str, backend_url: str, *, tls_verify: bool = True, auth: str = "sso",
                 enabled: bool = True, source: str = "operator", actor: str = "operator",
                 trigger: bool = True) -> ExternalRoute:  # fmt: skip
    """Validate and store a new route, record it and queue an edge apply (``trigger``).

    Raises ``ExternalRouteError`` for a bad field and ``RouteConflict`` for a taken host.
    """
    h, url, auth = validate_host(host), validate_backend(backend_url), _check_auth(auth)
    if source not in SOURCES:
        raise ExternalRouteError("source", "the source must be operator or migrate")
    if (who := _held_by_group(rt, h)) is not None:
        raise ExternalRouteError("host", f"the host {h!r} is held by {who}")
    if get_route(rt.db, h) is not None:
        raise RouteConflict(f"host {h!r} is already an external route")
    if (owner := host_owners(rt).get(h)) is not None:
        raise RouteConflict(f"host {h!r} is already used by {owner}")
    now = now_iso()
    route = ExternalRoute(h, url, bool(tls_verify), auth, bool(enabled), source, now, now)
    try:
        with rt.db.transaction() as conn:
            conn.execute(
                "INSERT INTO external_routes (host, backend_url, tls_verify, auth, enabled, source, created_at,"
                " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (h, url, int(route.tls_verify), auth, int(route.enabled), source, now, now),
            )
    except sqlite3.IntegrityError:  # a concurrent create of the same host
        raise RouteConflict(f"host {h!r} is already an external route") from None
    _record(rt, actor, "added", route)
    if trigger:
        _trigger(rt)
    return route


def update_route(rt: Any, host: str, *, backend_url: str | None = None, tls_verify: bool | None = None,
                 auth: str | None = None, enabled: bool | None = None, actor: str = "operator",
                 trigger: bool = True) -> ExternalRoute:  # fmt: skip
    """Change the given fields of a stored route (the host is its identity and never changes).

    An edited route becomes the operator's (``source: operator``), so a migration rollback, which
    deletes only ``source: migrate`` rows, leaves it alone.
    """
    old = get_route(rt.db, host)
    if old is None:
        raise RouteNotFound(f"no external route {host!r}")
    route = ExternalRoute(
        old.host, old.backend_url if backend_url is None else validate_backend(backend_url),
        old.tls_verify if tls_verify is None else bool(tls_verify),
        old.auth if auth is None else _check_auth(auth),
        old.enabled if enabled is None else bool(enabled), "operator", old.created_at, now_iso(),
    )  # fmt: skip
    with rt.db.transaction() as conn:
        conn.execute(
            "UPDATE external_routes SET backend_url = ?, tls_verify = ?, auth = ?, enabled = ?, source = ?,"
            " updated_at = ? WHERE host = ?",
            (route.backend_url, int(route.tls_verify), route.auth, int(route.enabled), route.source,
             route.updated_at, old.host),
        )
    _record(rt, actor, "updated", route)
    if trigger:
        _trigger(rt)
    return route


def delete_route(rt: Any, host: str, *, actor: str = "operator", trigger: bool = True) -> ExternalRoute:
    """Remove a stored route, record it and queue an edge apply."""
    old = get_route(rt.db, host)
    if old is None:
        raise RouteNotFound(f"no external route {host!r}")
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM external_routes WHERE host = ?", (old.host,))
    _record(rt, actor, "removed", old)
    if trigger:
        _trigger(rt)
    return old


def restore_route(rt: Any, route: ExternalRoute, *, actor: str = "system", trigger: bool = True) -> str | None:
    """Put a saved row back as it was; return ``None``, or why it was not (nothing is written then).

    The row goes through the same gates as a new route: valid fields, no group name or alias, no host a StackHull app or
    the panel serves, no route on the host already.
    """
    host = route.host
    why = problem(route, {})  # the saved fields still have to be valid
    if why is None and (who := _held_by_group(rt, host)) is not None:
        why = f"the host {host!r} is held by {who}"
    if why is None and (owner := host_owners(rt).get(host)) is not None:
        why = f"the host {host!r} is used by {owner}"
    if why is not None:
        return why
    try:
        with rt.db.transaction() as conn:
            conn.execute(
                "INSERT INTO external_routes (host, backend_url, tls_verify, auth, enabled, source, created_at,"
                " updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (route.host, route.backend_url, int(route.tls_verify), route.auth, int(route.enabled),
                 route.source, route.created_at, route.updated_at),
            )
    except sqlite3.IntegrityError:
        return f"the host {host!r} has a route again"
    _record(rt, actor, "added", route)
    if trigger:
        _trigger(rt)
    return None


def remove_imported(rt: Any, hosts: list[str]) -> list[str]:
    """Delete the listed hosts whose row is still ``source: migrate`` (a migration rollback); never applies."""
    gone = []
    for h in hosts:
        r = get_route(rt.db, h)
        if r is not None and r.source == "migrate":
            delete_route(rt, h, actor="system", trigger=False)
            gone.append(h)
    return gone


# -- render -------------------------------------------------------------------------------------


def conflict(r: ExternalRoute, owners: dict[str, str]) -> str | None:
    """Return who else serves an enabled route's host, or ``None``; a disabled route serves nothing, so never."""
    return owners.get(r.host) if r.enabled else None


def problem(r: ExternalRoute, owners: dict[str, str]) -> str | None:
    """Return why a stored route cannot be served: a host conflict (enabled routes only) or an invalid field."""
    if (owner := conflict(r, owners)) is not None:
        return f"host is used by {owner}"
    try:
        validate_host(r.host)
        validate_backend(r.backend_url)
        _check_auth(r.auth)
    except ExternalRouteError as exc:
        return str(exc)
    return None


def provider(rt: Any) -> dict[str, bytes]:
    """Render ``dynamic/_external.yml`` for the enabled, servable routes (the ``external`` edge provider).

    Nothing without ``edge.domain`` or an enabled route. A route that collides with the panel or an
    app host, or no longer validates, is skipped and logged: one bad row never fails the edge apply
    (the doctor check reports it).
    """
    if not rt.settings.edge.domain:
        return {}
    routes = [r for r in list_routes(rt.db) if r.enabled]
    owners = host_owners(rt) if routes else {}
    edges = []
    for r in routes:
        if (why := problem(r, owners)) is not None:
            log.warning("external route %s is not served: %s", r.host, why)
            continue
        url = validate_backend(r.backend_url)
        edges.append(ExternalEdge(r.host, url, url.startswith("https://") and not r.tls_verify, r.auth == "sso"))
    data = render_external(rt.settings, edges)
    return {f"dynamic/{EXTERNAL_FILE}": data} if data else {}


# -- doctor -------------------------------------------------------------------------------------


def check_external_routes(ctx: CheckContext) -> CheckResult | None:
    """``fail`` for a stored route that cannot be served, ``warn`` for one without the StackHull login, else ``ok``.

    A host conflict counts for an enabled route only; a disabled one fails on an invalid field alone.
    Host names only: a backend URL never goes into check data.
    """
    if ctx.db is None:
        return None
    rows = list_routes(ctx.db)
    owners = host_owners(ctx)
    failed = [r.host for r in rows if problem(r, owners) is not None]
    open_ = [r.host for r in rows if r.enabled and r.auth == "none"] if ctx.settings.edge.domain else []
    data = {"count": len(rows), "failed": failed, "no_login": open_}
    if failed:
        return CheckResult("edge.external_routes", "fail",
                           f"external route(s) not served (host conflict or invalid backend): {', '.join(failed)}",
                           _HINT, data)  # fmt: skip
    if open_:
        return CheckResult("edge.external_routes", "warn",
                           f"external route(s) reachable from the internet without the StackHull login: {', '.join(open_)}",
                           "Switch them to SSO in Settings > External routes, or `cs routes set <host> --auth sso`.",
                           data)  # fmt: skip
    return CheckResult("edge.external_routes", "ok", f"{len(rows)} external route(s)", data=data)


register_check("edge.external_routes", check_external_routes, order=61, phases=["doctor"])
