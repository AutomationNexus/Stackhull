"""Pure render of Traefik's static config and dynamic files.

Nothing here touches Docker, the network or the disk. Every dynamic file is a pydantic model
validated before use, and ``render_edge`` returns the whole file set or raises
``EdgeRenderError``: a partial set is never returned, because Traefik can reject a whole
directory update over one bad file. Output is deterministic (sorted keys, LF).
"""

# Field names mirror Traefik's camelCase schema.
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError, model_validator

from stackhull.apps.manifest import AppManifest
from stackhull.core.settings import PING_PORT, TRAEFIK_DASHBOARD_HOST, Settings
from stackhull.net.network import trusted_cidrs
from stackhull.core import naming

__all__ = [
    "DASHBOARD_FILE",
    "DASHBOARD_ROUTER",
    "AppEdge",
    "ExternalEdge",
    "EdgeRender",
    "EdgeRenderError",
    "app_hosts",
    "dashboard_on",
    "raw_entrypoint",
    "raw_host_port",
    "render_edge",
    "render_external",
    "render_static",
    "render_tcp",
    "tcp_in_use",
]

STATIC_FILE = "static.yml"
# The two public HTTP entrypoints read a request for at most this long and keep an idle connection this long. Traefik's
# own defaults (60 s read, 180 s idle) end a large upload that outlasts a minute (a video sent to Immich) with a 499.
RESPONDING_TIMEOUTS = {"readTimeout": "600s", "idleTimeout": "600s"}
MIDDLEWARES_FILE = "_middlewares.yml"
HSTS_NAME = naming.EDGE_HSTS
HSTS_SECONDS = 31536000  # Traefik adds the header on TLS requests only, so the plain-http entrypoint never carries it
_HSTS = naming.file_ref(HSTS_NAME)
_SSO_REF = naming.file_ref(naming.EDGE_SSO)
_STRIP_REF = naming.file_ref(naming.EDGE_STRIP)
PING_ALLOW = naming.file_ref(naming.EDGE_PING_ALLOW)
_LOOPBACK = ("127.0.0.1/32", "::1/128")
EDGE_FILE = "_edge.yml"
TCP_FILE = "_tcp.yml"
EXTERNAL_FILE = "_external.yml"
DASHBOARD_FILE = "_dashboard.yml"  # rendered only while edge.traefik_dashboard is on
DASHBOARD_ROUTER = naming.EDGE_TRAEFIK_DASHBOARD
HTTP_ENTRYPOINTS = ("web", "websecure")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_BAD_PATH = re.compile(r"[`\"'\\\s\x00-\x1f\x7f]")
_ACME_PREFIX = "/.well-known/acme-challenge/"


class EdgeRenderError(ValueError):
    """An input would render an unsafe or invalid edge; the message names the app and field."""


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ForwardAuth(_M):
    """The forwardAuth middleware."""

    address: str
    trustForwardHeader: bool
    authResponseHeaders: tuple[str, ...]


class RedirectScheme(_M):
    """The https redirect middleware."""

    scheme: str
    port: str | None = None


class IPAllowList(_M):
    """The source filter of the ``ping`` entrypoint: the TCP peer, never a forwarded header."""

    sourceRange: tuple[str, ...]


class Headers(_M):
    """The response-header middleware: HSTS only, never ``includeSubdomains`` or ``preload``."""

    stsSeconds: int


class Middleware(_M):
    """One middleware; exactly one kind."""

    forwardAuth: ForwardAuth | None = None
    redirectScheme: RedirectScheme | None = None
    ipAllowList: IPAllowList | None = None
    headers: Headers | None = None

    @model_validator(mode="after")
    def _one(self) -> Middleware:
        kinds = (self.forwardAuth, self.redirectScheme, self.ipAllowList, self.headers)
        if sum(m is not None for m in kinds) != 1:
            raise ValueError("a middleware needs exactly one kind")
        return self


class Router(_M):
    """One HTTP router."""

    entryPoints: tuple[str, ...]
    rule: str
    service: str
    priority: int | None = None
    middlewares: tuple[str, ...] | None = None
    tls: dict[str, Any] | None = None


class Server(_M):
    """One backend URL."""

    url: str


class LoadBalancer(_M):
    """A load balancer with a single server."""

    servers: tuple[Server, ...]
    serversTransport: str | None = None


class Service(_M):
    """One HTTP service."""

    loadBalancer: LoadBalancer


class ServersTransport(_M):
    """A per-app backend transport."""

    insecureSkipVerify: bool


class Http(_M):
    """The subset of Traefik's ``http`` section used here."""

    routers: dict[str, Router] = {}
    services: dict[str, Service] = {}
    middlewares: dict[str, Middleware] = {}
    serversTransports: dict[str, ServersTransport] = {}


class TcpRouter(_M):
    """One TCP router."""

    entryPoints: tuple[str, ...]
    rule: str
    service: str
    tls: dict[str, Any] | None = None


class TcpServer(_M):
    """One backend ``host:port``."""

    address: str


class TcpLoadBalancer(_M):
    """A TCP load balancer with a single server."""

    servers: tuple[TcpServer, ...]
    serversTransport: str | None = None


class TcpService(_M):
    """One TCP service."""

    loadBalancer: TcpLoadBalancer


class ProxyProtocol(_M):
    """PROXY protocol towards the backend."""

    version: int


class TcpTransport(_M):
    """A per-route TCP backend transport (Traefik v3.7: PROXY v2 lives here)."""

    proxyProtocol: ProxyProtocol


class Tcp(_M):
    """The subset of Traefik's ``tcp`` section used here."""

    routers: dict[str, TcpRouter] = {}
    services: dict[str, TcpService] = {}
    serversTransports: dict[str, TcpTransport] = {}


class DynamicFile(_M):
    """One dynamic file."""

    http: Http = Http()
    tcp: Tcp = Tcp()


@dataclass(frozen=True)
class AppEdge:
    """One installed app as the edge sees it.

    ``cert_domain`` is the base domain of the certificate the app is assigned to:
    ``None`` means the panel's ``edge.domain``. The panel host always stays on ``default``.
    """

    manifest: AppManifest
    exposure: str
    auth_mode: str
    cert_domain: str | None = None
    extra_hosts: tuple[str, ...] = ()  # group name and aliases, labels on the same domain


@dataclass(frozen=True)
class EdgeRender:
    """The rendered file set (relative paths, ``static.yml`` and ``dynamic/*``) and what waits."""

    files: Mapping[str, bytes]
    pending: tuple[str, ...]  # app ids with exposure ``domain`` and no ``edge.domain`` yet


def _dump(obj: Any) -> bytes:
    return yaml.safe_dump(obj, sort_keys=True, default_flow_style=False, width=4096).encode()


def _label(value: str, what: str) -> str:
    if not _LABEL.fullmatch(value):
        raise EdgeRenderError(f"{what}: {value!r} is not a lower-case LDH host label")
    return value


def _domain(settings: Settings) -> str:
    domain = settings.edge.domain or ""
    for part in domain.split("."):
        _label(part, "edge.domain")
    return domain


def _app_domain(app: AppEdge, fallback: str) -> str:
    """Return the base domain an app's host rule is built on (its certificate's, else ``edge.domain``)."""
    if not app.cert_domain or app.cert_domain == fallback:
        return fallback
    for part in app.cert_domain.split("."):
        _label(part, f"{app.manifest.id}: certificate base domain")
    return app.cert_domain


def app_hosts(manifest: AppManifest) -> list[str]:
    """Host labels of an app: its route host, then ``routes.http.additional_hosts``."""
    http = manifest.routes.http
    extra = http.additional_hosts if http else ()
    return [manifest.http_host, *extra]


def _tcp_routes(apps: Sequence[AppEdge]) -> list[tuple[AppManifest, Any]]:
    return [(a.manifest, r) for a in sorted(apps, key=lambda a: a.manifest.id)
            if a.exposure == "domain" for r in a.manifest.routes.tcp]  # fmt: skip


def raw_entrypoint(m: AppManifest, r: Any) -> str:
    """Return a raw route's own Traefik entrypoint name: ``<app>-<name>``."""
    return f"{m.id}-{r.name}"


def raw_host_port(settings: Settings, m: AppManifest, r: Any) -> int:
    """Return the host port a raw route is published on: the operator's ``edge.tcp_entrypoints`` entry, else ``host_port``."""
    return settings.edge.tcp_entrypoints.get(raw_entrypoint(m, r), r.host_port)


def _raw_routes(settings: Settings, apps: Sequence[AppEdge]) -> list[tuple[AppManifest, Any]]:
    """Return the raw routes that render now.

    Only while ``edge.raw_tcp`` is on, the app is on the domain and its effective auth mode is ``app`` (a raw
    route has no StackHull sign-in, so its own login is the only gate).
    """
    if not settings.edge.raw_tcp:
        return []
    return [(a.manifest, r) for a in sorted(apps, key=lambda a: a.manifest.id)
            if a.exposure == "domain" and a.manifest.effective_auth_mode(a.auth_mode) == "app"
            for r in a.manifest.raw_tcp]  # fmt: skip


def tcp_in_use(settings: Settings, apps: Sequence[AppEdge]) -> dict[str, int]:
    """Return ``{entrypoint: port}`` for the TCP entrypoints the rendered routes use (``routes.tcp`` and ``raw_tcp``)."""
    named = settings.edge.tcp_entrypoints
    out = {r.entrypoint: named[r.entrypoint] for _, r in _tcp_routes(apps) if r.entrypoint in named}
    out.update({raw_entrypoint(m, r): raw_host_port(settings, m, r) for m, r in _raw_routes(settings, apps)})
    return dict(sorted(out.items()))


def dashboard_on(settings: Settings) -> bool:
    """Whether the Traefik dashboard is rendered: the setting is on and a domain is set."""
    return bool(settings.edge.traefik_dashboard and settings.edge.domain)


def render_static(settings: Settings, tcp: Mapping[str, int] | None = None) -> bytes:
    """Render ``static.yml``: no Docker provider, no API, no dashboard, Prometheus metrics on ``ping``.

    ``web`` and ``websecure`` carry ``RESPONDING_TIMEOUTS``; ``ping`` and the TCP entrypoints keep Traefik's own.

    ``tcp`` is ``tcp_in_use``: only entrypoints some app uses are opened. With ``edge.traefik_dashboard``
    on (and a domain) the only addition is ``api: {dashboard: true}``: never ``insecure`` (which would open
    ``:8080``), never ``debug``, no new entrypoint; the API is reachable only through ``_dashboard.yml``.
    """
    def entry(address: str) -> dict[str, Any]:  # a fresh dict each: no YAML anchors
        return {
            "address": address,
            "forwardedHeaders": {"trustedIPs": trusted_cidrs(settings)},
            "transport": {"respondingTimeouts": dict(RESPONDING_TIMEOUTS)},
        }

    api = {"api": {"dashboard": True}} if dashboard_on(settings) else {}
    return _dump(
        {
            **api,
            "entryPoints": {
                # /ping and /metrics answer loopback, the core gateways and ``cs-observe`` only
                "ping": {"address": f":{PING_PORT}", "http": {"middlewares": [PING_ALLOW]}},
                "web": entry(":80"),
                "websecure": entry(":443"),
                **{n: {"address": f":{p}"} for n, p in sorted((tcp or {}).items())},
            },
            "global": {"checkNewVersion": False, "sendAnonymousUsage": False},
            "log": {"level": "ERROR"},
            # Prometheus text on the internal ``ping`` entrypoint (``/metrics`` beside ``/ping``), never
            # published on the host. Router names carry the operator's hostnames, so only service labels are on.
            "metrics": {"prometheus": {
                "entryPoint": "ping", "addRoutersLabels": False, "addServicesLabels": True,
            }},
            "ping": {"entryPoint": "ping"},
            "providers": {"file": {"directory": "/etc/traefik/dynamic", "watch": True}},
        }
    )


def _middlewares(settings: Settings, manager: tuple[str, int], ping_sources: Sequence[str] = ()) -> DynamicFile:
    base = f"http://{manager[0]}:{manager[1]}/api/auth/verify"

    def auth(address: str) -> Middleware:
        return Middleware(
            forwardAuth=ForwardAuth(
                address=address, trustForwardHeader=False, authResponseHeaders=("Cookie",)
            )
        )

    port = settings.edge.https_port
    redirect = RedirectScheme(scheme="https", port=None if port == 443 else str(port))
    return DynamicFile(
        http=Http(
            middlewares={
                naming.EDGE_SSO: auth(base),
                naming.EDGE_STRIP: auth(base + "?mode=strip"),
                naming.EDGE_HTTPS_REDIRECT: Middleware(redirectScheme=redirect),
                HSTS_NAME: Middleware(headers=Headers(stsSeconds=HSTS_SECONDS)),
                PING_ALLOW.partition("@")[0]: Middleware(
                    ipAllowList=IPAllowList(sourceRange=tuple(sorted({*_LOOPBACK, *ping_sources})))
                ),
            }
        )
    )


def _edge(settings: Settings, manager: tuple[str, int]) -> DynamicFile:
    panel = _label(settings.edge.panel_host, "edge.panel_host")
    return DynamicFile(
        http=Http(
            routers={
                naming.EDGE_REDIRECT: Router(
                    entryPoints=("web",), rule="PathPrefix(`/`)", priority=1,
                    middlewares=(naming.file_ref(naming.EDGE_HTTPS_REDIRECT),), service="noop@internal",
                ),
                naming.EDGE_ACME: Router(
                    entryPoints=("web",), rule=f"PathPrefix(`{_ACME_PREFIX}`)",
                    priority=10000, service=naming.file_ref(naming.EDGE_MANAGER),
                ),
                naming.EDGE_PANEL: Router(
                    entryPoints=("websecure",), rule=f"Host(`{panel}.{_domain(settings)}`)",
                    service=naming.file_ref(naming.EDGE_MANAGER), tls={}, middlewares=(_HSTS,),
                ),
            },
            services={naming.EDGE_MANAGER: _service(f"http://{manager[0]}:{manager[1]}")},
        )
    )


def _dashboard(settings: Settings) -> DynamicFile:
    """Return the one router to ``api@internal``: ``traefik.<domain>`` on HTTPS behind ``cs-sso`` alone."""
    return DynamicFile(
        http=Http(
            routers={
                DASHBOARD_ROUTER: Router(
                    entryPoints=("websecure",), rule=f"Host(`{TRAEFIK_DASHBOARD_HOST}.{_domain(settings)}`)",
                    priority=100, tls={}, middlewares=(_HSTS, _SSO_REF), service="api@internal",
                ),
            }
        )
    )


def _service(url: str, transport: str | None = None) -> Service:
    return Service(
        loadBalancer=LoadBalancer(servers=(Server(url=url),), serversTransport=transport)
    )


def _bypass_rule(app: AppEdge, hosts: str) -> str:
    parts = []
    for path in app.manifest.auth.bypass_paths:
        base = path.rstrip("/")
        # "/", "//" and the like would collapse to PathPrefix(`/`) and bypass the whole host
        if not path.startswith("/") or not base or _BAD_PATH.search(path):
            raise EdgeRenderError(f"{app.manifest.id}: auth.bypass_paths {path!r} is not allowed")
        parts += [f"Path(`{base}`)", f"PathPrefix(`{base}/`)"]
    host = f"({hosts})" if " || " in hosts else hosts
    return f"{host} && ({' || '.join(parts)})"


def _app_file(app: AppEdge, domain: str) -> DynamicFile:
    m = app.manifest
    mode = m.effective_auth_mode(app.auth_mode)  # an older SSO variant resolves to the app's SSO mode
    if mode not in m.auth_allowed:
        raise EdgeRenderError(f"{m.id}: auth mode {mode!r} is not allowed")
    port = m.http_port
    if port is None:
        raise EdgeRenderError(f"{m.id}: no HTTP port to route to")
    http = m.routes.http
    scheme = http.backend_scheme if http else "http"
    insecure = scheme == "https" and not (http.tls_verify if http else True)
    transport = f"app-{m.id}" if insecure else None
    hosts = " || ".join(
        f"Host(`{_label(h, f'{m.id}: routes.http.host')}.{domain}`)" for h in [*app_hosts(m), *app.extra_hosts]
    )
    name = f"app-{m.id}"
    guard = _STRIP_REF if mode == "app" else _SSO_REF
    routers = {
        name: Router(
            entryPoints=("websecure",), rule=hosts, priority=100, tls={},
            middlewares=(_HSTS, guard), service=f"{name}@file",
        )
    }
    if mode == "sso+bypass" and m.auth.bypass_paths:
        routers[f"{name}-bypass"] = Router(
            entryPoints=("websecure",), rule=_bypass_rule(app, hosts), priority=200, tls={},
            middlewares=(_HSTS, _STRIP_REF), service=f"{name}@file",
        )
    return DynamicFile(
        http=Http(
            routers=routers,
            services={name: _service(f"{scheme}://{m.id}:{port}", f"{name}@file" if transport else None)},
            serversTransports={transport: ServersTransport(insecureSkipVerify=True)} if transport else {},
        )
    )


def _check_raw_ports(settings: Settings, raw: Sequence[tuple[AppManifest, Any]]) -> None:
    """Refuse a raw route's host port that another part of the edge already listens on."""
    seen: dict[int, str] = {}
    for m, r in raw:
        who, ep = f"{m.id}: raw_tcp {r.name}", raw_entrypoint(m, r)
        port = raw_host_port(settings, m, r)
        if port == settings.edge.http_port:
            raise EdgeRenderError(f"{who}: host port {port} is edge.http_port")
        if port == settings.edge.https_port:
            raise EdgeRenderError(f"{who}: host port {port} is edge.https_port")
        if port == PING_PORT:  # the ``ping`` entrypoint (render_static)
            raise EdgeRenderError(f"{who}: host port {port} is Traefik's ping entrypoint")
        for name, other in settings.edge.tcp_entrypoints.items():
            if name != ep and other == port:
                raise EdgeRenderError(f"{who}: host port {port} is the {name} entrypoint")
        if port in seen:
            raise EdgeRenderError(f"{who}: host port {port} is already claimed by {seen[port]}")
        seen[port] = who


def check_raw_route_ports(settings: Settings, apps: Sequence[AppEdge]) -> None:
    """Raise ``EdgeRenderError`` when a raw route that renders now has a host port the edge already uses.

    The same rule ``render_tcp`` applies, so a settings save can refuse the conflict before it is stored.
    """
    _check_raw_ports(settings, _raw_routes(settings, apps))


def render_tcp(settings: Settings, apps: Sequence[AppEdge]) -> bytes | None:
    """Render ``dynamic/_tcp.yml`` from every routed app's ``routes.tcp`` and ``raw_tcp``, or ``None`` without any.

    Raises ``EdgeRenderError`` for a route Traefik would misroute: ``HostSNI(*)`` on an entrypoint
    that also carries HTTP routers or other TCP routers (Traefik then waits for a TLS ClientHello,
    which stalls a server-first protocol), a named SNI without TLS, an unknown entrypoint, two
    routes on one entrypoint and SNI, or a raw route whose host port is already taken. A raw route
    renders only while its app's effective auth mode is ``app``: with the StackHull sign-in on it
    would otherwise be public.
    """
    routes, raw = _tcp_routes(apps), _raw_routes(settings, apps)
    if not routes and not raw or not settings.edge.domain:
        return None
    _check_raw_ports(settings, raw)
    domain, tcp = _domain(settings), Tcp(routers={}, services={}, serversTransports={})
    named, seen = settings.edge.tcp_entrypoints, {}
    for m, r in routes:
        who = f"{m.id}: routes.tcp {r.entrypoint}"
        if r.entrypoint not in named and r.entrypoint != "websecure":
            raise EdgeRenderError(f"{who}: unknown entrypoint (edge.tcp_entrypoints: {sorted(named)})")
        if r.host_sni == "*" and (r.entrypoint in HTTP_ENTRYPOINTS):
            raise EdgeRenderError(f"{who}: HostSNI(*) would take every connection from the HTTP routers")
        if r.tls == "none" and r.host_sni != "*":
            raise EdgeRenderError(f"{who}: tls none cannot be routed by SNI; host_sni must be \"*\"")
        rule = "HostSNI(`*`)" if r.host_sni == "*" else f"HostSNI(`{_label(r.host_sni, who + ' host_sni')}.{domain}`)"
        name = f"{m.id}-tcp-{r.entrypoint}"
        if (r.entrypoint, r.host_sni) in seen or name in tcp.routers:
            raise EdgeRenderError(f"{who}: already claimed by {seen.get((r.entrypoint, r.host_sni), m.id)}")
        seen[r.entrypoint, r.host_sni] = m.id
        transport = f"{name}@file" if r.proxy_protocol == 2 else None
        if transport:
            tcp.serversTransports[name] = TcpTransport(proxyProtocol=ProxyProtocol(version=2))
        tcp.services[name] = TcpService(loadBalancer=TcpLoadBalancer(
            servers=(TcpServer(address=f"{m.id}:{r.port}"),), serversTransport=transport))
        tls = {"passthrough": True} if r.tls == "passthrough" else {} if r.tls == "terminate" else None
        tcp.routers[name] = TcpRouter(entryPoints=(r.entrypoint,), rule=rule, service=name, tls=tls)
    for m, r in raw:  # a client-facing raw route: its own entrypoint, never PROXY protocol, the app keeps TLS
        who, ep = f"{m.id}: raw_tcp {r.name}", raw_entrypoint(m, r)
        rule = "HostSNI(`*`)" if r.host_sni == "*" else f"HostSNI(`{_label(r.host_sni, who + ' host_sni')}.{domain}`)"
        name = f"app-{m.id}-raw-{r.name}"
        if (ep, r.host_sni) in seen or name in tcp.routers:
            raise EdgeRenderError(f"{who}: already claimed by {seen.get((ep, r.host_sni), m.id)}")
        seen[ep, r.host_sni] = m.id
        tcp.services[name] = TcpService(loadBalancer=TcpLoadBalancer(servers=(TcpServer(address=f"{m.id}:{r.port}"),)))
        tls = {"passthrough": True} if r.tls == "passthrough" else {} if r.tls == "terminate" else None
        tcp.routers[name] = TcpRouter(entryPoints=(ep,), rule=rule, service=name, tls=tls)
    for ep in sorted({e for e, sni in seen if sni == "*"}):
        if others := sorted({seen[e, sni] for e, sni in seen if e == ep and sni != "*"}):
            raise EdgeRenderError(f"{seen[ep, '*']}: routes.tcp {ep}: HostSNI(*) must be alone on its entrypoint, "
                                  f"but {', '.join(others)} routes it by SNI")  # fmt: skip
    return _file_bytes(DynamicFile(tcp=tcp))


def _ref(name: str) -> str:
    return name.removesuffix("@file")


def _validate_set(files: Mapping[str, DynamicFile]) -> None:
    """Cross-file checks: global names are unique and every reference resolves."""
    seen: dict[tuple[str, str], str] = {}
    for fname, f in sorted(files.items()):
        for kind in ("routers", "services", "middlewares", "serversTransports"):
            for name in getattr(f.http, kind):
                if (kind, name) in seen:
                    raise EdgeRenderError(f"duplicate {kind[:-1]} {name!r} in {fname} and {seen[kind, name]}")
                seen[kind, name] = fname
    for fname, f in sorted(files.items()):
        for rname, r in f.http.routers.items():
            for ref in r.middlewares or ():
                if ref.endswith("@file") and ("middlewares", _ref(ref)) not in seen:
                    raise EdgeRenderError(f"{fname}: router {rname} uses unknown middleware {ref}")
            if r.service.endswith("@file") and ("services", _ref(r.service)) not in seen:
                raise EdgeRenderError(f"{fname}: router {rname} uses unknown service {r.service}")
        for sname, s in f.http.services.items():
            t = s.loadBalancer.serversTransport
            if t and ("serversTransports", _ref(t)) not in seen:
                raise EdgeRenderError(f"{fname}: service {sname} uses unknown transport {t}")


def _check_hosts(settings: Settings, apps: Sequence[AppEdge]) -> None:
    owners = {f"{settings.edge.panel_host}": "the panel"}
    if dashboard_on(settings):
        owners.setdefault(TRAEFIK_DASHBOARD_HOST, "the Traefik dashboard")
    for a in apps:
        for h in [*app_hosts(a.manifest), *a.extra_hosts]:
            if h in owners:
                raise EdgeRenderError(f"{a.manifest.id}: host {h!r} is already used by {owners[h]}")
            owners[h] = a.manifest.id


def _file_bytes(f: DynamicFile) -> bytes:
    return _dump(f.model_dump(mode="json", exclude_defaults=True))


@dataclass(frozen=True)
class ExternalEdge:
    """One external route as the edge sees it: an already validated label and URL."""

    host: str
    backend_url: str
    insecure: bool  # https without certificate verification: a per-route serversTransport
    sso: bool


def render_external(settings: Settings, routes: Sequence[ExternalEdge]) -> bytes | None:
    """Render ``dynamic/_external.yml`` for ``routes``, or ``None`` without a domain or a route.

    One router ``ext-<host>`` per route on ``<host>.<edge.domain>``, behind ``cs-sso``, or with
    login ``none`` behind ``cs-strip`` (the ``cs_*`` cookies never reach the backend),
    and one single-server service; ``https`` without verification gets
    its own ``insecureSkipVerify`` transport. The caller has validated and de-conflicted the routes.
    """
    if not routes or not settings.edge.domain:
        return None
    domain, http = _domain(settings), Http(routers={}, services={}, serversTransports={})
    for r in sorted(routes, key=lambda x: x.host):
        name = f"ext-{_label(r.host, 'external route')}"
        http.routers[name] = Router(
            entryPoints=("websecure",), rule=f"Host(`{r.host}.{domain}`)", priority=100, tls={},
            middlewares=(_HSTS, _SSO_REF if r.sso else _STRIP_REF), service=f"{name}@file",
        )  # fmt: skip
        transport = f"{name}@file" if r.insecure else None
        http.services[name] = _service(r.backend_url, transport)
        if transport:
            http.serversTransports[name] = ServersTransport(insecureSkipVerify=True)
    return _file_bytes(DynamicFile(http=http))


def render_edge(
    settings: Settings, apps: Sequence[AppEdge], manager: tuple[str, int], *, ping_sources: Sequence[str] = ()
) -> EdgeRender:
    """Render ``static.yml`` and every dynamic file for ``apps``, or raise ``EdgeRenderError``.

    ``manager`` is the bridge gateway address and port of the manager. Without
    ``edge.domain`` only ``static.yml`` and ``_middlewares.yml`` are rendered, and every app
    whose exposure is ``domain`` is reported as pending. ``ping_sources`` are the CIDRs beyond loopback that may read
    ``/ping`` and ``/metrics``: the core gateways and the ``cs-observe`` subnets.
    """
    try:
        domain = _domain(settings) if settings.edge.domain else ""
        files: dict[str, DynamicFile] = {MIDDLEWARES_FILE: _middlewares(settings, manager, ping_sources)}
        routed = [a for a in apps if a.exposure == "domain"]
        if domain:
            _check_hosts(settings, routed)
            files[EDGE_FILE] = _edge(settings, manager)
            if dashboard_on(settings):
                files[DASHBOARD_FILE] = _dashboard(settings)
            for a in sorted(routed, key=lambda a: a.manifest.id):
                if a.manifest.http_port or not (a.manifest.routes.tcp or a.manifest.raw_tcp):  # no HTTP file for a TCP-only app
                    files[f"{a.manifest.id}.yml"] = _app_file(a, _app_domain(a, domain))
            render_tcp(settings, apps)  # validate now; the ``tcp`` edge provider writes _tcp.yml
        _validate_set(files)
        # round-trip through the models again so what is written is what was validated
        rendered = {f"dynamic/{n}": _file_bytes(f) for n, f in files.items()}
    except ValidationError as exc:
        raise EdgeRenderError(str(exc)) from exc
    rendered[STATIC_FILE] = render_static(settings, tcp_in_use(settings, routed) if domain else None)
    pending = () if domain else tuple(sorted(a.manifest.id for a in routed))
    return EdgeRender(files=dict(sorted(rendered.items())), pending=pending)
