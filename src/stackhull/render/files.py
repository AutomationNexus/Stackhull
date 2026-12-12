"""The sandboxed Jinja environment, template loader and non-secret context."""

from __future__ import annotations

import ipaddress
import traceback
from collections.abc import Callable, Iterable, Mapping
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

import jinja2
from jinja2.sandbox import SandboxedEnvironment
from pydantic import TypeAdapter, ValidationError

from stackhull.apps.manifest import AppManifest, Subpath
from stackhull.apps.switch import GROUPS
from stackhull.core import naming
from stackhull.net import ipam

_SUBPATH = TypeAdapter(Subpath)
# Proxy trust when no network is known yet (before setup, tests, previews): only the app itself, never every peer.
TRUSTED_FALLBACK = ("127.0.0.1/32", "::1/128")
# Outputs are config files and shell scripts, never HTML, so autoescape stays off.
_ENV = SandboxedEnvironment(  # nosec B701
    undefined=jinja2.StrictUndefined, keep_trailing_newline=True, autoescape=False
)


class RenderError(ValueError):
    """A render input is invalid or unsupported yet; never carries a secret value."""


class PortMap(dict):
    """The published ports of an app's main container, keyed ``container_port/proto``.

    It is a ``dict`` on purpose: ``dict.get`` never calls ``__getitem__``, so an optional read keeps working (Plex
    reads its port with a ``get`` and an ``or`` fallback). A template that *indexes* a port its exposure does not
    publish gets a ``RenderError`` naming the app, the port and the exposure, instead of Jinja's ``Undefined``.
    """

    def __init__(self, values: Mapping[str, int] | None = None, *, app: str = "", exposure: str = "internal"):
        super().__init__(values or {})
        self.app = app
        self.exposure = exposure

    def __getitem__(self, key: Any) -> int:
        """Return the host port of ``key``; a port the exposure does not publish is a ``RenderError``, never ``Undefined``."""
        try:
            return super().__getitem__(key)
        except KeyError:
            raise RenderError(f"{self.app}: template reads port {key}, which is not published at "
                              f"exposure {self.exposure}") from None  # fmt: skip


def _walk(node: Traversable, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    for child in sorted(node.iterdir(), key=lambda c: c.name):
        rel = prefix + child.name
        if child.is_dir():
            out.update(_walk(child, rel + "/"))
            continue
        name = rel.removesuffix(".j2")
        try:
            _SUBPATH.validate_python(name)
            out[name] = child.read_text(encoding="utf-8")
        except (ValidationError, UnicodeDecodeError, OSError) as exc:
            raise RenderError(f"bad template file {rel!r}: {type(exc).__name__}") from None
    return out


def load_templates(app_id: str, root: Path | Traversable | None = None) -> dict[str, str]:
    """Read ``apps/<id>/files/``: ``*.j2`` loses its suffix, other files are copied as is."""
    base = resources.files("stackhull.apps") if root is None else root
    files = base / app_id / "files"
    return _walk(files) if files.is_dir() else {}


def open_subnets(subnet: str, gateway: Any) -> list[str]:
    """Return ``subnet`` split around ``gateway``: a network's own gateway is never a proxy peer.

    Docker sends a connection it proxies itself (host loopback, container-to-published-port, the IPv6 userland
    proxy) from the network's gateway, so a peer that is the gateway could set the forwarded client address. The
    remaining pieces cover the same addresses as ``subnet`` does minus the one. An unknown gateway, or one outside
    the subnet, keeps the subnet whole.
    """
    try:
        net = ipaddress.ip_network(subnet)
        gw = ipaddress.ip_address(str(gateway))
    except ValueError:
        return [subnet]
    if gw not in net:
        return [subnet]
    one = ipaddress.ip_network(f"{gw}/{net.max_prefixlen}")
    if one == net:
        return []
    return [str(p) for p in sorted(net.address_exclude(one), key=lambda n: n.network_address)]


def open_network(subnet: str, recorded: Any = None) -> list[str]:
    """Return ``open_subnets`` for a network StackHull created: around its recorded gateway, else ``ipam.gateway_for``.

    ``cs setup`` records no gateway for the core network, and ``net.network`` then creates it on ``gateway_for``; a
    stack network is created on it too. So a missing record still names the real gateway. The file templates and the
    hooks both go through here, so they leave out the same address.
    """
    gateway = recorded
    if gateway is None:
        try:
            gateway = ipam.gateway_for(ipaddress.ip_network(subnet))
        except ValueError:
            gateway = None
    return open_subnets(subnet, gateway)


def app_trusted_cidrs(settings: Any, own: Iterable[str] = ()) -> tuple[str, ...]:
    """Return the networks an app trusts forwarded client addresses from: its own stack net, then core, no duplicates.

    Each network's gateway is left out (``open_network``). Never empty: with no network known the loopback-only
    ``TRUSTED_FALLBACK`` applies, which trusts no other peer.
    """
    net = settings.network
    cidrs = tuple(dict.fromkeys((*own, *net.trusted_proxy_cidrs)))
    recorded = {str(net.v4_subnet): net.v4_gateway, str(net.v6_subnet): net.v6_gateway}
    opened: list[str] = []
    for cidr in cidrs:
        opened.extend(open_network(cidr, recorded.get(cidr)))
    return tuple(opened) or TRUSTED_FALLBACK


def template_context(
    manifest: AppManifest, settings: Any, options: Mapping[str, Any], route_domain: str | None = None,
    *, trusted_subnets: Iterable[str] = (),
) -> dict[str, Any]:
    """Build the non-secret context shared by templates and ``env`` values.

    ``route_domain`` is the base domain the edge routes the app on (``lifecycle.edge.route_domain``: its
    certificate's, else ``edge.domain``); without it the app's host is built on ``edge.domain``. It sets
    ``app.fqdn``, ``app.url`` and ``app.group_fqdn``; ``edge.domain`` stays the panel's own domain.

    ``trusted_subnets`` are the app's own stack-network CIDRs; ``network.trusted_subnets`` (a list) and
    ``network.trusted_cidrs`` (comma-joined) add the core network's and fall back to loopback only.
    """
    trusted = app_trusted_cidrs(settings, trusted_subnets)
    domain = route_domain or settings.edge.domain or ""
    fqdn = f"{manifest.http_host}.{domain}" if domain else ""
    group = GROUPS.get(manifest.switch.group) if manifest.switch is not None else None
    group_fqdn = f"{group.name}.{domain}" if domain and group is not None and group.name else ""
    return {
        "app": {
            "id": manifest.id,
            "name": manifest.name,
            "fqdn": fqdn,
            "group_fqdn": group_fqdn,
            "url": f"https://{fqdn}" if fqdn else "",
        },
        "paths": {
            "config_root": settings.paths.config_root,
            "data_root": settings.paths.data_root,
        },
        "media": {
            "puid": settings.media.puid,
            "pgid": settings.media.pgid,
            "umask": settings.media.umask,
        },
        "network": {
            "name": settings.network.name,
            "trusted_subnets": list(trusted),
            "trusted_cidrs": ",".join(trusted),
        },
        "edge": {"domain": settings.edge.domain or "", "https_port": settings.edge.https_port},
        "options": dict(options),
        "tag": naming.TAG,
    }


def _render(source: str, context: Mapping[str, Any], app_id: str, name: str) -> str:
    try:
        return _ENV.from_string(source).render(context)
    except jinja2.TemplateError as exc:
        line = getattr(exc, "lineno", None)
        if line is None:
            frames = [f for f in traceback.extract_tb(exc.__traceback__) if f.filename == "<template>"]
            line = frames[-1].lineno if frames else "?"
        raise RenderError(
            f"app {app_id}: template {name!r} line {line}: {type(exc).__name__}: {exc.message}"
        ) from None


render_text = _render  # hooks render their own ``files/`` templates through the same sandbox


def render_env_value(value: str, context: Mapping[str, Any]) -> str:
    """Render one ``env`` value; ``secret()`` does not exist here."""
    return _render(value, context, context["app"]["id"], "<env>")


def render_files(
    templates: Mapping[str, str],
    context: Mapping[str, Any],
    secret_resolver: Callable[[str], str],
) -> dict[str, bytes]:
    """Render every template; ``secret(name)`` calls ``secret_resolver(name)``."""
    ctx = {**context, "secret": secret_resolver}
    app_id = context["app"]["id"]
    return {
        rel: _render(src, ctx, app_id, rel).encode("utf-8")
        for rel, src in sorted(templates.items())
    }
