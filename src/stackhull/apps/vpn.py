"""The ``options.vpn`` groups: models, credential rules and the gluetun environment (ARCH section 18).

Two groups (D22): the shared tunnel's settings, stored on the ``vpn`` record (:class:`VpnOptions`), and each
app's own switch (:class:`AppVpnOptions`): ``enabled``, plus the extra LAN subnets a member adds to the tunnel.
The per-app "own" tunnel mode is gone; a stored own group is coerced by :func:`app_group`, never a crash.

Shared by ``lifecycle/options`` (the panel's ``PUT``) and ``render/compose`` (which re-checks it), so
a stored group that validates also renders. Nothing here sees a credential value: callers pass
``have(field) -> bool``.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError, field_validator

log = logging.getLogger(__name__)

GLUETUN = "gluetun"
# the sidecar's IPv6 off switch (ADR-064): rendered only for an IPv4-only tunnel, asserted by the
# health probe and by the gate. Disabling it in the sidecar's own netns leaves the host untouched.
SYSCTL_IPV6 = "net.ipv6.conf.all.disable_ipv6"
SYSCTL_IPV6_OFF = {SYSCTL_IPV6: "1"}
# a save waits at most this long on the resolver thread; a hung name never blocks the panel
ENDPOINT_TIMEOUT_S = 5.0
# the one seam over name resolution: tests replace this, never ``socket`` itself
_getaddrinfo = socket.getaddrinfo
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# gluetun's own listeners that are on: control server and health server (ARCH section 18). Its HTTP proxy
# (8888) and shadowsocks (8388) are rendered off, so those ports are free for an app.
RESERVED_PORTS = frozenset({8000, 9999})
# where they move when a member listens on one of them (ADR-077); gluetun's DNS keeps 53 (ADR-046)
MOVED_LISTENERS = {"HTTP_CONTROL_SERVER_ADDRESS": "127.0.0.1:18000", "HEALTH_SERVER_ADDRESS": "127.0.0.1:19999"}
MOVED_PORTS = frozenset(int(a.rpartition(":")[2]) for a in MOVED_LISTENERS.values())
DNS_PORT = 53
# the one shared tunnel (ADR-074): a system app with no manifest, project cs-vpn; its credentials are vpn.<field>
SHARED_ID = "vpn"
SHARED_SERVICE = f"{SHARED_ID}-{GLUETUN}"
SHARED_CONTAINER = f"cs-{SHARED_SERVICE}"
GLUETUN_PIDS_LIMIT = 512  # gluetun runs a few dozen processes (WP-325)
# provider port forwarding (WP-323b): gluetun writes the forwarded port to PORT_FILE and runs the UP command, which
# sets qBittorrent's listen port from inside the namespace. The credentials reach it as env vars of the tunnel's
# ``.env`` (0600), never as text in the compose file, a label or the command.
FORWARD_APP = "qbittorrent"
PORT_FILE = "/tmp/gluetun/forwarded_port"  # noqa: S108  # nosec B108 - a path inside the gluetun container
# the providers gluetun can ask for a forwarded port (its ``VPN_SERVICE_PROVIDER`` spelling); ``custom`` never (WP-323b)
FORWARDING_PROVIDERS = ("private internet access", "protonvpn", "privatevpn", "perfect privacy")
PF_SCRIPT = "pf-up.sh"
PF_MOUNT = "/cs/pf-up.sh"
PF_USER_ENV, PF_PASS_ENV = "CS_PF_USER", "CS_PF_PASS"
PF_SECRETS = {PF_USER_ENV: f"{FORWARD_APP}.webui_username", PF_PASS_ENV: f"{FORWARD_APP}.webui_password"}
PF_UP_COMMAND = f"/bin/sh {PF_MOUNT} {{{{PORTS}}}}"  # gluetun fills ``{{PORTS}}`` itself
PF_UP_SCRIPT = r"""#!/bin/sh
# stackhull: gluetun's VPN_PORT_FORWARDING_UP_COMMAND (WP-323b). Argument 1 is the forwarded port list.
# It sets the qBittorrent listen port through the WebUI API, in gluetun's own namespace (127.0.0.1).
# The WebUI credentials come from the environment only (CS_PF_USER, CS_PF_PASS); this script never prints them.
PORT=${1%%,*}
case "$PORT" in
  ''|*[!0-9]*) echo "cs-pf: no usable forwarded port" >&2; exit 1 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "cs-pf: forwarded port out of range" >&2
  exit 1
fi
if [ -z "$CS_PF_USER" ] || [ -z "$CS_PF_PASS" ]; then
  echo "cs-pf: the qBittorrent WebUI credentials are not in the environment" >&2
  exit 1
fi
BASE="http://127.0.0.1:8080"
umask 077
BODY=$(mktemp) || exit 1
JAR=$(mktemp) || exit 1
RC=$(mktemp) || exit 1
ERR=$(mktemp) || exit 1
trap 'rm -f "$BODY" "$JAR" "$RC" "$ERR"' EXIT
enc() { printf '%s' "$1" | od -An -v -tx1 | tr -d '\n' | sed 's/  */ /g; s/ /%/g'; }
printf 'username=%s&password=%s' "$(enc "$CS_PF_USER")" "$(enc "$CS_PF_PASS")" > "$BODY"
# every wget has a deadline; the session cookie never goes on a command line (it would show in /proc): the
# login saves it to a private jar, and a private wgetrc (--config) sends it back, whatever its Secure flag says
attempt() {
  : > "$JAR"
  out=$(wget -q -S -T 5 --tries=1 -O - --save-cookies "$JAR" --keep-session-cookies --post-file="$BODY" "$BASE/api/v2/auth/login" 2>"$ERR")
  rc=$?
  # a clear refusal returns 2 (more logins only earn a ban): the status line wget printed (-S) says 401/403 whatever
  # exit code wget chose (GNU wget most likely 8 for an HTTP error; 6 is its "authentication failed"), or the old 200 "Fails."
  if [ "$rc" -ne 0 ]; then
    if [ "$rc" -eq 6 ] || grep -Eq 'HTTP/[0-9.]+ +40[13]' "$ERR"; then return 2; fi
    return 1
  fi
  [ "$out" != "Fails." ] || return 2  # qBittorrent 5.3 answers 204 with no body; before 5.0 it was 200 "Ok."
  cookie=$(awk '{ sub(/^#HttpOnly_/, "") } /^#/ { next } NF >= 7 { c = $6 "=" $7 } END { print c }' "$JAR")
  [ -n "$cookie" ] || return 1
  printf 'header = Cookie: %s\n' "$cookie" > "$RC"
  wget -q -T 5 --tries=1 --config="$RC" -O /dev/null --post-data "json=%7B%22listen_port%22%3A$PORT%7D" "$BASE/api/v2/app/setPreferences"
}
n=0
while [ "$n" -lt 6 ]; do
  attempt
  rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "cs-pf: qBittorrent listen port set to $PORT"
    exit 0
  fi
  if [ "$rc" -eq 2 ]; then
    echo "cs-pf: qBittorrent refused the WebUI credentials; not retrying" >&2
    exit 1
  fi
  n=$((n + 1))
  sleep 5
done
echo "cs-pf: could not set the qBittorrent listen port after 6 attempts" >&2
exit 1
"""  # no Jinja syntax: it is rendered verbatim
# the per-app internal network of a VPN app's sidecars (ADR-079): no gateway, no NAT, so no direct egress
SIDECAR_NET_CONTAINER = "vpn-net"  # the ``addresses`` rows that hold its subnets (``container`` column)


def sidecar_network(app_id: str) -> str:
    """Return the name of the app's internal sidecar network (named, so cs-vpn can join it as external)."""
    return f"cs-{app_id}-vpn"

# write-only credentials of the shared tunnel, kept in the SecretStore as vpn.<field> (shared_vpn.secret_name).
# An app's own <app>.vpn_<field> ones are leftovers of the removed own mode (D22): kept, never read, and
# reported by name only by the vpn.legacy_own doctor check.
SECRET_FIELDS = ("wireguard_private_key", "wireguard_preshared_key", "openvpn_user", "openvpn_password")
_REQUIRED = {"wireguard": ("wireguard_private_key",), "openvpn": ("openvpn_user", "openvpn_password")}
_OPTIONAL = {"wireguard": ("wireguard_preshared_key",), "openvpn": ()}
# gluetun's own DNS server, pinned on: it answers bridge aliases through Docker's resolver and sends
# every other query through the tunnel. Docker's 127.0.0.11 as the namespace resolver would forward
# from the host namespace, past gluetun's firewall, so DNS would leak with the tunnel down (ADR-046).
DNS_ENV = {"DNS_SERVER": "on"}
# the widest operator LAN subnet that may skip the tunnel, per IP version (WP-152); IPv6 means a /48 or longer
# inside fd00::/8 (WP-345a), so the floor is live rather than a constant no IPv6 network could ever satisfy
MIN_LAN_PREFIX = {4: 16, 6: 48}
PORTAINER_WARNING = "Portainer controls Docker: containers it starts are not on the VPN"
_RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_ULA_ROOT = ipaddress.ip_network("fd00::/8")  # RFC 4193 unique-local (WP-345a)
_GUA_ROOT = ipaddress.ip_network("2000::/3")  # global unicast: never a LAN that may skip the tunnel
PRIVATE_NET_MESSAGE = "must be a private network: RFC 1918 IPv4 or RFC 4193 unique-local IPv6 (fd00::/8)"
GLOBAL_V6_MESSAGE = "; a global IPv6 prefix would let the app bypass the VPN"
Name = Annotated[str, StringConstraints(pattern=r"^[^,\x00-\x1f\x7f]{1,64}$")]
# which address of an endpoint hostname is pinned: ``auto`` is IPv4 first, then IPv6 (ADR-075)
Family = Literal["auto", "ipv4", "ipv6"]


def _private_net(v: str) -> str:
    try:
        net = ipaddress.ip_network(v)
    except ValueError:
        raise ValueError("must be a network such as 192.168.1.0/24") from None
    floor = MIN_LAN_PREFIX[net.version]
    if net.prefixlen < floor:  # a wide LAN subnet is a hole in the kill-switch (WP-152)
        raise ValueError(f"the prefix must be /{floor} or longer: a wider network lets the app bypass the VPN")
    if net.version == 4:
        if not any(net.subnet_of(r) for r in _RFC1918):  # type: ignore[arg-type]
            raise ValueError("must be a private (RFC 1918) IPv4 network")
    elif not net.subnet_of(_ULA_ROOT):  # type: ignore[arg-type]  # global or link-local: never a LAN
        raise ValueError(PRIVATE_NET_MESSAGE + (GLOBAL_V6_MESSAGE if net.subnet_of(_GUA_ROOT) else ""))
    return str(net)


def _interface(v: str) -> str:
    try:
        return str(ipaddress.ip_interface(v))
    except ValueError:
        raise ValueError("must be an address with a prefix such as 10.64.0.2/32") from None


def hostname(v: str | None) -> str | None:
    """Normalise an endpoint hostname (lower-case, no trailing dot); ``None`` when blank."""
    if v is None:
        return None
    h = v.strip().lower().rstrip(".")
    if not h:
        return None
    try:
        ipaddress.ip_address(h)
    except ValueError:
        pass
    else:
        raise ValueError("must be a hostname; put the address in the endpoint IP field")
    if len(h) > 253 or not all(_LABEL.match(part) for part in h.split(".")):
        raise ValueError("must be a hostname such as vpn.example.com")
    return h


def resolve_endpoint(host: str, family: Family = "auto") -> str | None:
    """Return one address of ``family`` for ``host``, or ``None`` if it has none (ADR-075).

    ``auto`` takes IPv4 first, then IPv6; ``ipv4`` and ``ipv6`` take that family only.
    """
    box: list[Any] = []

    def work() -> None:
        try:
            box.append(_getaddrinfo(host, None, proto=socket.IPPROTO_TCP))
        except (OSError, UnicodeError):
            box.append([])

    thread = threading.Thread(target=work, name="cs-vpn-endpoint", daemon=True)
    thread.start()
    thread.join(ENDPOINT_TIMEOUT_S)
    if thread.is_alive() or not box:
        return None
    found: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for *_, sockaddr in box[0]:
        try:
            found.append(ipaddress.ip_address(str(sockaddr[0]).split("%")[0]))
        except ValueError:
            continue
    if family != "auto":
        found = [a for a in found if a.version == (6 if family == "ipv6" else 4)]
    found.sort(key=lambda a: a.version)  # 4 before 6
    return str(found[0]) if found else None


def ipv4_only(o: VpnOptions) -> bool:
    """Whether the tunnel carries IPv4 only, so the sidecar may switch IPv6 off (ADR-064)."""
    if o.type != "wireguard":
        return True  # OpenVPN has no IPv6 interface addresses here; it stays on the v4 path
    return not any(ipaddress.ip_interface(a).version == 6 for a in o.wireguard_addresses)


IPV6_ONLY = ("an IPv6-only tunnel is not supported: add the tunnel's IPv4 address too "
             "(gluetun's health check needs IPv4)")  # fmt: skip


def ipv6_only(o: VpnOptions) -> bool:
    """Whether a WireGuard tunnel has addresses but no IPv4 one (refused, WP-180)."""
    return o.type == "wireguard" and bool(o.wireguard_addresses) and not any(
        ipaddress.ip_interface(a).version == 4 for a in o.wireguard_addresses)


class VpnOptions(BaseModel):
    """The non-secret settings of the one shared tunnel (the ``vpn`` record's ``options.vpn``, ADR-074)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    provider: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9 -]{0,39}$")
    type: Literal["wireguard", "openvpn"] | None = None
    server_countries: list[Name] = []
    server_cities: list[Name] = []
    server_hostnames: list[Name] = []
    lan_subnets: list[str] = []
    wireguard_addresses: list[str] = []
    endpoint_ip: str | None = None
    endpoint_host: str | None = None
    endpoint_family: Family = "auto"
    endpoint_port: int | None = Field(default=None, ge=1, le=65535)
    server_public_key: str | None = Field(default=None, pattern=r"^[A-Za-z0-9+/]{43}=$")
    port_forwarding: bool = False  # ask the provider for a forwarded port and give it to qBittorrent (WP-323b)

    @field_validator("endpoint_host")
    @classmethod
    def _host(cls, v: str | None) -> str | None:
        return hostname(v)

    @field_validator("lan_subnets")
    @classmethod
    def _lan(cls, v: list[str]) -> list[str]:
        return [_private_net(x) for x in v]

    @field_validator("wireguard_addresses")
    @classmethod
    def _addr(cls, v: list[str]) -> list[str]:
        return [_interface(x) for x in v]

    @field_validator("endpoint_ip")
    @classmethod
    def _endpoint(cls, v: str | None) -> str | None:
        if v is not None:
            try:
                return str(ipaddress.ip_address(v))
            except ValueError:
                raise ValueError("must be an IP address") from None
        return v


TunnelOptions = VpnOptions  # the name D22 gives it: the shared tunnel's model
# the tunnel's own fields: on a per-app group they are the removed own mode's (D22)
TUNNEL_FIELDS = tuple(f for f in VpnOptions.model_fields if f not in ("enabled", "lan_subnets"))
LEGACY_KEY = "legacy_own"  # where the 1590 migration (and app_group) keeps an old own tunnel's settings, inert
OWN_REMOVED = ("the per-app VPN tunnel was removed; set up the shared VPN in the panel under Settings → Shared VPN "
               "(API: PUT /api/vpn)")
LEGACY_FIXED = "is written by the upgrade only: send it back unchanged, or null to clear it"
# the keys a per-app group may carry (D22); ``mode`` is the shared marker only (see app_group)
APP_KEYS = ("enabled", "mode", "lan_subnets", LEGACY_KEY)


class AppVpnOptions(BaseModel):
    """One app's ``options.vpn`` (D22): the switch, its extra LAN subnets, and an inert old own tunnel."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    mode: Literal["shared"] | None = None  # the marker of kept ``lan_subnets`` (app_group); the only mode left
    lan_subnets: list[str] = []
    legacy_own: dict[str, Any] | None = None  # written by the 1590 migration only; nothing reads it

    @field_validator("lan_subnets")
    @classmethod
    def _lan(cls, v: list[str]) -> list[str]:
        return [_private_net(x) for x in v]


def is_empty(value: Any) -> bool:
    """Say whether a ``PUT`` value is a clear: ``None``, ``""``, ``[]`` or ``{}`` (what the panel sends when off)."""
    return value is None or (isinstance(value, (str, list, dict)) and not value)


TRUE_TEXT = ("true", "1", "yes", "on")  # a stored ``enabled`` string that reads as on (fail closed)
_TRIM = " \t\n\r"  # what the SQL ``trim(x, char(32, 9, 10, 13))`` strips too


def is_on(value: Any) -> bool:
    """Say whether a stored ``enabled`` is on: ``true``, a non-zero number, or a "true"/"1"/"yes"/"on" string.

    Fail closed on odd stored data (REV-614 re-review #2): an ``enabled`` that looks on routes the app through
    the tunnel rather than leaving it on the plain network. A ``PUT`` still takes a JSON boolean only (422).
    The same rule as migration ``1590``.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    return isinstance(value, str) and value.strip(_TRIM).lower() in TRUE_TEXT


def app_group(group: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return a stored or merged per-app group as D22 has it: ``enabled``, ``lan_subnets``, ``legacy_own``.

    The same rules as ``core/migrations/1590_vpn_own_removed.sql`` (a test runs both on the same rows):

    * ``enabled`` is a JSON boolean, on as :func:`is_on` reads the stored value (fail closed);
    * a group whose ``mode`` is ``"shared"`` keeps its non-empty ``lan_subnets`` (a member's extra LAN subnets)
      and its ``mode: "shared"``, the marker that says they are a member's;
    * every other non-empty key moves under ``legacy_own``, where a key already there wins: the old own
      tunnel's settings, and ``lan_subnets`` without the marker (an own group's, or a mode-less one's: the old
      default mode was own), so they never widen the shared tunnel;
    * empty values, credential echoes and any other ``mode`` are dropped.

    A result is a fixed point, so a second pass (or a second run of the migration) changes nothing.
    """
    g = {k: v for k, v in (group or {}).items() if k not in SECRET_FIELDS}
    keep = g.get("mode") == "shared" and isinstance(g.get("lan_subnets"), list) and bool(g["lan_subnets"])
    out: dict[str, Any] = {"enabled": is_on(g.get("enabled"))}
    if keep:
        out.update(mode="shared", lan_subnets=g["lan_subnets"])
    moved = {k: v for k, v in g.items() if k not in ("enabled", "mode", LEGACY_KEY) and not is_empty(v)
             and not (keep and k == "lan_subnets")}  # fmt: skip
    legacy = {**moved, **(g[LEGACY_KEY] if isinstance(g.get(LEGACY_KEY), dict) else {})}
    if legacy:
        out[LEGACY_KEY] = legacy
    return out


def own_problems(incoming: Mapping[str, Any], stored: Mapping[str, Any] | None = None) -> list[tuple[str, str]]:
    """Return ``(path, message)`` for the parts of a per-app ``PUT`` that only the removed own tunnel had (D22).

    Only a non-empty own setting is refused: an empty value (:func:`is_empty`) is a clear and a
    ``{"set": bool}`` credential echo is ignored, which is what the panel sends with the VPN off.
    ``mode: "shared"`` and ``mode: null`` are accepted and never stored; ``mode: "own"`` is a no-op on a group
    that ends up off, and refused on one that is on. ``legacy_own`` may come back unchanged (a GET -> PUT round
    trip; ignored) or as ``null`` (a clear: :func:`merge_app` drops it, ``options.store`` its credentials).
    """
    out: list[tuple[str, str]] = []
    mode = incoming.get("mode")
    if mode not in (None, "shared"):
        on = incoming.get("enabled") if "enabled" in incoming else app_group(stored).get("enabled")
        if mode != "own" or on is True:
            out.append(("vpn.mode", OWN_REMOVED))
    out += [(f"vpn.{k}", OWN_REMOVED) for k in TUNNEL_FIELDS
            if not is_empty(incoming.get(k)) and not (k == "port_forwarding" and incoming[k] is False)]  # off is a no-op
    out += [(f"vpn.{f}", OWN_REMOVED) for f in SECRET_FIELDS if isinstance(incoming.get(f), str) and incoming[f]]
    if incoming.get(LEGACY_KEY) is not None and incoming[LEGACY_KEY] != app_group(stored).get(LEGACY_KEY):
        out.append((f"vpn.{LEGACY_KEY}", LEGACY_FIXED))
    known = set(APP_KEYS) | set(TUNNEL_FIELDS) | set(SECRET_FIELDS)
    out += [(f"vpn.{k}", "unknown field") for k in incoming if k not in known]
    if incoming.get("enabled") is not None and not isinstance(incoming["enabled"], bool):
        out.append(("vpn.enabled", "must be true or false"))
    return out


def set_fields(store: Any, app_id: str) -> frozenset[str]:
    """Return the credential fields that are set for ``app_id`` (names only; never reads a value)."""
    return frozenset(f for f in SECRET_FIELDS if store.exists(f"{app_id}.vpn_{f}"))


def merge(stored: Mapping[str, Any] | None, incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Return the non-secret group after a ``PUT``: ``incoming`` over ``stored``, ``None`` deletes a key."""
    out = {k: v for k, v in (stored or {}).items() if k not in SECRET_FIELDS}
    for k, v in incoming.items():
        if k in SECRET_FIELDS:
            continue
        if v is None:
            out.pop(k, None)
        else:
            out[k] = v
    return out


# where the tunnel connects: changing one sends the kept credentials to another server (S8, AUD-2)
DESTINATION = ("provider", "type", "server_countries", "server_cities", "server_hostnames", "endpoint_ip",
               "endpoint_host", "endpoint_family", "endpoint_port", "server_public_key")  # fmt: skip


def _dest(key: str, value: Any) -> Any:
    if key == "endpoint_family" and value is None:
        return "auto"  # None deletes the key: back to the default
    if key == "endpoint_host" and isinstance(value, str):
        try:
            return hostname(value)
        except ValueError:
            return value
    return value


def needs_reauth(stored: Mapping[str, Any] | None, incoming: Any) -> bool:
    """Say whether a ``vpn`` body sets a credential or changes the endpoint (a recent re-auth, S8)."""
    if not isinstance(incoming, Mapping):
        return False
    if any(isinstance(incoming.get(f), str) for f in SECRET_FIELDS):  # ``{"set": bool}`` echoes are not values
        return True
    stored = stored or {}
    return any(k in incoming and _dest(k, incoming[k]) != _dest(k, stored.get(k)) for k in DESTINATION)


def credential_errors(incoming: Mapping[str, Any]) -> dict[str, str]:
    """Return ``{field: message}`` for a credential that is not a usable non-empty string."""
    out: dict[str, str] = {}
    for f in SECRET_FIELDS:
        v = incoming.get(f)
        if v is None or isinstance(v, dict):  # absent, or the panel echoing {"set": bool}
            continue
        if not isinstance(v, str) or not v:
            out[f] = "must be a non-empty string; leave it out to keep the stored value"
        elif any(c in v for c in "'\n\r\0"):
            out[f] = "must not contain a quote or a line break"
    return out


def is_shared(group: Mapping[str, Any] | None) -> bool:
    """Say whether a per-app ``vpn`` group routes the app through the shared tunnel: it is on (ADR-074, D22)."""
    return bool(group) and is_on(group.get("enabled"))  # as app_group and the migration read it (fail closed)


def moves(m: Any, options: Mapping[str, Any] | None) -> dict[int, int]:
    """Return the main container's port moves for these options: ``vpn_shared.ports`` in shared mode, else none."""
    spec = getattr(m, "vpn_shared", None)
    group = (options or {}).get("vpn")
    return dict(spec.ports) if spec is not None and is_shared(group if isinstance(group, Mapping) else None) else {}


def effective(m: Any, options: Mapping[str, Any] | None) -> Any:
    """Return the manifest as the app runs with ``options``: on the shared VPN, its fixed alternate ports (ADR-077).

    Everything that uses a main port reads this one: the render, the probes, the route, links and the
    login check. Without a move it is ``m`` itself, so nothing else changes.
    """
    mv = moves(m, options)
    if not mv:
        return m

    def port(p: int | None) -> int | None:
        return mv.get(p, p) if p else p

    main = m.containers.main
    check = m.vpn_shared.image_healthcheck
    args = m.vpn_shared.args
    new_main = main.model_copy(update={
        "web_port": port(main.web_port), "env": {**main.env, **m.vpn_shared.env},
        **({"command": (*(main.command or ()), *args)} if args else {}),
        "listens": tuple(port(p) for p in main.listens),
        "ports": tuple(p.model_copy(update={"container": port(p.container)}) for p in main.ports),
        **({"image_healthcheck": check} if check else {})})  # fmt: skip
    moved: dict[str, Any] = {}
    for kind in ("http", "tcp"):  # a manifest may carry both: the tunnel moves the port of each main probe
        probe_kind = getattr(m.health, kind)
        if probe_kind is not None and probe_kind.container == "main" and probe_kind.port:
            moved[kind] = probe_kind.model_copy(update={"port": port(probe_kind.port)})
    health = m.health.model_copy(update=moved) if moved else m.health
    http = m.routes.http
    routes = m.routes.model_copy(update={"http": http.model_copy(update={"port": port(http.port)})}) if http else m.routes
    return m.model_copy(update={
        "containers": m.containers.model_copy(update={"main": new_main}), "health": health, "routes": routes,
        "provides": tuple(p if p.container else p.model_copy(update={"port": port(p.port)}) for p in m.provides),
        "raw_tcp": tuple(r.model_copy(update={"port": port(r.port)}) for r in m.raw_tcp),
        "vpn_shared": None})  # fmt: skip


def main_ports(m: Any, shared: bool = False) -> set[int]:
    """Return the ports the app's main container listens on (its namespace's ports); ``shared``: on the shared VPN."""
    mv = moves(m, {"vpn": {"enabled": True}}) if shared else {}
    if mv:
        m = effective(m, {"vpn": {"enabled": True}})
    main = m.containers.main
    # a provide served by a sidecar (WP-267's exporter) is in the sidecar's own namespace, never main's
    ports = {p.container for p in main.ports} | set(main.listens) | {p.port for p in m.provides if p.port and not p.container}
    ports |= {p for p in (main.web_port, m.http_port) if p}
    probe_ports = {p.port for p in m.health.probes()
                   if getattr(p, "container", None) == "main" and getattr(p, "port", None)}  # fmt: skip
    return ports | set(mv.values()) | probe_ports


def moves_listeners(ports: set[int]) -> bool:
    """Say whether a namespace with these app ports needs gluetun's own listeners moved (ADR-077)."""
    return bool(ports & RESERVED_PORTS)


def unsupported(m: Any) -> str | None:
    """Return why ``m`` cannot run behind a VPN, or ``None`` when it can (ADR-077)."""
    if "vpn" in m.capabilities:
        return None
    return m.vpn_unsupported or f"{m.id} does not support a VPN"


def clashes(m: Any, others: Mapping[str, set[int]]) -> list[tuple[str, str]]:
    """Return the ports ``m`` would share with another member of the one shared namespace (ADR-074)."""
    mine = main_ports(m, shared=True)
    return [("vpn.mode", f"port {p} is also used by {other}, which is on the shared VPN; {m.id} cannot join it: "
                         "use the app's alternate port (vpn_shared.ports) or turn this app's VPN off")
            for other, ports in sorted(others.items()) for p in sorted(mine & ports)]  # fmt: skip


def _errors(exc: ValidationError) -> list[tuple[str, str]]:
    return [(".".join(["vpn", *map(str, e["loc"])]), e["msg"]) for e in exc.errors()]  # e["input"] is never echoed


def problems(m: Any, group: Mapping[str, Any], attached: bool) -> list[tuple[str, str]]:
    """Return ``(path, message)`` for everything wrong with this app's merged ``vpn`` group.

    The tunnel is the shared one, checked by ``shared_problems``; only the namespace rules (no extra
    networks, none of gluetun's ports) apply to the app itself (D22).
    """
    if (why := unsupported(m)) is not None:
        return [("vpn", why)]
    try:
        o = AppVpnOptions.model_validate(app_group(group))
    except ValidationError as exc:
        return _errors(exc)
    if not o.enabled:
        return []
    out: list[tuple[str, str]] = []
    if attached:
        out.append(("vpn", "a VPN-routed app cannot join extra networks; remove its network.attach entries"))
    # a reserved port moves gluetun's listeners instead (ADR-077); 53 and the moved ones stay gluetun's
    for port in sorted(main_ports(m, True) & (MOVED_PORTS | {DNS_PORT})):
        out.append(("vpn", f"port {port} is used by the gluetun sidecar; {m.id} cannot be routed through it"))
    return out


def unacknowledged_lan_subnets(group: Mapping[str, Any], stored: Mapping[str, Any] | None,
                               cs_cidrs: Sequence[str]) -> list[str]:
    """Return ``vpn.lan_subnets[<i>]`` for each **newly added** entry that contains a Stackhull subnet (WP-345a).

    ``group`` is the merged (stored + incoming) group and ``stored`` the group saved before this request. A
    broad entry that was already stored never re-asks, so an unrelated save is never blocked; an unparseable
    stored entry is ignored. The caller decides whether the group is on (app options: only when it is).
    """
    cs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for c in cs_cidrs:
        try:
            cs.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    known = set()
    for raw in (stored or {}).get("lan_subnets") or []:
        try:
            known.add(str(ipaddress.ip_network(raw, strict=False)))
        except (ValueError, TypeError):
            continue
    out: list[str] = []
    for i, raw in enumerate(group.get("lan_subnets") or []):
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except (ValueError, TypeError):
            continue
        if str(net) in known:
            continue
        if any(c.version == net.version and c.subnet_of(net) for c in cs):  # type: ignore[arg-type]
            out.append(f"vpn.lan_subnets[{i}]")
    return out


def warnings(m: Any, group: Mapping[str, Any], gateway: str | None = None,
             cs_cidrs: Sequence[str] = (), gateway6: str | None = None) -> list[str]:  # fmt: skip
    """Return the non-fatal notes for a merged ``vpn`` group that is enabled (WP-152); never an address.

    ``gateway``/``gateway6`` are the host's default gateways and ``cs_cidrs`` the Stackhull network's subnets: a LAN
    subnet that contains either one sends that traffic past the tunnel.
    """
    if not is_on(group.get("enabled")):
        return []
    out = [PORTAINER_WARNING] if getattr(m, "id", None) == "portainer" else []
    gateways = []
    for raw in (gateway, gateway6):
        try:
            gateways.append(ipaddress.ip_address(raw) if raw else None)
        except ValueError:
            gateways.append(None)
    cs = []
    for c in cs_cidrs:
        try:
            cs.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    for i, raw in enumerate(group.get("lan_subnets") or []):
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if any(gw is not None and gw.version == net.version and gw in net for gw in gateways):
            out.append(f"vpn.lan_subnets[{i}] contains the host's default gateway: traffic to it skips the VPN")
        if any(c.version == net.version and c.subnet_of(net) for c in cs):  # type: ignore[arg-type]
            out.append(f"vpn.lan_subnets[{i}] contains the Stackhull network: its apps skip the VPN")
    return out


def shared_problems(group: Mapping[str, Any], have: Callable[[str], bool]) -> list[tuple[str, str]]:
    """Return ``(path, message)`` for the shared tunnel's group; ``enabled`` is per app, ``mode`` is gone (D22)."""
    if bad := [k for k in ("enabled", "mode", LEGACY_KEY) if k in group]:
        return [(f"vpn.{k}", "is set per app, not on the shared VPN") for k in bad]
    try:
        o = VpnOptions.model_validate({**group, "enabled": True})
    except ValidationError as exc:
        return _errors(exc)
    return tunnel_problems(o, have)


def tunnel_problems(o: VpnOptions, have: Callable[[str], bool]) -> list[tuple[str, str]]:
    """Return what is wrong with one tunnel's settings: provider, type, endpoint and credentials."""
    out: list[tuple[str, str]] = []
    for name in ("provider", "type"):
        if getattr(o, name) is None:
            out.append((f"vpn.{name}", "is required when the VPN is enabled"))
    custom = o.provider == "custom"
    if custom and o.type == "openvpn":
        out.append(("vpn.type", "a custom provider supports wireguard only"))
    wanted = ("endpoint_ip", "endpoint_port", "server_public_key")
    for name in wanted:
        if custom and getattr(o, name) is None:
            out.append((f"vpn.{name}", "is required for a custom WireGuard provider"))
    for name in (*wanted, "endpoint_host"):
        if o.provider and not custom and getattr(o, name) is not None:
            out.append((f"vpn.{name}", "applies to a custom provider only"))
    if o.provider and not custom and o.endpoint_family != "auto":
        out.append(("vpn.endpoint_family", "applies to a custom provider only"))
    if o.port_forwarding and o.provider not in FORWARDING_PROVIDERS:
        what = "a custom provider cannot forward a port here" if custom else "this provider has no port forwarding in gluetun"
        out.append(("vpn.port_forwarding", f"{what}; supported providers: {', '.join(FORWARDING_PROVIDERS)}"))
    if o.type == "wireguard" and not o.wireguard_addresses:
        out.append(("vpn.wireguard_addresses", "is required for WireGuard"))
    elif o.type == "wireguard" and ipv6_only(o):
        # gluetun's health check dials over IPv4: an IPv6-only tunnel never turns healthy, so its redeploy
        # always fails the gate and rolls back (WP-180)
        out.append(("vpn.wireguard_addresses", IPV6_ONLY))
    elif custom and o.type == "wireguard" and o.endpoint_ip and ipv4_only(o) \
            and ipaddress.ip_address(o.endpoint_ip).version == 6:
        # an IPv4-only tunnel renders IPv6 off in the sidecar, so it could never reach the endpoint (ADR-075)
        out.append(("vpn.wireguard_addresses", "an IPv6 endpoint needs an IPv6 tunnel address"))
    for f in _REQUIRED.get(o.type or "", ()):
        if not have(f):
            out.append((f"vpn.{f}", "is required; set it in the VPN settings"))
    return out


def secret_env(o: Mapping[str, Any], have: Callable[[str], bool]) -> list[tuple[str, str]]:
    """Return ``(gluetun env name, secret field)`` for the credentials this group uses that are set."""
    t = o.get("type") or ""
    return [(f.upper(), f) for f in (*_REQUIRED.get(t, ()), *_OPTIONAL.get(t, ())) if have(f)]


def _norm(s: str) -> str:
    try:
        return str(ipaddress.ip_network(s, strict=False))
    except ValueError:
        return s


def gluetun_env(o: VpnOptions, subnets: Sequence[str], move_listeners: bool = False,
                connected: Sequence[str] = ()) -> dict[str, str]:
    """Return gluetun's non-secret environment; ``subnets`` are the bridge networks it must still reach.

    Gluetun routes every ``FIREWALL_OUTBOUND_SUBNETS`` entry via its default route's interface and gateway, so a
    subnet that is directly connected on another interface must never be listed: an internal sidecar network's
    IPv6 subnet fails gluetun's start ("no route to host") and its IPv4 one would hijack the connected route.
    Gluetun's firewall already accepts output to the subnet of every interface it has (WP-154, ADR-079).

    ``move_listeners``: an app in the namespace uses a reserved port, so gluetun's own listeners move (ADR-077).

    ``connected``: subnets of the stack networks gluetun joins for its members (D50, WP-288). A stack subnet is never
    listed; an entry equal to one is dropped here and logged once. How gluetun treats added interfaces at start is
    a VM-gate item (WP-293).
    """
    if connected:
        have = {_norm(c) for c in connected}
        keep = [s for s in subnets if _norm(s) not in have]
        keep_lan = [s for s in o.lan_subnets if _norm(s) not in have]
        if len(keep) != len(subnets) or len(keep_lan) != len(o.lan_subnets):
            log.warning("FIREWALL_OUTBOUND_SUBNETS: dropped a subnet gluetun is directly attached to")
        subnets, o = keep, o.model_copy(update={"lan_subnets": keep_lan})
    env = {
        "VPN_SERVICE_PROVIDER": str(o.provider), "VPN_TYPE": str(o.type),
        "FIREWALL_OUTBOUND_SUBNETS": ",".join([*subnets, *o.lan_subnets]),
        "HTTP_CONTROL_SERVER_ADDRESS": "127.0.0.1:8000", "HTTPPROXY": "off", "SHADOWSOCKS": "off",
        **DNS_ENV, **(MOVED_LISTENERS if move_listeners else {}),
    }  # fmt: skip
    for name, values in (("SERVER_COUNTRIES", o.server_countries), ("SERVER_CITIES", o.server_cities),
                         ("SERVER_HOSTNAMES", o.server_hostnames), ("WIREGUARD_ADDRESSES", o.wireguard_addresses)):
        if values:
            env[name] = ",".join(values)
    if o.provider == "custom":
        env["WIREGUARD_ENDPOINT_IP"] = str(o.endpoint_ip)
        env["WIREGUARD_ENDPOINT_PORT"] = str(o.endpoint_port)
        env["WIREGUARD_PUBLIC_KEY"] = str(o.server_public_key)
    if o.port_forwarding:
        env["VPN_PORT_FORWARDING"] = "on"
        env["VPN_PORT_FORWARDING_UP_COMMAND"] = PF_UP_COMMAND
    return env


def validate(m: Any, incoming: Mapping[str, Any], stored: Mapping[str, Any] | None,
             is_set: Callable[[str], bool], attached: bool) -> dict[str, list[str]]:  # fmt: skip
    """Return ``{path: [messages]}`` for a per-app ``PUT`` of the ``vpn`` group (empty when valid).

    A setting of the removed own tunnel is a 422 that points at the shared one (D22). ``is_set`` is kept for
    the callers; an app's own credentials are no longer used.
    """
    errs: dict[str, list[str]] = {}
    for path, msg in own_problems(incoming, stored):
        errs.setdefault(path, []).append(msg)
    if not incoming or errs:
        return errs
    for path, msg in problems(m, merge_app(stored, incoming), attached):
        errs.setdefault(path, []).append(msg)
    return errs


def merge_app(stored: Mapping[str, Any] | None, incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Return a per-app group after a validated ``PUT`` (D22): only ``enabled`` and ``lan_subnets`` are taken.

    ``mode``, the (empty) tunnel fields and the credential echoes are dropped; ``legacy_own: null`` clears the
    old settings and an unchanged ``legacy_own`` is a no-op. Kept ``lan_subnets`` carry the ``mode: "shared"``
    marker (:func:`app_group`); a cleared list drops both.
    """
    body = {k: v for k, v in incoming.items() if k in ("enabled", "lan_subnets")}
    if LEGACY_KEY in incoming and incoming[LEGACY_KEY] is None:
        body[LEGACY_KEY] = None
    out = merge(app_group(stored), body)
    if out.get("lan_subnets"):
        out["mode"] = "shared"
    else:
        out.pop("lan_subnets", None)
        out.pop("mode", None)
    return app_group(out)
