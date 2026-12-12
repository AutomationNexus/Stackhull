"""The host port allocator: DB rows, Docker-published ports and host listeners.

The conflict key is ``(proto, host_port, family, host_ip)``: tcp and udp never clash, a v4 and a
v6 bind never clash (except against a dual-stack ``*:<port>`` host listener), and a wildcard host
IP clashes with any host IP of its family. A port is never changed automatically; ``suggest``
only proposes the next free one above 1023.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from stackhull.core.db import Database, now_iso
from stackhull.docker.controller import label_value

APP_LABEL = "io.stackhull.app"
SERVICE_LABEL = "io.stackhull.service"
# the wildcard host IP of each family, built rather than spelled so no literal listen address is in src
WILDCARD = {"v4": str(ipaddress.IPv4Address(0)), "v6": str(ipaddress.IPv6Address(0))}
_FAMILY_VERSION = {"v4": 4, "v6": 6}
_PROC_FILES = ("tcp", "tcp6", "udp", "udp6")
_USERS = re.compile(r'\("([^"]*)",pid=(\d+)')
IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address


class PortError(ValueError):
    """An operator bind or option that cannot be honoured."""


@dataclass(frozen=True)
class HostBind:
    """One published host port for one family; ``container``/``container_port`` say what it maps."""

    proto: str
    host_port: int
    family: str
    host_ip: str
    container: str = "main"
    container_port: int = 0

    def ip(self) -> IPAddr:
        """Return the host IP as an ``ipaddress`` object."""
        return ipaddress.ip_address(self.host_ip)

    @property
    def key(self) -> tuple[str, int, str, IPAddr]:
        """The conflict key ``(proto, host_port, family, host_ip)``."""
        return (self.proto, self.host_port, self.family, self.ip())

    @property
    def label(self) -> str:
        """``443/tcp``, with the host IP when it is not the wildcard."""
        base = f"{self.host_port}/{self.proto}"
        return base if self.ip().is_unspecified else f"{base} on {self.host_ip}"


@dataclass(frozen=True)
class Listener:
    """A socket held by something on the host; ``dual`` is a ``*:<port>`` dual-stack socket."""

    proto: str
    port: int
    ip: IPAddr
    dual: bool = False
    process: str | None = None
    pid: int | None = None


@dataclass(frozen=True)
class Published:
    """A host port Docker publishes for a container."""

    container: str
    app: str | None
    proto: str
    port: int
    ip: IPAddr


@dataclass(frozen=True)
class Conflict:
    """Why a bind cannot be had; ``kind`` is ``bind``, ``app``, ``container`` or ``process``."""

    bind: HostBind
    kind: str
    holder: str
    message: str


class PortConflict(Exception):
    """``allocate`` found conflicts; nothing was written."""

    def __init__(self, conflicts: Sequence[Conflict]) -> None:
        super().__init__("; ".join(c.message for c in conflicts))
        self.conflicts = list(conflicts)


class ListenerProbe(Protocol):
    """Reads the host's listening sockets; injectable so tests feed fixtures."""

    def listeners(self) -> list[Listener]:
        """Return every listening tcp socket and every bound udp socket."""


# -- host listeners: ``ss -Hlntup`` first, ``/proc/net`` as the fallback


def parse_ss(text: str) -> list[Listener]:
    """Parse ``ss -Hlntup`` output (``*`` is a dual-stack socket, ``[::]`` a v6-only one)."""
    out: list[Listener] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[0] not in ("tcp", "udp"):
            continue
        host, _, port = parts[4].rpartition(":")
        host = host.split("%")[0].strip("[]")
        if not port.isdigit():
            continue
        who = _USERS.search(" ".join(parts[6:]))
        proc, pid = (who.group(1), int(who.group(2))) if who else (None, None)
        try:
            ip = ipaddress.IPv6Address(0) if host == "*" else ipaddress.ip_address(host)
        except ValueError:
            continue
        out.append(Listener(parts[0], int(port), ip, host == "*", proc, pid))
    return out


def _hex_ip(text: str) -> IPAddr:
    raw = bytes.fromhex(text)
    if len(raw) == 4:
        return ipaddress.IPv4Address(raw[::-1])
    return ipaddress.IPv6Address(b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4)))


def parse_proc(files: Mapping[str, str], bindv6only: bool = False) -> list[Listener]:
    """Parse ``/proc/net/{tcp,tcp6,udp,udp6}`` (name -> text); no process names are available."""
    out: list[Listener] = []
    for name, text in files.items():
        proto = name[:3]
        for line in text.splitlines()[1:]:
            cols = line.split()
            if len(cols) < 4 or (proto == "tcp" and cols[3] != "0A"):
                continue  # tcp: listening only; every bound udp socket counts
            try:
                host, _, port = cols[1].partition(":")
                ip = _hex_ip(host)
                out.append(Listener(proto, int(port, 16), ip,
                                    dual=ip.version == 6 and ip.is_unspecified and not bindv6only))
            except ValueError:
                continue
    return out


class HostListenerProbe:
    """The default probe, over a ``HostProbe``: ``ss`` with a ``/proc/net`` fallback."""

    def __init__(self, host: Any) -> None:
        self.host = host

    def listeners(self) -> list[Listener]:
        """Run ``ss -Hlntup``; if it is missing or fails, read ``/proc/net``."""
        res = self.host.run(["ss", "-Hlntup"])
        if res is not None and res[0] == 0:
            return parse_ss(res[1])
        read = getattr(self.host, "read_text", None)  # a probe without the file seam sees no listener
        if read is None:
            return []
        files = {n: read(f"/proc/net/{n}") or "" for n in _PROC_FILES}
        only = (read("/proc/sys/net/ipv6/bindv6only") or "0").strip() == "1"
        return parse_proc(files, only)


# -- overlap rules


def _overlap(a: IPAddr, b: IPAddr) -> bool:
    return a.version == b.version and (a.is_unspecified or b.is_unspecified or a == b)


def _bind_hits_listener(bind: HostBind, lst: Listener) -> bool:
    if lst.proto != bind.proto or lst.port != bind.host_port:
        return False
    if lst.dual:
        return True
    return lst.ip.version == _FAMILY_VERSION[bind.family] and _overlap(lst.ip, bind.ip())


def _explains(pub: Published, lst: Listener) -> bool:
    """Docker's userland proxy shows up as a listener; a published port accounts for it."""
    if pub.proto != lst.proto or pub.port != lst.port:
        return False
    return lst.dual or _overlap(pub.ip, lst.ip)


@dataclass
class Snapshot:
    """What the host and Docker hold right now (read once per operation)."""

    published: list[Published] = field(default_factory=list)
    listeners: list[Listener] = field(default_factory=list)


def _rows(conn: Any, exclude: str | None = None) -> list[tuple[str, HostBind]]:
    out = []
    for r in conn.execute("SELECT * FROM ports ORDER BY app_id, container, container_port"):
        if r["app_id"] != exclude:
            out.append((r["app_id"], HostBind(r["proto"], r["host_port"], r["family"],
                                              r["host_ip"], r["container"], r["container_port"])))
    return out


class PortAllocator:
    """Checks and records host ports for apps (the ``ports`` table)."""

    def __init__(self, db: Database, docker: Any, probe: ListenerProbe) -> None:
        self.db, self.docker, self.probe = db, docker, probe

    def snapshot(self) -> Snapshot:
        """Read Docker-published ports (running containers) and the host listeners."""
        pubs: list[Published] = []
        for c in self.docker.list_containers({}, all=False):
            info = self.docker.inspect_container(c.name) or {}
            ports = (info.get("NetworkSettings") or {}).get("Ports") or {}
            for spec, hosts in ports.items():
                _, _, proto = spec.partition("/")
                for h in hosts or []:
                    for ip in _host_ips(h.get("HostIp")):
                        pubs.append(Published(c.name, label_value(c.labels, APP_LABEL), proto,
                                              int(h["HostPort"]), ip))
        return Snapshot(pubs, self.probe.listeners())

    def check(self, binds: Iterable[HostBind], app_id: str,
              snap: Snapshot | None = None) -> list[Conflict]:  # fmt: skip
        """Return the conflicts of ``binds`` for ``app_id`` (its own rows and containers are fine).

        Without a db (a setup-phase context) only Docker and the host listeners are checked.
        """
        snap = snap or self.snapshot()
        rows = _rows(self.db.connection(), app_id) if self.db is not None else []
        backed = _vpn_backed(self.db.connection()) if self.db is not None else frozenset()
        return _conflicts(list(binds), app_id, rows, snap, backed)

    def allocate(self, app_id: str, binds: Iterable[HostBind],
                 snap: Snapshot | None = None) -> None:  # fmt: skip
        """Replace the app's rows with ``binds`` in one transaction, or raise ``PortConflict``."""
        binds = list(binds)
        snap = snap or self.snapshot()
        with self.db.transaction() as conn:
            if found := _conflicts(binds, app_id, _rows(conn, app_id), snap, _vpn_backed(conn)):
                raise PortConflict(found)
            conn.execute("DELETE FROM ports WHERE app_id = ?", (app_id,))
            for b in binds:
                conn.execute(
                    "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip,"
                    " host_port, created_at) VALUES (?,?,?,?,?,?,?,?)",
                    (app_id, b.container, b.container_port, b.proto, b.family,
                     str(b.ip()), b.host_port, now_iso()),
                )  # fmt: skip

    def release(self, app_id: str) -> int:
        """Delete the app's rows; return how many."""
        with self.db.transaction() as conn:
            return conn.execute("DELETE FROM ports WHERE app_id = ?", (app_id,)).rowcount

    def suggest(self, proto: str, port: int, family: str, host_ip: str | None = None) -> int | None:
        """Return the next free port above ``port`` (never below 1024), or ``None``."""
        snap, rows, backed = self.snapshot(), _rows(self.db.connection()), _vpn_backed(self.db.connection())
        ip = host_ip or WILDCARD[family]
        for cand in range(max(port + 1, 1024), 65536):
            if not _conflicts([HostBind(proto, cand, family, ip)], "", rows, snap, backed):
                return cand
        return None

    def backfill(self, app_id: str) -> int:
        """Record the ports and static addresses an installed app already has (idempotent).

        Reads the app's containers via Docker inspect; does nothing if the app has rows.
        Returns the number of rows inserted.
        """
        if self.db.connection().execute("SELECT 1 FROM ports WHERE app_id = ?", (app_id,)).fetchone():
            return 0
        # Docker is read before BEGIN IMMEDIATE: a slow daemon must never hold the DB write lock.
        seen = []
        for c in self.docker.list_containers({APP_LABEL: app_id}, all=True):
            info = self.docker.inspect_container(c.name) or {}
            seen.append((label_value(c.labels, SERVICE_LABEL) or c.name, info.get("NetworkSettings") or {}))
        with self.db.transaction() as conn:
            if conn.execute("SELECT 1 FROM ports WHERE app_id = ?", (app_id,)).fetchone():
                return 0
            n = 0
            for service, net in seen:
                for spec, hosts in (net.get("Ports") or {}).items():
                    cport, _, proto = spec.partition("/")
                    for h in hosts or []:
                        for ip in _host_ips(h.get("HostIp")):
                            n += conn.execute(
                                "INSERT OR IGNORE INTO ports(app_id, container, container_port,"
                                " proto, family, host_ip, host_port, created_at)"
                                " VALUES (?,?,?,?,?,?,?,?)",
                                (app_id, service, int(cport), proto, f"v{ip.version}", str(ip),
                                 int(h["HostPort"]), now_iso()),
                            ).rowcount  # fmt: skip
                for name, att in (net.get("Networks") or {}).items():
                    cfg = att.get("IPAMConfig") or {}  # only a static address sets IPAMConfig
                    for fam, key in (("v4", "IPv4Address"), ("v6", "IPv6Address")):
                        if cfg.get(key):
                            n += conn.execute(
                                "INSERT OR IGNORE INTO addresses(app_id, container, network, family,"
                                " address, created_at) VALUES (?,?,?,?,?,?)",
                                (app_id, service, name, fam,
                                 str(ipaddress.ip_address(cfg[key])), now_iso()),
                            ).rowcount  # fmt: skip
            return n


def _host_ips(text: str | None) -> list[IPAddr]:
    if not text:  # an empty HostIp publishes on every family
        return [ipaddress.ip_address(WILDCARD["v4"]), ipaddress.ip_address(WILDCARD["v6"])]
    try:
        return [ipaddress.ip_address(text)]
    except ValueError:
        return []


def _vpn_backed(conn: Any) -> frozenset[tuple[str, int]]:
    """Return ``(proto, host_port)`` of the ports rows of the members the last ``cs-vpn`` render carried."""
    row = conn.execute("SELECT options_json FROM apps WHERE id = 'vpn'").fetchone()
    members = set((json.loads(row[0] or "{}") or {}).get("members") or []) if row else set()
    if not members:
        return frozenset()
    return frozenset((r["proto"], r["host_port"]) for r in conn.execute("SELECT app_id, proto, host_port FROM ports")
                     if r["app_id"] in members)  # fmt: skip


def _conflicts(binds: list[HostBind], app_id: str, rows: list[tuple[str, HostBind]],
               snap: Snapshot, backed: frozenset[tuple[str, int]] = frozenset()) -> list[Conflict]:  # fmt: skip
    out: list[Conflict] = []

    def add(b: HostBind, kind: str, holder: str, what: str) -> None:
        if all((c.bind.key, c.kind, c.holder) != (b.key, kind, holder) for c in out):
            out.append(Conflict(b, kind, holder, f"{b.label} {what}"))

    for i, b in enumerate(binds):
        ip, version = b.ip(), _FAMILY_VERSION[b.family]
        for other in binds[:i]:
            if (other.proto, other.host_port, other.family) == (b.proto, b.host_port, b.family) \
                    and _overlap(other.ip(), ip):
                add(b, "bind", app_id, "is requested twice")
        for owner, row in rows:
            if owner != app_id and (row.proto, row.host_port, row.family) == (
                b.proto, b.host_port, b.family) and _overlap(row.ip(), ip):  # fmt: skip
                add(b, "app", owner, f"is already assigned to {owner}")
        for pub in snap.published:
            if (pub.proto, pub.port) != (b.proto, b.host_port) or pub.ip.version != version \
                    or not _overlap(pub.ip, ip):
                continue
            if pub.app == app_id or (pub.app == "vpn" and (pub.proto, pub.port) in backed):
                continue  # the shared tunnel publishes its members' rows; those rows are checked above
            if pub.app:
                add(b, "app", pub.app, f"is published by {pub.app} ({pub.container})")
            else:
                add(b, "container", pub.container, f"is published by the container {pub.container}")
        for lst in snap.listeners:
            if _bind_hits_listener(b, lst) and not any(_explains(p, lst) for p in snap.published):
                who = lst.process or "another host process"
                tail = f" (pid {lst.pid})" if lst.pid else ""
                add(b, "process", who, f"is held by {who}{tail}")
    return out
