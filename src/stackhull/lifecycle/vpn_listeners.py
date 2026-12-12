"""The shared VPN namespace's live listeners, per member (WP-144, RISKS R66).

The clash check at save time (``vpn.clashes``) counts only declared ports. A listener an image opens
without a manifest row (or adds in an update) is seen here instead: the namespace's socket table
(``/proc/<pid>/net/{tcp,tcp6,udp,udp6}`` of a container's host pid, so no exec into an app image) is
mapped to containers through each process's ``/proc/<pid>/fd`` socket inodes and its cgroup. One
namespace has one loopback, so a port clashes whatever the address or family (WP-89). Linux and root
only: anything unreadable reads as nothing.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from stackhull.apps import vpn
from stackhull.lifecycle.health import container_name, on_shared

Key = tuple[str, int]  # (proto, port): the address never separates two listeners in one namespace
EPHEMERAL = range(32768, 61000)  # Linux's default ip_local_port_range: port-0 binds, never a fixed listener
SHARED_UDP = frozenset({1900, 5353, 6771})  # SSDP, mDNS, LSD: multicast binds share a port by reuse (WP-89)
_TABLES = ("tcp", "tcp6", "udp", "udp6")
SHARED_MODE = {"vpn": {"enabled": True}}


class Proc:
    """The one seam over ``/proc``; every read returns ``None`` or nothing when it cannot be made."""

    def __init__(self, root: Path = Path("/proc")) -> None:
        self.root = root

    def read(self, rel: str) -> str | None:
        """Return a file's text."""
        try:
            return (self.root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def link(self, rel: str) -> str | None:
        """Return a symlink's target (``net:[...]``, ``socket:[...]``)."""
        try:
            return os.readlink(self.root / rel)
        except OSError:
            return None

    def ls(self, rel: str = "") -> list[str]:
        """Return a directory's entries."""
        try:
            return os.listdir(self.root / rel)
        except OSError:
            return []


_proc = Proc()  # tests replace this


def parse_table(proto: str, text: str) -> dict[int, Key]:
    """Return ``{inode: (proto, port)}`` for one table: tcp listeners and unconnected udp binds on a fixed port."""
    out: dict[int, Key] = {}
    for line in text.splitlines()[1:]:
        cols = line.split()
        if len(cols) < 10 or not cols[9].isdigit():
            continue
        try:
            port, remote = int(cols[1].rpartition(":")[2], 16), int(cols[2].rpartition(":")[2], 16)
        except ValueError:
            continue
        if cols[3] != ("0A" if proto == "tcp" else "07") or (proto == "udp" and (remote or port in SHARED_UDP)):
            continue  # tcp: LISTEN only; udp: a bound, unconnected socket (a client's connected one is no listener)
        if port and port not in EPHEMERAL and int(cols[9]):
            out[int(cols[9])] = (proto, port)
    return out


def held(docker: Any, owners: Mapping[str, str]) -> dict[str, set[Key]] | None:
    """Return ``{owner: {(proto, port)}}`` for each running container of ``owners`` (owner -> container name).

    ``None`` when no owner's namespace could be read (none running, not Linux, not root).
    """
    ids: dict[str, str] = {}
    tables: dict[str, dict[int, Key]] = {}
    for owner, name in owners.items():
        info = docker.inspect_container(name) or {}
        state, cid = info.get("State") or {}, str(info.get("Id") or "")
        pid = state.get("Pid") or 0
        if not state.get("Running") or not isinstance(pid, int) or pid <= 0 or len(cid) < 12:
            continue
        if (ns := _proc.link(f"{pid}/ns/net")) is None:
            continue
        if ns not in tables:
            tables[ns] = {i: k for t in _TABLES for i, k in parse_table(t[:3], _proc.read(f"{pid}/net/{t}") or "").items()}
        ids[cid] = owner
    if not ids:
        return None
    out: dict[str, set[Key]] = {o: set() for o in ids.values()}
    for pid in (p for p in _proc.ls() if p.isdigit()):
        table = tables.get(_proc.link(f"{pid}/ns/net") or "")
        if not table:
            continue
        cgroup = _proc.read(f"{pid}/cgroup") or ""
        if (owner := next((o for cid, o in ids.items() if cid in cgroup), None)) is None:
            continue
        for fd in _proc.ls(f"{pid}/fd"):
            target = _proc.link(f"{pid}/fd/{fd}") or ""
            if target.startswith("socket:[") and target[8:-1].isdigit() and (key := table.get(int(target[8:-1]))):
                out[owner].add(key)
    return out


def _label(key: Key) -> str:
    return f"{key[1]}/{key[0]}"


def clashes(before: Mapping[str, set[Key]], after: Mapping[str, set[Key]], members: Iterable[str]) -> list[str]:
    """Return one message per port two owners claim in the shared namespace.

    A port is claimed by each owner holding it in ``after``, and by each member that held it in ``before``
    (a member that lost its port to a newcomer may have exited since, so it need not be in ``after``).
    """
    holders: dict[Key, set[str]] = {}
    for owner, keys in after.items():
        for k in keys:
            holders.setdefault(k, set()).add(owner)
    out = [f"port {_label(k)} is held by {' and '.join(sorted(h))} at once" for k, h in sorted(holders.items()) if len(h) > 1]
    for owner in sorted(set(members) & set(before)):
        for k in sorted(before[owner]):
            if taken := sorted(holders.get(k, set()) - {owner}):
                out.append(f"port {_label(k)} of {owner} is held by {' and '.join(taken)}")
    return out


def _members(rt: Any) -> list[str]:
    from stackhull.lifecycle import shared_vpn  # shared_vpn imports redeploy, which imports this module

    return shared_vpn.deployed(rt) if getattr(rt, "db", None) is not None else []


def snapshot(rt: Any, app_id: str | None) -> dict[str, set[Key]] | None:
    """Before a job: what the shared members and ``app_id`` (wherever it runs) listen on; ``None`` if not involved.

    A joiner seen on its old network loses the ports it moves on the shared VPN (``vpn_shared.ports``).
    """
    from stackhull.lifecycle import shared_vpn  # shared_vpn imports redeploy, which imports this module

    was = _members(rt)
    if app_id is None and not was:
        return None
    if app_id is not None and not (app_id in was or shared_vpn.is_member(rt, app_id)):
        return None
    ids = sorted({*was, *([app_id] if app_id else [])})
    got = held(rt.docker, {a: container_name(a, "main") for a in ids}) or {}
    if app_id in got and app_id not in was:
        moved = set(vpn.moves(rt.registry.get(app_id), SHARED_MODE))
        got[app_id] = {k for k in got[app_id] if k[1] not in moved}
    return got


def live(rt: Any) -> dict[str, set[Key]] | None:
    """Return what each shared member and ``cs-vpn-gluetun`` listen on now (``None``: unreadable)."""
    owners = {a: container_name(a, "main") for a in _members(rt)}
    return held(rt.docker, {**owners, vpn.SHARED_CONTAINER: vpn.SHARED_CONTAINER}) if owners else None


def verify(rt: Any, app_id: str | None, before: dict[str, set[Key]] | None) -> list[str]:
    """After a job's gate: the clashes between ``before`` and the namespace now (empty: none, or not involved)."""
    if before is None or (app_id is not None and not on_shared(rt, app_id)):
        return []
    after = live(rt)
    return clashes(before, after, _members(rt)) if after is not None else []


def message(app_id: str | None, found: list[str]) -> str:
    """Return the job's failure text for ``found``."""
    who = f"{app_id}: " if app_id else ""
    return (f"{who}listener clash in the shared VPN's namespace: {'; '.join(found)}. One namespace has one set of "
            "ports (127.0.0.1 too), so these apps cannot share the tunnel; move one of them off the shared VPN")


def doctor(rt: Any, ids: list[str]) -> list[str] | None:
    """Return the live clashes among the shared members ``ids``: one port held twice, or a declared port held by another.

    ``None`` when the namespace cannot be read.
    """
    after = live(rt)
    if after is None:
        return None
    out = clashes({}, after, ())
    for a in ids:
        try:
            ports = vpn.main_ports(rt.registry.get(a), shared=True)
        except Exception:  # an app without a manifest declares nothing
            continue
        for p in sorted(ports):
            if taken := sorted({o for o, keys in after.items() if o != a and any(k[1] == p for k in keys)}):
                out.append(f"port {p} of {a} is held by {' and '.join(taken)}")
    return out
