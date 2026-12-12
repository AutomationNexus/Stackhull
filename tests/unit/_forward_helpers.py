"""Builders for the forward-notice tests: a bound app on the bundled catalog, and a scripted prober."""

from __future__ import annotations

import ipaddress

from _panel_helpers import install

from stackhull.core.db import now_iso
from stackhull.net import forward

DOMAIN = "example.com"
A4, A6 = "192.0.2.10", "2001:db8::10"  # documentation addresses; ``widen`` makes them routable
EXIT = "198.51.100.7"
DOCS = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"))


def widen(monkeypatch):
    """Treat the documentation ranges as internet addresses (RFC 1918 stays private)."""
    monkeypatch.setattr(forward, "routable", lambda ip: ip.is_global or any(ip in n for n in DOCS if n.version == ip.version))


def with_domain(rt, domain=DOMAIN):
    """Set ``edge.domain`` (the notices are off without it)."""
    rt.store.update("edge", {"domain": domain}, actor="operator")


def bind(rt, app_id, container, cport, proto="tcp", *, host_port=None, host_ip="0.0.0.0", family="v4"):
    """Write one ``ports`` row the way ``net.ports`` does."""
    rt.db.connection().execute(
        "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
        " VALUES (?,?,?,?,?,?,?,?)",
        (app_id, container, cport, proto, family, host_ip, host_port or cport, now_iso()))  # fmt: skip


def sftpgo(rt, *, exposure="domain", host_ip="0.0.0.0"):
    """Install sftpgo bound on 2222/tcp; return its target id."""
    install(rt, "sftpgo", exposure=exposure)
    bind(rt, "sftpgo", "main", 2222, host_ip=host_ip)
    return "sftpgo:2222/tcp"


def by_id(rt):
    """The targets keyed by id."""
    return {t.id: t for t in forward.targets(rt)}


class Host:
    """A host probe: its interface addresses and a scripted ``run`` (the nsenter seam)."""

    def __init__(self, v4=(), v6=(), run=None):
        self.v4, self.v6, self.calls = list(v4), list(v6), []
        self._run = run

    def ip_json(self, *args):
        fam = self.v4 if "-4" in args else self.v6
        return [{"addr_info": [{"local": a} for a in fam]}]

    def run(self, argv):
        self.calls.append(argv)
        return self._run(argv) if self._run else None


class Scripted(forward.Prober):
    """A prober whose vantages answer from lists (``True`` works, ``False`` failed, ``None`` inconclusive)."""

    def __init__(self, rt, *, tunnel=(), inside=(), addrs=(A4,), host=None, during=None):
        super().__init__(rt, host or Host(), resolver=lambda name: list(addrs))
        self.t, self.i = list(tunnel), list(inside)
        self.tunnel_calls, self.inside_calls, self.tunnel_addrs = [], [], []
        self.during = during  # called inside each tunnel probe (a hand tick landing mid-run)

    def tunnel(self, pid, t, addrs, leaves):
        self.tunnel_calls.append(t.id)
        self.tunnel_addrs.append(list(addrs))
        if self.during:
            self.during(t)
        answer = self.t.pop(0) if self.t else None
        if isinstance(answer, Exception):
            raise answer
        return answer

    def inside(self, t, addrs, mine, leaves):
        self.inside_calls.append(t.id)
        return self.i.pop(0) if self.i else None
