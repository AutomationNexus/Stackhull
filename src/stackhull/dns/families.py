"""Which address families a name gets: AAAA from the host's v6, A only on proof the NAT reaches us."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from stackhull.dns.facts import Facts, PortKey
from stackhull.net import forward


def required_ports(rt: Any, kind: str) -> list[PortKey]:
    """Return the host ports a name of ``kind`` (``http`` | ``mail`` | ``wildcard``) needs forwarded, from the live binds."""
    out: list[PortKey] = []
    for t in forward.targets(rt):
        if t.proto != "tcp":
            continue
        if (
            (kind == "http" and t.app == "traefik" and t.need == "required" and t.probe == "tls")
            or (kind == "mail" and t.app == "stalwart" and t.need == "required")
            or (kind == "wildcard" and t.app == "adguard" and t.probe == "tls")
        ):
            out.append((t.port, t.proto))
    return sorted(set(out))


def families_for(required: Iterable[PortKey], facts: Facts) -> dict[str, bool | None]:
    """Return ``{"A": True | False | None, "AAAA": bool}``; ``None`` means unknown (publish no A, keep a live one).

    A is True only when every required port is proven ``ok``. It is False only when the public v4 is known and
    fresh and some required port has failed to prove itself on enough consecutive runs (``no``). With no
    required port at all nothing is proven, so A is unknown.
    """
    ports = list(required)
    states = [facts.nat4.get(p, "unknown") for p in ports]
    a: bool | None = None
    if ports and all(s == "ok" for s in states):
        a = True if facts.public_v4.fresh else None
    elif facts.public_v4.fresh and any(s == "no" for s in states):
        a = False
    return {"A": a, "AAAA": facts.host_v6 is not None}
