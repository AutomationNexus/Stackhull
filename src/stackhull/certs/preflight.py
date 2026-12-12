"""The DNS preflight: do the names point at this host before anything is requested.

Pure over injected readers (resolver, host interfaces, HTTP fetcher), so tests never touch the
network. Only a ``fail`` blocks the issue job; ``warn`` results go to the job log and the API.
"""

from __future__ import annotations

import http.client
import ipaddress
import secrets
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

from stackhull.certs.lego import acme_dirs
from stackhull.core.checks import CheckResult
from stackhull.core import naming

TOKEN_SECRET = "cloudflare.dns_token"  # noqa: S105 - the secret's name, not a value
PROBE_TIMEOUT = 5
Resolver = Callable[[str], list[str]]
Fetch = Callable[[str, str, str], str | None]  # (address, host name, token) -> body or None


def system_resolver(name: str) -> list[str]:
    """Resolve A and AAAA with the host's resolver; no answer is an empty list."""
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
    except OSError:
        return []


def host_addresses(host: Any) -> set[str]:
    """Return the IPv6 addresses on the host's interfaces (``ip -j -6 addr``)."""
    rows = host.ip_json("-6", "addr", "show") or []
    return {a["local"] for r in rows for a in r.get("addr_info", []) if a.get("local")}


def fetch_challenge(address: str, name: str, token: str) -> str | None:
    """GET the challenge path on port 80 of ``address`` with ``Host: name``; None on any failure."""
    conn = http.client.HTTPConnection(address, 80, timeout=PROBE_TIMEOUT)
    try:
        conn.request("GET", f"/.well-known/acme-challenge/{token}", headers={"Host": name})
        resp = conn.getresponse()
        return resp.read(256).decode("ascii", "replace") if resp.status == 200 else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _is_v6(address: str) -> bool:
    return ipaddress.ip_address(address).version == 6


def _probe(root: Path, name: str, addresses: list[str], fetch: Fetch) -> list[CheckResult]:
    """Write a random token into the webroot, fetch it per address, then delete it."""
    token = secrets.token_urlsafe(16)
    challenge = root / ".well-known" / "acme-challenge"  # made (65534-owned) by acme_dirs
    (challenge / token).write_text(token, encoding="ascii")
    try:
        out = []
        for addr in addresses:
            ok = fetch(addr, name, token) == token
            out.append(CheckResult(
                "certs.self_probe", "ok" if ok else "warn",
                f"{name} answers on {addr}." if ok else f"{name} did not answer on {addr} from this host.",
                None if ok else "Many routers do not support hairpin NAT; the check from outside decides.",
                {"name": name, "address": addr},
            ))  # fmt: skip
        return out
    finally:
        (challenge / token).unlink(missing_ok=True)


def dns_preflight(
    rt: Any, names: tuple[str, ...], *, resolver: Resolver = system_resolver,
    interfaces: Callable[[], set[str]] | None = None, fetch: Fetch = fetch_challenge,
) -> list[CheckResult]:  # fmt: skip
    """Check the saved settings and each name's DNS answer."""
    s = rt.settings
    http01 = s.certs.challenge == "http01"
    out: list[CheckResult] = []

    def fail(cid: str, summary: str, hint: str | None = None) -> None:
        out.append(CheckResult(cid, "fail", summary, hint))

    if not names:
        fail("certs.domain", "edge.domain is not set.", "Choose a domain first.")
    if s.certs.challenge is None:
        fail("certs.challenge", "No ACME challenge is chosen.", "Choose HTTP-01 or Cloudflare DNS-01.")
    if s.certs.wildcard and http01:
        fail("certs.challenge", "A wildcard needs the DNS-01 challenge.")
    if http01 and s.edge.http_port != 80:
        fail("certs.http_port", f"The edge HTTP port is {s.edge.http_port}; the CA only calls port 80.",
             "Set the HTTP port to 80, or use DNS-01.")  # fmt: skip
    if s.certs.challenge == "dns01_cloudflare" and not rt.secrets.exists(TOKEN_SECRET):
        fail("certs.token", "No Cloudflare API token is stored.", "Store a token with Zone:Read and DNS:Edit on the zone.")
    if not s.certs.email:
        fail("certs.email", "No account email is set.", "Set certs.email.")
    probe_names = [f"{naming.CERT_PROBE_PREFIX}{secrets.token_hex(3)}.{n[2:]}" if n.startswith("*.") else n for n in names]
    mine = (interfaces or (lambda: host_addresses(rt.host)))()
    for name in dict.fromkeys(probe_names):
        found = resolver(name)
        if not found:
            fail("certs.dns", f"{name} has no A or AAAA record.", "Create a DNS record pointing at this host.")
            continue
        for addr in found:
            ip = ipaddress.ip_address(addr)
            data = {"name": name, "address": addr}
            if _is_v6(addr) and s.network.v6_mode == "off":
                res = ("warn", f"{name} has an AAAA record but IPv6 is off here; clients will try it first.")
            elif _is_v6(addr) and addr not in mine:
                res = ("warn", f"{name} has an AAAA record ({addr}) that is not on a host interface.")
            elif not _is_v6(addr) and not ip.is_global:
                res = ("warn", f"{name} resolves to {addr}, which the CA cannot reach (split-horizon DNS?).")
            else:
                res = ("ok", f"{name} resolves to {addr}.")
            detail = "Cannot be verified from behind NAT." if res[0] == "ok" and not _is_v6(addr) else None
            out.append(CheckResult("certs.dns", res[0], res[1], detail, data))  # type: ignore[arg-type]
        if http01 and not any(r.status == "fail" for r in out):
            out += _probe(acme_dirs(rt) / "webroot", name, found, fetch)
    return out
