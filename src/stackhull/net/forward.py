"""Port-forward notices: which bound app ports need a router forward, and does it work (WP-172, ADR-082).

A **target** is one manifest port (or Traefik entrypoint of a ``routes.tcp``) with ``forward`` set, bound in
the ``ports`` table on a wildcard or global host IP, of an installed app whose exposure is not internal, while
``edge.domain`` is set. Its state is the newest ``forward.*`` activity row since the app's last ``app.removed``
(no table of its own, the ``apps/checklist.py`` pattern): none or ``forward.undone`` = open,
``forward.verified``, ``forward.broken`` (open again) or ``forward.done`` (hand-ticked).

Evidence comes from two vantages. **tunnel**: the shared VPN namespace (``cs-vpn-gluetun``), entered with
``nsenter -n`` as ``vpn_verify`` does, only while it is running and healthy and its exit address is neither a
host nor a domain address. **inside** (fallback): an IPv4 hairpin from the host to the name's A record with an
identity proof (our TLS leaf, a webroot token, or for plain TCP a local listener on the port), never to an address on a host interface. Only the tunnel
can prove a failure; anything else is inconclusive and never opens or reopens a notice. Nothing here changes
the tunnel, its sysctls or the router, and no third-party service is ever asked. Logs, activity detail, doctor
data and API output carry app ids, ports, protocols, families and counts only: never an address or a name.

**The matrix (WP-211).** Every target is probed on every (family x vantage) cell: ``v4_tunnel``,
``v6_tunnel``, ``v4_hairpin``, ``v6_hairpin`` (only the families it publishes). Each cell climbs a ladder:
the token probe above (stronger: the app answered), else a nonce **arrival** (``net/arrival.py``: our own
packet seen on the uplink, so silent UDP is provable too), else, when no live sender exists for the family,
a read-only local config check (``net/forward_config.py``: ``config_ok`` / ``config_bad``, never verified).
The cells live in ``forward_cells`` (migration 2030); the state rows above stay the source of the notice.
A target verifies when every family it publishes has a verified cell, or has no live sender at all (step 3
``config_ok`` / ``no_vantage``) while another family is verified; any ``failed`` cell keeps it unverified.
DNS (``dns/facts.py``, ``dns/families.py``) uses only ``targets`` and ``Prober.inside``, unchanged.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import socket
import ssl
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, UTC
from typing import Any

from stackhull.apps import vpn
from stackhull.apps.checklist import _since
from stackhull.apps.registry import RegistryError
from stackhull.certs import preflight, verify
from stackhull.core import activity
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobContext, JobEvent, register_kind
from stackhull.lifecycle import records
from stackhull.net import arrival as arrival_probe
from stackhull.net import forward_config, vpn_verify
from stackhull.notify import events

log = logging.getLogger(__name__)

KIND = "net.forward_check"
EVERY_S = 6 * 3600
VERIFIED, BROKEN, DONE, UNDONE = "forward.verified", "forward.broken", "forward.done", "forward.undone"
ACTIONS = (VERIFIED, BROKEN, DONE, UNDONE)
STREAK = 3  # consecutive real failures that turn an auto-verified target broken
FAIL_GAP_S = 3600  # a failure counts toward the streak only this long after the last counted one
TIMEOUT = 4.0
INSIDE_LABEL, TUNNEL_LABEL = "verified from inside", "verified from outside"
TRIGGERS = ("app.install", "app.redeploy", "edge.apply", "edge.set_app", "edge.recover_move")
# target id -> (install since, consecutive counted failures, monotonic time of the last counted one). Memory only:
# a restart starts the count over, so it can delay a ``broken`` but never cause one. An inconclusive run neither
# advances nor resets it; a success or a hand tick resets it; a new install (newer ``app.removed``) discards it.
_FAILS: dict[str, tuple[str, int, float]] = {}
_clock = time.monotonic  # seam for the tests
_run_clock = time.monotonic  # the per-run budget clock (a separate seam: tests step ``_clock`` by hours)
_LOCK = threading.Lock()
# The last check run's outcome is a ``forward.checked`` activity row (in no ``ACTIONS``: it is not a state row),
# so the CLI doctor, the API and a restarted service all read what the job saw. Detail: ``{"tunnel": bool,
# "outcomes": {target id: "failed" | "inconclusive"}}``: ids only, never an address or a name.
CHECKED = "forward.checked"
HAIRPIN_PROBES = ("tls", "http-acme", "tcp")  # the only probes the inside vantage covers
TOKEN_PROBES = ("tls", "http-acme", "tcp", "quic")  # an app reply (the tunnel); anything else is arrival only
CELLS = arrival_probe.CELLS
CELL_STATES = ("verified", "failed", "inconclusive", "no_vantage", "config_ok", "config_bad")
BUDGET_S = 300.0  # one run probes for at most this long; the cells left are ``inconclusive (budget)``
DEAD_AFTER = 2  # misses on listening ports (and no hit) after which a vantage is skipped for the run
STEP3 = ("no_vantage", "config_ok", "config_bad")  # no live sender reached the cell this run
STEP3_WARN_S = 7 * 86400  # the doctor warns once every cell of a target has had no live result this long

# runs in the tunnel namespace under the host's python: one probe per item, in parallel, each bounded by the
# timeout; prints only ``{index: [ok, leaf sha256 or null]}``, never an address or a body
_PROBE_SCRIPT = r"""
import hashlib, json, os, socket, ssl, sys, threading
items, limit = json.loads(sys.argv[1]), float(sys.argv[2])
out = {}
def go(i, kind, fam, addr, port, sni, token):
    ok, sha = False, None
    try:
        if kind == "quic":
            s = socket.socket(fam, socket.SOCK_DGRAM)
            s.settimeout(limit)
            s.connect((addr, port))  # only the probed peer's datagrams are received
            dcid, scid = os.urandom(8), os.urandom(8)
            pkt = bytes([0xC0]) + bytes.fromhex("0a0a0a0a") + bytes([8]) + dcid + bytes([8]) + scid
            s.send(pkt + bytes(1200 - len(pkt)))
            data = s.recv(2048)
            s.close()
            # a Version Negotiation reply: long header, version 0, and our connection ids echoed back swapped
            ok = (len(data) >= 23 and data[0] & 0x80 == 0x80 and data[1:5] == bytes(4)
                  and data[5] == 8 and data[6:14] == scid and data[14] == 8 and data[15:23] == dcid)
        else:
            raw = socket.create_connection((addr, port), timeout=limit)
            if kind == "tls":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with ctx.wrap_socket(raw, server_hostname=sni) as t:
                    der = t.getpeercert(binary_form=True)
                ok, sha = bool(der), hashlib.sha256(der or b"").hexdigest()
            elif kind == "http":
                raw.sendall(("GET /.well-known/acme-challenge/%s HTTP/1.0\r\nHost: %s\r\n\r\n" % (token, sni)).encode())
                body = b""
                while len(body) < 4096:
                    chunk = raw.recv(1024)
                    if not chunk:
                        break
                    body += chunk
                raw.close()
                head, _, rest = body.partition(b"\r\n\r\n")
                ok = head.split(b" ")[1:2] == [b"200"] and rest.strip() == token.encode()
            else:
                raw.close()
                ok = True
    except (OSError, ValueError, IndexError):
        ok = False
    out[str(i)] = [ok, sha]
threads = [threading.Thread(target=go, args=tuple(x)) for x in items]
[t.start() for t in threads]
[t.join() for t in threads]
print(json.dumps(out))
"""


@dataclass(frozen=True)
class Target:
    """One port that needs a forward; ``fqdn`` is for probing only and is never shown or recorded."""

    app: str
    port: int  # the host port the router must forward
    proto: str
    need: str  # required | optional
    probe: str  # tls | http-acme | tcp | quic | none
    families: tuple[str, ...]
    fqdn: str

    @property
    def id(self) -> str:
        """The activity ``target``: ``<app>:<port>/<proto>``."""
        return f"{self.app}:{self.port}/{self.proto}"

    @property
    def verifiable(self) -> bool:
        """Whether a probe can clear it (other UDP is hand-ticked, ADR-082 d)."""
        return self.probe != "none"


def routable(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Say whether an address is reachable from the internet (the seam the tests widen to 192.0.2.0/24)."""
    return ip.is_global


def _public(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return ip.is_unspecified or routable(ip)


def _fqdn(rt: Any, m: Any) -> str | None:
    from stackhull.lifecycle.edge import TRAEFIK, app_fqdn  # edge imports install, which imports this

    s = rt.settings.edge
    return f"{s.panel_host}.{s.domain}" if m.id == TRAEFIK else app_fqdn(rt, m)


def _on_vpn(rt: Any, app_id: str) -> bool:
    from stackhull.lifecycle.health import vpn_enabled

    try:
        return vpn_enabled(rt, app_id)
    except Exception:  # an unreadable group is treated as off
        return False


def targets(rt: Any) -> list[Target]:
    """Return every port that needs a forward now (``rt``: ``db``, ``settings``, ``registry``, ``paths``)."""
    settings = rt.settings
    if not settings.edge.domain or rt.db is None:
        return []
    bound: dict[tuple[str, str, int, str], dict[int, set[str]]] = {}
    for r in rt.db.connection().execute("SELECT * FROM ports"):
        if _public(r["host_ip"]):
            key = (r["app_id"], r["container"], r["container_port"], r["proto"])
            bound.setdefault(key, {}).setdefault(r["host_port"], set()).add(r["family"])
    out: list[Target] = []
    for app_id in records.installed_apps(rt.db):
        rec = records.get_app(rt.db, app_id)
        if rec is None or rec.exposure == "internal" or _on_vpn(rt, app_id):
            continue  # a VPN member's replies leave through the tunnel, so a forward cannot work (ADR-077 6)
        try:
            m = rt.registry.get(app_id)
        except RegistryError:
            continue
        if not (fqdn := _fqdn(rt, m)):
            continue
        wanted = [((key, p.container, p.proto), p) for key, spec in m.all_containers.items() for p in spec.ports]
        named = settings.edge.tcp_entrypoints
        if rec.exposure == "domain":  # the Traefik entrypoint of a routes.tcp is bound on Traefik's rows
            wanted += [(("traefik:main", named[r.entrypoint], "tcp"), r) for r in m.routes.tcp if r.entrypoint in named]
            if settings.edge.raw_tcp:  # a raw route's own entrypoint, bound on Traefik's rows while it is rendered
                wanted += [(("traefik:main", named.get(f"{m.id}-{r.name}", r.host_port), "tcp"), r) for r in m.raw_tcp]  # fmt: skip
        for (where, cport, proto), spec in wanted:
            if spec.forward is None:
                continue
            owner, container = where.split(":") if ":" in where else (app_id, where)
            for host_port, fams in sorted(bound.get((owner, container, cport, proto), {}).items()):
                probe = spec.probe or ("tcp" if proto == "tcp" else "none")
                out.append(Target(app_id, host_port, proto, spec.forward, probe, tuple(sorted(fams)), fqdn))
    return sorted(out, key=lambda t: (t.app, t.port, t.proto))


def _latest(rt: Any, t: Target, since: str) -> Any:
    return rt.db.connection().execute(
        "SELECT ts, action, detail_json FROM activity WHERE target = ? AND action IN (?, ?, ?, ?) AND ts > ?"
        " ORDER BY id DESC LIMIT 1", (t.id, *ACTIONS, since)).fetchone()  # fmt: skip


def state(rt: Any, t: Target, since: str | None = None) -> tuple[str, dict[str, Any], str | None]:
    """Return ``(open | verified | broken | done, detail, since)`` from the newest ``forward.*`` row."""
    row = _latest(rt, t, _since(rt, t.app) if since is None else since)
    if row is None or row["action"] == UNDONE:
        return "open", {}, row["ts"] if row else None
    name = {VERIFIED: "verified", BROKEN: "broken", DONE: "done"}[row["action"]]
    return name, json.loads(row["detail_json"] or "{}"), row["ts"]


def last_check(rt: Any) -> dict[str, Any]:
    """Return the detail of the newest ``forward.checked`` row (empty when no run has probed anything)."""
    row = rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action = ? ORDER BY id DESC LIMIT 1", (CHECKED,)).fetchone()  # fmt: skip
    try:
        out = json.loads(row["detail_json"] or "{}") if row else {}
    except ValueError:
        out = {}
    return out if isinstance(out, dict) else {}


def reason(t: Target, st: str, seen: dict[str, Any] | None = None,
           cells: list[dict[str, Any]] | None = None) -> str | None:
    """Say why an open notice is not proven: ``no_vantage`` | ``unreachable`` | ``untested`` | ``config_bad``.

    ``seen`` is ``last_check``'s detail. ``no_vantage``: no tunnel vantage, and the port is not
    hairpin-probeable or its hairpin could not reach it. ``unreachable``: a vantage probe ran and failed
    (the port is not broken: it was never verified). ``untested``: anything else (no run yet, or the
    vantage exists and has not said).

    With the WP-211 ``cells`` (the matrix of the last run): ``config_bad`` when a cell found the host itself
    misconfigured (its reason says how); otherwise only the families without a verified cell are judged:
    ``unreachable`` when one of their cells failed or a nonce was sent and never arrived, ``no_vantage`` when
    none of them had a live sender (every cell ``no_vantage`` / ``config_ok``), else ``untested``. Without
    cells (no run since the upgrade) the rule above applies. None when the notice is not open.
    """
    if st != "open":
        return None
    if cells:
        if any(c["state"] == "config_bad" for c in cells):
            return "config_bad"
        done = set(proven(cells))
        states = [(c["state"], c.get("reason")) for c in cells if _cell_fam(c) not in done] or [
            (c["state"], c.get("reason")) for c in cells]  # fmt: skip
        if any(s == "failed" or (s == "inconclusive" and r == "no_arrival") for s, r in states):
            return "unreachable"
        if all(s in STEP3 for s, _ in states):
            return "no_vantage"
        return "untested"
    seen = seen or {}
    tunnel, outcome = seen.get("tunnel"), (seen.get("outcomes") or {}).get(t.id)
    if tunnel is False:
        if t.probe not in HAIRPIN_PROBES or outcome == "inconclusive":
            return "no_vantage"
        return "untested"
    if outcome == "failed":
        return "unreachable"
    return "untested"


def cells(rt: Any, t: Target, since: str | None = None) -> list[dict[str, Any]]:
    """Return the stored matrix of ``t`` in ``CELLS`` order (rows of a previous install are ignored)."""
    since = _since(rt, t.app) if since is None else since
    rows = rt.db.connection().execute(
        "SELECT cell, state, reason, proof, checked_at, since, live_at, created_at FROM forward_cells"
        " WHERE target = ? AND created_at >= ?", (t.id, since)).fetchall()  # fmt: skip
    out = []
    for r in sorted(rows, key=lambda r: CELLS.index(r["cell"]) if r["cell"] in CELLS else len(CELLS)):
        fam, vantage = r["cell"].split("_", 1)
        out.append({"cell": r["cell"], "family": fam, "vantage": vantage, "state": r["state"], "reason": r["reason"],
                    "proof": r["proof"], "since": r["since"], "checked_at": r["checked_at"],
                    "live_at": r["live_at"], "created_at": r["created_at"]})  # fmt: skip
    return out


def _cell_fam(c: dict[str, Any]) -> str:
    return str(c.get("family") or str(c.get("cell", "")).split("_", 1)[0])


def proven(cells_: list[dict[str, Any]]) -> list[str]:
    """Return the families with at least one verified cell, sorted."""
    return sorted({_cell_fam(c) for c in cells_ if c.get("state") == "verified"})


def proof_vantage(cells_: list[dict[str, Any]]) -> str | None:
    """Return ``tunnel`` when a tunnel cell is verified, ``inside`` when only hairpin cells are, else None."""
    live = [str(c.get("cell", "")) for c in cells_ if c.get("state") == "verified"]
    if any(k.endswith("_tunnel") for k in live):
        return "tunnel"
    return "inside" if live else None


def notices(rt: Any) -> list[dict[str, Any]]:
    """Return one entry per target, with its state; nothing in it names an address or a domain."""
    out = []
    seen = last_check(rt)
    for t in targets(rt):
        since = _since(rt, t.app)
        st, detail, ts = state(rt, t, since)
        matrix = cells(rt, t, since)
        # the stored matrix is the current proof; the VERIFIED row only says how the port was first proven
        vantage = (proof_vantage(matrix) or detail.get("vantage")) if st == "verified" else None
        out.append({
            "id": t.id, "app": t.app, "port": t.port, "proto": t.proto, "need": t.need, "probe": t.probe,
            "families": list(t.families), "verifiable": t.verifiable or seen.get("arrival") is True, "state": st,
            "open": st in ("open", "broken"), "reason": reason(t, st, seen, matrix), "vantage": vantage,
            "label": {"inside": INSIDE_LABEL, "tunnel": TUNNEL_LABEL}.get(vantage or ""), "since": ts,
            "cells": matrix, "proven": proven(matrix),
        })  # fmt: skip
    return out


def tick(rt: Any, t: Target, done: bool, actor: str = "operator") -> None:
    """Hand-tick (or untick) a target: a ``forward.done`` row is never reopened by a probe."""
    _reset(t)
    activity.record(rt.db, actor=actor, action=DONE if done else UNDONE, target=t.id)


# -- probing -------------------------------------------------------------------------------------------------


def host_ips(host: Any) -> set[str]:
    """Return every address on the host's interfaces, both families (``ip -j addr``)."""
    rows = host.ip_json("-4", "addr", "show") or []
    v4 = {a["local"] for r in rows for a in r.get("addr_info", []) if a.get("local")}
    return v4 | preflight.host_addresses(host)


def expected_leaves(rt: Any) -> set[str]:
    """Return the SHA-256 of the leaf of every active Stackhull certificate (the identity proof)."""
    from stackhull.certs.store import CertStore

    out = set()
    try:
        store = CertStore(rt)
        for name, version in store.active_all().items():
            pem = (store.version_dir(name, version) / "fullchain.pem").read_text(encoding="ascii")
            first = pem[: pem.index("-----END CERTIFICATE-----") + 25]
            out.add(verify.leaf_of(ssl.PEM_cert_to_DER_cert(first)).sha256)
    except (OSError, ValueError):
        log.warning("forward check: a certificate could not be read; its leaf is not expected")
    return out


def tunnel_pid(rt: Any, mine: set[str]) -> int | None:
    """Return the pid to enter for the tunnel vantage, or ``None`` when it is not a valid outside view."""
    name = vpn.SHARED_CONTAINER
    try:
        state_ = (rt.docker.inspect_container(name) or {}).get("State") or {}
        if not (state_.get("Running") and (state_.get("Health") or {}).get("Status") == "healthy"):
            return None
        exit_ip = vpn_verify.exit_address(rt, name)  # compared only, never kept, logged or shown
        if exit_ip is None or exit_ip in mine:
            return None  # the tunnel leaves at home: no outside view
        return vpn_verify.running_pid(rt, name)
    except Exception:  # no tunnel vantage this run (inconclusive), never an aborted check
        log.warning("forward check: the tunnel vantage is unavailable this run")
        return None


def _get_token(address: str, port: int, name: str, token: str) -> str | None:
    conn = http.client.HTTPConnection(address, port, timeout=TIMEOUT)
    try:
        conn.request("GET", f"/.well-known/acme-challenge/{token}", headers={"Host": name})
        resp = conn.getresponse()
        return resp.read(256).decode("ascii", "replace") if resp.status == 200 else None
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _connects(address: str, port: int) -> bool:
    try:
        with socket.create_connection((address, port), timeout=TIMEOUT):
            return True
    except OSError:
        return False


def _listening_here(port: int, mine: set[str]) -> bool:
    """Whether something accepts on ``port`` at loopback or one of this host's own IPv4 addresses."""
    own = ["127.0.0.1", *sorted(a for a in mine if ":" not in a)]
    return any(_connects(a, port) for a in own)


def _webroot(rt: Any) -> Any:
    from stackhull.certs.lego import acme_dirs

    return acme_dirs(rt) / "webroot"


def _token_ok(rt: Any, t: Target, addr: str, fetch: Callable[[str, str, str], str | None]) -> bool:
    try:
        return preflight._probe(_webroot(rt), t.fqdn, [addr], fetch)[0].status == "ok"
    except OSError:
        return False


@dataclass
class Prober:
    """The seams of one check run; tests replace ``host``, ``resolver``, ``leaf`` and ``fetch``.

    ``arrival`` (an ``arrival.Arrival``) and ``local`` (a ``forward_config.LocalCheck``) are built from
    ``host`` when not given; building them does no I/O (DNS constructs a Prober only for ``inside``).
    """

    rt: Any
    host: Any
    resolver: Callable[[str], list[str]] = preflight.system_resolver
    leaf: Callable[..., Any] = verify.fetch_leaf
    fetch: Callable[[str, int, str, str], str | None] = _get_token
    connect: Callable[[str, int], bool] = _connects
    listening: Callable[[int, set[str]], bool] = _listening_here
    arrival: Any = None
    local: Any = None

    def __post_init__(self) -> None:
        """Build the arrival prober and the config check from ``host`` (no I/O)."""
        if self.arrival is None:
            self.arrival = arrival_probe.Arrival(self.host)
        if self.local is None:
            self.local = forward_config.LocalCheck(self.host)

    def _ns(self, pid: int, items: list[list[Any]]) -> dict[str, list[Any]]:
        got = vpn_verify.nsenter(self.host, pid, sys.executable, "-I", "-c", _PROBE_SCRIPT, json.dumps(items), str(TIMEOUT))
        try:
            out = json.loads(got[1].strip().splitlines()[-1]) if got and got[0] == 0 else None
        except (ValueError, IndexError):
            out = None
        return out if isinstance(out, dict) else {}

    def tunnel(self, pid: int, t: Target, addrs: list[str], leaves: set[str]) -> bool | None:
        """Probe ``t`` from the tunnel: True works, False failed on every address, None could not run.

        ``tls`` needs our own leaf back, so with no active certificate to compare it is inconclusive.
        """
        kind = {"http-acme": "http", "tls": "tls", "quic": "quic"}.get(t.probe, "tcp")
        if not addrs or (kind == "tls" and not leaves):
            return None
        if kind == "http":
            ran: list[bool] = []

            def fetch(a: str, n: str, tok: str) -> str | None:
                res = self._ns(pid, [[0, "http", 10 if ":" in a else 2, a, t.port, n, tok]]).get("0")
                ran.append(res is not None)
                return tok if res and res[0] else None

            if any(_token_ok(self.rt, t, a, fetch) for a in addrs):
                return True
            return False if ran and all(ran) else None
        items = [[i, kind, 10 if ":" in a else 2, a, t.port, t.fqdn, ""] for i, a in enumerate(addrs)]
        got = self._ns(pid, items)
        if len(got) != len(items):
            return None
        ok = [bool(r[0]) and (kind != "tls" or r[1] in leaves) for r in got.values()]
        return any(ok)

    def inside(self, t: Target, addrs: list[str], mine: set[str], leaves: set[str]) -> bool | None:
        """Probe ``t`` by IPv4 hairpin with an identity proof; True works, None says nothing (never False)."""
        v4 = [a for a in addrs if ":" not in a and a not in mine]  # a host-interface address is local
        if t.probe == "tcp":  # a connect through the public address, and the port is also ours (not another machine)
            return True if v4 and any(self.connect(a, t.port) for a in v4) and self.listening(t.port, mine) else None
        for a in v4:
            if t.probe == "tls" and leaves:
                try:
                    if self.leaf(a, t.port, sni=t.fqdn, timeout=TIMEOUT).sha256 in leaves:
                        return True
                except Exception:  # one address that cannot be probed says nothing
                    continue
            elif t.probe == "http-acme" and _token_ok(self.rt, t, a, lambda x, n, tok: self.fetch(x, t.port, n, tok)):
                return True
        return None


def _addresses(resolver: Callable[[str], list[str]], name: str, families: tuple[str, ...]) -> list[str]:
    out = []
    for a in resolver(name):
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if routable(ip) and f"v{ip.version}" in families:
            out.append(str(ip))
    return out


def _reset(t: Target) -> None:
    with _LOCK:
        _FAILS.pop(t.id, None)


def _fail(t: Target, since: str) -> int:
    """Count one real failure (spaced at least ``FAIL_GAP_S`` from the last counted one); return the count."""
    now = _clock()
    with _LOCK:
        was, n, last = _FAILS.get(t.id, (since, 0, float("-inf")))
        if was != since:  # reinstalled since the count began: it belongs to the old notice
            n, last = 0, float("-inf")
        if now - last >= FAIL_GAP_S:
            n, last = n + 1, now
        _FAILS[t.id] = (since, n, last)
        return n


def _still(rt: Any, t: Target) -> str:
    """Re-read a target's state right before writing (a hand tick may have landed while probing)."""
    return state(rt, t)[0]


def _cell(state_: str, reason_: str | None = None, proof: str | None = None) -> dict[str, Any]:
    return {"state": state_, "reason": reason_, "proof": proof}


def _fam_of(address: str) -> str:
    return "v6" if ":" in address else "v4"


def own_v6(host: Any) -> list[str]:
    """Return the host's stable global IPv6 addresses (no bridge, temporary, deprecated or non-global one)."""
    from stackhull.dns.facts import BRIDGE_PREFIXES  # dns imports this module

    out = []
    for row in host.ip_json("-6", "addr", "show") or []:
        if str(row.get("ifname", "")).startswith(BRIDGE_PREFIXES):
            continue
        for a in row.get("addr_info", []):
            if not a.get("local") or a.get("temporary") or a.get("deprecated") or a.get("scope", "global") != "global":
                continue
            try:
                ip = ipaddress.IPv6Address(a["local"])
            except ValueError:
                continue
            if routable(ip):
                out.append(str(ip))
    return sorted(set(out))


@dataclass
class _Run:
    """What one check run knows (tunnel pid, host addresses, leaves, host IPv6) and its vantage cache.

    Per vantage (cell name): its arrival hits and misses this run and whether it was given up on; plus the
    run's probing deadline.
    """

    pid: int | None
    mine: set[str]
    leaves: set[str]
    v6: list[str]
    deadline: float = float("inf")
    hits: set[str] = field(default_factory=set)
    misses: dict[str, int] = field(default_factory=dict)
    dead: set[str] = field(default_factory=set)

    def over(self) -> bool:
        """Whether the run's probing budget is spent."""
        return _run_clock() >= self.deadline


def _miss_reason(name: str) -> str:
    return "gateway_no_hairpin" if name == "v6_hairpin" else "vantage_miss"


def _listening(prober: Prober, t: Target, fam: str, run: _Run) -> bool:
    """Whether the local config check says the port is served on this family (a miss is then the vantage's)."""
    try:
        got = prober.local.check(t.proto, t.port, 6 if fam == "v6" else 4, {a for a in run.mine if _fam_of(a) == fam})
    except Exception:  # unknown is not evidence against the vantage
        return False
    return bool(got) and got[0] == "config_ok"


def _arrive(prober: Prober, t: Target, run: _Run, name: str, dsts: list[str],
            alt_src: str | None = None) -> tuple[bool | None, str | None]:
    """One arrival probe through the run's vantage cache and budget (``probe``'s contract, plus two reasons).

    ``vantage_miss``: the vantage is given up on for this run (``DEAD_AFTER`` misses on ports the host
    serves, and no arrival at all); ``budget``: the run's time is spent. Neither waits.
    """
    if name in run.dead:
        return None, "vantage_miss"
    if run.over():
        return None, "budget"
    kw = {"alt_src": alt_src} if alt_src is not None else {}
    ok, why = prober.arrival.probe(name, t.proto, t.port, dsts, **kw)
    if ok:
        run.hits.add(name)
    elif ok is False and name not in run.hits and _listening(prober, t, name.split("_")[0], run):
        run.misses[name] = run.misses.get(name, 0) + 1
        if run.misses[name] >= DEAD_AFTER:
            run.dead.add(name)
    return ok, why


def _tunnel_cell(prober: Prober, t: Target, fam: str, run: _Run, addrs: list[str]) -> dict[str, Any]:
    if run.pid is None:
        return _cell("no_vantage", "no_tunnel")
    if run.over():
        return _cell("inconclusive", "budget")
    fam_addrs = [a for a in addrs if _fam_of(a) == fam]
    outside = [a for a in fam_addrs if a not in run.mine]  # a host-interface address is never token evidence
    got = prober.tunnel(run.pid, t, outside, run.leaves) if t.probe in TOKEN_PROBES and outside else None
    if got:
        return _cell("verified", None, t.probe)
    # the arrival may go to the host's own address: the packet still crosses the internet and the forward
    dsts = fam_addrs or (run.v6[:1] if fam == "v6" else [])
    ok, why = _arrive(prober, t, run, f"{fam}_tunnel", dsts)
    if ok:
        return _cell("verified", None, "arrival")
    if got is False:
        return _cell("failed", "refused")  # the app's own reply failed from outside: today's rule
    if ok is False:
        return _cell("inconclusive", "no_arrival")
    if why in ("tunnel_no_v6", "no_address", "no_route", "vantage_miss"):
        return _cell("no_vantage", why)
    return _cell("inconclusive", why or "no_reply")


def _hairpin_cell(prober: Prober, t: Target, fam: str, run: _Run, addrs: list[str], inside: bool | None) -> dict[str, Any]:
    if fam == "v4":
        if inside:
            return _cell("verified", None, t.probe)
        dsts = [a for a in addrs if _fam_of(a) == "v4" and a not in run.mine]
        ok, why = _arrive(prober, t, run, "v4_hairpin", dsts)
    else:
        dsts = [a for a in addrs if _fam_of(a) == "v6" and a in run.v6] or run.v6[:1]
        alt = next((a for a in run.v6 if a not in dsts), None)
        ok, why = _arrive(prober, t, run, "v6_hairpin", dsts, alt_src=alt)
    if ok:
        return _cell("verified", None, "arrival")
    if why == "budget":
        return _cell("inconclusive", "budget")
    if ok is False:  # v6: the gateway may not hairpin at all; v4: a sent nonce that never came back
        return _cell("no_vantage", "gateway_no_hairpin") if fam == "v6" else _cell("inconclusive", "no_arrival")
    return _cell("no_vantage", _miss_reason(f"{fam}_hairpin") if why == "vantage_miss" else why)


def _raw_cells(prober: Prober, t: Target, run: _Run, addrs: list[str]) -> dict[str, dict[str, Any]]:
    """Probe every cell of the families ``t`` publishes (steps 1 and 2 of the ladder)."""
    out: dict[str, dict[str, Any]] = {}
    if run.over():
        return {f"{fam}_{v}": _cell("inconclusive", "budget") for fam in t.families for v in ("tunnel", "hairpin")}
    inside = prober.inside(t, addrs, run.mine, run.leaves) if "v4" in t.families and t.probe in HAIRPIN_PROBES else None
    for fam in ("v4", "v6"):
        if fam in t.families:
            out[f"{fam}_tunnel"] = _tunnel_cell(prober, t, fam, run, addrs)
            out[f"{fam}_hairpin"] = _hairpin_cell(prober, t, fam, run, addrs, inside)
    return out


def _config_step(prober: Prober, t: Target, cells_: dict[str, dict[str, Any]], mine: set[str]) -> None:
    """Step 3: a family with no live sender gets the local config check on its ``no_vantage`` cells."""
    for fam in ("v4", "v6"):
        mine_ = [c for k, c in cells_.items() if k.startswith(fam)]
        if not mine_ or any(c["state"] in ("verified", "failed") for c in mine_):
            continue
        blind = [c for c in mine_ if c["state"] == "no_vantage"]
        if not blind:
            continue
        own = {a for a in mine if _fam_of(a) == fam}
        try:
            got = prober.local.check(t.proto, t.port, 6 if fam == "v6" else 4, own)
        except Exception:  # the config check is best effort
            got = None
        for c in blind if got else []:
            c["state"] = got[0]
            c["reason"] = got[1] or c["reason"]


def _verdict(t: Target, cells_: dict[str, dict[str, Any]]) -> bool | None:
    """Return True when EVERY published family has a verified cell, False when a cell failed, else None."""
    if any(c["state"] == "failed" for c in cells_.values()):
        return False
    fams = {f: [c for k, c in cells_.items() if k.startswith(f)] for f in t.families}
    return True if fams and all(any(c["state"] == "verified" for c in cs) for cs in fams.values()) else None


def _store_cells(rt: Any, t: Target, cells_: dict[str, dict[str, Any]], since: str) -> None:
    """Upsert the matrix of ``t``; ``since`` keeps unchanged states, ``live_at`` the last verified run."""
    now = now_iso()
    with rt.db.transaction() as conn:
        conn.execute("DELETE FROM forward_cells WHERE target = ? AND created_at < ?", (t.id, since))
        prev = {r["cell"]: r for r in conn.execute(
            "SELECT cell, state, since, live_at, created_at FROM forward_cells WHERE target = ?", (t.id,))}  # fmt: skip
        for name in CELLS:
            if name not in cells_:
                conn.execute("DELETE FROM forward_cells WHERE target = ? AND cell = ?", (t.id, name))
                continue
            c, p = cells_[name], prev.get(name)
            changed = p is None or p["state"] != c["state"]
            live = now if c["state"] == "verified" else (p["live_at"] if p else None)
            conn.execute(
                "INSERT OR REPLACE INTO forward_cells(target, cell, state, reason, proof, checked_at, since, live_at,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (t.id, name, c["state"], c["reason"], c["proof"], now, now if changed else p["since"], live,
                 p["created_at"] if p else now))  # fmt: skip


def _hairpin_post_pass(matrix: dict[str, dict[str, dict[str, Any]]], run: _Run | None = None) -> None:
    """Judge every arrival miss against the whole run, so the probe order does not matter.

    A vantage that delivered an arrival this run works: a v6 ``gateway_no_hairpin`` there is a real miss
    (``inconclusive (no_arrival)``). A vantage given up on (``run.dead``) that never delivered one says
    nothing about any port: its ``no_arrival`` cells become ``no_vantage`` like the skipped ones.
    """
    hits, dead = (run.hits, run.dead) if run else (set(), set())
    for name in CELLS:
        hit = name in hits or any(
            c.get(name, {}).get("proof") == "arrival" and c[name]["state"] == "verified" for c in matrix.values())
        for c in matrix.values():
            cell = c.get(name)
            if cell is None:
                continue
            if hit and cell.get("reason") == "gateway_no_hairpin":
                c[name] = _cell("inconclusive", "no_arrival")
            elif not hit and name in dead and cell["state"] == "inconclusive" and cell["reason"] == "no_arrival":
                c[name] = _cell("no_vantage", _miss_reason(name))


def check(rt: Any, prober: Prober | None = None, log_line: Callable[[str], None] = log.info, *,
          may_break: bool = True) -> dict[str, int]:
    """Probe every open, broken or auto-verified target and write the state rows; return counts.

    ``may_break`` is False for a run queued by an install, redeploy or edge apply: such a run may verify a
    target but never counts a failure (a bind change is often followed by a quick re-run).
    """
    prober = prober or Prober(rt, rt.host)
    found = targets(rt)
    counts = {"targets": len(found), "verified": 0, "broken": 0, "inconclusive": 0, "open": 0}
    if not found:
        return counts
    snap = {t.id: state(rt, t) for t in found}
    states = {k: v[0] for k, v in snap.items()}
    since = {t.app: _since(rt, t.app) for t in found}
    with _LOCK:  # a count that began before a reinstall belongs to the old notice
        for t in found:
            if t.id in _FAILS and _FAILS[t.id][0] != since[t.app]:
                del _FAILS[t.id]
    broke_now: set[str] = set()
    probe = [t for t in found if states[t.id] != "done"]  # arrival makes every target probeable (WP-211)
    if probe:
        mine = host_ips(prober.host)
        addrs = {t.fqdn: _addresses(prober.resolver, t.fqdn, t.families) for t in probe}
        apex = _addresses(prober.resolver, rt.settings.edge.domain, ("v4", "v6"))
        pid = tunnel_pid(rt, mine | set(apex) | {a for v in addrs.values() for a in v})
        prober.arrival.pid = pid
        if isinstance(prober.local, forward_config.LocalCheck):
            prober.local.uplinks = {f: [u["dev"] for u in prober.arrival.uplinks(f)] for f in (4, 6)}
        run = _Run(pid, mine, expected_leaves(rt), own_v6(prober.host), deadline=_run_clock() + BUDGET_S)
        matrix: dict[str, dict[str, dict[str, Any]]] = {}
        for t in probe:
            try:
                matrix[t.id] = _raw_cells(prober, t, run, addrs[t.fqdn])
            except Exception:  # inconclusive for this target only
                log.warning("forward check: %s could not be probed this run", t.id)
        _hairpin_post_pass(matrix, run)
        outcomes: dict[str, str] = {}
        for t in probe:
            cells_ = matrix.get(t.id)
            got = None
            if cells_ is not None:
                try:
                    _config_step(prober, t, cells_, mine)
                    got = _verdict(t, cells_)
                    _store_cells(rt, t, cells_, since[t.app])
                except Exception:  # one bad row or DB error leaves this target inconclusive only
                    log.warning("forward check: %s could not be judged this run", t.id)
                    got = None
            if not got:
                outcomes[t.id] = "inconclusive" if got is None else "failed"
            if got:
                _reset(t)
                if states[t.id] != "verified" and _still(rt, t) != "done":
                    live = [{"cell": k, **c} for k, c in (cells_ or {}).items()]
                    vantage, fams = proof_vantage(live) or "inside", proven(live)
                    activity.record(rt.db, actor="system", action=VERIFIED, target=t.id,
                                    detail={"vantage": vantage, "families": fams})  # fmt: skip
                    states[t.id] = "verified"
                    counts["verified"] += 1
            elif got is False and may_break and states[t.id] == "verified":
                if _fail(t, since[t.app]) >= STREAK and _still(rt, t) == "verified":
                    _reset(t)
                    row = activity.record(rt.db, actor="system", action=BROKEN, target=t.id,
                                          detail={"failures": STREAK})  # fmt: skip
                    events.emit("forward_broken", app=t.app, port=t.port, proto=t.proto, break_id=row)
                    states[t.id] = "broken"
                    broke_now.add(t.id)
                    counts["broken"] += 1
            else:
                counts["inconclusive"] += 1  # neither advances nor resets the streak
        activity.record(rt.db, actor="system", action=CHECKED,
                        detail={"tunnel": pid is not None, "outcomes": outcomes,
                                "arrival": bool(getattr(prober.arrival, "opened", False))})  # fmt: skip
    for t in found:
        if states[t.id] in ("open", "broken"):
            counts["open"] += 1
            if t.id not in broke_now:  # a fresh break already sent forward_needed
                events.emit("forward_needed", app=t.app, port=t.port, proto=t.proto, need=t.need)  # daily dedup
    log_line(f"forward check: {counts['targets']} target(s), {counts['open']} open, {counts['verified']} newly "
             f"verified, {counts['broken']} broken, {counts['inconclusive']} inconclusive")  # fmt: skip
    return counts


# -- doctor, job, schedule, listeners ------------------------------------------------------------------------


def _step3_age(cells_: list[dict[str, Any]]) -> float:
    """Seconds since any cell of a target last had a live result (0 when a cell is not at step 3)."""
    if not cells_ or any(c["state"] not in STEP3 for c in cells_):
        return 0.0
    stamps = [c.get("live_at") or c.get("created_at") for c in cells_]
    try:
        newest = max(datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) for s in stamps if s)
    except ValueError:
        return 0.0
    return (datetime.now(UTC) - newest).total_seconds()


def check_forwards(ctx: CheckContext) -> CheckResult | None:
    """``net.forwards``: the ports that still need a router forward (state only; no probe runs here)."""
    if ctx.db is None or ctx.registry is None:
        return None
    rows = notices(ctx)
    if not rows:
        return None
    arrival_ran = last_check(ctx).get("arrival") is True
    req = [r for r in rows if r["open"] and r["need"] == "required"]
    broken = [r["id"] for r in rows if r["state"] == "broken"]
    blind = sorted(r["id"] for r in req if r["reason"] == "no_vantage")
    why_bad = {r["id"]: sorted({c["reason"] or "config_bad" for c in r["cells"] if c["state"] == "config_bad"})
               for r in rows if r["state"] != "done"}  # fmt: skip
    bad = sorted(i for i, why in why_bad.items() if why)
    need = sorted((set(r["id"] for r in req) - set(blind) - set(bad)) | set(broken))
    stale = sorted(r["id"] for r in rows if r["id"] in blind and _step3_age(r["cells"]) > STEP3_WARN_S)
    shown = stale if arrival_ran else blind  # with a live sender available, a fresh step-3 port is not news
    data = {"open": [r["id"] for r in rows if r["open"]], "broken": broken, "not_confirmed": blind,
            "verified": sum(r["state"] == "verified" for r in rows), "done": sum(r["state"] == "done" for r in rows),
            "unverifiable": [r["id"] for r in rows if not r["verifiable"]], "config_bad": bad,
            "arrival": arrival_ran}  # fmt: skip
    summary, hint = [], []
    if need:
        summary.append(f"{len(need)} port(s) need a router forward: {', '.join(need)}.")
        hint.append("Forward each port at your router to this host, or tick it done in the panel "
                    "(PUT /api/system/forwards/<app>/<port>/<proto>).")
    if bad:
        listed = ", ".join("{} ({})".format(i, "/".join(why_bad[i])) for i in bad)
        summary.append(f"{len(bad)} port(s) misconfigured on this host (not listening on a public address, "
                       f"or the host firewall drops them): {listed}.")
        hint.append("Fix the listener or the host firewall rule for each (`cs forwards list` shows every cell); "
                    "a router forward alone does not help.")
    if shown:
        why = "for more than 7 days" if arrival_ran else "(no VPN tunnel, no router hairpin)"
        summary.append(f"{len(shown)} port(s) not confirmed: Stackhull cannot test them from outside on this host "
                       f"{why}: {', '.join(shown)}.")
        hint.append("Check the forwards at your router, then mark them confirmed "
                    "(`cs forwards confirm --all` or the panel).")
        if not arrival_ran:
            hint.append("The arrival probe needs Linux and root (CAP_NET_RAW) to prove a port live.")
    if summary:
        return CheckResult("net.forwards", "warn", " ".join(summary), " ".join(hint), data)
    return CheckResult("net.forwards", "ok", f"no required port forward is open ({len(rows)} known)", data=data)


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    try:
        check(ctx.runtime, log_line=ctx.log, may_break=params.get("source") != "trigger")
    except Exception as exc:  # a failed check never fails anything else; it is inconclusive
        ctx.log(f"forward check could not run: {type(exc).__name__}")


def _after(rt: Any) -> Callable[[JobEvent], None]:
    def listener(event: JobEvent) -> None:
        if event.type != "status" or event.data.get("status") != "succeeded":
            return
        try:
            if rt.runner.get(event.job_id).kind in TRIGGERS:
                rt.runner.submit(KIND, {"source": "trigger"}, actor="system")  # may verify, never break
        except Exception:
            log.debug("forward check trigger skipped", exc_info=True)

    return listener


def start_triggers(rt: Any) -> None:
    """Startup hook: check again after an install, a redeploy (bind changes) or an edge apply."""
    rt.runner.add_listener(_after(rt))


def register_schedule(scheduler: Any) -> None:
    """Every six hours; the actor is ``scheduler``."""
    from stackhull.core.scheduler import Interval

    scheduler.register(KIND, Interval(EVERY_S, jitter=300), lambda rt: rt.runner.submit(KIND, {}, actor="scheduler"))


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
register_check("net.forwards", check_forwards, order=72, phases=["doctor"])
