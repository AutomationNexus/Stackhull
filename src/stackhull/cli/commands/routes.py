"""``cs routes``: external routes, edge routes to backends that are not StackHull apps (through the local API)."""

from __future__ import annotations

import argparse
from typing import Any
from urllib.parse import quote

from stackhull.cli.client import LocalClient
from stackhull.cli.output import say, say_json, warn

_PATH = "/api/edge/external-routes"


def _line(r: dict[str, Any]) -> str:
    where = r["fqdn"] or f"{r['host']} (pending: set edge.domain)"
    flags = [f"login {r['auth']}", f"tls verify {'on' if r['tls_verify'] else 'off'}",
             "enabled" if r["enabled"] else "disabled", "imported from v1" if r["source"] == "migrate" else "operator"]  # fmt: skip
    line = f"{where} -> {r['backend_url']} [{', '.join(flags)}]"
    if r["conflict"]:
        line += f" NOT SERVED: host is used by {r['conflict']}"
    return line


def routes(client: LocalClient, a: Any) -> int:
    """``cs routes list|add|set|remove``; ``set`` with nothing to change exits 2."""
    if a.action == "list":
        rows = client.get(_PATH)
        if a.json:
            say_json(rows)
            return 0
        for r in rows:
            say(_line(r))
        if not rows:
            say("no external routes")
        return 0
    path = f"{_PATH}/{quote(a.host, safe='')}"
    if a.action == "remove":
        client.call("DELETE", path)
        say(f"removed external route {a.host}")
        return 0
    if a.action == "add":
        r = client.post(_PATH, {"host": a.host, "backend_url": a.backend_url, "tls_verify": a.tls_verify,
                                "auth": a.auth})  # fmt: skip
        say(f"added {_line(r)}")
    else:
        body = {k: v for k, v in (("backend_url", a.backend), ("tls_verify", a.tls_verify), ("auth", a.auth),
                                  ("enabled", a.enabled)) if v is not None}  # fmt: skip
        if not body:
            warn("nothing to change: give --enable, --disable, --auth, --backend, --tls-verify or --no-tls-verify")
            return 2
        r = client.put(path, body)
        say(f"updated {_line(r)}")
    if r["auth"] == "none" and r["enabled"] and r["fqdn"]:
        warn(f"{r['fqdn']} is reachable from the internet without the StackHull login")
    return 0


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs routes`` parser and its actions."""
    s = sub.add_parser("routes", help="external routes: edge hostnames for backends that are not StackHull apps")
    act = s.add_subparsers(dest="action", required=True)
    act.add_parser("list", help="the external routes").add_argument("--json", action="store_true")
    add = act.add_parser("add", help="route <host>.<edge.domain> to a backend URL")
    add.add_argument("host", help="one DNS label, served under edge.domain")
    add.add_argument("backend_url", metavar="backend-url", help="http(s)://host[:port] (no path)")
    add.add_argument("--no-tls-verify", dest="tls_verify", action="store_false",
                     help="accept the https backend's certificate without checking it")  # fmt: skip
    add.add_argument("--auth", choices=("sso", "none"), default="sso",
                     help="sso (default): the StackHull login first; none: no StackHull login")  # fmt: skip
    st = act.add_parser("set", help="change an external route")
    st.add_argument("host")
    st.add_argument("--enable", dest="enabled", action="store_const", const=True, help="serve the route")
    st.add_argument("--disable", dest="enabled", action="store_const", const=False, help="stop serving it")
    st.add_argument("--auth", choices=("sso", "none"))
    st.add_argument("--backend", metavar="URL", help="a new backend URL")
    st.add_argument("--tls-verify", dest="tls_verify", action="store_const", const=True,
                    help="check the https backend's certificate")  # fmt: skip
    st.add_argument("--no-tls-verify", dest="tls_verify", action="store_const", const=False,
                    help="accept the https backend's certificate without checking it")  # fmt: skip
    rm = act.add_parser("remove", help="remove an external route")
    rm.add_argument("host")


CLIENT_HANDLERS = {"routes": routes}
