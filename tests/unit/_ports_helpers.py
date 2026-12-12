"""Helpers for the port-exposure tests: a fixture app that declares a host port and may be on every exposure."""

from __future__ import annotations

import yaml
from _lifecycle_helpers import write_app

from stackhull.lifecycle import status

LAN_ONLY = "exposure: { default: lan, allowed: [lan] }"  # what ``write_app`` writes
ANY = "exposure: {{ default: {default}, allowed: [internal, lan, domain] }}"
MOUNTS = "    mounts: []\n"
CPORT, HPORT, BOUND = 9000, 39000, 39001  # the declared port: container side, its default host side, an operator's
DECLARED = ("main", CPORT, "tcp", HPORT)
BIND = {"container": "main", "container_port": CPORT, "proto": "tcp", "host_port": BOUND}  # an operator bind of it
OPERATOR = ("main", CPORT, "tcp", BOUND)
BIND_OPTIONS = {"network": {"binds": [BIND]}}


def make_ported(path, *, default="lan", host_port=HPORT):
    """Rewrite a ``write_app`` manifest: every exposure is allowed and it declares one port."""
    text = path.read_text(encoding="utf-8")
    assert LAN_ONLY in text and MOUNTS in text
    text = text.replace(LAN_ONLY, ANY.format(default=default))
    host = "null" if host_port is None else host_port
    text = text.replace(MOUNTS, f"{MOUNTS}    ports:\n      - {{ container: {CPORT}, proto: tcp, default_host: {host} }}\n")
    path.write_text(text, encoding="utf-8")


def write_ported(root, app_id, *, port=1, default="lan", host_port=HPORT, **kw):
    """Write a fixture app that allows every exposure and declares one port (``host_port=None``: no default host)."""
    write_app(root, app_id, port=port, **kw)
    make_ported(root / app_id / "app.yml", default=default, host_port=host_port)


def port_rows(rt, app_id):
    """Return the ``(container, container_port, proto, host_port)`` set of the app's ``ports`` rows."""
    return {(r["container"], r["container_port"], r["proto"], r["host_port"])
            for r in status.network_rows(rt.db, app_id)["binds"]}  # fmt: skip


def compose_ports(rt, app_id):
    """Return the host ports the app's rendered main service publishes (``[]`` when it publishes none)."""
    doc = yaml.safe_load((rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8"))
    return sorted({int(p["published"]) for p in doc["services"][app_id].get("ports", [])})


def bind_set(binds):
    """Return the ``(container, container_port, proto, host_port)`` set of a ``desired_binds`` list."""
    return {(b.container, b.container_port, b.proto, b.host_port) for b in binds}
