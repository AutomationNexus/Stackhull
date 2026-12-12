"""Helpers for the exposure-move tests: a runtime whose redeploy only allocates ports, and readers of what a move left."""

from __future__ import annotations

from types import SimpleNamespace

import yaml
from _lifecycle_helpers import StubCtx

from stackhull.apps.registry import Registry
from stackhull.dns.desired import _names
from stackhull.lifecycle import alloc, edge, login_guard, records, status

BUNDLED = Registry.load()
ZONE = "example.com"


def make_world(life, tmp_path, monkeypatch, registry=None):
    """Return a lifecycle runtime on ``registry`` (the bundled apps by default) with a stub Docker-less redeploy.

    The redeploy allocates the ports of the row's exposure (what a real one leaves in the ``ports`` table); the app's
    own login always reads ``on``; ``rt.acts`` collects the redeploys.
    """
    (tmp_path / "apps").mkdir(exist_ok=True)
    rt = life.build()
    rt.registry = registry or BUNDLED
    rt.bootstrap = SimpleNamespace(port=8800)
    rt.acts = []
    for name in ("install_app", "start_app", "restart_app"):
        monkeypatch.setattr(edge, name, lambda ctx, app_id: None)

    def redeploy(ctx, app_id):
        rt.acts.append(("redeploy_app", app_id))
        rec = records.get_app(rt.db, app_id)
        alloc.allocate_app(rt, rt.registry.get(app_id), rec.options, rec.exposure)

    monkeypatch.setattr(edge, "redeploy_app", redeploy)
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: "on")
    return rt


def place(rt, app_id, exposure, auth=None):
    """Install ``app_id`` as a first install would leave it: row, ports and edge files."""
    m = rt.registry.get(app_id)
    records.upsert_app(rt.db, app_id, options={}, exposure=exposure, auth_mode=auth or m.auth.default)
    records.mark_installed(rt.db, app_id, 1)
    alloc.allocate_app(rt, m, {}, exposure)
    edge.apply_edge(StubCtx(rt))
    return m


def load(rt, rel):
    """Return the parsed ``traefik/dynamic/<rel>`` (empty when the file is not there)."""
    path = rt.paths.root / "traefik" / "dynamic" / rel
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}


def web_routers(rt, m):
    """Return the web routers written for ``m``."""
    return (load(rt, f"{m.id}.yml").get("http") or {}).get("routers") or {}


def tcp_routers(rt, m):
    """Return the TCP routers written for ``m``."""
    return {n: r for n, r in ((load(rt, "_tcp.yml").get("tcp") or {}).get("routers") or {}).items()
            if n.startswith(f"{m.id}-tcp-")}  # fmt: skip


def binds(rt, m):
    """Return the ``(container, port, proto)`` set the ports table holds for ``m``."""
    return {(r["container"], r["container_port"], r["proto"]) for r in status.network_rows(rt.db, m.id)["binds"]}


def declared(m):
    """Return the binds ``m`` publishes whatever its exposure (a manifest port with a default host)."""
    return {(key, p.container, p.proto) for key, spec in m.all_containers.items() for p in spec.ports
            if p.default_host is not None}  # fmt: skip


def dns_names(rt, m):
    """Return the names the DNS desired set holds for ``m``."""
    return {n for n, source, _ in _names(rt, ZONE, []) if source == f"app:{m.id}"}


def state(rt, m):
    """Return everything a move changes about ``m``: row, routers, ports and DNS names."""
    rec = records.get_app(rt.db, m.id)
    return (rec.exposure, rec.auth_mode, sorted(web_routers(rt, m)), sorted(tcp_routers(rt, m)), sorted(binds(rt, m)),
            sorted(dns_names(rt, m)))  # fmt: skip
