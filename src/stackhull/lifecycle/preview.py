"""The install and remove previews' sections. Read-only: nothing here writes."""

from __future__ import annotations

import json
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.apps.switch import group_conflict
from stackhull.core.checks import run_checks
from stackhull.lifecycle import alloc, exposure_default, records, status
from stackhull.lifecycle.hooks import HookLoadError, hook_name_for
from stackhull.lifecycle.hookctx import loader_for
from stackhull.links.capabilities import providers_of
from stackhull.net.ports import Conflict, HostListenerProbe, PortAllocator, Snapshot


def _hook(rt: Any, app_id: str, cap: str) -> bool:
    try:
        return loader_for(rt.registry).function(app_id, hook_name_for(cap, "link")) is not None
    except HookLoadError:
        return False


def will_connect_to(rt: Any, m: Any) -> list[dict[str, str]]:
    """Return the links the install creates for ``m``, both directions, with their first mode."""
    pop = {}
    for app_id in records.installed_apps(rt.db):
        try:
            pop[app_id] = rt.registry.get(app_id)
        except RegistryError:
            continue
    pop[m.id] = m
    out = []
    for c in sorted(pop.values(), key=lambda x: x.id):
        for spec in c.consumes:
            cap = str(spec.capability)
            ids = [p.id for p in providers_of(cap, pop.values(), exclude=c.id)]
            if spec.cardinality == "one" and ids:
                ids = [next((p for p in (spec.prefer or ()) if p in ids), ids[0])]
            for prov in ids:
                if m.id in (c.id, prov):
                    out.append({"consumer": c.id, "provider": prov, "capability": cap,
                                "direction": "consumes" if c.id == m.id else "provides",
                                "mode": "auto" if _hook(rt, c.id, cap) else "manual"})  # fmt: skip
    return out


def _conflict_row(c: Conflict, allocator: PortAllocator, resolution: str,
                  move_to: int | None = None) -> dict[str, Any]:
    """One conflict as the dialog shows it: the port, who holds it, the hint and how the install resolves it.

    ``resolution`` is ``moved`` (a first install's lan web port gets the next free one; ``move_to`` says
    where) or ``blocked`` (the install fails at the allocation step; ``next_free`` is the suggestion it gives).
    """
    b = c.bind
    return {"container": b.container, "container_port": b.container_port, "proto": b.proto,
            "host_port": b.host_port, "family": b.family, "host_ip": str(b.ip()),
            "kind": c.kind, "holder": c.holder, "message": c.message, "resolution": resolution,
            "move_to": move_to,
            "next_free": None if move_to is not None
            else allocator.suggest(b.proto, b.host_port, b.family, b.host_ip)}  # fmt: skip


def port_conflicts(rt: Any, m: Any, options: Any, exposure: str, *,
                   allocator: PortAllocator | None = None, snapshot: Snapshot | None = None
                   ) -> list[dict[str, Any]]:  # fmt: skip
    """Return the host-port clashes this install would meet, each with what holds the port.

    Read-only, and nothing here blocks: the dialog shows the lines and the install itself decides. A lan web
    port a taken port would dead-end is pre-moved through the same ``auto_default_ports`` the install
    uses, so it reads ``moved`` with the port it picks; every other clash reads ``blocked`` with the words of
    the allocation error and the next free port it suggests. A stack's preview passes one ``allocator`` /
    ``snapshot`` so a whole batch costs one Docker probe. Clashes between two apps of the same batch are not
    predicted: the install moves the second one as it gets there.
    """
    allocator = allocator or PortAllocator(rt.db, rt.docker, HostListenerProbe(rt.host))
    try:
        snap = snapshot or allocator.snapshot()
        moved, _ = alloc.auto_default_ports(rt, m, options or {}, exposure, allocator=allocator, snap=snap)
        before = alloc.desired_binds(m, options or {}, exposure, rt.settings)
        after = alloc.desired_binds(m, moved, exposure, rt.settings)
    except (alloc.DockerUnavailable, alloc.PortError, KeyError, TypeError, ValueError):
        return []  # Docker cannot be read or a stored bind is malformed: the install itself reports it
    web = alloc.lan_web_key(m)
    out: list[dict[str, Any]] = []
    move_to = alloc.auto_web_port(moved, m) if moved != (options or {}) else None
    if move_to is not None:
        hit = next((c for c in allocator.check(before, m.id, snap)
                    if (c.bind.container, c.bind.container_port, c.bind.proto) == web), None)  # fmt: skip
        if hit is not None:
            out.append(_conflict_row(hit, allocator, "moved", move_to))
    out += [_conflict_row(c, allocator, "blocked") for c in allocator.check(after, m.id, snap)]
    return out


def _storage(rt: Any, m: Any) -> dict[str, Any]:
    p = rt.settings.paths
    try:  # same_device reads stat only; the hardlink test writes, so a preview never runs it
        found = run_checks(rt.check_context, phase="doctor", ids=["storage.same_device"])
        badge = {"status": found[0].status, "summary": found[0].summary} if found else None
    except Exception:
        badge = None
    return {"config_path": f"{p.config_root}/{m.name}", "data_root": p.data_root, "hardlink": badge}


def install_sections(rt: Any, m: Any) -> dict[str, Any]:
    """Return the Requires, Will connect to, Storage, Exposure and Auth sections.

    ``exposure`` also says whether the app needs a domain, whether its mode is a LAN port with no login, and whether
    it has a login of its own: the dialog warns when LAN is picked for one that has none. ``lan_risks`` are
    the risks of ``mode`` (with the auth mode shown below) and ``risk_messages`` the sentence of each of those, so the
    CLI shows the words of the placement in force (an internal landing's closed ports are never in the LAN
    map); ``lan_risk_messages`` the sentence of each risk the app has on a LAN port, so the dialog can warn when LAN is
    picked; ``domain_risk_messages`` are the sentences it has on a domain once it runs on its own login..
    The install needs the app in ``acknowledge`` for a risky placement. ``install_note`` is the
    manifest's one advisory line: what an install costs (Immich's RAM), shown in the dialog and the stack checklist
    and never a gate.
    """
    installed = set(records.installed_apps(rt.db))
    app = records.get_app(rt.db, m.id)
    exposure = app.exposure if app else alloc.exposure_of(rt, m)  # the LAN fallback with no domain
    # the binds an internal landing would stop publishing; what makes ``internal_ports_closed`` a risk
    publishes = exposure_default.internal_ports(m, app.options if app else {}, rt.settings, exposure)
    # a login-policy app's new install renders SSO first: the dialog says where it really lands
    auth_mode = m.effective_auth_mode(app.auth_mode) if app else getattr(m, "install_auth_mode", m.auth.default)
    clash = group_conflict(rt, m.id)
    return {
        "conflict": None if clash is None else {**clash.detail, "message": clash.message},
        "requires": [{"app": r, "installed": r in installed} for r in m.requires],
        "will_connect_to": will_connect_to(rt, m),
        "storage": _storage(rt, m),
        "exposure": {"mode": exposure, "allowed": list(m.exposure.allowed),
                     "url": status.app_links(rt, m, exposure)["url"],
                     "needs_domain": exposure_default.needs_domain(m, rt.settings),
                     "lan_without_login": exposure_default.lan_without_login(m, exposure),
                     "lan_risks": list(exposure_default.exposure_risks(m, exposure, auth_mode, publishes=publishes)),
                     "risk_messages": exposure_default.risk_messages(m, exposure, auth_mode, publishes=publishes),
                     "lan_risk_messages": exposure_default.risk_messages(m, "lan"),
                     "domain_risk_messages": exposure_default.domain_risk_messages(m),
                     "own_login": m.own_login},  # fmt: skip
        "auth": {"mode": auth_mode, "allowed": list(m.auth_allowed),
                 "bypass_paths": list(m.auth.bypass_paths),
                 "login_policy": m.staged_signin, "creates_admin": m.creates_admin},  # fmt: skip
        "install_note": m.install_note,  # the manifest's advisory line, never a gate
        # the host ports this install would clash over, and what the install does about each
        "port_conflicts": port_conflicts(rt, m, app.options if app else {}, exposure),
    }


def remove_sections(rt: Any, app_id: str) -> dict[str, Any]:
    """Return the links (with their managed refs), what a remove releases and what stays."""
    links = []
    q = "SELECT * FROM links WHERE provider = ? OR consumer = ? ORDER BY id"
    for r in rt.db.connection().execute(q, (app_id, app_id)):
        refs = json.loads(r["managed_refs_json"] or "[]")
        links.append({"link_id": r["id"], "consumer": r["consumer"], "provider": r["provider"],
                      "capability": r["capability"],
                      "managed_refs": [{"kind": x["kind"], "id": x["id"], "name": x["name"]} for x in refs]})  # fmt: skip
    rows = status.network_rows(rt.db, app_id)
    return {"links": links,
            "releases": {"ports": [alloc._bind_text(r["container"], r["container_port"], r["proto"],
                                                   r["host_ip"], r["host_port"], r["family"])
                                   for r in rows["binds"]],
                         "addresses": [f"{r['container']} {r['family']}: {r['address']}" for r in rows["addresses"]]},  # fmt: skip
            "keeps": "config and data stay"}
