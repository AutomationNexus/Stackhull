"""Read-only status summaries for the CLI and, later, the API (plain dicts)."""

from __future__ import annotations

from typing import Any

from stackhull.apps import switch as app_switch
from stackhull.core.db import Database
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle import alloc, exposure_default, health, records

_RUNNING = "running"
# The state of an installed app the registry no longer ships: it stays listed (its containers may still run) and
# names why it cannot be managed until its definition is back.
DEFINITION_MISSING = "definition-missing"


def _ps(rt: Any, app_id: str) -> list[dict]:
    project = ProjectName.for_app(app_id)
    return rt.docker.compose_ps(project, rt.paths.stacks / app_id)


def _state(rows: list[dict], skip: frozenset[str] = frozenset()) -> str:
    """Return ``absent``, ``running``, ``partial`` or ``stopped`` for the app's compose rows.

    A container in ``skip`` (an ``essential: false`` sidecar, D47) is not counted, so a crash-looping exporter never
    makes its app read partial.
    """
    if not rows:
        return "absent"
    rows = [r for r in rows if r.get("Name") not in skip] or rows
    up = sum(1 for r in rows if r.get("State") == _RUNNING)
    return "running" if up == len(rows) else "partial" if up else "stopped"


def _sick(rows: list[dict], skip: frozenset[str] = frozenset()) -> bool:
    """Return whether a counted container is running but reports an unhealthy healthcheck."""
    return any(r.get("State") == _RUNNING and r.get("Health") == "unhealthy" for r in rows if r.get("Name") not in skip)


def app_links(rt: Any, m: Any, exposure: str, options: Any = None) -> dict[str, Any]:
    """Return ``url`` (a ``domain`` app's HTTPS address) and ``lan_port`` (a ``lan`` app's host port).

    ``options`` are the app's stored options: the ``lan`` port is the web port's effective bind, so a port a first
    install moved (WP-276), an operator's bind or a v1 migration's shows instead of the manifest's number. Without
    them (an app not installed) it is the manifest's.
    """
    edge = rt.settings.edge
    if exposure == "domain" and edge.domain:
        port = "" if edge.https_port == 443 else f":{edge.https_port}"
        return {"url": f"https://{m.http_host}.{edge.domain}{port}", "lan_port": None}
    if exposure == "lan" and m.http_port:
        if bound := alloc.lan_web_port(rt.settings, m, options):
            return {"url": None, "lan_port": bound}
        main = m.all_containers["main"]
        declared = {p.container: p.default_host for p in main.ports if p.proto == "tcp"}
        return {"url": None, "lan_port": declared.get(m.http_port) or m.http_port}
    return {"url": None, "lan_port": None}


def _manual_only(rt: Any, apps: set[str]) -> set[str]:
    """Return the apps whose every available update is manual only (WP-209).

    A floating tag's recorded digest move (``latest``), a ``track_manual`` offer, a major and a held offer are never
    applied by the schedule (``apply.auto_offer``), nor is anything on a container its manifest pins with
    ``auto_update: false`` (immich's database and ml sidecars, paperless's Gotenberg, WP-349 OD3), so neither
    must read as an automatic update.
    """
    from stackhull.updates import policy  # policy imports the lifecycle
    from stackhull.updates.apply import auto_offer  # apply imports the lifecycle

    auto: set[str] = set()
    for r in rt.db.connection().execute(
        "SELECT app_id, container, tag, available_digest, held_digest, available_tag, held_tag, bump FROM updates"
        " WHERE available_digest IS NOT NULL OR available_tag IS NOT NULL"):  # fmt: skip
        if auto_offer(rt, r) and policy.container_auto_update(rt, r["app_id"], r["container"]):
            auto.add(r["app_id"])
    return apps - auto


def app_summaries(rt: Any, *, links: bool = False) -> dict[str, Any]:
    """Every catalog app with its installed flag and live state, sorted by id (``links``: add API links)."""
    installed = set(records.installed_apps(rt.db))
    # a pending offer: an available digest or tag the held one differs from (an errored check keeps it)
    updatable = {r["app_id"] for r in rt.db.connection().execute(
        "SELECT DISTINCT app_id FROM updates WHERE"
        " (available_digest IS NOT NULL AND available_digest IS NOT held_digest)"
        " OR (available_tag IS NOT NULL AND available_tag IS NOT held_tag)")}  # fmt: skip
    manual_only = _manual_only(rt, updatable)
    apps = []
    for m in rt.registry.all():
        is_in = m.id in installed
        rows = _ps(rt, m.id) if is_in else []
        skip = health.nonessential(m)
        where = exposure_default.install_exposure(m, rt.settings)  # a new install's exposure; None: needs a domain
        rec = records.get_app(rt.db, m.id)
        # WP-323a: the binds an internal landing would stop publishing, the install gate's own helper (never silent)
        publishes = exposure_default.internal_ports(m, rec.options if rec else {}, rt.settings, where)
        extra = {}
        if links:
            extra = app_links(rt, m, rec.exposure, rec.options) if rec and is_in else {"url": None, "lan_port": None}
        apps.append({"id": m.id, "name": m.name, "group": m.group, "installed": is_in,
                     "state": _state(rows, skip) if is_in else "absent", "unhealthy": _sick(rows, skip), **extra,
                     "update_available": is_in and m.id in updatable,
                     "update_manual_only": is_in and m.id in manual_only,
                     "install_exposure": where, "needs_domain": where is None,
                     "lan_risks": list(exposure_default.exposure_risks(
                         m, where, getattr(m, "install_auth_mode", m.auth.default), publishes=publishes)),  # a new install renders SSO first (WP-261i)
                     "lan_risk_messages": exposure_default.risk_messages(m, "lan"),
                     "domain_risk_messages": exposure_default.domain_risk_messages(m),
                     "source": rt.registry.source_of(m.id),
                     "has_icon": rt.registry.icon_file(m.id) is not None,
                     "switch": app_switch.summary(rt, m.id, installed)})  # fmt: skip
    known = {a["id"] for a in apps}
    for app_id in sorted(installed - known):
        extra = {"url": None, "lan_port": None} if links else {}
        apps.append({"id": app_id, "name": app_id, "group": "custom", "installed": True,
                     "state": DEFINITION_MISSING, "unhealthy": False, **extra,
                     "update_available": False, "update_manual_only": False, "install_exposure": None,
                     "needs_domain": False, "lan_risks": [], "lan_risk_messages": {},
                     "domain_risk_messages": {}, "source": "custom", "has_icon": False, "switch": None})
    apps.sort(key=lambda a: a["id"])
    return {"apps": apps}


def _last_job(db: Database, app_id: str) -> dict[str, Any] | None:
    r = db.connection().execute(
        "SELECT id, kind, status, finished_at FROM jobs WHERE app_id = ? ORDER BY id DESC LIMIT 1",
        (app_id,),
    ).fetchone()
    return None if r is None else {k: r[k] for k in ("id", "kind", "status", "finished_at")}


def network_rows(db: Database, app_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
    """Return the ``ports`` (effective binds) and ``addresses`` rows, of one app or of every app."""
    conn = db.connection()
    ports = conn.execute(
        "SELECT app_id, container, container_port, proto, family, host_ip, host_port FROM ports"
        " WHERE (? IS NULL OR app_id = ?) ORDER BY app_id, container, container_port, proto, family",
        (app_id, app_id),
    )
    addrs = conn.execute(
        "SELECT app_id, container, network, family, address FROM addresses"
        " WHERE (? IS NULL OR app_id = ?) ORDER BY app_id, container, family",
        (app_id, app_id),
    )
    return {"binds": [dict(r) for r in ports], "addresses": [dict(r) for r in addrs]}


def app_status(rt: Any, app_id: str) -> dict[str, Any]:
    """One app's record, active deployment, containers and last job; missing parts are null."""
    rt.registry.get(app_id)  # RegistryError for an unknown app
    app = records.get_app(rt.db, app_id)
    out: dict[str, Any] = {"id": app_id, "installed": bool(app and app.installed),
                           "manifest_version": app.manifest_version_installed if app else None,
                           "has_icon": rt.registry.icon_file(app_id) is not None,
                           "deployment": None, "containers": [], "last_job": _last_job(rt.db, app_id)}  # fmt: skip
    rows = network_rows(rt.db, app_id)  # the effective binds, not the manifest defaults
    out["binds"] = [{k: v for k, v in r.items() if k != "app_id"} for r in rows["binds"]]
    out["addresses"] = [{k: v for k, v in r.items() if k != "app_id"} for r in rows["addresses"]]
    dep = records.active_deployment(rt.db, app_id)
    if dep is not None:
        row = rt.db.connection().execute(
            "SELECT created_at FROM deployments WHERE id = ?", (dep.id,)
        ).fetchone()
        out["deployment"] = {"rev": dep.rev, "status": dep.status, "images": dep.image_refs,
                             "created_at": row["created_at"] if row else None}  # fmt: skip
    if out["installed"]:
        for r in sorted(_ps(rt, app_id), key=lambda r: r.get("Name", "")):
            info = rt.docker.inspect_container(r["Name"]) or {}
            st = info.get("State") or {}
            out["containers"].append({
                "name": r["Name"], "state": r.get("State"),
                "health": (st.get("Health") or {}).get("Status"),
                "started_at": st.get("StartedAt"),
            })  # fmt: skip
        if health.vpn_enabled(rt, app_id):
            out["vpn_namespace_stale"] = health.namespace_stale(rt, app_id)
            if health.tunnel_ok(rt, app_id) is False:  # WP-149: the container would egress directly
                out["vpn_applied"] = False
    return out


def system_status(rt: Any) -> dict[str, Any]:
    """Return the manager's own facts: version, state dir, network, app and job counts."""
    from stackhull import __version__

    name = rt.settings.network.name  # the core network by design: the manager-wide fact; an app's own net is in its addresses rows (WP-289)
    count = lambda status: rt.db.connection().execute(  # noqa: E731
        "SELECT COUNT(*) FROM jobs WHERE status = ?", (status,)
    ).fetchone()[0]
    return {"version": __version__, "state_dir": str(rt.paths.root),
            "network": {"name": name, "exists": rt.docker.network_inspect(name) is not None},
            "apps_installed": len(records.installed_apps(rt.db)),
            "jobs_running": count("running"), "jobs_interrupted": count("interrupted")}  # fmt: skip
