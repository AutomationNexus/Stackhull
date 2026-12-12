"""The edge lifecycle: render, validate, write and reload Traefik's files (ARCH sections 8, 9, 12, 13).

One writer owns ``traefik/``: ``apply_edge`` renders ``static.yml`` and the dynamic files
(``render.traefik`` plus any registered provider), validates the whole set, writes only what
changed (0600) and deletes what nothing claims. It runs as a job under the ``edge`` lock.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import stat
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from stackhull.apps import linknet
from stackhull.apps.registry import RegistryError
from stackhull.core import activity, runtime_state
from stackhull.core.atomic import atomic_write
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.jobs import JobCancelled, JobConflict, JobContext, register_kind
from stackhull.core.paths import ensure_dir
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import alloc, attention, exposure_default, exposure_move, external_routes, records, status
from stackhull.lifecycle.health import container_name, running
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.switch_names import group_hosts
from stackhull.lifecycle.redeploy import (
    LifecycleError,
    redeploy_app,
    restart_app,
    start_app,
)
from stackhull.render.traefik import (
    MIDDLEWARES_FILE,
    STATIC_FILE,
    TCP_FILE,
    AppEdge,
    raw_entrypoint,
    raw_host_port,
    render_edge,
    render_tcp,
)

log = logging.getLogger(__name__)

TRAEFIK = "traefik"
_DYNAMIC_FILE = re.compile(r"^dynamic/[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml$")
EdgeProvider = Callable[[Any], Mapping[str, bytes]]
_PROVIDERS: dict[str, EdgeProvider] = {}
POST_APPLY: list[Callable[[Any], None]] = []  # hooks run after every apply (WP-15: uncovered hosts)


def register_edge_provider(name: str, fn: EdgeProvider) -> None:
    """Register ``fn(runtime) -> {"dynamic/<name>.yml": bytes}``; WP-15 (``tls``), WP-22 (``tcp``)."""
    if name in _PROVIDERS:
        raise ValueError(f"edge provider {name!r} is already registered")
    _PROVIDERS[name] = fn


def tcp_provider(rt: Any) -> dict[str, bytes]:
    """Render ``_tcp.yml`` when a routed app has ``routes.tcp``, else nothing (the ``tcp`` provider)."""
    data = render_tcp(rt.settings, edge_apps(rt))
    return {f"dynamic/{TCP_FILE}": data} if data else {}


@dataclass(frozen=True)
class EdgeResult:
    """What one ``apply_edge`` did (relative paths under ``traefik/``)."""

    written: tuple[str, ...] = ()
    deleted: tuple[str, ...] = ()
    pending: tuple[str, ...] = ()
    restarted: bool = False


def _cert_domain(rt: Any, app_id: str) -> str | None:
    """Return an app's certificate base domain, or ``None``: a broken assignment must not stop the edge.

    ``certs.store`` imports this module, so the import is function-local. A pre-``0620`` database,
    an unknown certificate name or a damaged assignment row degrades to today's ``edge.domain``.
    """
    from stackhull.certs.store import DEFAULT, CertStore  # imports this module

    try:
        store = CertStore(rt)
        assigned, domain = store.assigned(app_id), store.app_domain(app_id)
        if assigned != DEFAULT and not domain:  # a row naming a certificate that is gone
            log.warning("app %s: certificate %s has no base domain; rendering on edge.domain",
                        app_id, assigned)  # fmt: skip
        return domain
    except Exception:  # rendering the rest of the edge matters more
        log.warning("app %s: certificate assignment unreadable; rendering on edge.domain", app_id)
        return None


def route_domain(rt: Any, app_id: str) -> str | None:
    """Return the base domain the edge routes an app on: its certificate's, else ``edge.domain`` (``None``: none).

    The one source of a route host's domain: ``app_fqdn``, the template context's ``app.fqdn``/``app.url`` and
    the installed-apps view all read it, so a certificate-assigned app is linked on the host the edge answers.
    """
    return _cert_domain(rt, app_id) or rt.settings.edge.domain or None


def render_routes(rt: Any, m: Any) -> tuple[str | None, str | None]:
    """Return the ``(cert, route_domain)`` a render of ``m`` carries: the certs mount and the host the edge answers.

    ``lifecycle.redeploy._prepare`` and the options dry render (``options._hash``) both read them here, so the two
    renders can never disagree on the certificate or the route host: a dry render on ``edge.domain`` after the app was
    assigned a certificate never matched the running deployment, so ``options.has_pending`` stayed true (WP-272).
    ``certs.swap`` imports this module, so the import is function-local.
    """
    from stackhull.certs import swap  # swap imports this module

    return swap.cert_for(rt, m), route_domain(rt, m.id)


def app_fqdn(rt: Any, m: Any) -> str | None:
    """Return the host the edge routes an app on (``render.traefik``'s rule), or ``None`` with no domain.

    The app's certificate base domain, else ``edge.domain``, under ``routes.http.host`` (else the id).
    ``rt`` needs ``db``, ``paths`` and ``settings`` (a check context works too).
    """
    domain = route_domain(rt, m.id)
    return f"{m.http_host}.{domain}" if domain else None


def edge_apps(rt: Any) -> list[AppEdge]:
    """Return the installed apps as the edge sees them (unknown manifests are skipped)."""
    out = []
    for app_id in records.installed_apps(rt.db):
        rec = records.get_app(rt.db, app_id)
        try:
            m = running(rt, rt.registry.get(app_id))  # the route follows a moved port (ADR-077)
            out.append(AppEdge(m, rec.exposure, m.effective_auth_mode(rec.auth_mode), cert_domain=_cert_domain(rt, app_id),
                               extra_hosts=tuple(group_hosts(rt, app_id))))
        except RegistryError:
            log.warning("installed app %s has no manifest; no route rendered", app_id)
    return out


register_edge_provider("tcp", tcp_provider)  # claimed here so a process without it never deletes _tcp.yml
register_edge_provider("external", external_routes.provider)  # WP-187: likewise for _external.yml


def ping_sources(rt: Any) -> list[str]:
    """Return the CIDRs besides loopback that may read Traefik's ``/ping`` and ``/metrics`` (WP-326, NET-9).

    The core gateways (the host's own health probe arrives from there) and the ``cs-observe`` subnets
    (Prometheus scrapes from there): read live from Docker, else from the stored row, else nothing. Never a
    stack net.
    """
    from stackhull.lifecycle import stack_net  # function-local, as ``_plan`` does for runtime
    from stackhull.net import ipam

    net = rt.settings.network
    out: list[str] = []
    if net.v4_subnet is not None:
        out.append(f"{net.v4_gateway or ipam.gateway_for(net.v4_subnet)}/32")
    if net.v6_mode != "off" and net.v6_subnet is not None:
        out.append(f"{net.v6_gateway or ipam.gateway_for(net.v6_subnet)}/128")
    row = stack_net.get(rt.db, "observe")
    live = None
    try:
        live = rt.docker.network_inspect(str(row["network"]) if row else linknet.docker_name("observe"))
    except DockerUnavailable:
        log.warning("cs-observe could not be inspected; the ping source list uses the stored row")
    if live is not None:
        out += [str(c["Subnet"]) for c in (live.get("IPAM") or {}).get("Config") or [] if c.get("Subnet")]
    elif row is not None:
        out += [str(s) for s in (row["v4_subnet"], row.get("v6_subnet")) if s]
    return sorted(set(out))


def _plan(rt: Any) -> tuple[dict[str, bytes], tuple[str, ...]]:
    """Render and validate the whole file set; raises before anything is written."""
    from stackhull.core.runtime import bridge_endpoint

    manager = bridge_endpoint(rt)
    if manager is None:
        raise LifecycleError("the managed network is not set up yet; run `cs setup`")
    rendered = render_edge(rt.settings, edge_apps(rt), manager, ping_sources=ping_sources(rt))
    files = dict(rendered.files)
    for name, fn in sorted(_PROVIDERS.items()):
        for rel, data in fn(rt).items():
            if not _DYNAMIC_FILE.match(rel) or rel in files or not isinstance(data, bytes):
                raise LifecycleError(f"edge provider {name!r} returned an invalid file {rel!r}")
            files[rel] = data
    return files, rendered.pending


def _prepare_dirs(rt: Any) -> None:
    """Create the mount sources so Docker never does (ARCH 3); ``certs/`` is 0750 root:pgid."""
    root = rt.paths.root
    ensure_dir(root / "traefik")
    ensure_dir(root / "traefik" / "dynamic")
    certs = root / "certs"
    certs.mkdir(mode=0o750, exist_ok=True)
    if os.name == "posix":
        os.chmod(certs, 0o750)  # nosec B103 - ARCH 3: group-readable by media.pgid on purpose, never world
        if os.geteuid() == 0:
            os.chown(certs, 0, rt.settings.media.pgid)


def _write_if_changed(path: Path, data: bytes) -> bool:
    try:
        same = path.read_bytes() == data and (
            os.name != "posix" or stat.S_IMODE(path.stat().st_mode) == 0o600
        )
    except OSError:
        same = False
    if not same:
        atomic_write(path, data, 0o600)
    return not same


def _state(rt: Any) -> str:
    info = rt.docker.inspect_container(container_name(TRAEFIK, "main"))
    if info is None:
        return "absent"
    return "running" if info["State"].get("Running") else "stopped"


def _started(rt: Any) -> str:
    return rt.docker.inspect_container(container_name(TRAEFIK, "main"))["State"]["StartedAt"]


def traefik_addresses(rt: Any) -> frozenset[str]:
    """Return the addresses ``cs-traefik`` holds on the managed network; empty when it is not running."""
    info = rt.docker.inspect_container(container_name(TRAEFIK, "main"))
    if not info or not info["State"].get("Running"):
        return frozenset()
    nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
    # core by design (WP-289): Traefik's forwardAuth and trusted-proxy peers are core addresses; a stack net never trusts it
    net = nets.get(rt.settings.network.name) or {}
    return frozenset(a for a in (net.get("IPAddress"), net.get("GlobalIPv6Address")) if a)


def _bring_up(ctx: JobContext, domain: bool, static_changed: bool) -> bool:
    """Install, start or reload Traefik after the files are written; True if it restarted."""
    rt = ctx.runtime
    state = _state(rt)
    if state == "absent" and domain:
        ctx.step("install traefik")
        install_app(ctx, TRAEFIK)
        return False
    if state == "stopped" and domain:
        ctx.step("start traefik")
        start_app(ctx, TRAEFIK)
        return False
    if state != "running":
        return False
    before = _started(rt)
    app = records.get_app(rt.db, TRAEFIK)
    if domain and app is not None and app.installed:
        redeploy_app(ctx, TRAEFIK)  # a changed edge port recreates it
    if static_changed and _started(rt) == before:  # R10: the file watcher only covers dynamic/
        restart_app(ctx, TRAEFIK)
        return True
    return False


def apply_edge(ctx: JobContext, *, record: bool = True, hooks: bool = True) -> EdgeResult:
    """Render, validate, write changed files, delete unclaimed ones, reload (under ``edge``)."""
    rt = ctx.runtime
    domain = bool(rt.settings.edge.domain)
    root = rt.paths.root / "traefik"
    if not domain and not root.exists():
        ctx.log("edge.domain is not set; nothing to apply")
        return EdgeResult()
    ctx.step("render edge")
    files, pending = _plan(rt)  # a failure here has written nothing
    ctx.step("write edge files")
    _prepare_dirs(rt)  # sources first, files second, Traefik last
    # the shared middlewares first: a router file must never reference one that is not on disk yet
    order = sorted(files, key=lambda rel: (not rel.endswith(f"/{MIDDLEWARES_FILE}"), rel))
    written = [rel for rel in order if _write_if_changed(root / rel, files[rel])]
    deleted = []
    for p in sorted((root / "dynamic").iterdir()):
        rel = f"dynamic/{p.name}"
        if rel not in files and (p.is_file() or p.is_symlink()):
            p.unlink()
            deleted.append(rel)
    for app_id in pending:
        ctx.log(f"{app_id}: route_pending until edge.domain is set")
    restarted = _bring_up(ctx, domain, STATIC_FILE in written)
    result = EdgeResult(tuple(written), tuple(deleted), pending, restarted)
    if record:
        _record(rt, "edge.applied", result)
    for hook in POST_APPLY if hooks else ():
        try:
            hook(rt)
        except Exception:  # a hook never fails the apply
            log.exception("edge post-apply hook %s failed", getattr(hook, "__name__", hook))
    return result


def _record(rt: Any, action: str, r: EdgeResult) -> None:
    activity.record(
        rt.db, actor="system", action=action,
        detail={"written": len(r.written), "deleted": len(r.deleted), "pending": list(r.pending)},
    )  # fmt: skip


def ensure_traefik(ctx: JobContext) -> EdgeResult:
    """With a domain: mount sources, files, then install or start Traefik (WP-08's path)."""
    if not ctx.runtime.settings.edge.domain:
        ctx.log("edge.domain is not set; Traefik is not needed yet")
        return EdgeResult()
    return apply_edge(ctx)


def reconcile_edge(ctx: JobContext) -> EdgeResult:
    """Rewrite a missing or edited file, delete an unknown one; record only a real change."""
    result = apply_edge(ctx, record=False)
    if result.written or result.deleted:
        _record(ctx.runtime, "edge.reconciled", result)
    return result


def _yaml_file(path: Path) -> dict[str, Any]:
    """Return the mapping in a written edge file; a missing, unreadable or odd file reads as empty."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return {}
    return data if isinstance(data, dict) else {}


def _routed_problems(rt: Any, m: Any, auth: str, routers: Mapping[str, Any], tcp: set[str], dyn: Path,
                     raw: set[str] | frozenset[str] = frozenset()) -> list[str]:  # fmt: skip
    """Return what is wrong with the web, TCP and raw TCP routes of an app that must be routed on the domain."""
    out: list[str] = []
    if m.http_port or not (m.routes.tcp or m.raw_tcp):  # a TCP-only app has no web file
        guard = "cs-strip@file" if auth == "app" else "cs-sso@file"
        main = routers.get(f"app-{m.id}")
        if not isinstance(main, Mapping):
            out.append("its web route is missing")
        else:
            if "websecure" not in (main.get("entryPoints") or []):
                out.append("its web route is not on the HTTPS entrypoint")
            if main.get("tls") is None:
                out.append("its web route has no TLS")
            if guard not in (main.get("middlewares") or []):
                out.append(f"its web route does not carry {guard}")
            if (host := app_fqdn(rt, m)) and f"Host(`{host}`)" not in str(main.get("rule", "")):
                out.append("its web route is not on its host")
        if not m.own_login:  # nothing of its own stands behind it: every route is Stackhull-signed-in or only a bypass path
            out += [f"{name} would be public with no Stackhull sign-in" for name, r in sorted(routers.items())
                    if "cs-sso@file" not in (r.get("middlewares") or []) and " && " not in str(r.get("rule", ""))]  # fmt: skip
        defined = (_yaml_file(dyn / MIDDLEWARES_FILE).get("http") or {}).get("middlewares") or {}
        if "forwardAuth" not in (defined.get(guard.removesuffix("@file")) or {}):
            out.append(f"{guard} is not defined")
    out += [f"its {r.entrypoint} route is missing" for r in m.routes.tcp if f"{m.id}-tcp-{r.entrypoint}" not in tcp]
    if rt.settings.edge.raw_tcp:  # the raw entrypoint and router exist only while the setting is on (the else branch checks stale)
        entrypoints = _yaml_file(dyn.parent / STATIC_FILE).get("entryPoints") or {}
        if auth != "app":  # the render leaves the route out: with the Stackhull sign-in on it would be public
            out += [f"its {r.name} raw route is still on the edge while Stackhull login is on; "
                    "turn the app's own login back on or remove the raw route" for r in m.raw_tcp
                    if f"app-{m.id}-raw-{r.name}" in raw]  # fmt: skip
            out += [f"its {r.name} raw entrypoint is still on the edge while Stackhull login is on; "
                    "turn the app's own login back on or remove the raw route" for r in m.raw_tcp
                    if raw_entrypoint(m, r) in entrypoints]  # fmt: skip
        else:
            out += [f"its {r.name} raw route is missing" for r in m.raw_tcp if f"app-{m.id}-raw-{r.name}" not in raw]
            out += [f"its {r.name} raw entrypoint is missing" for r in m.raw_tcp
                    if raw_entrypoint(m, r) not in entrypoints]  # fmt: skip
    return out


def _ports_text(rows: Iterable[tuple[str, int, str, str]]) -> str:
    return ", ".join(sorted({f"{port}/{proto}" for _, port, proto, _ in rows}))


def _port_problems(rt: Any, m: Any, rec: Any, exposure: str) -> list[str]:
    """Return how the published ports differ from the ones ``exposure`` calls for (a redeploy just ran).

    ``rec`` is the app's row: its grandfather flag (WP-323a) is what keeps an ``internal`` app's legacy ports from
    reading as stray right after a redeploy that did not close them.
    """
    options = rec.options if rec is not None else {}
    legacy = bool(rec is not None and rec.publish_legacy)
    try:
        want = {(b.container, b.container_port, b.proto, b.family)
                for b in alloc.desired_binds(m, options, exposure, rt.settings, publish_legacy=legacy)}  # fmt: skip
    except alloc.PortError as exc:
        return [f"its ports could not be worked out: {exc}"]
    have = {(r["container"], r["container_port"], r["proto"], r["family"])
            for r in status.network_rows(rt.db, m.id)["binds"]}  # fmt: skip
    out = []
    if missing := want - have:
        out.append(f"a port it should publish is not published ({_ports_text(missing)})")
    if stray := have - want:
        out.append(f"a port it should not publish is still published ({_ports_text(stray)})")
    return out


def check_app_edge(rt: Any, m: Any, exposure: str, auth: str, *, ports: bool = False) -> list[str]:
    """Return what is wrong with an app's edge after a change to ``exposure`` and ``auth`` (empty: it is as it should be).

    This reads what ``apply_edge`` wrote, not what it meant to write, so a broken render is caught where it counts
    (WP-261j, SECURITY S-edge). On the domain the web router exists on the app's host, on HTTPS with TLS, behind the
    Stackhull forwardAuth for an SSO mode (``cs-strip`` for ``app``), and an app with no login of its own has no route
    without Stackhull sign-in; its TCP routes exist. Anywhere else the app has no route at all. ``ports`` (after a redeploy)
    also compares the published ports with those the exposure calls for.
    """
    dyn = rt.paths.root / "traefik" / "dynamic"
    routers = (_yaml_file(dyn / f"{m.id}.yml").get("http") or {}).get("routers") or {}
    tcp_routers = (_yaml_file(dyn / TCP_FILE).get("tcp") or {}).get("routers") or {}
    tcp = {n for n in tcp_routers if n.startswith(f"{m.id}-tcp-")}
    raw = {n for n in tcp_routers if n.startswith(f"app-{m.id}-raw-")}
    out: list[str] = []
    rendered = exposure == "domain" and bool(rt.settings.edge.domain)
    if rendered:
        out += _routed_problems(rt, m, auth, routers, tcp, dyn, raw)
    else:  # no domain yet: a domain app is pending, with no route
        out += ["its web route is still on the edge"] if routers else []
        out += ["its TCP routes are still on the edge"] if tcp else []
        out += ["its raw TCP routes are still on the edge"] if raw else []
    if not (rendered and rt.settings.edge.raw_tcp):  # a raw entrypoint outlives neither the setting nor the domain
        entrypoints = _yaml_file(dyn.parent / STATIC_FILE).get("entryPoints") or {}
        out += [f"its {r.name} raw entrypoint is still on the edge" for r in m.raw_tcp
                if raw_entrypoint(m, r) in entrypoints]  # fmt: skip
    if ports and m.id != TRAEFIK:
        rec = records.get_app(rt.db, m.id)
        out += _port_problems(rt, m, rec, exposure)
    return out


def _best_effort(ctx: JobContext, what: str, fn: Callable[..., Any], *args: Any) -> str | None:
    """Run one restore step; return what failed (logged too), so the job can say the rollback was incomplete."""
    try:
        fn(*args)
    except Exception as exc:  # the restore goes on; the original failure is what the job reports
        why = f"{what} failed while putting it back ({type(exc).__name__}: {exc})"
        ctx.log(f"warning: {why}")
        return why
    return None


def _residual(rt: Any, m: Any, before: Any, *, redeploy: bool) -> list[str]:
    """Return what is still wrong after a restore: one read-back of the files and, after a redeploy, the ports."""
    try:
        return check_app_edge(rt, m, before.exposure, m.effective_auth_mode(before.auth_mode), ports=redeploy)
    except Exception as exc:  # the report of a failed rollback never hides the original failure
        return [f"its edge could not be checked after the rollback ({type(exc).__name__}: {exc})"]


def _restore(ctx: JobContext, m: Any, before: Any, *, redeploy: bool, say: str | None = None) -> list[str]:
    """Put the row back as it was, then redeploy (a move changed the ports) and re-apply the edge, shielded from a cancel.

    Return the failures of the restore itself plus what is still wrong after it (empty: the app is back as it was), so
    a rollback that did not complete is never reported as one that did. ``say`` replaces the log line (the recovery
    also uses this to finish a change).
    """
    rt = ctx.runtime
    records.upsert_app(rt.db, m.id, options=before.options, exposure=before.exposure, auth_mode=before.auth_mode)
    records.set_publish_legacy(rt.db, m.id, bool(getattr(before, "publish_legacy", False)))  # WP-323a: and its ports
    ctx.log(say or f"{m.id}: putting it back on {before.exposure}")
    out: list[str] = []
    with ctx.shielded():
        if redeploy and (why := _best_effort(ctx, "the redeploy", redeploy_app, ctx, m.id)):
            out.append(why)
        if why := _best_effort(ctx, "the edge apply", apply_edge, ctx):
            out.append(why)
        out += _residual(rt, m, before, redeploy=redeploy)
    return out


def _planned(rt: Any, m: Any, rec: Any, exposure: str, acknowledge: Any) -> exposure_move.MovePlan:
    """Return the move to ``exposure``; the job is the enforcement point, so it refuses what the route would (a LifecycleError)."""
    try:
        move = exposure_move.plan(m, rt.settings, rec, exposure)
        exposure_move.require_acknowledged(m, move, acknowledge, settings=rt.settings)
    except (exposure_move.MoveRefused, exposure_default.LanRiskUnacknowledged) as exc:
        raise LifecycleError(str(exc)) from None
    return move


def _settled_auth(ctx: JobContext, m: Any, move: exposure_move.MovePlan) -> str:
    """Return the mode the move ends with: an app's own login must be confirmed where it is the only one.

    Landing on the domain with ``app`` is one place the plan cannot see the app: its own login may be off, or not
    answer. The safe side is the SSO mode, so the move still happens and the app is never left open by it.

    A LAN landing has no Stackhull sign-in behind it at all (a LAN port skips it, D38): its own login is the only door, so
    a staged app's move is refused while its login (or setup) is not confirmed on (WP-273a, audit L4). An unconfirmed
    login is never recorded as the operator's mode, and never published on a LAN port. An app outside the policy
    keeps its old behavior: its login is not one Stackhull sets up and re-verifies (``AppManifest.staged_signin``).
    """
    if move.auth_to != "app" or (m.login_check is None and not m.staged_signin):
        return move.auth_to
    from stackhull.lifecycle import login_guard  # login_guard imports this module

    if move.exposure_to == "lan":
        if not (m.login_policy or m.install_auth is not None):
            return move.auth_to
        if (state := login_guard.own_login_ready(ctx, m.id)) == "on":
            return "app"
        raise LifecycleError(
            f"{m.name} cannot take a LAN port: a LAN port skips Stackhull's sign-in and its own login is not confirmed "
            f"({state}); put it on your domain, or finish its setup first")  # fmt: skip
    if move.exposure_to != "domain" or m.sso_mode is None:
        return move.auth_to
    if (state := login_guard.own_login_ready(ctx, m.id)) == "on":
        return "app"
    ctx.log(f"{m.id}: its own login is not on ({state}), so Stackhull sign-in stays in front of it")
    return m.sso_mode


def _actor(ctx: JobContext) -> str:
    try:
        return ctx.runtime.runner.get(ctx.job_id).actor
    except Exception:  # a label for the activity row never fails a move that happened
        return "system"


def _after_move(ctx: JobContext, app_id: str, before: Any) -> None:
    """Record the move and queue the sync of the app's links (a hook may read the host); neither can fail the job."""
    rt = ctx.runtime
    now = records.get_app(rt.db, app_id)
    activity.record(rt.db, actor=_actor(ctx), action="app.exposure", target=app_id,
                    detail={"from": before.exposure, "to": now.exposure, "auth_from": before.auth_mode,
                            "auth_to": now.auth_mode})  # fmt: skip
    runner = getattr(rt, "runner", None)
    if runner is None or not runner.accepting:
        return
    from stackhull.links import reconcile as links  # links imports the lifecycle

    try:
        job = links.request_sync(rt, {"app": app_id}, actor="system")
        ctx.log(f"{app_id}: queued links sync job {job}")
    except Exception as exc:  # the nightly links sync still catches up
        ctx.log(f"warning: the links sync could not be queued: {type(exc).__name__}: {exc}")


# runtime_state: one row per app while an exposure change or a port close runs; a manager that dies mid-way finds it
# at its next start and settles it (``recover_move``: finished when it only narrows, else put back). Never secrets:
# only the row fields the change rewrites.
MOVE_PREFIX = "exposure.move:"


def _row_fields(rec: Any, **override: Any) -> dict[str, Any]:
    """Return what a rollback rewrites. The options are not here: a move keeps them, and they stay in the app row."""
    fields = {"exposure": rec.exposure, "auth_mode": rec.auth_mode,
              "publish_legacy": bool(getattr(rec, "publish_legacy", False))}  # fmt: skip
    return {**fields, **override}


def _journal_open(ctx: JobContext, kind: str, rec: Any, target: dict[str, Any]) -> dict[str, Any]:
    """Record durably how the app was before its row changes and where the change takes it; return the record.

    It is written before the row, so a manager that dies at any later point leaves it behind. A write that fails
    raises: nothing has changed yet, and a change with no record could not be settled after a stop. An earlier
    record is overwritten only by a change ``_replace_stuck`` let through: ``_settle_earlier`` runs first.
    """
    value = {"kind": kind, "before": _row_fields(rec), "target": target, "job_id": getattr(ctx, "job_id", None),
             "started_at": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")}  # fmt: skip
    runtime_state.put(ctx.runtime.db, MOVE_PREFIX + rec.id, value)
    return value


@dataclass(frozen=True)
class _Stuck:
    """An earlier change's record that its recovery could not settle: the record and why (None: it was kept)."""

    value: Any
    error: Exception | None


def _settle_earlier(ctx: JobContext, rec: Any) -> tuple[Any, _Stuck | None]:
    """Settle an earlier change of the app that never finished (``recover_move``, under the same locks).

    Return the row as it is now, and the record when the recovery could not settle it (``_Stuck``). Its record is the
    only thing that knows where the containers may be, so the caller lets a new change through only when
    ``_replace_stuck`` says it is narrower than both ends of the earlier one.
    """
    rt = ctx.runtime
    key = MOVE_PREFIX + rec.id
    if key not in runtime_state.keys(rt.db, key):
        return rec, None
    ctx.log(f"{rec.id}: an earlier exposure change never finished; settling it first")
    error: Exception | None = None
    try:
        recover_move(ctx, rec.id)
    except (JobCancelled, KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:
        error = exc
    now = records.get_app(rt.db, rec.id)
    if now is None or not now.installed:
        raise LifecycleError(f"{rec.id} is not installed")
    left = runtime_state.get(rt.db, key)
    return now, (None if left is None else _Stuck(left, error))


def _replace_stuck(ctx: JobContext, m: Any, rec: Any, stuck: _Stuck | None, target: dict[str, Any]) -> None:
    """Let a new change replace a record its recovery could not settle, or raise.

    A recovery that keeps failing (a port taken, say) would otherwise refuse every later change, closing the app's
    ports and moving it to ``internal`` included. So a change is let through when it leaves the app no more exposed
    than either end of the earlier change (``_narrows`` against its before and its target), or when it moves the app
    to ``internal`` with its host ports closed: the narrowest reach there is, whatever sign-in it keeps (an earlier
    change that landed on the sign-in would otherwise make ``internal`` unreachable). The row must already say where
    the recovery was taking the app (its ``_restore`` writes the row first): putting this change back then lands on
    that same place. The caller redeploys and checks the ports, wherever the earlier change left the containers.
    """
    if stuck is None:
        return
    value = stuck.value if isinstance(stuck.value, dict) else {}
    before, earlier = _recorded(value.get("before")), _recorded(value.get("target"))
    if before is None or earlier is None:
        raise _refused(rec.id, stuck)
    dest = earlier if _narrows(m, before, earlier) else before
    closing = target.get("exposure") == "internal" and target.get("publish_legacy") is False
    if _row_fields(rec) != dest or not (closing or (_narrows(m, before, target) and _narrows(m, earlier, target))):
        raise _refused(rec.id, stuck)
    why = f" ({stuck.error})" if stuck.error is not None else ""
    ctx.log(f"{rec.id}: the earlier change could not be settled{why}; this change leaves the app no more exposed than "
            "either end of it, so it takes its place")  # fmt: skip


def _refused(app_id: str, stuck: _Stuck) -> LifecycleError:
    why = f" ({stuck.error})" if stuck.error is not None else ""
    return LifecycleError(f"an earlier exposure change for {app_id} could not be finished; see the failed job{why}")


def _clear_or_keep(ctx: JobContext, app_id: str, journal: dict[str, Any]) -> Exception | None:
    """Clear the record of a narrowing change that went through; on failure keep both, and return the error.

    Undoing a narrowing change because its record could not be cleared would leave the app wider than the operator
    asked. The change stays; the kept record makes the next start finish it the same way (``recover_move``).
    """
    try:
        _journal_clear(ctx.runtime.db, app_id, journal)
    except Exception as exc:  # the database refused twice; the caller reports it after the change's follow-up
        log.exception("could not clear the exposure change record of %s", app_id)
        ctx.log(f"warning: {app_id}: the change is in place, but its record could not be cleared "
                f"({type(exc).__name__}); the next manager start finishes it again")  # fmt: skip
        return exc
    return None


def change_locks(rt: Any, app_id: str) -> list[str]:
    """Return the locks an exposure or sign-in change of ``app_id`` takes (the ``edge.set_app`` set).

    A caller outside the edge jobs (the login guard and policy) takes these too: settling an earlier unfinished change
    can redeploy the app and rewrite the watchers' tiles.
    """
    return _set_locks({"app": app_id}, rt)


def _journal_settle(ctx: JobContext, app_id: str, value: dict[str, Any], residual: list[str]) -> None:
    """After a rollback: clear the record when the app is back as it was; keep it (for the next start) when not."""
    if residual:
        ctx.log(f"{app_id}: the next manager start puts it back again")
        return
    try:
        _journal_clear(ctx.runtime.db, app_id, value)
    except Exception:  # the app is back already; a kept record only redoes that at the next start
        log.exception("could not clear the exposure change record of %s", app_id)


def _journal_clear(db: Any, app_id: str, value: dict[str, Any]) -> None:
    """Clear the record once the change is settled; a failed try is retried once before the failure is raised."""
    try:
        runtime_state.compare_delete(db, MOVE_PREFIX + app_id, value)
    except Exception:  # a locked database is often free a moment later
        log.warning("could not clear the exposure change record of %s; trying once more", app_id, exc_info=True)
        runtime_state.compare_delete(db, MOVE_PREFIX + app_id, value)


def set_app_edge(
    ctx: JobContext, app_id: str, *, exposure: str | None = None, auth: str | None = None,
    acknowledge: Iterable[str] = (),
) -> None:  # fmt: skip
    """Change an installed app's exposure and/or auth mode, then re-render the edge (ADR-009).

    A move to another exposure (WP-261j) goes through ``exposure_move.plan``, so the job refuses what the route does
    (not allowed, no domain, a LAN port with no login, a risk not in ``acknowledge``), picks the sign-in for the
    landing place and, once the edge is applied, checks what it wrote (``check_app_edge``). When anything fails, or a
    check does, the row goes back, the ports and the edge are redone for it and the job fails: a broken render never
    leaves the app where the operator did not put it. A rollback that does not complete says so in the failure, with
    what is still wrong. An unchanged exposure is never re-checked against the manifest's
    ``allowed``, so a row a later manifest no longer lists can still change its login mode.

    The change is recorded (``MOVE_PREFIX``) before the row is written and the record is cleared once the check
    passed, or once a rollback completed; a manager that dies in between has the change settled at its next start
    (``recover_move``). A record left by an earlier change that never finished is settled first (``_settle_earlier``);
    when that fails, only a change no wider than either end of it may go ahead (``_replace_stuck``). A record that
    cannot be cleared undoes a widening change at once, but never a narrowing one: that change stays, the record too,
    and the job fails saying so (``_clear_or_keep``).
    """
    rt = ctx.runtime
    m = rt.registry.get(app_id)
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise LifecycleError(f"{app_id} is not installed")
    rec, stuck = _settle_earlier(ctx, rec)
    move = _planned(rt, m, rec, exposure, acknowledge) if exposure is not None and exposure != rec.exposure else None
    new_exposure = move.exposure_to if move else rec.exposure
    new_auth = auth or (_settled_auth(ctx, m, move) if move else m.effective_auth_mode(rec.auth_mode))
    if new_auth not in m.auth_allowed or (new_auth == "app" and not m.own_login):
        raise LifecycleError(f"{app_id}: auth mode {new_auth!r} is not allowed")
    moved = new_exposure != rec.exposure
    target = _row_fields(rec, exposure=new_exposure, auth_mode=new_auth,
                         **({"publish_legacy": False} if moved else {}))  # fmt: skip
    _replace_stuck(ctx, m, rec, stuck, target)
    narrows = _narrows(m, _row_fields(rec), target)
    journal = _journal_open(ctx, "move", rec, target)
    redeploy = moved or stuck is not None  # after a stuck recovery the containers may be anywhere: redeploy, check
    try:  # the row writes too: one that fails half-way is put back like any later step
        records.upsert_app(rt.db, app_id, options=rec.options, exposure=new_exposure, auth_mode=new_auth)
        if moved:
            records.set_publish_legacy(rt.db, app_id, 0)  # ports follow the exposure; the grandfather flag ends
        if redeploy:
            redeploy_app(ctx, app_id)  # the published ports changed
        apply_edge(ctx)
        problems = check_app_edge(rt, m, new_exposure, new_auth, ports=redeploy)
        if not problems and not narrows:  # a widening change whose record cannot be cleared is undone now
            _journal_clear(rt.db, app_id, journal)
    except BaseException as exc:
        residual = _restore(ctx, m, rec, redeploy=redeploy)
        _journal_settle(ctx, app_id, journal, residual)
        if residual and not isinstance(exc, (JobCancelled, KeyboardInterrupt, SystemExit)):
            raise LifecycleError(f"{m.name} could not be fully put back on {rec.exposure} after {exc}: "
                                 + "; ".join(residual)) from exc  # fmt: skip
        if residual:  # a cancel stays a cancel; the log carries what the rollback left behind
            ctx.log("warning: putting it back did not complete: " + "; ".join(residual))
        raise
    if problems:
        residual = _restore(ctx, m, rec, redeploy=redeploy)
        _journal_settle(ctx, app_id, journal, residual)
        if residual:
            raise LifecycleError(f"{m.name} was put back on {rec.exposure}, but not completely: "
                                 + "; ".join([*problems, *residual]))  # fmt: skip
        raise LifecycleError(f"{m.name} was put back on {rec.exposure}: " + "; ".join(problems))
    kept = _clear_or_keep(ctx, app_id, journal) if narrows else None  # a narrowing change stays either way
    if app_id == "ntfy":  # the managed ntfy-local channel follows its exposure (a redeploy never reaches the links hooks)
        from stackhull.notify import managed  # the notify package imports the lifecycle

        ctx.log(managed.sync_ntfy(rt))
    if moved:
        _after_move(ctx, app_id, rec)
    if kept is not None:
        if moved:  # the tile's href follows the exposure; the raise below skips the job's own refresh
            from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

            try:
                watchers.after_change(ctx)  # the job's lock set holds each watcher
            except Exception as exc:  # the change stands; the tile catches up at the next start
                ctx.log(f"warning: the watchers were not rewritten: {type(exc).__name__}: {exc}")
        raise LifecycleError(f"{m.name} is on {new_exposure} ({new_auth}) now, but the record of the change could not "
                             f"be cleared ({type(kept).__name__}: {kept}); the next manager start finishes it again, "
                             "or retry this job") from kept  # fmt: skip


def _close_restore(ctx: JobContext, m: Any, before: Any) -> list[str]:
    """Put the grandfather flag back, redeploy and check, shielded from a cancel (the ``app.close_ports`` rollback)."""
    rt = ctx.runtime
    records.set_publish_legacy(rt.db, m.id, bool(getattr(before, "publish_legacy", False)))
    ctx.log(f"{m.id}: putting its legacy host ports back")
    out: list[str] = []
    with ctx.shielded():
        if why := _best_effort(ctx, "the redeploy", redeploy_app, ctx, m.id):
            out.append(why)
        out += _residual(rt, m, before, redeploy=True)
    return out


def close_ports(ctx: JobContext, app_id: str) -> None:
    """Stop publishing a grandfathered internal app's host ports (WP-323a, D49, D52): clear the flag, redeploy, check.

    The operator asked for it (``POST /api/apps/{id}/ports/close``, ``cs app close-ports``), so this is the one place
    a published port is closed: the flag goes first, the redeploy drops the binds, the check reads them back. A
    redeploy or a check that fails puts the flag back and redeploys, so the app keeps what it had, and the job says
    what was not put back - the rule ``set_app_edge`` keeps for a move. An app with no flag has nothing to close.
    The close is recorded the way a move is (``MOVE_PREFIX``), so a manager that dies mid-way finishes it at its
    next start; an earlier change that never finished is settled first.
    """
    rt = ctx.runtime
    m = rt.registry.get(app_id)
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        raise LifecycleError(f"{app_id} is not installed")
    rec, stuck = _settle_earlier(ctx, rec)
    target = _row_fields(rec, publish_legacy=False)
    if not rec.publish_legacy:
        if stuck is not None:  # nothing to close, and the earlier change is still not settled
            raise _refused(app_id, stuck)
        ctx.log(f"{app_id}: it publishes no legacy host ports")
        return
    _replace_stuck(ctx, m, rec, stuck, target)  # a close always redeploys and checks the ports
    narrows = _narrows(m, _row_fields(rec), target)
    journal = _journal_open(ctx, "close", rec, target)
    try:  # the flag write too: one that fails is put back like any later step
        records.set_publish_legacy(rt.db, app_id, 0)
        redeploy_app(ctx, app_id)
        problems = check_app_edge(rt, m, rec.exposure, m.effective_auth_mode(rec.auth_mode), ports=True)
        if not problems and not narrows:  # only a close the ranks cannot read lands here; it is undone now
            _journal_clear(rt.db, app_id, journal)
    except BaseException as exc:
        residual = _close_restore(ctx, m, rec)
        _journal_settle(ctx, app_id, journal, residual)
        if residual and not isinstance(exc, (JobCancelled, KeyboardInterrupt, SystemExit)):
            raise LifecycleError(f"{m.name}'s host ports could not be fully put back after {exc}: "
                                 + "; ".join(residual)) from exc  # fmt: skip
        if residual:  # a cancel stays a cancel; the log carries what the rollback left behind
            ctx.log("warning: putting its host ports back did not complete: " + "; ".join(residual))
        raise
    if problems:
        residual = _close_restore(ctx, m, rec)
        _journal_settle(ctx, app_id, journal, residual)
        if residual:
            raise LifecycleError(f"{m.name}'s host ports were put back, but not completely: "
                                 + "; ".join([*problems, *residual]))  # fmt: skip
        raise LifecycleError(f"{m.name}'s host ports were put back: " + "; ".join(problems))
    ctx.log(f"{app_id}: stopped publishing its legacy host ports")
    if narrows and (kept := _clear_or_keep(ctx, app_id, journal)) is not None:  # the close stays either way
        raise LifecycleError(f"{m.name}'s legacy host ports are closed, but the record of the change could not be "
                             f"cleared ({type(kept).__name__}: {kept}); the next manager start finishes it again, "
                             "or retry this job") from kept  # fmt: skip


_EXPOSURE_RANK = {"internal": 0, "lan": 1, "domain": 2}  # who can reach the app: wider to the right
_AUTH_RANK = {"app": 0, "sso+bypass": 1, "sso": 2}  # what stands in front of it: stronger to the right


def _recorded(raw: Any) -> dict[str, Any] | None:
    """Return a recorded ``before`` or ``target`` as the three row fields, or None when it is not readable."""
    if not isinstance(raw, dict):
        return None
    exposure, auth, legacy = raw.get("exposure"), raw.get("auth_mode"), raw.get("publish_legacy")
    if not (isinstance(exposure, str) and exposure in _EXPOSURE_RANK and isinstance(auth, str)
            and isinstance(legacy, bool)):  # fmt: skip
        return None
    return {"exposure": exposure, "auth_mode": auth, "publish_legacy": legacy}


def _narrows(m: Any, before: dict[str, Any], target: dict[str, Any]) -> bool:
    """Say whether the change, once finished, leaves the app no more exposed than before it, in every dimension.

    Reach may only shrink (internal < lan < domain), the sign-in in front may only get stronger (app < sso+bypass <
    sso; an unknown mode counts as weaker) and the legacy host ports may only close. A port close always passes.
    """
    auth_before = _AUTH_RANK.get(m.effective_auth_mode(before["auth_mode"]))
    auth_target = _AUTH_RANK.get(m.effective_auth_mode(target["auth_mode"]))
    if auth_before is None or auth_target is None:
        return False
    return (_EXPOSURE_RANK[target["exposure"]] <= _EXPOSURE_RANK[before["exposure"]] and auth_target >= auth_before
            and target["publish_legacy"] <= before["publish_legacy"])  # fmt: skip


def _drop_journal(ctx: JobContext, app_id: str, why: str) -> None:
    """Drop a record that cannot be applied to this install; the app row and its containers stay as they are."""
    rt = ctx.runtime
    runtime_state.delete(rt.db, MOVE_PREFIX + app_id)
    log.warning("the exposure change record of %s was dropped: %s", app_id, why)
    ctx.log(f"warning: {app_id}: the exposure change record was dropped: {why}")
    activity.record(rt.db, actor="system", action="edge.move_discarded", target=app_id, detail={"reason": why})


def _after_recovery(ctx: JobContext, app_id: str, before: Any) -> None:
    """After a finished move: record it, queue the links sync, rewrite the watchers and the ntfy channel (best effort)."""
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this module

    _after_move(ctx, app_id, before)
    try:
        watchers.after_change(ctx)  # the tile's href follows the exposure; the job's lock set holds each watcher
        if app_id == "ntfy":
            from stackhull.notify import managed  # the notify package imports the lifecycle

            ctx.log(managed.sync_ntfy(ctx.runtime))
    except Exception as exc:  # the move is done; the nightly reconcile catches these up
        ctx.log(f"warning: the follow-up of the finished move failed: {type(exc).__name__}: {exc}")


def recover_move(ctx: JobContext, app_id: str) -> None:
    """``edge.recover_move``: settle an exposure change or a port close that a manager stop cut off.

    The record names the app as it was before the change and as the change wanted it. A change that leaves the app no
    more exposed in any dimension (``_narrows``: less reach, a stronger sign-in, a port close) is finished; any other
    change, a mixed one included, is put back. Either way the row is written, the app is redeployed when its ports
    can differ (``compose up`` recreates only what does) and the edge is re-applied and checked. Once that holds, the
    record is cleared and an ``edge.move_recovered`` activity row says which way it went. A recovery that does not
    complete fails the job and keeps the record, so the next start tries again; it never falls back to a wider state.

    A record that cannot be read, or that names neither the app's current exposure as its before nor as its target
    (an older install's), is dropped with an ``edge.move_discarded`` row, and the app is left alone. An app removed
    meanwhile has nothing to settle. An app whose definition is missing keeps its record and is left alone: the job
    logs a warning and ends, and the next start (or a new change) tries again.
    """
    rt = ctx.runtime
    key = MOVE_PREFIX + app_id
    value = runtime_state.get(rt.db, key)
    if value is None:
        if key in runtime_state.keys(rt.db, key):  # there, but not JSON: it would come back at every start
            _drop_journal(ctx, app_id, "the record is unreadable")
        else:
            ctx.log(f"{app_id}: no unfinished exposure change to settle")
        return
    rec = records.get_app(rt.db, app_id)
    if rec is None or not rec.installed:
        runtime_state.compare_delete(rt.db, key, value)
        ctx.log(f"{app_id}: it is not installed any more; nothing to settle")
        return
    kind = value.get("kind") if isinstance(value, dict) else None
    before = _recorded(value.get("before")) if isinstance(value, dict) else None
    target = _recorded(value.get("target")) if isinstance(value, dict) else None
    if kind not in ("move", "close") or before is None or target is None:
        _drop_journal(ctx, app_id, "the record is unreadable")
        return
    if rec.exposure not in (before["exposure"], target["exposure"]):
        _drop_journal(ctx, app_id, f"the app is on {rec.exposure}, which the record never named (an earlier install's)")
        return
    try:
        m = rt.registry.get(app_id)
    except RegistryError as exc:  # an installed app whose definition is gone: nothing can be rendered for it
        log.warning("the exposure change of %s cannot be settled without its app definition: %s", app_id, exc)
        ctx.log(f"warning: {app_id}: its app definition is missing, so its unfinished exposure change cannot be "
                "settled; the record is kept until the definition is back")  # fmt: skip
        return
    what = "port close" if kind == "close" else "exposure change"
    forward = _narrows(m, before, target)
    dest = target if forward else before
    row = _row_fields(rec)
    # the ports follow the exposure and the legacy flag: the row may already say ``dest`` while the containers do not
    redeploy = any(row[f] != dest[f] or before[f] != target[f] for f in ("exposure", "publish_legacy"))
    say = (f"{app_id}: a {what} was cut off by a manager stop; it leaves the app no more exposed, so it is finished "
           f"({dest['exposure']}, {dest['auth_mode']})" if forward else
           f"{app_id}: a {what} was cut off by a manager stop; putting it back on {dest['exposure']} "
           f"({dest['auth_mode']})")  # fmt: skip
    residual = _restore(ctx, m, replace(rec, **dest), redeploy=redeploy, say=say)
    if residual and forward:
        raise LifecycleError(f"{m.name}'s interrupted {what} could not be finished on {dest['exposure']}: "
                             + "; ".join(residual))  # fmt: skip
    if residual:
        raise LifecycleError(f"{m.name} could not be fully put back on {dest['exposure']}: " + "; ".join(residual))
    _journal_clear(rt.db, app_id, value)  # a second failure fails the job; the next start settles the same way
    activity.record(rt.db, actor="system", action="edge.move_recovered", target=app_id,
                    detail={"kind": kind, "direction": "completed" if forward else "rolled_back",
                            "changed": row != before, "from": rec.exposure, "to": dest["exposure"],
                            "auth_from": rec.auth_mode, "auth_to": dest["auth_mode"],
                            "publish_legacy": dest["publish_legacy"]})  # fmt: skip
    if forward and before["exposure"] != target["exposure"]:
        _after_recovery(ctx, app_id, replace(rec, **before))


def _rolled_back_items(actx: Any) -> list[Any]:
    """Attention source: a change that the next start undid, shown until the operator changes the app again.

    Only the newest recovery of an app counts, only one that undid a change the row already carried, and only for a
    week; a later ``edge.set_app`` or ``app.close_ports`` that succeeded hides it.
    """
    db = actx.rt.db
    since = (actx.now - timedelta(days=7)).isoformat(timespec="seconds").replace("+00:00", "Z")
    out, seen = [], set()
    for row in activity.list_recent(db, 200, action="edge.move_recovered", since=since):
        if row.target in seen:
            continue
        seen.add(row.target)
        detail = row.detail if isinstance(row.detail, dict) else {}
        if detail.get("direction") != "rolled_back" or not detail.get("changed"):
            continue
        if db.connection().execute(
                "SELECT 1 FROM jobs WHERE app_id = ? AND kind IN ('edge.set_app', 'app.close_ports')"
                " AND status = 'succeeded' AND finished_at >= ? LIMIT 1", (row.target, row.ts)).fetchone():  # fmt: skip
            continue
        moved_exposure = detail.get("from") != detail.get("to")
        moved_auth = detail.get("auth_from") != detail.get("auth_to")
        what = "port close" if detail.get("kind") == "close" else (
            "exposure change" if moved_exposure else "sign-in change")  # fmt: skip
        where = detail.get("to") if moved_exposure or not moved_auth else None
        if moved_auth:
            where = (f"{where} with the {detail.get('auth_to')} sign-in" if where
                     else f"the {detail.get('auth_to')} sign-in")  # fmt: skip
        out.append(attention.Item(
            f"exposure.rolled_back:{row.target}", "exposure.rolled_back", "info",
            f"An interrupted {what} of {row.target} was undone",
            f"The manager stopped during the change, so {row.target} was put back on {where}. "
            "Make the change again if you still want it.", row.target, row.ts, ("Open app", f"/apps/{row.target}"),
        ))  # fmt: skip
    return out


def recover_interrupted_moves(rt: Any) -> None:
    """Startup hook: queue ``edge.recover_move`` for each app whose exposure change or port close never finished.

    Each app is queued on its own (one failure never stops the others) and skipped while a recovery of it is already
    queued or running. Nothing is queued without job workers; the record waits for the next start. A failure is
    logged and never stops the start.
    """
    try:
        runner = getattr(rt, "runner", None)
        if runner is None or not runner.accepting:
            return
        pending = [k[len(MOVE_PREFIX):] for k in runtime_state.keys(rt.db, MOVE_PREFIX) if k != MOVE_PREFIX]
        active = {r["app_id"] for r in rt.db.connection().execute(
            "SELECT app_id FROM jobs WHERE kind = 'edge.recover_move' AND status IN ('queued','running')")}  # fmt: skip
    except Exception:  # a startup hook never stops the start
        log.exception("the interrupted exposure changes could not be queued for their recovery")
        return
    for app_id in pending:
        if app_id in active:
            continue
        try:
            log.warning("an exposure change of %s was cut off by the last stop; queueing its recovery", app_id)
            runner.submit("edge.recover_move", {"app": app_id}, app_id=app_id, actor="system")
        except Exception:  # the next start tries again
            log.exception("the recovery of the exposure change of %s could not be queued", app_id)


PENDING_KEY = "edge.apply_pending"  # runtime_state: {"since": iso, "id": hex, "links": bool} while an apply is due


def _mark_pending(rt: Any, links: bool) -> None:
    """Record durably that an edge apply is due, so a manager that dies before it finishes still owes it.

    ``links`` is OR-ed with an earlier request; every write gets a fresh ``id``, so an apply that read an older
    request never settles this one. Best effort: a failed write is logged and the apply is still queued.
    """
    try:
        with rt.db.transaction():
            seen = runtime_state.get(rt.db, PENDING_KEY)
            links = links or (isinstance(seen, dict) and bool(seen.get("links")))
            runtime_state.put(rt.db, PENDING_KEY, {
                "since": datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z"),
                "id": uuid.uuid4().hex, "links": bool(links),
            })  # fmt: skip
    except Exception:  # the in-process apply below still runs; the nightly reconcile catches up
        log.exception("could not record the pending edge apply")


def _settle_pending(rt: Any, seen: Any, *, links: bool) -> None:
    """Clear the pending request an apply read before it started, unless a newer one replaced it meanwhile.

    An apply without ``links`` leaves a request that asked for the links sync: the apply that carries it settles it.
    """
    if seen is None or (isinstance(seen, dict) and seen.get("links") and not links):
        return
    try:
        runtime_state.compare_delete(rt.db, PENDING_KEY, seen)
    except Exception:  # a kept request only costs one more apply at the next start
        log.exception("could not clear the pending edge apply")


def _read_pending(rt: Any) -> Any:
    try:
        return runtime_state.get(rt.db, PENDING_KEY)
    except Exception:  # nothing to settle then; the request (if any) stays for the next start
        log.exception("could not read the pending edge apply")
        return None


def trigger_apply(rt: Any, *, links: bool = False) -> None:
    """Record and queue ``edge.apply`` after an install, remove or settings change.

    ``links``: the domain changed, so the job queues a sync of every link once the apply succeeded (WP-109).
    The request is stored first (``edge.apply_pending``), so a manager that dies before the apply finishes
    queues it again at its next start (``recover_pending_apply``). Without job workers (the CLI) only the
    request is stored; the next manager start or the nightly reconcile catches up.
    """
    if not rt.settings.edge.domain:
        return
    _mark_pending(rt, links)
    runner = getattr(rt, "runner", None)
    if runner is not None and runner.accepting:
        runner.submit("edge.apply", {"links": True} if links else {}, actor="system")


def _links_param(params_json: str | None) -> bool:
    """Say whether a stored ``edge.apply`` row asks for the links sync (unreadable params count as no)."""
    try:
        params = json.loads(params_json or "{}")
    except ValueError:
        return False
    return isinstance(params, dict) and bool(params.get("links"))


def recover_pending_apply(rt: Any) -> None:
    """Startup hook: queue the edge apply a previous manager recorded but never finished.

    Nothing happens without a recorded request, without ``edge.domain``, or while an ``edge.apply`` that covers it
    is already queued or running (one carrying the links sync when the request owes one). The job is submitted as
    is, so the stored request keeps its ``id`` and ``since`` and the apply settles exactly that request. A failure is
    logged and never stops the start; the nightly reconcile still catches up.
    """
    try:
        seen = runtime_state.get(rt.db, PENDING_KEY)
        runner = getattr(rt, "runner", None)
        if seen is None or not rt.settings.edge.domain or runner is None or not runner.accepting:
            return
        links = isinstance(seen, dict) and bool(seen.get("links"))
        active = [_links_param(r["params_json"]) for r in rt.db.connection().execute(
            "SELECT params_json FROM jobs WHERE kind = 'edge.apply' AND status IN ('queued','running')")]  # fmt: skip
        if active and (not links or any(active)):
            return
        # accepted: a links-owed request outlives plain applies and the reconcile until an apply with links succeeds
        log.warning("an edge apply requested before the last stop never finished; queueing it now")
        runner.submit("edge.apply", {"links": True} if links else {}, actor="system")
    except Exception:  # a startup hook never stops the start
        log.exception("the pending edge apply could not be queued; the nightly reconcile catches up")


def trigger_reconcile(rt: Any) -> None:
    """Queue the existing ``edge.reconcile`` (daemon only): the ping source list follows a recreated ``cs-observe``."""
    runner = getattr(rt, "runner", None)
    if runner is None or not runner.accepting or not rt.settings.edge.domain:
        return
    with contextlib.suppress(JobConflict):
        runner.submit("edge.reconcile", {}, actor="system")


def _apply_job(ctx: JobContext, p: dict[str, Any]) -> EdgeResult:
    """``edge.apply``; with ``links`` a links sync follows a successful apply, as its own job (never raises).

    The pending request read before the apply is cleared once everything succeeded; a failure leaves it for the
    next start, and a request recorded during the apply survives (it is newer than the one read here).
    """
    seen = _read_pending(ctx.runtime)
    result = apply_edge(ctx)
    if p.get("links"):
        from stackhull.links import reconcile as links  # links imports the lifecycle
        from stackhull.notify import managed  # the notify package imports the lifecycle

        ctx.log(managed.sync_ntfy(ctx.runtime))  # a new domain gives ntfy a host: its channel exists even with no links

        try:
            if (job := links.on_domain_changed(ctx.runtime)) is not None:
                ctx.log(f"edge.domain changed: queued links sync job {job}")
        except Exception as exc:  # the nightly links sync still catches up
            ctx.log(f"warning: the links sync could not be queued: {type(exc).__name__}: {exc}")
        from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

        watchers.after_change(ctx)  # every tile's href is on the new domain; the lock set holds each watcher
    _settle_pending(ctx.runtime, seen, links=bool(p.get("links")))
    return result


def _reconcile_job(ctx: JobContext, p: dict[str, Any]) -> EdgeResult:
    """``edge.reconcile``: a full apply too, so it settles a pending request that needs no links sync."""
    seen = _read_pending(ctx.runtime)
    result = reconcile_edge(ctx)
    _settle_pending(ctx.runtime, seen, links=False)
    return result


def _on_settings(rt: Any) -> Callable[[str, list[str], str], None]:
    def listener(group: str, changed: list[str], actor: str) -> None:
        domain_changed = group == "edge" and "domain" in changed
        if group in ("edge", "network"):
            trigger_apply(rt, links=domain_changed)
        if domain_changed and not rt.settings.edge.domain:
            _queue_teardown(rt)

    return listener


def _queue_teardown(rt: Any) -> None:
    """Queue ``edge.apply`` once the domain is cleared, so the routes, TLS and certificate stop being served.

    ``apply_edge`` makes the empty-domain decision itself. No links sync follows: there is no host to point them at.
    """
    runner = getattr(rt, "runner", None)
    if runner is not None and runner.accepting:  # no dedupe: an apply queued before this reads the cleared domain too
        runner.submit("edge.apply", {}, actor="system")


def start_triggers(rt: Any) -> None:
    """Startup hook: re-render when the ``edge`` or ``network`` settings change."""
    rt.store.add_listener(_on_settings(rt))


def register_schedule(scheduler: Any) -> None:
    """Schedule the nightly ``edge.reconcile``."""
    from stackhull.core.scheduler import Daily

    scheduler.register(
        "edge.reconcile", Daily("03:40", jitter=600),
        lambda rt: rt.runner.submit("edge.reconcile", {}, actor="scheduler"),
    )  # fmt: skip


def check_app_login_only(ctx: CheckContext) -> CheckResult:
    """S23: warn for an app whose default is the Stackhull sign-in but which is stored on its own login only, on the internet."""
    switched, by_default = [], []
    if ctx.db is not None and ctx.registry is not None:
        for app_id in records.installed_apps(ctx.db):
            rec = records.get_app(ctx.db, app_id)
            if rec.auth_mode != "app" or rec.exposure != "domain":
                continue
            try:
                default = ctx.registry.get(app_id).auth.default
            except RegistryError:  # no manifest: it is still exposed on its own login, so warn
                default = None
            (by_default if default == "app" else switched).append(app_id)
    data = {"switched": switched, "by_default": by_default}
    if not switched:
        return CheckResult("edge.app_login_only", "ok", "no app is exposed on its own login only",
                           data=data)  # fmt: skip
    summary = " ".join(f"{a} is reachable from the internet behind its own login only." for a in switched)
    hint = 'Turn "Require Stackhull login" on in app detail > Settings > Login (new installs now start behind it).'
    return CheckResult("edge.app_login_only", "warn", summary, hint, data)


def check_raw_tcp(ctx: CheckContext) -> CheckResult:
    """Raw TCP routes: fail when a rendered entrypoint, router or Traefik publish is missing; warn on a parallel host port.

    A raw route is served outside the Stackhull sign-in, so the check is only about the edge actually carrying it:
    the ``<app>-<name>`` entrypoint in ``static.yml``, its router in ``_tcp.yml`` and Traefik's own ``host_port`` bind.
    An app whose effective login mode is not ``app`` is left alone: the render keeps its raw route off the edge.
    While the app still publishes its direct host port the route and that port run in parallel; the warning names the
    port so the transition is visible, never blocks it.
    """
    if not ctx.settings.edge.raw_tcp:
        return CheckResult("edge.raw_tcp", "ok", "raw TCP routes are off", data={"routes": [], "missing": [], "direct": []})
    if ctx.db is None or ctx.registry is None or ctx.paths is None:
        return None
    dynamic = ctx.paths.root / "traefik" / "dynamic"
    entrypoints = _yaml_file(dynamic.parent / STATIC_FILE).get("entryPoints") or {}
    tcp_routers = (_yaml_file(dynamic / TCP_FILE).get("tcp") or {}).get("routers") or {}
    published = status.network_rows(ctx.db, TRAEFIK)["binds"]
    routed: list[str] = []
    missing: list[str] = []
    direct: list[str] = []
    for app_id in records.installed_apps(ctx.db):
        rec = records.get_app(ctx.db, app_id)
        if rec is None or rec.exposure != "domain":
            continue  # the route renders on the domain only; lan/internal keep no entrypoint
        try:
            m = running(ctx, ctx.registry.get(app_id))  # the route follows a moved port (ADR-077)
        except RegistryError:
            continue
        if m.effective_auth_mode(rec.auth_mode) != "app":
            continue  # the render leaves the route out behind the Stackhull login: there is nothing to serve
        own = status.network_rows(ctx.db, app_id)["binds"]
        for r in m.raw_tcp:
            port, ep = raw_host_port(ctx.settings, m, r), raw_entrypoint(m, r)
            routed.append(f"{app_id}:{port}")
            if ep not in entrypoints:
                missing.append(f"{app_id}: the {ep} entrypoint is not rendered")
            if f"app-{app_id}-raw-{r.name}" not in tcp_routers:
                missing.append(f"{app_id}: the {r.name} raw route is not rendered")
            if not any(b["container_port"] == port and b["proto"] == "tcp" for b in published):
                missing.append(f"{app_id}: Traefik does not publish {port}/tcp")
            direct += [f"{app_id}: {b['host_port']}/tcp" for b in own
                       if b["container_port"] == r.port and b["proto"] == "tcp" and b["host_port"] != port]  # fmt: skip
    data = {"routes": sorted(routed), "missing": missing, "direct": sorted(set(direct))}
    if missing:
        return CheckResult("edge.raw_tcp", "fail", "a raw TCP route is not being served: " + "; ".join(missing),
                           "Apply the edge again from Settings > Domain & certs.", data)  # fmt: skip
    if direct:
        return CheckResult("edge.raw_tcp", "warn",
                           "raw TCP routes are served in parallel with a direct host port: " + ", ".join(data["direct"]),
                           "Retire the direct host port once the raw route is confirmed.", data)  # fmt: skip
    if not routed:
        return CheckResult("edge.raw_tcp", "ok", "raw TCP routes are on, but no installed app declares one", data=data)
    return CheckResult("edge.raw_tcp", "ok", "every raw TCP route is rendered and published", data=data)


def _edge_locks(params: dict[str, Any], rt: Any) -> list[str]:
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    held = ["network", "edge", f"app:{TRAEFIK}"]  # redeploying Traefik allocates its edge ports
    if params.get("links"):  # a new domain changes every tile's href: the watchers are rewritten under their locks
        held = [*dict.fromkeys([*held, *watchers.lock_names(rt)])]  # the lock layer sorts them
    return held


def _set_locks(params: dict[str, Any], rt: Any) -> list[str]:
    from stackhull.lifecycle import shared_vpn, watchers  # both import redeploy or the hook context

    extra = shared_vpn.lock_names(rt, [params["app"]])  # a watcher's lock too: a move rewrites its tiles (WP-272)
    return sorted({"network", "edge", f"app:{params['app']}", f"app:{TRAEFIK}", *extra, *watchers.lock_names(rt)})


def _verified(job: Callable[[JobContext, dict[str, Any]], Any],
              locks_of: Callable[[dict[str, Any], Any], list[str]]) -> Callable[[JobContext, dict[str, Any]], Any]:  # fmt: skip
    """Wrap an edge job so its lock set (links, watchers, the shared tunnel's members) is verified under the locks.

    The set is derived from live state before the wait; it is re-read once held and, if it grew, re-taken
    (``LOCK_ATTEMPTS`` rounds), then the job fails clean with nothing started (WP-350).
    """

    def run(ctx: JobContext, p: dict[str, Any]) -> Any:
        ok, out = ctx.run_locked(lambda: locks_of(p, ctx.runtime), lambda: job(ctx, p), label="edge")
        if not ok:
            raise LifecycleError("the set of apps to lock kept changing; nothing was changed, try again")
        return out

    return run


register_kind("edge.apply", _verified(_apply_job, _edge_locks), locks=lambda p, rt: [])
register_kind("edge.reconcile", _verified(_reconcile_job, _edge_locks), locks=lambda p, rt: [])


def _set_job(ctx: JobContext, p: dict[str, Any]) -> None:
    """``edge.set_app``: ``exposure`` and ``acknowledge`` (the apps whose risk was shown) are for a move (WP-261j)."""
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    rt = ctx.runtime
    ack = {"acknowledge": p["acknowledge"]} if p.get("acknowledge") else {}
    was = records.get_app(rt.db, p["app"])
    set_app_edge(ctx, p["app"], exposure=p.get("exposure"), auth=p.get("auth"), **ack)
    now = records.get_app(rt.db, p["app"])
    if was is not None and now is not None and now.exposure != was.exposure:  # the tile's href follows the exposure
        watchers.after_change(ctx)  # the job's lock set holds each watcher (``_set_locks``)


register_kind("edge.set_app", _verified(_set_job, _set_locks), locks=lambda p, rt: [])
register_kind("app.close_ports", _verified(lambda ctx, p: close_ports(ctx, p["app"]), _set_locks), locks=lambda p, rt: [])
register_kind("edge.recover_move", _verified(lambda ctx, p: recover_move(ctx, p["app"]), _set_locks),
              locks=lambda p, rt: [])  # fmt: skip
attention.register("exposure.rolled_back", _rolled_back_items)
register_check("edge.app_login_only", check_app_login_only, order=60, phases=["doctor"])
register_check("edge.raw_tcp", check_raw_tcp, order=61, phases=["doctor"])
