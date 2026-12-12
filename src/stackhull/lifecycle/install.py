"""Install one app (ARCH section 8); re-installing an installed app is an idempotent redeploy."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.checks import run_checks
from stackhull.apps import vpn
from stackhull.apps.switch import group_conflict
from stackhull.core.jobs import JobCancelled, JobContext, register_kind
from stackhull.core.secrets import api_key_conforms
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle import (
    alloc,
    app_import,
    exposure_default,
    external_routes,
    gpu,
    media_needs,
    records,
    route_takeover,
    switch_names,
)
from stackhull.lifecycle.order import install_plan
from stackhull.lifecycle.redeploy import LifecycleError, reconcile_mounts, redeploy_app
from stackhull.links import reconcile
from stackhull.render.traefik import app_hosts
from stackhull.updates.policy import install_default

SYS_MODULE_DIR = Path("/sys/module")  # tests point this at a fake tree


def missing_kernel_modules(rt: Any, app_ids: Iterable[str]) -> list[tuple[str, str]]:
    """Return each ``(app, module)`` whose ``preflight.kernel_modules`` entry is not loaded, in order."""
    return [(app_id, name) for app_id in app_ids
            for name in rt.registry.get(app_id).preflight.kernel_modules
            if not (SYS_MODULE_DIR / name).is_dir()]  # fmt: skip


def kernel_modules_message(missing: Sequence[tuple[str, str]]) -> str:
    """Name every ``app: module`` pair and the ``modprobe`` hint (the batch and the install route refuse with it)."""
    pairs = ", ".join(f"{app_id}: {name}" for app_id, name in missing)
    names = list(dict.fromkeys(name for _, name in missing))
    load = " and ".join(f"`modprobe {name}`" for name in names)
    return (f"kernel modules are not loaded ({pairs}): load them with {load} "
            "and add them to `/etc/modules-load.d/`")  # fmt: skip


def modules_detail(missing: Sequence[tuple[str, str]]) -> dict[str, Any]:
    """Return the refusal's ``detail``: ``{"kernel_modules": [{"app": ..., "module": ...}, ...]}``."""
    return {"kernel_modules": [{"app": app_id, "module": name} for app_id, name in missing]}


def _kernel_modules(ctx: JobContext, app_ids: list[str]) -> None:
    """Fail before any write when an app's ``preflight.kernel_modules`` entry is not loaded."""
    if missing := missing_kernel_modules(ctx.runtime, app_ids):
        app_id, name = missing[0]
        raise LifecycleError(
            f"{app_id} needs the kernel module {name}: load it with `modprobe {name}` "
            "and add it to `/etc/modules-load.d/`"
        )


def one_shot_inputs(rt: Any, m: Any) -> list[Any]:
    """Return the one-shot secret specs an install of ``m`` asks for; one whose ``unless_secret`` exists is met (WP-78)."""
    return [s for s in m.secrets
            if s.one_shot and not (s.unless_secret and rt.secrets.exists(f"{m.id}.{s.unless_secret}"))]  # fmt: skip


def _preflight(ctx: JobContext) -> None:
    ctx.step("preflight")
    failed = [r for r in run_checks(ctx.runtime.check_context, phase="install") if r.status == "fail"]
    if failed:
        for r in failed:
            ctx.log(f"preflight failed: {r.summary}")
        raise LifecycleError("preflight failed; run `cs doctor`")


def _host_conflicts(ctx: JobContext, app_id: str) -> None:
    """Refuse an app whose host labels collide with the panel, an installed app or an external route (ARCH 9)."""
    rt = ctx.runtime
    owners = {rt.settings.edge.panel_host: "the panel"}
    for other in records.installed_apps(rt.db):
        if other != app_id:
            try:
                hosts = app_hosts(rt.registry.get(other))
            except RegistryError:  # a removed custom app holds no host (certs.jobs.required_names does the same)
                continue
            for h in hosts:
                owners.setdefault(h, other)
    routes = set(external_routes.stored_hosts(rt.db))
    for h in sorted(routes):  # WP-187: an external route holds its host, enabled or not
        owners.setdefault(h, f"the external route {h}")
    own = app_hosts(rt.registry.get(app_id))
    for h, who in switch_names.held_hosts(rt, own).items():  # a group name or alias; an alias the app owns is released
        owners.setdefault(h, who)
    for h in own:
        if h in owners:
            hint = f"; install with take_over_route {h} to replace it" if h in routes and owners[h].startswith("the external") else ""
            raise LifecycleError(f"{app_id}: host {h!r} is already used by {owners[h]}{hint}")
    # a TCP SNI label would shadow an external route as well
    for h in external_routes.manifest_hosts(rt.registry.get(app_id)):
        if h in routes:
            raise LifecycleError(f"{app_id}: host {h!r} is already used by the external route {h}; "
                                 f"install with take_over_route {h} to replace it")


def _seed_secrets(ctx: JobContext, app_id: str, *, first: bool = False) -> set[str]:
    """Generate every missing ``preseed`` secret; return the names of the values it replaced (WP-274).

    ``first`` (the app is not installed now): a kept ``format: api_key_alnum`` key in a shape its exporter refuses
    is replaced too. A removed app keeps its secrets, so the reinstalled exporter would crash-loop on the old key
    (an ``essential: false`` sidecar no longer fails the install, D47, but its metrics would be dead until a manual
    rotation). An installed app's key is never replaced here: its metrics link asks for a rotation instead (D46).
    """
    rt = ctx.runtime
    replaced: set[str] = set()
    for spec in rt.registry.get(app_id).secrets:
        name = f"{app_id}.{spec.name}"
        if spec.harvest != "preseed":
            continue
        if not rt.secrets.exists(name):
            rt.secrets.generate(name, kind=spec.kind, owner_app=app_id)
            ctx.log(f"generated secret {name}")
        elif first and spec.format == "api_key_alnum" and not api_key_conforms(rt.secrets.get(name).reveal()):
            rt.secrets.generate(name, kind=spec.kind, owner_app=app_id)
            replaced.add(name)
            ctx.log(f"replaced secret {name}: its metrics exporter refuses the kept key (20-32 letters or digits)")
            activity.record(rt.db, actor="system", action="secret.replaced", target=app_id,
                            detail={"name": spec.name, "reason": "api_key_alnum"})  # fmt: skip
    return replaced


def first_exposure(rt: Any, m: Any, existing: Any, choices: dict[str, Any] | None) -> str:
    """Return the exposure a row gets when ``_install_one`` writes it (WP-262).

    The operator's explicit choice wins, then the stored row's (a re-install keeps it). A new row takes the
    manifest default, or, on a host with no domain, the LAN fallback of ``exposure_default``; an app with no such
    fallback is refused here ("needs a domain"), before anything is written.
    """
    found, _, _ = exposure_default.placement(m, rt.settings, existing, choices)
    if found is None:
        raise LifecycleError(exposure_default.needs_domain_message(m))
    return found


def _media_names(ctx: JobContext, m: Any) -> None:
    """Add the categories/libraries ``m``'s ``media`` block names to the stored settings, before the app is written (WP-264).

    Append-only, then the follow-up ``PUT /api/settings/media`` runs (folders, torrent-client re-sync). The app's own
    ``configure`` hook reads the lists afterwards, so a root folder and a download-client category find them.
    """
    if not (m.media.categories or m.media.libraries):
        return
    try:
        done = media_needs.ensure(ctx.runtime, m)
    except media_needs.MediaApplyError as exc:
        raise LifecycleError(f"{m.id}: {exc}") from None
    if done is not None:
        ctx.log(f"{m.id}: added to the media settings {', '.join(done['created']) or 'no new folders'}")


def _risk_row(rt: Any, app_id: str, choices: dict[str, Any] | None
              ) -> tuple[Any, str | None, str | None, dict[str, Any]] | None:  # fmt: skip
    """Return the ``(manifest, exposure, auth_mode, options)`` a FIRST install of ``app_id`` takes, or ``None`` if installed.

    An installed app keeps what it has and is never asked again (WP-261g); a row that is not installed (a stale one)
    still decides where a new install lands, as in ``first_exposure``. The options are the merge the install will
    store, so the risk gate judges the ports it would publish (WP-323a).
    """
    existing = records.get_app(rt.db, app_id)
    if existing is not None and existing.installed:
        return None
    m = rt.registry.get(app_id)
    return (m, *exposure_default.placement(m, rt.settings, existing, choices))


# The manager's own proxy (``edge.TRAEFIK``), installed by the edge apply: a system install, not an operator's
# placement, so there is nobody to show a warning to. Named here (edge imports this module); a test pins the two.
SYSTEM_INSTALLS = frozenset({"traefik"})


def require_risk_acknowledged(rt: Any, plan: Iterable[tuple[str, dict[str, Any] | None]], acknowledged: Iterable[str]) -> None:
    """Refuse a first install on a risky placement that ``acknowledged`` does not cover (WP-261g, SEC-W1b LOW-1/LOW-2).

    The job is the enforcement point: the API gate answers a 422 up front, but a stale row, a plan retry or skip, a
    cleared domain and the switch reach the job without it. ``plan`` is ``(app id, choices)`` of each app that could be
    installed new (``SYSTEM_INSTALLS`` are never asked). The message is the one of the 422 (``LanRiskUnacknowledged``),
    so the job's error reads the same.
    """
    rows = [row for app_id, choices in plan
            if app_id not in SYSTEM_INSTALLS and (row := _risk_row(rt, app_id, choices)) is not None]
    try:
        exposure_default.require_acknowledged(rows, acknowledged, settings=rt.settings)
    except exposure_default.LanRiskUnacknowledged as exc:
        raise LifecycleError(str(exc)) from None


def _move_taken_default_ports(ctx: JobContext, app_id: str, m: Any) -> None:
    """Move a lan web port that something already holds to the next free one, on a first install (WP-276, D48).

    A stack or setup plan has no screen to choose a port, so two apps on the same web port (qBittorrent and SABnzbd
    both serve 8080 on a LAN port) would dead-end the second. The move is stored in the app's ``network.binds`` (the
    stored options are the base, so ``pcd_state`` and the rest stay) and the line is logged; a retry picks again.
    Only that port moves: an operator's bind, or a manifest default port, that clashes still fails with its hint at
    the allocation step.
    """
    rt = ctx.runtime
    app = records.get_app(rt.db, app_id)
    if app is None:
        return
    options, lines = alloc.auto_default_ports(rt, m, app.options, app.exposure)
    if not lines and options == dict(app.options or {}):
        return  # nothing moved, and no `auto` entry of an earlier try to drop
    records.upsert_app(rt.db, app_id, options=options, exposure=app.exposure, auth_mode=app.auth_mode)
    for line in lines:
        ctx.log(line)


def _install_one(ctx: JobContext, app_id: str, choices: dict[str, Any] | None,
                 pre_up: Callable[[JobContext], None] | None = None, import_tar: Path | None = None,
                 acknowledged: Iterable[str] = ()) -> None:  # fmt: skip
    """Install or redeploy one app; ``pre_up`` is the switch transfer seam of ``redeploy_app`` (WP-220a).

    ``import_tar`` (WP-240) seeds the config dir before the first start of a new install. ``acknowledged`` are the app
    ids whose risk the operator was shown (WP-261g): a first install on a risky placement that is not in it is refused,
    here, whatever path led to this call.
    """
    rt = ctx.runtime
    m = rt.registry.get(app_id)
    existing = records.get_app(rt.db, app_id)
    exposure = first_exposure(rt, m, existing, choices)  # refuses a first install that needs a domain, before any write
    require_risk_acknowledged(rt, [(app_id, choices)], acknowledged)  # likewise before any write
    _host_conflicts(ctx, app_id)
    for label in switch_names.release_alias_for(rt, app_id):
        ctx.log(f"released the alias {label}")
    if not (existing and existing.installed):
        for spec in one_shot_inputs(rt, m):  # a one-shot input must be there before anything is written or pulled
            if not rt.secrets.exists(f"{app_id}.{spec.name}"):
                raise LifecycleError(f"{app_id} needs a {spec.name} token; get a fresh one and retry")
    _media_names(ctx, m)
    if existing is None or choices:
        c = choices or {}
        chosen = (c.get("options", existing.options if existing else {})) or {}
        mode = chosen.get("gpu", "none")
        if mode != "none" and (mode not in gpu.GPU_MODES or "gpu" not in m.capabilities):
            raise LifecycleError(f"{app_id}: gpu must be none, dri or nvidia, and the app must support a GPU")
        if why := gpu.refusal(rt, mode):  # before anything is written
            raise LifecycleError(f"{app_id}: {why}")
        if bad := [k for k in records.PRIVATE_OPTIONS if k in (c.get("options") or {})]:
            raise LifecycleError(f"options {', '.join(bad)} are set by the manager and cannot be chosen")
        keep = {k: v for k, v in (existing.options if existing else {}).items() if k in records.PRIVATE_OPTIONS}
        auth_mode = c.get("auth_mode",
                          m.effective_auth_mode(existing.auth_mode) if existing else m.install_auth_mode)
        records.upsert_app(
            rt.db,
            app_id,
            options={**c["options"], **keep} if "options" in c else (existing.options if existing else {}),
            exposure=exposure,
            auth_mode=auth_mode,
        )
        if existing is None:  # first install only: a re-install keeps the operator's toggle
            records.set_auto_update(rt.db, app_id, install_default(m, rt.settings))
    if (existing is None or not existing.installed) and m.install_auth is not None:
        # D1 is a first-install rule, and a removed app's reinstall is a fresh install: its row survives removal, so
        # read the mode that is stored now (a reinstall with no choices kept the row it found).
        row = records.get_app(rt.db, app_id)
        if row is not None:
            from stackhull.lifecycle import login_policy  # login_policy imports edge, which imports this

            login_policy.stage_first_install(rt, m, row.auth_mode)
    if not (existing and existing.installed):  # an installed app's redeploy never moves a port
        _move_taken_default_ports(ctx, app_id, m)
        # WP-323a: a first install clears the grandfather flag before it allocates, so a reinstall publishes nothing
        records.set_publish_legacy(rt.db, app_id, 0)
    ctx.step(f"secrets ({app_id})")
    first = not (existing and existing.installed)
    new = {f"{app_id}.{x.name}" for x in m.secrets if not rt.secrets.exists(f"{app_id}.{x.name}")} if first else set()
    new |= _seed_secrets(ctx, app_id, first=first)
    if import_tar is None:
        redeploy_app(ctx, app_id, installing=True, pre_up=pre_up)
    else:
        app_import.import_into(ctx, app_id, import_tar)
        try:
            redeploy_app(ctx, app_id, installing=True, pre_up=pre_up)
        except BaseException as exc:
            _stop_quietly(ctx, app_id)  # a restarting container would write a fresh config into the emptied dir
            app_import.discard(rt, app_id)  # the config dir was empty before: a retry starts clean
            if isinstance(exc, Exception) and not isinstance(exc, JobCancelled):  # a cancel stays a cancel
                raise LifecycleError(f"{exc}; the imported files were removed, the import file is kept at "
                                     f"{import_tar}") from exc  # fmt: skip
            raise
        app_import.finish(import_tar)  # deployed and healthy: the tar has done its job
    _settle_generated(rt, new)


def _stop_quietly(ctx: JobContext, app_id: str) -> None:
    """Stop a failed import's containers before its files go (WP-241); a failure here is only logged."""
    rt = ctx.runtime
    stack = rt.paths.stacks / app_id
    if not stack.exists():
        return
    try:
        res = rt.docker.compose_stop(ProjectName.for_app(app_id), stack, on_line=ctx.log)
        if not res.ok:
            ctx.log(f"warning: stopping cs-{app_id} before removing the imported files failed")
    except Exception as err:
        ctx.log(f"warning: stopping cs-{app_id} before removing the imported files failed: {err}")


def _settle_generated(rt: Any, names: set[str]) -> None:
    """Mark a first install's freshly generated values in use: they went into the new app (WP-190).

    Only values this install created and that no hook settled (``kept`` stays 0) are marked; a value
    that existed before (adopted, entered, an earlier install's) keeps its own state.
    """
    for name in sorted(names):
        rt.secrets.mark(name, True, only_unknown_generated=True)


def install_app(
    ctx: JobContext,
    app_id: str,
    *,
    with_requires: bool = False,
    choices: dict[str, Any] | None = None,
    import_tar: Path | None = None,
    acknowledged: Iterable[str] = (),
) -> None:
    """Preflight, install any missing ``requires`` (when allowed), then the app itself.

    ``acknowledged`` are the app ids whose risk (``exposure_default.exposure_risks``) the operator accepted; a NEW
    app of the plan on a risky placement that is not in it stops the batch before the first app is installed (WP-261g).

    The manager's mount invariant is reconciled first (R59): any installed app already running
    against an absent declared mount is stopped and held, and a hold whose mount is back is
    released. That sweep never raises for one app, so it cannot abort the install it precedes.
    """
    rt = ctx.runtime
    rt.registry.get(app_id)  # RegistryError for an unknown app
    reconcile_mounts(ctx)
    installed = records.installed_apps(rt.db)
    if app_id in installed:
        _install_one(ctx, app_id, choices)
        ctx.log(f"{app_id} already installed; redeployed")
        return
    plan = install_plan(rt.registry, app_id, installed)
    missing = plan[:-1]
    for new in plan:  # the backstop of the API refusal (D27): a late port clash is the last resort
        if clash := group_conflict(rt, new):
            raise LifecycleError(clash.message)
    if missing and not with_requires:
        raise LifecycleError(f"{app_id} requires: {', '.join(missing)}")
    acknowledged = list(acknowledged)
    for new in plan:  # a required app that needs a domain stops the batch before the first app is installed (WP-262)
        first_exposure(rt, rt.registry.get(new), records.get_app(rt.db, new), choices if new == app_id else None)
    require_risk_acknowledged(rt, [(new, choices if new == app_id else None) for new in plan], acknowledged)
    _preflight(ctx)
    _kernel_modules(ctx, [*missing, app_id])
    for dep in missing:
        ctx.log(f"installing required app {dep}")
        _install_one(ctx, dep, None, acknowledged=acknowledged)
    _install_one(ctx, app_id, choices, import_tar=import_tar, acknowledged=acknowledged)


def _locks(params: dict[str, Any], runtime: Any) -> list[str]:
    ids = [params["app"]]
    if params.get("with_requires"):
        installed = records.installed_apps(runtime.db)
        ids = install_plan(runtime.registry, params["app"], installed)
    from stackhull.lifecycle import shared_vpn

    joining = vpn.is_shared(((params.get("choices") or {}).get("options") or {}).get("vpn"))
    return ["network", *(f"app:{i}" for i in ids), *shared_vpn.lock_names(runtime, ids, joining=joining)]


def _options_check(ctx: JobContext, p: dict[str, Any]) -> tuple[str | None, Path | None]:
    """Check ``take_over_route`` and ``import`` before anything is written (WP-240); return them."""
    rt = ctx.runtime
    host, name = p.get("take_over_route"), p.get("import")
    host = route_takeover.normalize_host(rt, host) if host else host
    if not (host or name):
        return None, None
    if p["app"] in records.installed_apps(rt.db):
        raise LifecycleError(f"{p['app']} is installed; take_over_route and import are for a new install only")
    if host and (why := route_takeover.check_request(rt, p["app"], host)):
        raise LifecycleError(why)
    path = None
    if name:
        path = route_takeover.check_import(rt, p["app"], name)
        ctx.step("check the import")
        found = app_import.validate(path, app_import.target_dir(rt, p["app"]))
        ctx.log(f"import archive ok: {found.files} files, {found.dirs} directories, {found.bytes} bytes")
    return host, path


def _install_job(ctx: JobContext, p: dict[str, Any]) -> None:
    from stackhull.lifecycle.edge import trigger_apply  # edge imports this module

    from stackhull.lifecycle import watchers  # keep the import graph as it is

    rt = ctx.runtime
    before = set(records.installed_apps(rt.db))
    host, tar = _options_check(ctx, p)
    try:
        def locked_install() -> None:  # released before step 10, which locks each link itself
            taken = route_takeover.begin(ctx, p["app"], host) if host else None
            try:
                install_app(ctx, p["app"], with_requires=bool(p.get("with_requires")), choices=p.get("choices"),
                            import_tar=tar, acknowledged=p.get("acknowledge") or ())  # fmt: skip
            except BaseException as exc:
                if taken is None:
                    raise
                if (failure := route_takeover.rollback(ctx, p["app"], host, exc, taken)) is not None:
                    raise failure from exc
                raise

        # WP-350: the with_requires plan is read again under the locks; a dependency that appeared is locked too
        ok, _ = ctx.run_locked(lambda: _locks(p, rt), locked_install, label=f"install {p['app']}")
        if not ok:
            raise LifecycleError(f"{p['app']}: the set of required apps kept changing; nothing was installed, try again")
        trigger_apply(rt)  # a new app may need a route; it cannot take `edge` under app:*
        for app_id in sorted(set(records.installed_apps(rt.db)) - before | {p["app"]}):
            reconcile.on_app_installed(ctx, app_id)  # step 10: a link failure never fails the install
    except BaseException:
        with ctx.shielded():  # a failed or cancelled install (and a takeover's rollback) may have changed the set
            watchers.after_change(ctx, before)
        raise
    watchers.after_change(ctx)  # a watcher's own tiles follow the installed set (WP-272)


register_kind("app.install", _install_job, locks=lambda p, rt: [])  # _install_job locks
