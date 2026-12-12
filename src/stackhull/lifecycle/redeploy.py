"""Redeploy, restart, start and stop one app; install reuses ``redeploy_app`` (ARCH section 8)."""

from __future__ import annotations

import contextlib
import json
import os
import platform
import re
import shutil
import stat
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from stackhull.apps import custom, vpn
from stackhull.apps.generations import clear_generation, manifest_for, pin_fresh_generation
from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import RegistryError
from stackhull.core import activity
from stackhull.core.atomic import atomic_write
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.mountinfo import MountObservation, MountTable, observe, read_table, split_app_key
from stackhull.docker.controller import ProjectName
from stackhull.docker.images import pin_parts
from stackhull.docker.registry_client import RegistryError as ImageError
from stackhull.docker.registry_client import parse_image_ref, write_docker_config
from stackhull.lifecycle import (
    alloc,
    gpu,
    link_net,
    records,
    sidecar_net,
    stack_net,
    stackfiles,
    vpn_listeners,
)
from stackhull.lifecycle.health import (
    PROJECT_LABEL,
    container_name,
    fail_gate,
    gluetun_name,
    health_gate,
    namespace_gone,
    namespace_stale,
    old_gluetun,
    on_shared,
    pending_join,
    tunnel_ok,
    vpn_enabled,
)
from stackhull.lifecycle.hookctx import run_phase
from stackhull.lifecycle.ownership import config_owner
from stackhull.net.preflight import supports_gw_priority
from stackhull.render.compose import (
    RenderContext,
    adopted,
    config_mount_source,
    render_app,
    render_tags,
    v1_image_fields,
)
from stackhull.render.files import load_templates
from stackhull.render.stack import write_stack
from stackhull.storage.layout import (
    DeclaredMount,
    MountUnavailableError,
    declared_mounts,
    ensure_app_config_dirs,
    mount_problem,
    read_host_mount_table,
    require_mounted,
)
from stackhull.updates import versions

_ARCH = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}


PULL_ATTEMPTS, PULL_BACKOFF_S, PULL_RETRY_AFTER_MAX_S = 3, (5.0, 15.0), 60.0
_sleep = time.sleep  # the seam tests replace (conftest ``fake_pull_sleep``)
_PERMANENT = re.compile(r"unauthorized|denied|authentication required|manifest unknown|not found|no matching manifest"
                        r"|digest mismatch|invalid reference|repository does not exist", re.I)  # fmt: skip
_TRANSIENT = re.compile(r"timeout|timed out|deadline exceeded|connection (reset|refused|closed)|\beof\b|toomanyrequests"
                        r"|too many requests|retry-after|\b429\b|\b50[0234]\b|temporary failure|try again"
                        r"|tls handshake|no route to host|network is unreachable", re.I)  # fmt: skip
_RETRY_AFTER = re.compile(r"retry-after\D{0,12}(\d+)", re.I)


def _transient_pull(res: Any) -> bool:
    """Report whether a pull failure is a registry hiccup worth another try; auth, missing manifests and digest errors never are."""
    text = "\n".join(res.output_tail)
    if _PERMANENT.search(text):
        return False
    return bool(res.timed_out or _TRANSIENT.search(text))


def _pull_delay(res: Any, attempt: int) -> float:
    """Backoff before attempt ``attempt + 1``; a ``retry-after`` hint wins, capped at 60 s."""
    if m := _RETRY_AFTER.search("\n".join(res.output_tail)):
        return min(float(m.group(1)), PULL_RETRY_AFTER_MAX_S)
    return PULL_BACKOFF_S[min(attempt - 1, len(PULL_BACKOFF_S) - 1)]


class LifecycleError(Exception):
    """A lifecycle step failed; the message is shown to the operator."""


_stat = os.stat  # the seam tests replace (a POSIX override path cannot be synthesized on Windows)


def _check_override_sources(dirs: tuple[str, ...]) -> None:
    """Refuse a ``mount_sources`` override that is absent or not a directory.

    An override names an existing operator-owned source outside the managed tree (WP-63), so this
    is a read-only check: the manager never creates, chmods or chowns it. Symlinks are followed —
    the path is the operator's to shape.
    """
    for raw in dirs:
        try:
            st = _stat(os.path.normpath(raw))
        except FileNotFoundError:
            raise LifecycleError(
                f"mount_sources override {raw!r} does not exist; create it yourself — "
                "the manager never creates, chmods or chowns an override"
            ) from None
        except OSError as exc:
            raise LifecycleError(f"mount_sources override {raw!r} cannot be read: {exc}") from None
        if not stat.S_ISDIR(st.st_mode):
            raise LifecycleError(f"mount_sources override {raw!r} is not a directory")


def _need_installed(rt: Any, app_id: str) -> AppManifest:
    app = records.get_app(rt.db, app_id)
    if app is None or not app.installed:
        raise LifecycleError(f"{app_id} is not installed")
    return manifest_for(rt, app_id)


def repair_auth_mode(ctx: JobContext, m: AppManifest, app: records.AppRecord) -> records.AppRecord:
    """Move a stored ``app`` mode to the manifest default once the manifest no longer allows a login.

    A row written by a manifest that declared its own login stays ``app`` after that login is removed, so the login
    guard would probe an app with no login and warn every 15 minutes. Only the exact ``app`` value is repaired, and
    only when the manifest no longer allows it; every other row (an SSO mode, or a mode the manifest still allows) is
    left alone, so an operator's choice is never overwritten. The caller runs this on every redeploy; a repaired row
    no longer matches, so it is a one-time write.
    """
    if app.auth_mode != "app" or "app" in m.auth_allowed:
        return app
    target = m.auth.default
    records.upsert_app(ctx.runtime.db, app.id, options=app.options, exposure=app.exposure, auth_mode=target)
    activity.record(ctx.runtime.db, actor="system", action="app.auth_mode", target=app.id,
                    detail={"from": "app", "to": target, "reason": "the manifest no longer declares a login"})  # fmt: skip
    ctx.log(f"{app.id}: its manifest no longer declares a login; the stored app mode becomes {target!r}")
    return records.get_app(ctx.runtime.db, app.id) or app


# -- declared external mounts (WP-66, R59): gate every manager-initiated create/start, hold what
# -- already ran against a mount that is gone, and release only what this manager itself held.

HOLDS_FILE = "mount-holds.json"


def _mount_table(rt: Any) -> MountTable:
    """Read the one bounded mount table through the runtime's host seam (the ``cs doctor`` seam)."""
    read = getattr(getattr(rt, "host", None), "read_text", None)
    return read_table(read) if read is not None else read_host_mount_table()


def mount_consumers(m: AppManifest, options: Mapping[str, Any] | None = None,
                    declared: Iterable[str] = ()) -> dict[str, tuple[str, ...]]:  # fmt: skip
    """Map each declared root the app binds to the container keys that bind it (ADR-071).

    A ``data`` mount hands the whole ``data_root`` to that container; a ``config`` mount binds
    ``<config_root>/<Name>`` unless the operator overrode that target (an operator-owned path
    outside the managed tree, WP-63), and ``mounts_from`` reads another app's config dir under it.
    A container that binds neither does not depend on the root and is never held for it, so an
    absent media mount never blocks DNS, auth or ingress. Each ``app:`` key in ``declared`` that
    names one of this app's config binds adds that key for its container (ADR-073 iii).
    """
    overrides = (options or {}).get("mount_sources") or {}
    out: dict[str, list[str]] = {}
    for key in declared:
        parts = split_app_key(key)
        spec = m.all_containers.get(parts[1]) if parts and parts[0] == m.id else None
        if spec is not None and any(mo.kind == "config" and mo.target == parts[2] for mo in spec.mounts):
            out[key] = [parts[1]]
    for key, spec in sorted(m.all_containers.items()):
        if any(mo.kind == "data" for mo in spec.mounts):
            out.setdefault("data_root", []).append(key)
        if spec.mounts_from or any(
            mo.kind == "config" and f"{key}:{mo.target}" not in overrides for mo in spec.mounts
        ) or ((options or {}).get("workspace_configs") is True and any(mo.kind == "config_root" for mo in spec.mounts)):
            out.setdefault("config_root", []).append(key)
    return {root: tuple(keys) for root, keys in out.items()}


def app_declared_mounts(m: AppManifest, options: Mapping[str, Any] | None, paths: Any) -> tuple[DeclaredMount, ...]:
    """Return this app's declared app binds (ADR-073 iii), each at the host source it renders to."""
    mounts = getattr(paths, "mounts", None) or {}
    consumers = mount_consumers(m, options, mounts)
    overrides = (options or {}).get("mount_sources") or {}
    out = []
    for key in sorted(k for k in consumers if k.startswith("app:")):
        _app, container, target = split_app_key(key)  # pyright: ignore[reportGeneralTypeIssues] - the startswith("app:") filter guarantees a tuple
        mount = next(mo for mo in m.all_containers[container].mounts if mo.kind == "config" and mo.target == target)
        out.append(DeclaredMount(key, config_mount_source(m, container, mount, paths.config_root, overrides), mounts[key]))
    return tuple(out)


def app_mount_states(
    rt: Any, consumers: Mapping[str, tuple[str, ...]], *, table: MountTable | None = None,
    extra: Iterable[DeclaredMount] = (),
) -> tuple[tuple[DeclaredMount, MountObservation], ...]:
    """Return the ``required_external`` roots ``consumers`` names, with the table's answer for each.

    The requirement set comes from WP-65's :func:`declared_mounts` and the answer from WP-64's
    :func:`observe`, so a passing doctor and a passing gate cannot disagree. The declared path is
    never stat-ed, realpath-ed or read (ADR-071): a dead or hung export cannot stall a start.
    """
    wanted = [d for d in (*declared_mounts(rt.settings.paths), *extra) if d.key in consumers]
    if not wanted:
        return ()
    table = _mount_table(rt) if table is None else table
    return tuple((d, observe(d.path, d.requirement, table, resolve=False)) for d in wanted)


def _holds_file(rt: Any) -> Path:
    """Return the durable hold set: one JSON file at the state root (``mount-holds.json``)."""
    return rt.paths.root / HOLDS_FILE


def load_holds(rt: Any) -> dict[str, dict[str, str]]:
    """Return ``{container: {app, mount, held_at}}``; a missing or damaged file holds nothing."""
    try:
        data = json.loads(_holds_file(rt).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    held = data.get("held") if isinstance(data, dict) else None
    if not isinstance(held, dict):
        return {}
    return {str(name): entry for name, entry in held.items() if isinstance(entry, dict)}


def _save_holds(rt: Any, held: dict[str, dict[str, str]]) -> None:
    """Persist the hold set atomically (0600); an empty set stays as an empty mapping."""
    atomic_write(_holds_file(rt), json.dumps({"held": held}, indent=1, sort_keys=True).encode())


def release_holds(ctx: JobContext, app_id: str, *, start: bool = True) -> list[str]:
    """Drop this app's holds and, with ``start``, start back only containers this manager held.

    A hold is consumed exactly once and only a container named in the hold set is ever started, so
    an app the operator stopped — never held — is never converted into a start here. An operator
    stop of a held app passes ``start=False``: the hold is dropped and the app stays stopped.

    ``start`` is additionally gated on the app's recorded intent (ADR-072): an app whose
    ``apps.desired_state`` is not exactly ``running`` — an operator stop that crashed before it
    reached this function, a removed app, a damaged row — has its holds dropped and nothing is
    started, so no path here can resurrect an app the operator stopped (R60).
    """
    rt = ctx.runtime
    held = load_holds(rt)
    mine = sorted(name for name, entry in held.items() if entry.get("app") == app_id)
    if not mine:
        return []
    start = start and records.wants_running(rt.db, app_id)
    started = []
    for name in mine:
        del held[name]
        info = rt.docker.inspect_container(name)
        if not start or info is None or (info.get("State") or {}).get("Status") == "running":
            continue  # the operator's stop, an already-running container, or one that is gone
        if name == container_name(app_id, "main") and tunnel_ok(rt, app_id) is False:
            ctx.log(f"{name} stays stopped: its container has no tunnel (start the app to recreate it)")
            continue  # WP-149: a held VPN main never comes back on its old plain network
        rt.docker.start_container(name)
        started.append(name)
        ctx.log(f"released the mount hold on {name}")
    _save_holds(rt, held)
    return started


def _hold_containers(
    ctx: JobContext,
    app_id: str,
    keys: Iterable[str],
    root_key: str,
    held: dict[str, dict[str, str]],
) -> list[str]:
    """Stop the running containers ``keys`` names and record a hold for each; never ``--remove-orphans``."""
    rt = ctx.runtime
    wanted = {container_name(app_id, key) for key in keys}
    if not wanted:
        return []
    running = {c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"})
               if c.status == "running"}  # fmt: skip
    stopped = []
    for name in sorted(wanted & running):
        rt.docker.stop_container(name)
        held[name] = {"app": app_id, "mount": root_key, "held_at": now_iso()}
        stopped.append(name)
        ctx.log(f"held {name}: {root_key} is not available")
    return stopped


def require_app_mounts(
    ctx: JobContext,
    app_id: str,
    *,
    m: AppManifest | None = None,
    app: records.AppRecord | None = None,
    table: MountTable | None = None,
) -> None:
    """Gate one manager-initiated mutation on the app's declared external mounts (R59).

    Every bound ``required_external`` root must be present and identity-matching: otherwise the
    app's containers that bind it are stopped and held, and :class:`LifecycleError` names the app
    and the mount using WP-65's wording, so a blocked start and a passing doctor say the same
    thing. Nothing is created, mounted or pulled. With every mount matched, only this app's own
    holds are released. Never raises for an undeclared (``managed``) deployment.
    """
    rt = ctx.runtime
    m = m if m is not None else manifest_for(rt, app_id)
    app = app if app is not None else records.get_app(rt.db, app_id)
    options = app.options if app is not None else None
    extra = app_declared_mounts(m, options, rt.settings.paths)
    consumers = mount_consumers(m, options, [d.key for d in extra])
    states = app_mount_states(rt, consumers, table=table, extra=extra)
    bad = [(declared, observation) for declared, observation in states if not observation.ok]
    if not bad:
        release_holds(ctx, app_id)
        return
    held, stopped = load_holds(rt), []
    for declared, _observation in bad:
        stopped += _hold_containers(ctx, app_id, consumers.get(declared.key, ()), declared.key, held)
    if stopped:
        _save_holds(rt, held)
    declared, observation = bad[0]
    raise LifecycleError(f"{app_id}: {mount_problem(declared, observation)}")


def reconcile_mounts(ctx: JobContext, *, table: MountTable | None = None) -> list[str]:
    """One manager-initiated sweep: hold the running containers of every app bound to a lost mount.

    Returns each affected app's refusal message and never raises for one app, so a single absent
    mount cannot abort the job that called the sweep. An app whose mounts are back has exactly its
    own held containers started again; holds naming an app that is no longer installed are dropped.
    """
    rt = ctx.runtime
    installed = records.installed_apps(rt.db)
    if not declared_mounts(rt.settings.paths) and not getattr(rt.settings.paths, "mounts", None):
        return []  # nothing declared (every root managed): the mount table is never read
    table = _mount_table(rt) if table is None else table
    refusals: list[str] = []
    for app_id in installed:
        try:
            require_app_mounts(ctx, app_id, table=table)
        except LifecycleError as exc:
            refusals.append(str(exc))
        except RegistryError:  # a removed custom app has nothing running to hold
            continue
    held = load_holds(rt)
    stale = [name for name, entry in held.items() if entry.get("app") not in installed]
    if stale:
        for name in stale:
            del held[name]
        _save_holds(rt, held)
    return refusals


def _compose(ctx: JobContext, what: str, call: Any, app_id: str, explain: Any = None) -> None:
    """Run one controller compose call for ``cs-<app_id>``, streaming its output to the log."""
    rt = ctx.runtime
    res = call(ProjectName.for_app(app_id), rt.paths.stacks / app_id, on_line=ctx.log)
    attempt = 1
    while what == "pull" and not res.ok and attempt < PULL_ATTEMPTS and _transient_pull(res):
        delay = _pull_delay(res, attempt)
        ctx.log(f"pull of cs-{app_id} hit a transient registry error; retry {attempt}/{PULL_ATTEMPTS - 1} in {delay:g}s")
        ctx.check_cancel()
        _sleep(delay)
        attempt += 1
        res = call(ProjectName.for_app(app_id), rt.paths.stacks / app_id, on_line=ctx.log)
    if not res.ok:
        text = "\n".join(res.output_tail)
        if what == "pull" and "no matching manifest" in text:
            arch = _ARCH.get(platform.machine().lower(), platform.machine())
            raise LifecycleError(f"{app_id} has no image for {arch}.")
        if explain and (why := explain(text)):
            raise LifecycleError(why)
        raise LifecycleError(f"compose {what} failed for cs-{app_id}")
    if what in ("up", "recreate", "start"):  # a recreated container lost its live joins (D50, WP-287); best effort
        stack_net.reapply_app(rt, app_id)


def _absent(rt: Any, app_id: str) -> tuple[list[str], list[str]]:
    """Return ``(missing, not running)`` among the containers ``stacks/<app>/compose.yml`` declares.

    The rendered stack, not the manifest, is the declaration: a sidecar an option enables is part of
    it. An unreadable stack declares nothing, so the caller's compose call reports the real error.
    """
    import yaml

    try:
        doc = yaml.safe_load((rt.paths.stacks / app_id / "compose.yml").read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return [], []
    names = sorted({str(s["container_name"]) for s in (doc.get("services") or {}).values()
                    if isinstance(s, dict) and s.get("container_name")})  # fmt: skip
    found = {n: rt.docker.inspect_container(n) for n in names}  # the `_started` read: None when it is gone
    return ([n for n in names if found[n] is None],
            [n for n in names if found[n] is not None and not (found[n].get("State") or {}).get("Running")])  # fmt: skip


def _started(rt: Any, names: list[str]) -> dict[str, str]:
    return {n: rt.docker.inspect_container(n)["State"]["StartedAt"] for n in names}


def _restart_containers(ctx: JobContext, app_id: str) -> dict[str, tuple[str, str]]:
    """``compose restart``, then check every container's ``StartedAt`` moved (RISKS R10)."""
    rt = ctx.runtime
    names = sorted(c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}))
    if not names:
        raise LifecycleError(f"cs-{app_id} has no containers to restart")
    before = _started(rt, names)
    _compose(ctx, "restart", rt.docker.compose_restart, app_id)
    after = _started(rt, names)
    for n in names:
        if after[n] == before[n]:
            raise LifecycleError(f"restart did not restart {n}")
    return {n: (before[n], after[n]) for n in names}


def fix_namespace(ctx: JobContext, app_id: str) -> None:
    """Move a VPN-routed app that still holds the network namespace of a gluetun that was recreated.

    Compose recreates gluetun without touching the app, which would keep a dead namespace (ARCH 18).
    """
    rt = ctx.runtime
    if not (vpn_enabled(rt, app_id) and (namespace_stale(rt, app_id) or namespace_gone(rt, app_id))):
        return
    ctx.log(f"{app_id} still shares the namespace of a replaced gluetun; recreating it")
    restart_onto_namespace(ctx, app_id)


def move_sidecars(ctx: JobContext, m: AppManifest) -> None:
    """Recreate every sidecar whose networks do not match the app's VPN state (WP-178).

    A join or a leave renders the sidecars onto ``cs-<app>-vpn`` or back onto the default network; Compose
    leaves a container whose config it sees as unchanged where it runs, so one left behind is recreated here.
    """
    rt = ctx.runtime
    if not (keys := [k for k, _ in sidecar_net.problems(rt, m)]):
        return
    ctx.log(f"recreating {', '.join(container_name(m.id, k) for k in keys)}: on the wrong network for "
            f"{m.id}'s VPN state")  # fmt: skip
    _compose(ctx, "recreate", lambda project, stack, on_line: rt.docker.compose_recreate(
        project, stack, [f"{m.id}-{k}" for k in keys], on_line=on_line), m.id)
    if left := sidecar_net.problems(rt, m):
        raise LifecycleError(f"{container_name(m.id, left[0][0])} {left[0][1]} after its recreate")


def restart_onto_namespace(ctx: JobContext, app_id: str) -> None:
    """Move the app's main container onto its gluetun's current namespace, then check it did.

    A shared member is recreated (``up --no-deps --force-recreate``): Docker pins ``container:cs-vpn-gluetun``
    to the id at create time, so a restart cannot follow a recreated tunnel (ARCH 18). An own sidecar's app
    (``service:gluetun``) is restarted: Compose recreates it whenever it recreates that gluetun.
    """
    rt = ctx.runtime
    main = container_name(app_id, "main")

    def state() -> dict[str, Any]:
        return (rt.docker.inspect_container(main) or {}).get("State") or {}

    before = state().get("StartedAt")
    if on_shared(rt, app_id):
        _compose(ctx, "recreate", lambda project, stack, on_line: rt.docker.compose_recreate(
            project, stack, [app_id], on_line=on_line), app_id)
    elif tunnel_ok(rt, app_id) is False:  # a restart keeps the plain network it has: recreate from the render (WP-149)
        ctx.log(f"{main} is not in a tunnel namespace; recreating it from the active render")
        _compose(ctx, "up", rt.docker.compose_up, app_id)
    else:
        _compose(ctx, "restart", lambda project, stack, on_line: rt.docker.compose_restart(
            project, stack, [app_id], on_line=on_line), app_id)
    now = state()
    if (not now.get("Running") or now.get("StartedAt") == before or namespace_stale(rt, app_id)
            or namespace_gone(rt, app_id)):  # fmt: skip
        raise LifecycleError(f"{main} did not restart onto the new VPN namespace")


def recreate_if_gone(ctx: JobContext, app_id: str) -> bool:
    """Recreate a shared member created on a ``cs-vpn-gluetun`` that is gone; ``True`` when it did (WP-177).

    ``compose start``/``restart``/``up`` of an unchanged stopped member only starts the old container, which
    Docker refuses (its namespace is gone, ARCH 18), and ``fix_namespace`` runs only after that start.
    """
    if not namespace_gone(ctx.runtime, app_id):
        return False
    ctx.log(f"{app_id} was created on a cs-vpn-gluetun that is gone; recreating it onto the current one")
    restart_onto_namespace(ctx, app_id)
    return True


NO_TUNNEL = "VPN is on but the shared VPN is not set up; set it up under Settings → Shared VPN or turn this app's VPN off"


def join_pending(ctx: JobContext, app_id: str, *, timeout: float | None = None) -> bool:
    """Join a pending shared-VPN joiner instead of starting it plain; ``False`` when the app is not one (WP-158).

    The join is the redeploy's: the same reconcile, gate and fail-closed rollback (WP-149), so a failed join
    leaves the app stopped. Refused without a configured shared tunnel, and outside a job that holds the
    tunnel's lock (the boot sweep, a restore): such a caller cannot move ``cs-vpn``.
    """
    rt = ctx.runtime
    if not pending_join(rt, app_id):
        return False
    from stackhull.lifecycle import shared_vpn  # shared_vpn imports this module

    if vpn.shared_problems(shared_vpn.group(rt), shared_vpn.set_fields(rt.secrets).__contains__):
        raise LifecycleError(f"{app_id}: {NO_TUNNEL}")
    if shared_vpn.LOCK not in shared_vpn._held():
        raise LifecycleError(
            f"{app_id} is set to use the shared VPN but has not joined it yet; "
            f"start it with `cs start {app_id}` or `cs redeploy {app_id}`, which join it first"
        )
    ctx.log(f"{app_id} is set to use the shared VPN but is not on it yet: joining it (a redeploy), not starting it plain")
    redeploy_app(ctx, app_id, timeout=timeout)
    return True


def restart_app(ctx: JobContext, app_id: str, *, timeout: float | None = None
                ) -> dict[str, tuple[str | None, str]]:  # fmt: skip
    """Restart for real, verify ``StartedAt`` moved, then gate; never ``compose up``.

    Returns ``{container: (started_before, started_after)}`` (WP-20, WP-22 use it). After a pending joiner's join
    (a redeploy, which recreates the containers) ``started_before`` is ``None``: the old container is gone, and
    ``started_after`` is the new one's ``StartedAt`` (WP-166).
    """
    m = _need_installed(ctx.runtime, app_id)
    if join_pending(ctx, app_id, timeout=timeout):  # a restart would bring back the plain network (WP-158)
        rt = ctx.runtime
        stamps: dict[str, tuple[str | None, str]] = {}
        for n in sorted(c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"})):
            # a container gone between the list and the inspect has nothing to report: skipped (REV-166 L4)
            if started := ((rt.docker.inspect_container(n) or {}).get("State") or {}).get("StartedAt"):
                stamps[n] = (None, started)
        return stamps
    require_app_mounts(ctx, app_id, m=m)  # immediately before `compose restart`, and before any step
    ctx.step("restart")
    recreate_if_gone(ctx, app_id)  # a stopped member on a replaced tunnel cannot be restarted (WP-177)
    stamps = _restart_containers(ctx, app_id)
    fix_namespace(ctx, app_id)
    ctx.step("health gate")
    health_gate(ctx, m, timeout=timeout)
    return stamps


def start_app(ctx: JobContext, app_id: str, *, timeout: float | None = None) -> None:
    """``compose start``, then the health gate; ``compose up`` when a declared container is gone (WP-72)."""
    m = _need_installed(ctx.runtime, app_id)
    records.set_desired_state(ctx.runtime.db, app_id, "running")  # intent first: a crash still wants a start
    if join_pending(ctx, app_id, timeout=timeout):  # no tunnel of its own to start in: join the shared one
        return
    missing, _ = _absent(ctx.runtime, app_id)
    require_app_mounts(ctx, app_id, m=m)  # immediately before `compose start` / `compose up`
    ctx.step("start")
    if missing:  # `compose start` has no container to start: create it from the active render
        ctx.log(f"{len(missing)} declared container(s) missing ({', '.join(missing)}): up")
        _compose(ctx, "up", ctx.runtime.docker.compose_up, app_id)
    elif recreate_if_gone(ctx, app_id):  # `compose start` cannot join a gone namespace (WP-177)
        _compose(ctx, "start", ctx.runtime.docker.compose_start, app_id)  # the project's other containers
    elif tunnel_ok(ctx.runtime, app_id) is False:  # `compose start` would bring back the old plain network (WP-149)
        ctx.log(f"{app_id} is set to use the VPN but its container is not in a tunnel namespace: up, not start")
        _compose(ctx, "up", ctx.runtime.docker.compose_up, app_id)
    else:
        _compose(ctx, "start", ctx.runtime.docker.compose_start, app_id)
    fix_namespace(ctx, app_id)
    ctx.step("health gate")
    health_gate(ctx, m, timeout=timeout)


def _own_stale(ctx: JobContext, app_id: str) -> dict[str, Any] | None:
    """Return the app's old own ``cs-<app>-gluetun`` (D22), logging one of that name in another project."""
    if app_id == vpn.SHARED_ID:  # cs-vpn-gluetun is the shared tunnel, never a stale one
        return None
    info = old_gluetun(ctx.runtime, app_id)
    if info is None and (other := ctx.runtime.docker.inspect_container(gluetun_name(app_id))) is not None:
        project = ((other.get("Config") or {}).get("Labels") or {}).get(PROJECT_LABEL)
        if project is not None:
            ctx.log(f"warning: {gluetun_name(app_id)} belongs to {project}; left alone")
    return info


def stop_stale_gluetun(ctx: JobContext, app_id: str, why: str) -> bool:
    """Stop (never remove) the app's old own gluetun when it runs; ``True`` when it was stopped (D22).

    It publishes the app's ports, so a render that publishes them itself, or the shared tunnel taking them
    over, needs it stopped first. It stays, stopped, for a rollback to start again (REV-614).
    """
    info = _own_stale(ctx, app_id)
    if info is None or not (info.get("State") or {}).get("Running"):
        return False
    ctx.log(f"stopping {gluetun_name(app_id)} ({why}); it is removed once {app_id}'s redeploy has passed")
    ctx.runtime.docker.stop_container(gluetun_name(app_id))
    return True


def remove_stale_gluetun(ctx: JobContext, app_id: str) -> bool:
    """Remove the app's ``cs-<app>-gluetun`` from the removed own mode, by name; ``True`` when one was there.

    No render carries it any more (D22), so any ``up`` of the app also removes it, as an orphan of its own
    ``cs-<app>`` project (``--remove-orphans``); this covers the paths without an ``up`` (a files-only restart,
    an unchanged render, a remove). Stopped first, then removed: never forced, volumes kept. Called only once
    the app runs without it (a redeploy whose gate passed) or when the app is removed: a stop, a restore or a
    join that fails before its ``up`` keeps it, so the app can go back onto its own tunnel (REV-614).
    """
    if app_id == vpn.SHARED_ID:
        return False
    info = _own_stale(ctx, app_id)
    if info is None:
        return False
    name = gluetun_name(app_id)
    ctx.log(f"removing {name}: the per-app VPN tunnel is gone, {app_id} uses the shared one")
    if (info.get("State") or {}).get("Running"):
        ctx.runtime.docker.stop_container(name)
    ctx.runtime.docker.remove_container(name)
    return True


def refuse_pending_join(rt: Any, app_id: str, what: str) -> None:
    """Refuse ``what`` for a pending joiner (REV-614).

    Its start is its join (WP-158), which needs the locks and the steps of a redeploy: a job that stops and
    starts it on the way (a restore, a rotation) would take it off its old own tunnel with no way back.
    """
    if pending_join(rt, app_id):
        raise LifecycleError(f"{app_id}: join the shared VPN first (redeploy it: cs redeploy {app_id}); "
                             f"{what} is refused until then")  # fmt: skip


def stop_app(ctx: JobContext, app_id: str, *, keep_intent: bool = False) -> None:
    """``compose stop``; an explicit stop also drops the manager's holds for the app (never starts).

    ``keep_intent`` is for a stop the job itself undoes (a restore's swap): the recorded intent is left
    as it is, so a crash before the start leaves an app that should run reported as exited, not as
    stopped on purpose.
    """
    _need_installed(ctx.runtime, app_id)
    if not keep_intent:
        records.set_desired_state(ctx.runtime.db, app_id, "stopped")  # intent first: a crash stays stopped
    ctx.step("stop")
    _compose(ctx, "stop", ctx.runtime.docker.compose_stop, app_id)
    # an old own tunnel is not in the render, so compose stop never sees it: stopped too, never removed (REV-614)
    stop_stale_gluetun(ctx, app_id, "the app is stopped")
    release_holds(ctx, app_id, start=False)  # an intentional stop is never converted into a start


def _hook(ctx: JobContext, app_id: str, phase: str, **opts: Any) -> None:
    """Run one pipeline hook; a failure fails the job with the hook's message (ARCH section 6)."""
    res = run_phase(ctx, app_id, phase, **opts)
    if not res.ok:
        raise LifecycleError(f"{app_id} {phase} hook {res.status}: {res.message}")


def _need_secrets(ctx: JobContext, m: AppManifest) -> None:
    """After readback every harvested secret must exist; never go on with an empty key (R9)."""
    for spec in m.secrets:
        if spec.harvest != "none" and not ctx.runtime.secrets.exists(f"{m.id}.{spec.name}"):
            raise LifecycleError(f"{m.id}: secret {spec.name} was not harvested")


def _spend_one_shots(ctx: JobContext, m: AppManifest, sw: Any, *, up: bool) -> bool:
    """Delete the app's one-shot secrets, rewrite ``.env`` without them and (``up``) recreate (R18).

    Return whether the app was recreated: the caller runs the health gate again before any hook.
    """
    rt = ctx.runtime
    spent = [f"{m.id}.{x.name}" for x in m.secrets if x.one_shot and rt.secrets.delete(f"{m.id}.{x.name}")]
    if not (spent and sw is not None and sw.render is not None):
        return False
    write_stack(sw.render, m, rt.secrets, rt.paths, files_gid=rt.settings.media.pgid)
    if up:
        ctx.step("clear one-shot secrets")
        _compose(ctx, "up", rt.docker.compose_up, m.id)
    return up


def _builtin_digest(m: AppManifest, key: str, spec: Any) -> str:
    """Return the pinned digest of a built-in app; its manifest must match the pin (S15)."""
    try:
        repo, tag, digest = pin_parts(m.id)
    except KeyError:
        raise LifecycleError(f"built-in app {m.id} has no pinned image") from None
    if key != "main" or (spec.image, spec.tag) != (repo, tag):
        raise LifecycleError(f"built-in app {m.id}: image does not match its pin")
    return digest


def reapply_hooks(ctx: JobContext, app_id: str, *, mode: str = "redeploy") -> None:
    """Re-run the readback harvest and the configure hook for a running app (after a config restore)."""
    m = _need_installed(ctx.runtime, app_id)
    ctx.step("harvest (readback)")
    _hook(ctx, app_id, "harvest", mode=mode, stage="readback")
    _need_secrets(ctx, m)
    ctx.step("configure hook")
    _hook(ctx, app_id, "configure", mode=mode)


def _repin_endpoint(ctx: JobContext, app: records.AppRecord) -> records.AppRecord:
    """Re-resolve a stored endpoint hostname before the render, and store the address it answers (ADR-064).

    A changed address is stored and recorded as ``vpn.endpoint_changed``; a name that no longer
    resolves keeps the stored address and logs one warning, so the tunnel still renders.
    """
    group = (app.options or {}).get("vpn") or {}
    host = group.get("endpoint_host")
    if not isinstance(host, str) or not host:
        return app
    old = group.get("endpoint_ip")
    ip = vpn.resolve_endpoint(host, group.get("endpoint_family") or "auto")  # stored, so already validated
    if ip is None:
        ctx.log(f"warning: {app.id}: {host} did not resolve; keeping the stored endpoint IP {old}")
        return app
    if ip == old:
        return app
    options = {**app.options, "vpn": {**group, "endpoint_ip": ip}}
    records.upsert_app(ctx.runtime.db, app.id, options=options, exposure=app.exposure, auth_mode=app.auth_mode)
    activity.record(ctx.runtime.db, actor="system", action="vpn.endpoint_changed", target=app.id,
                    detail={"host": host, "from": old, "to": ip})  # fmt: skip
    ctx.log(f"{host} now resolves to {ip}" + (f" (was {old})" if old else ""))
    return replace(app, options=options)


def _same_repo(a: str | None, b: str) -> bool:
    """Return True when two image names are one repository (``docker.io/x/y`` is ``x/y``, ``nginx`` is ``library/nginx``)."""
    if not a:
        return False
    try:
        x, y = parse_image_ref(a), parse_image_ref(b)
    except ImageError:
        return a == b
    return (x.authority, x.repository) == (y.authority, y.repository)


def _identified(ctx: JobContext, app_id: str, key: str, old: Mapping[str, Any], u: Any) -> str | None:
    """Return the release the update check matched a floating running tag's digest to (``updates.tag``), else ``None``."""
    row = ctx.runtime.db.connection().execute(
        "SELECT tag, current_digest FROM updates WHERE app_id = ? AND container = ?", (app_id, key)).fetchone()
    if row is None or row["current_digest"] != old["digest"] or row["tag"] == old["tag"]:
        return None
    return row["tag"] if versions.parse(row["tag"] or "", u.scheme, u.series) else None


def _pin_or_running(ctx: JobContext, app_id: str, key: str, spec: Any, old: Mapping[str, Any]) -> tuple[str, str] | None:
    """Return the ``(tag, digest)`` a container with an ``update:`` block keeps on a re-render (WP-208).

    A redeploy, rotation or update of another container never moves an image because the catalog pin changed:
    the running tag and digest stay, and a newer pin reaches the app only through the update path (its policy,
    snapshot and rollback). A floating running tag (``latest``) whose digest the update check matched to a
    release is labelled with that release, the digest unchanged.

    After a catalog repository change the digest is resolved in the new repository (never paired with the old
    one): under the identified release of a floating running tag first, then under the running tag. When neither
    resolves, the pin is used if it is not below the running version (the identified release for a floating tag;
    an unidentified one counts as unknown); a pin below it raises rather than downgrading. ``None`` (no block, a
    v1 ref, no tag) means today's rule applies.
    """
    u = spec.update
    if u is None or old.get("v1") or not old.get("tag"):
        return None
    running = versions.parse(old["tag"], u.scheme, u.series)
    ident = _identified(ctx, app_id, key, old, u) if running is None else None
    if _same_repo(old.get("repo"), spec.image):
        if ident:
            ctx.log(f"{app_id}/{key}: the running {old['tag']} is {ident} (same digest); labelled {ident}")
            return ident, old["digest"]
        if old["tag"] != spec.tag:
            ctx.log(f"{app_id}/{key}: the catalog pins {spec.tag}; keeping the running {old['tag']} "
                    "(a newer pin is applied as an update)")  # fmt: skip
        return old["tag"], old["digest"]
    tried: list[str] = []
    for tag in [ident, old["tag"]] if ident else [old["tag"]]:  # N3: the release the floating tag is, first
        try:
            digest = ctx.runtime.images.resolve(spec.image, tag).digest
        except ImageError as exc:
            tried.append(f"{tag} ({exc.error_class})")
            continue
        ctx.log(f"{app_id}/{key}: the catalog moved to {spec.image}; resolved the running {tag} there")
        return tag, digest
    floor = running or (versions.parse(ident, u.scheme, u.series) if ident else None)
    pin = versions.parse(spec.tag, u.scheme, u.series)
    if floor is not None and (pin is None or pin.key < floor.key):
        raise LifecycleError(
            f"{app_id}/{key}: the catalog moved to {spec.image}, which has no {', '.join(tried)}; "
            f"its pin {spec.tag} is older than the running version, so nothing is downgraded")
    ctx.log(f"{app_id}/{key}: the catalog moved to {spec.image}, which has no {', '.join(tried)}; "
            f"using the pin {spec.tag}")  # fmt: skip
    return spec.tag, ctx.runtime.images.resolve(spec.image, spec.tag).digest


def _prepare(ctx: JobContext, m: AppManifest, app: records.AppRecord,
             active: records.DeploymentRecord | None, plan: alloc.Plan,
             new: dict[str, str] | None = None, secrets: Any = None, adopted_v1: bool = False,
             v1: dict[str, dict[str, str]] | None = None, tags: dict[str, str] | None = None):  # fmt: skip
    """Install step 6: digests, render, config dirs, stack dir. Returns the write and new row.

    ``new`` maps container keys to digests that replace the active ones (an update, WP-25); ``tags`` maps
    keys to the tag those digests were pulled under (a version update, WP-208), else the manifest's tag is written.
    A container with an ``update:`` block keeps its running tag and digest (``_pin_or_running``); every other
    container keeps today's rule (the active digest, the manifest's tag);
    ``secrets`` replaces the store the stack is written from (a rotation's pending value, WP-34);
    ``adopted_v1`` adds the v1 container names as aliases (the migration cutover, WP-40). Every ref is then marked
    ``adopted``, and each later deployment of the app carries the mark over, so a redeploy, rotation or update keeps
    the aliases (LINKS section 6, WP-119); an uninstall or a rollback supersedes the row, so a reinstall has none.
    ``v1`` maps container keys to the adopted v1 image, ``{repo, digest}`` plus main's ``v1_user`` (the cutover,
    WP-116). The ref is marked ``v1`` and keeps that repository and user for as long as its digest stays the same
    (a plain redeploy), so it is durable in the deployment row; any other digest drops the mark.
    """
    rt, s = ctx.runtime, ctx.runtime.settings
    if m.group == "custom" and (open_ := custom.unconfirmed(rt, m.id)):  # roots move; an edit voids the confirmation
        raise LifecycleError(f"{m.id}: unconfirmed guardrails ({', '.join(g.id for g in open_)}): re-save it to confirm")
    write_docker_config(s, rt.secrets, rt.paths)
    refs: dict[str, Any] = {}
    adopted_v1 = adopted_v1 or (active is not None and adopted(active.image_refs))
    for key, spec in m.all_containers.items():
        old = active.image_refs.get(key) if active else None
        tag = (tags or {}).get(key, spec.tag)
        if m.group == "builtin":  # the ref comes from HELPER_IMAGES, never a registry lookup
            digest = _builtin_digest(m, key, spec)
        else:
            digest = (new or {}).get(key) or (v1 or {}).get(key, {}).get("digest")
            if not digest and old and key not in (tags or {}) and (moved := _pin_or_running(ctx, m.id, key, spec, old)):
                tag, digest = moved
            digest = digest or (old["digest"] if old else rt.images.resolve(spec.image, spec.tag).digest)
        refs[key] = {"repo": spec.image, "tag": tag, "digest": digest} | ({"adopted": True} if adopted_v1 else {})
        kept = (v1 or {}).get(key) or (old if old and old.get("v1") else None)
        if kept and kept["digest"] == digest and m.group != "builtin":  # still the adopted v1 image (WP-116)
            refs[key] |= {"repo": kept["repo"], "v1": True}
            if key == "main" and m.v1.cutover and m.v1.cutover.runs_as == "v1" and kept.get("v1_user") is not None:
                refs[key]["v1_user"] = kept["v1_user"]
    peers = m.mounts_from_apps() | {
        eh.target for c in m.all_containers.values() for eh in c.extra_hosts
        if eh.target != "gateway"
    }  # fmt: skip
    names = {a: rt.registry.get(a).name for a in peers}

    if why := gpu.refusal(rt, gpu.mode_of(app.options)):  # nothing is rendered for a host that lost its GPU
        raise LifecycleError(f"{m.id}: {why}")
    gpu_gids = gpu.gids(rt, app.options)
    gw_ok = not any(a.gw_priority is not None for a in plan.attachments) or supports_gw_priority(rt.docker)

    from stackhull.lifecycle.edge import render_routes  # edge imports this module

    # app.fqdn names the host the edge answers on (a certificate's base domain): the one source the dry render reads
    cert, domain = render_routes(rt, m)

    def render(rev: int):
        rctx = RenderContext(
            settings=s, state=rt.paths, digests={k: r["digest"] for k, r in refs.items()},
            rev=rev, app_names=names, options=app.options, exposure=app.exposure,
            binds=plan.binds, addresses=plan.addresses, attachments=plan.attachments,
            app_addresses=stack_net.peer_addresses(
                rt, m, [eh.target for c in m.all_containers.values() for eh in c.extra_hosts if eh.target != "gateway"]),
            supports_gw_priority=gw_ok, cert=cert, route_domain=domain, gpu_gids=gpu_gids,
            vpn_secrets=vpn.set_fields(secrets or rt.secrets, m.id), vpn_subnets=alloc.vpn_subnets(rt.db, m.id),
            tags=render_tags(m, refs), stack_net=stack_net.app_network(rt.db, m),
            stack_nets=stack_net.edge_nets(rt.db, m), trusted_subnets=stack_net.app_subnets(rt.db, m),
            extra_nets=stack_net.extra_nets_by_container(rt, m),
            **v1_image_fields(m, refs),
        )  # fmt: skip
        return render_app(m, rctx, load_templates(m.id, rt.registry.app_root(m.id)))

    rev = active.rev if active else records.next_rev(rt.db, m.id)
    result = render(rev)
    reuse = active is not None and result.render_hash == active.render_hash
    if active is not None and not reuse:  # a changed rev label alone would recreate the app
        rev = records.next_rev(rt.db, m.id)
        result = render(rev)
    owner = config_owner(m, s)
    _check_override_sources(result.override_config_dirs)  # before any mkdir: a refusal creates nothing
    try:  # WP-65's fail-closed layout gate, wired here so it is not dormant on the lifecycle path
        if app_binds := app_declared_mounts(m, app.options, s.paths):  # ADR-073: no mkdir under an absent bind
            require_mounted(app_binds, table=_mount_table(rt))
        ensure_app_config_dirs(
            result.managed_config_dirs, *owner, config_root=s.paths.config_root,
            mounts=getattr(s.paths, "mounts", None) or {},
        )  # fmt: skip
    except MountUnavailableError as exc:
        raise LifecycleError(f"{m.id}: {exc}") from None
    sw = replace(write_stack(result, m, secrets or rt.secrets, rt.paths, files_gid=s.media.pgid), render=result)
    dep_id = None if reuse else records.insert_deployment(
        rt.db, m.id, rev=rev, image_refs=refs, render_hash=result.render_hash
    )  # fmt: skip
    return sw, dep_id


def _pinned(images: Mapping[str, Mapping[str, Any]] | None) -> dict[str, Any]:
    """Turn recorded image refs into ``_prepare``'s ``new``/``tags``/``v1``/``adopted_v1`` (WP-220a)."""
    if not images:
        return {}
    refs = {k: r for k, r in images.items() if r.get("digest")}
    v1 = {k: {"repo": r["repo"], "digest": r["digest"], **({"v1_user": r["v1_user"]} if "v1_user" in r else {})}
          for k, r in refs.items() if r.get("v1")}  # fmt: skip
    return {"new": {k: r["digest"] for k, r in refs.items()},
            "tags": {k: r["tag"] for k, r in refs.items() if r.get("tag")},
            "v1": v1 or None, "adopted_v1": any(r.get("adopted") for r in refs.values())}  # fmt: skip


def _up_with_links(ctx: JobContext, m: AppManifest, app_id: str, plan: Any) -> None:
    """Run ``compose up``; retry once when it failed because a link network vanished (ADR-093).

    The last other member's remove may drop ``cs-observe`` between this job's ensure and its up: the network is
    ensured again and the up runs a second time. Any other failure is raised as it was.
    """
    rt, seen = ctx.runtime, []

    def explain(text: str) -> Any:
        seen.append(text)
        return alloc.explain_up_failure(text, plan)

    try:
        _compose(ctx, "up", rt.docker.compose_up, app_id, explain)
    except LifecycleError:
        if not (seen and link_net.vanished(seen[-1], m)):
            raise
        ctx.log("a link network vanished before the up; creating it again and retrying once")
        try:
            stack_net.ensure_app(ctx, m)
        except link_net.LinkNetworkConflict as exc:
            raise LifecycleError(str(exc)) from None
        _compose(ctx, "up", rt.docker.compose_up, app_id, lambda text: alloc.explain_up_failure(text, plan))


def redeploy_app(
    ctx: JobContext, app_id: str, *, installing: bool = False, timeout: float | None = None,
    attach_cert: bool = False, pre_up: Callable[[JobContext], None] | None = None,
    images: Mapping[str, Mapping[str, Any]] | None = None, network_override: str | None = None,
    force_recreate: bool = False,
) -> None:
    """Re-render with the active digests, ``up -d``, gate, then record (install steps 6-8, 11).

    ``pre_up`` (WP-219, the switch transfer seam) runs once the config dir exists and the
    ``pre_install`` hook ran, before the mount re-check and ``up``; its failure takes the failure path below.
    ``images`` (WP-220a, the switch restore) pins each listed container to a recorded image ref: its digest, its
    tag and its ``v1``/``adopted`` marks, never a fresh resolve.
    ``network_override`` (WP-291, the migration's step 5c) makes the render, the allocation and every hook of this
    one run resolve ``stack_net.app_network`` as its stack network while the ledger row is still ``pending``.
    ``force_recreate`` (WP-291, after ``cs-observe`` was recreated under the same name) recreates every service even
    when the render is unchanged: a container still references the removed network's id, and Compose keeps it.

    With ``installing`` the app need not be installed yet, always runs up and the gate, and is
    marked installed when the gate passes. A consumer's certificate is attached after the record
    (install, or ``attach_cert`` for an app just added to ``certs.consumers``).
    """
    if network_override is not None:  # one override for the whole run: render, allocation, hooks, shared tunnel
        with stack_net.moving(app_id, network_override):
            redeploy_app(ctx, app_id, installing=installing, timeout=timeout, attach_cert=attach_cert,
                         pre_up=pre_up, images=images, force_recreate=force_recreate)
        return
    rt = ctx.runtime
    app = records.get_app(rt.db, app_id)
    if app is None or not (app.installed or installing):
        raise LifecycleError(f"{app_id} is not installed")
    # D32: a fresh install takes the newest generation the settings unlock; a failed one gives the pick back
    pinned = pin_fresh_generation(rt, app_id) if installing else False
    m = manifest_for(rt, app_id)
    app = repair_auth_mode(ctx, m, app)
    from stackhull.lifecycle import shared_vpn  # shared_vpn imports this module

    # a join or a leave moves a vpn_shared app's ports: the route and its links follow them (ADR-077)
    seen = {} if installing else shared_vpn.ports_seen(rt, [app_id, *shared_vpn.deployed(rt)])
    # R59: refuse before the allocation, the render and the config-dir creation, so a blocked
    # deploy creates nothing anywhere (an absent mount may still be gone when the compose call runs:
    # the same gate re-runs immediately before it, below).
    try:
        require_app_mounts(ctx, app_id, m=m, app=app)
    except BaseException:
        if pinned:
            clear_generation(rt.db, app_id)
        raise
    # no per-app endpoint any more (D22): shared_vpn.reconcile re-resolves the tunnel's before its render
    active = records.active_deployment(rt.db, app_id)
    stack = rt.paths.stacks / app_id
    fresh_stack = installing and not stack.exists()
    dep_id, upped, sw, change = None, False, None, None
    saved = alloc.save_rows(rt.db, app_id)  # what a failure puts back (nothing, on a fresh install)
    plan = alloc.Plan()
    listening = vpn_listeners.snapshot(rt, app_id)  # R66: the shared namespace's live listeners, before it moves
    checked = False
    try:
        ctx.step("assign ports and IPs")  # install step 3; the caller holds the network lock
        try:  # ADR-093: the render declares cs-observe external, so it must exist before the up
            made_links = stack_net.ensure_app(ctx, m)
        except link_net.LinkNetworkConflict as exc:
            raise LifecycleError(str(exc)) from None
        try:
            plan = alloc.allocate_app(rt, m, app.options, app.exposure)
        except alloc.AllocationError as exc:
            raise LifecycleError(str(exc)) from None
        ctx.step("render")
        sw, dep_id = _prepare(ctx, m, app, active, plan, **_pinned(images))
        change = shared_vpn.reconcile(ctx, app_id)  # a join, a leave, or a member's changed ports or hosts
        # a pre_up (the switch transfer) must run even when the render is unchanged: never the no-op shortcut
        if not (sw.changed or dep_id or installing or attach_cert or change or pre_up is not None or made_links
                or force_recreate):  # fmt: skip
            # WP-72: an unchanged render still brings back a removed or exited declared container,
            # unless the operator's recorded intent is `stopped` (ADR-072): then it stays a no-op.
            wants = records.wants_running(rt.db, app_id)
            missing, down = _absent(rt, app_id) if wants else ([], [])
            gone = wants and namespace_gone(rt, app_id)  # created on a cs-vpn-gluetun that was replaced
            # WP-178: a sidecar left on the network of the other VPN state (Compose keeps an unchanged one)
            wrong = [container_name(app_id, k) for k, _ in sidecar_net.problems(rt, m)] if wants else []
            if not (missing or down or gone or wrong):
                if on_shared(rt, app_id):  # a member never runs in an old own tunnel (D22): a stopped leftover
                    remove_stale_gluetun(ctx, app_id)
                shared_vpn.drop_left_network(ctx, app_id)  # an off-VPN app's leftover cs-<app>-vpn
                stackfiles.harvest(rt, app_id, active.id if active is not None else None, ctx=ctx)
                ctx.log("no changes")
                return
            ctx.log("no file changes; " + "; ".join([*(
                f"{len(names)} declared container(s) {what} ({', '.join(names)})"
                for what, names in (("missing", missing), ("not running", down)) if names
            ), *(["its main container is on a replaced shared VPN"] if gone else []),
                *([f"sidecar(s) on the wrong network ({', '.join(wrong)})"] if wrong else [])]) + ": up")  # fmt: skip
        ctx.check_cancel()
        mode = "install" if installing else "redeploy"
        if installing:  # steps 4 and 5: before anything starts
            ctx.step("harvest (preseed)")
            _hook(ctx, app_id, "harvest", mode=mode, stage="preseed")
            ctx.step("pre_install hook")
            _hook(ctx, app_id, "pre_install", mode=mode)
        if pre_up is not None:
            ctx.step("pre_up")
            pre_up(ctx)
        # R59: the last check before the first mutating compose call (`pull`/`up`/`restart`):
        # the mount can vanish while a hook runs, so this is the gate the compose call sees.
        require_app_mounts(ctx, app_id, m=m, app=app)
        records.set_desired_state(rt.db, app_id, "running")  # a redeploy brings it up: intent follows
        files_only = sw.files_changed and not (sw.compose_changed or sw.env_changed)
        if not files_only:  # an unchanged compose_up is a no-op, so files/ needs a restart
            ctx.step("pull")
            _compose(ctx, "pull", rt.docker.compose_pull, app_id)
        ctx.step("up")
        # an old own tunnel publishes the app's ports (D22): a join stopped it already (shared_vpn._free_ports)
        stop_stale_gluetun(ctx, app_id, "the new render runs without it")
        upped = True
        if namespace_gone(rt, app_id):  # Docker can neither start nor restart it there (ARCH 18): recreate it
            restart_onto_namespace(ctx, app_id)
        if files_only:
            _restart_containers(ctx, app_id)
        else:
            _up_with_links(ctx, m, app_id, plan)
        if force_recreate:  # a container of an unchanged render still holds the removed network's id (WP-291)
            services = [m.id if k == "main" else f"{m.id}-{k}" for k in m.all_containers]
            ctx.step("recreate onto the new network")
            _compose(ctx, "recreate", lambda project, stack_dir, on_line: rt.docker.compose_recreate(
                project, stack_dir, services, on_line=on_line), app_id)  # fmt: skip
        fix_namespace(ctx, app_id)
        move_sidecars(ctx, m)
        shared_vpn.drop_left_network(ctx, app_id)  # a leave: its sidecars just moved off cs-<app>-vpn (WP-178)
        if change:  # the shared gluetun was recreated: every other member restarts onto it, in this job
            shared_vpn.cascade(ctx, change)
        ctx.step("health gate")
        health_gate(ctx, m, timeout=timeout)
        if (res := run_phase(ctx, app_id, "health", mode=mode)).status in ("failed", "timeout"):
            fail_gate(ctx, container_name(app_id, "main"), f"health hook {res.status}: {res.message}")
        checked = True
        remove_stale_gluetun(ctx, app_id)  # only now: a join that failed before its up goes back onto it (REV-614)
        if found := vpn_listeners.verify(rt, app_id, listening):  # a listener no manifest declares (R66)
            raise LifecycleError(vpn_listeners.message(app_id, found))
        if installing:  # step 9
            ctx.step("harvest (readback)")
            _hook(ctx, app_id, "harvest", mode=mode, stage="readback")
            _need_secrets(ctx, m)
            if _spend_one_shots(ctx, m, sw, up=True):
                ctx.step("health gate")
                health_gate(ctx, m, timeout=timeout)
            ctx.step("post_install hook")
            _hook(ctx, app_id, "post_install", mode=mode)
        ctx.step("configure hook")
        _hook(ctx, app_id, "configure", mode=mode)
        if app_id == vpn.FORWARD_APP:  # the provider's forwarded port, once the member is healthy (WP-323b)
            from stackhull.lifecycle import shared_vpn  # shared_vpn imports this module

            shared_vpn.reconcile_forwarding(rt, ctx, mode=mode)
        ctx.step("record")
        with rt.db.transaction():
            if installing:
                records.mark_installed(rt.db, app_id, m.manifest_version)
            if dep_id:
                records.activate(rt.db, dep_id)
        stackfiles.harvest(rt, app_id, dep_id or (active.id if active is not None else None), ctx=ctx)
    except BaseException:
        if upped and not checked:  # a member that lost its port to a clash fails its gate: say why (R66)
            with contextlib.suppress(Exception):
                if found := vpn_listeners.verify(rt, app_id, listening):
                    ctx.log(vpn_listeners.message(app_id, found))
        if installing:  # a one-shot value is spent on a failed install too: retry asks for a fresh one
            with contextlib.suppress(Exception):
                _spend_one_shots(ctx, m, sw, up=False)
        alloc.restore_rows(rt.db, app_id, saved)
        if pinned:  # a retry with the setting off takes generation 0
            clear_generation(rt.db, app_id)
        if change and not upped:  # nothing of the app ran on the new shared tunnel yet: put the old one back
            shared_vpn.rollback(ctx, change)
            with contextlib.suppress(Exception):  # a rolled-back join leaves no cs-<app>-vpn nothing uses (WP-178)
                shared_vpn.drop_left_network(ctx, app_id)
        if dep_id:
            records.fail(rt.db, dep_id)
        if fresh_stack and not upped:  # nothing ran yet: leave no stack dir behind
            shutil.rmtree(stack, ignore_errors=True)
        if seen:  # the membership can stay moved (a failed member restart): the route follows what runs
            shared_vpn.follow_moves(ctx, seen)
        raise
    if seen:
        shared_vpn.follow_moves(ctx, seen)
    if installing or attach_cert:  # outside the rollback: the deployment is already active
        from stackhull.certs import swap

        ctx.step("attach certificate")
        swap.attach(ctx, app_id)


def create_stopped(ctx: JobContext, app_id: str, *, network_override: str | None = None,
                   force_recreate: bool = False) -> None:  # fmt: skip
    """Re-render a stopped app and create (never start) its containers on the current networks (WP-291).

    ``start_app`` later runs ``compose start``, which keeps whatever networks the containers were created with, so
    the net.segment migration creates them on the stack network now (``force_recreate`` replaces a container that
    still references a network the job rebuilt). The desired state stays ``stopped``.
    """
    if network_override is not None:
        with stack_net.moving(app_id, network_override):
            create_stopped(ctx, app_id, force_recreate=force_recreate)
        return
    rt = ctx.runtime
    app = records.get_app(rt.db, app_id)
    if app is None or not app.installed:
        raise LifecycleError(f"{app_id} is not installed")
    m = manifest_for(rt, app_id)
    require_app_mounts(ctx, app_id, m=m, app=app)
    active = records.active_deployment(rt.db, app_id)
    saved, dep_id = alloc.save_rows(rt.db, app_id), None
    try:
        try:
            stack_net.ensure_app(ctx, m)
        except link_net.LinkNetworkConflict as exc:
            raise LifecycleError(str(exc)) from None
        try:
            plan = alloc.allocate_app(rt, m, app.options, app.exposure)
        except alloc.AllocationError as exc:
            raise LifecycleError(str(exc)) from None
        ctx.step("render")
        _sw, dep_id = _prepare(ctx, m, app, active, plan)
        ctx.step("create (not started)")
        _compose(ctx, "create", lambda project, stack_dir, on_line: rt.docker.compose_create(
            project, stack_dir, force_recreate=force_recreate, on_line=on_line), app_id)  # fmt: skip
        if dep_id:
            records.activate(rt.db, dep_id)
        stackfiles.harvest(rt, app_id, dep_id or (active.id if active is not None else None), ctx=ctx)
    except BaseException:
        alloc.restore_rows(rt.db, app_id, saved)
        if dep_id:
            records.fail(rt.db, dep_id)
        raise


def _app_lock(params: dict[str, Any], runtime: Any) -> list[str]:
    return [f"app:{params['app']}"]


def _alloc_lock(params: dict[str, Any], runtime: Any) -> list[str]:
    from stackhull.lifecycle import shared_vpn

    # allocation takes network first (ARCH section 9); a shared-VPN member also locks the tunnel and its members
    return ["network", f"app:{params['app']}", *shared_vpn.lock_names(runtime, [params["app"]])]


register_kind(
    "app.redeploy",
    lambda ctx, p: redeploy_app(ctx, p["app"], attach_cert=bool(p.get("attach_cert"))),
    locks=_alloc_lock,
)
def _start_lock(params: dict[str, Any], runtime: Any) -> list[str]:
    # a pending joiner's start is its join (WP-158): it needs what a redeploy holds
    db = getattr(runtime, "db", None)
    # ... and so does one that would create a network (WP-321): ``network`` before ``app:*``, or the join fails loudly
    needs = db is not None and (pending_join(runtime, params["app"]) or stack_net.creates_network(runtime, params["app"]))
    return (_alloc_lock if needs else _app_lock)(params, runtime)


register_kind("app.restart", lambda ctx, p: restart_app(ctx, p["app"]), locks=_start_lock)
register_kind("app.start", lambda ctx, p: start_app(ctx, p["app"]), locks=_start_lock)
register_kind("app.stop", lambda ctx, p: stop_app(ctx, p["app"]), locks=_app_lock)
