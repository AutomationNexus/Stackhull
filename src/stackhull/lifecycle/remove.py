"""Remove one app: ``compose down`` for ``cs-<id>`` only; config, data, secrets and network stay.

An app that reads the Docker API (``docker_api: read``) also loses its socket-proxy volume, the one named volume
Stackhull makes: ``compose down`` keeps it and it holds a unix socket, never data (WP-261b).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from stackhull.apps import dockerapi
from stackhull.apps.generations import clear_generation
from stackhull.core import activity, runtime_state
from stackhull.core.jobs import JobContext, register_kind
from stackhull.lifecycle import alloc, edge, records, shared_vpn, switch_paths
from stackhull.lifecycle.health import PROJECT_LABEL
from stackhull.lifecycle.order import removal_blockers
from stackhull.links import reconcile
from stackhull.lifecycle.redeploy import LifecycleError, _compose, remove_stale_gluetun


def _blockers(rt: Any, app_id: str) -> list[str]:
    return removal_blockers(rt.registry, app_id, records.installed_apps(rt.db))


def remove_preview(rt: Any, app_id: str) -> list[str]:
    """Return what ``remove`` would do and what it keeps, one line each (shown before confirming)."""
    m = rt.registry.get(app_id)
    names = sorted(c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}))
    lines = [f"containers removed: {', '.join(names) or 'none'}"]
    lines.append(f"stack removed: {rt.paths.stacks / app_id}")
    if blockers := _blockers(rt, app_id):
        lines.append(f"blocked: {app_id} is required by: {', '.join(blockers)}")
    lines.append(f"config kept: {rt.settings.paths.config_root}/{m.name}")
    return lines


def _drop_proxy_volume(ctx: JobContext, app_id: str) -> None:
    """Remove ``cs-<app>-dockerapi`` after the down; best effort, by its exact name (never a prune, never ``--volumes``).

    ``compose down`` without ``--volumes`` keeps it, and ``--volumes`` would also take an image's anonymous volumes,
    which this removal promises to keep. A failure is logged, never raised: an orphan socket volume is harmless.
    """
    name = dockerapi.volume_name(app_id)
    try:
        gone = ctx.runtime.docker.volume_remove(name)
    except Exception as exc:  # the removal must not fail on a leftover socket volume
        ctx.log(f"warning: {name} could not be removed: {exc}")
    else:
        ctx.log(f"removed {name}: the socket proxy's volume" if gone else f"{name} was already gone")


def remove_app(ctx: JobContext, app_id: str) -> None:
    """Take ``cs-<app_id>`` down and forget the install; a second call is a no-op."""
    rt = ctx.runtime
    if rt.registry.get(app_id).group == "builtin":  # the API refuses first; this is the backstop
        raise LifecycleError(f"{app_id} is built in and cannot be removed")
    app = records.get_app(rt.db, app_id)
    stack = rt.paths.stacks / app_id
    has_containers = bool(rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}))
    if not (app and app.installed) and not has_containers and not stack.exists():
        ctx.log(f"{app_id} is not installed")
        return
    if blockers := _blockers(rt, app_id):
        raise LifecycleError(f"{app_id} is required by: {', '.join(blockers)}")
    compose_file = stack / "compose.yml"
    if has_containers and not compose_file.is_file():
        # compose down needs the file; never record the app removed while its containers run
        raise LifecycleError(
            f"containers of cs-{app_id} exist but {compose_file} is gone; "
            f"install or redeploy {app_id} again, then remove it"
        )
    ctx.step("unlink")
    reconcile.on_app_removing(ctx, app_id)
    ctx.step("down")
    if compose_file.is_file():
        _compose(ctx, "down", rt.docker.compose_down, app_id)
    if dockerapi.enabled(rt.registry.get(app_id)):  # every docker_api app, not Alloy alone (WP-261b)
        _drop_proxy_volume(ctx, app_id)
    remove_stale_gluetun(ctx, app_id)  # an old own tunnel (D22) is in no render, so the down left it
    records.set_desired_state(rt.db, app_id, "stopped")  # ADR-072: nothing may start it again
    ctx.step("release ports")
    ctx.log(f"released {alloc.release_app(rt.db, app_id)} port and address rows")  # only after down
    if change := shared_vpn.reconcile(ctx, app_id, leaving=True):  # its ports and alias leave the shared tunnel
        shared_vpn.cascade(ctx, change)
    shared_vpn.drop_sidecar_network(ctx, app_id)  # cs-vpn held it during the compose down above
    # D50: a stack network (cs-observe included) is a stack's, never dropped with an app
    ctx.step("remove stack")
    shutil.rmtree(stack, ignore_errors=True)
    if app:  # a half-installed app may have no row
        records.mark_removed(rt.db, app_id)
        activity.record(rt.db, actor="system", action="app.removed", target=app_id, detail={})
    if runtime_state.delete(rt.db, edge.MOVE_PREFIX + app_id):
        # a change that never finished describes a row the reinstall will not have
        ctx.log(f"cleared an unfinished exposure change record of {app_id}")
    clear_generation(rt.db, app_id)  # D32: a reinstall is a fresh install and picks its generation again
    ctx.log(f"removed {app_id}; config, data and secrets are kept")


def app_config_root(rt: Any, app_id: str) -> Path:
    """Return ``app_id``'s app root ``<config_root>/<Name>``: every config mount without an override, as backups see it.

    A finalize deletes this whole dir (WP-230): the first mount alone would leave BetterDesk's ``console``
    (password hashes, TOTP secrets) behind.
    """
    return switch_paths.app_root(rt, app_id)


def purge_retained(rt: Any, app_id: str, path: str | os.PathLike[str]) -> bool:
    """Delete the retained config dir of a parked, not installed app (switch finalize, D28); True if deleted.

    Refuses (``LifecycleError``) an installed app, a path that is not ``app_id``'s app root
    (``<config_root>/<Name>``) or under it,
    a path through a symlink (every component is resolved and must equal the lexical path), and a config
    dir that is not strictly inside ``paths.config_root``, and a tree holding a mount point or another
    filesystem. A path that is itself a mount point is emptied, not removed. A missing path is not an error
    (False).
    """
    rec = records.get_app(rt.db, app_id)
    if rec and rec.installed:
        raise LifecycleError(f"{app_id} is installed: its config is not parked")
    root = Path(os.path.realpath(rt.settings.paths.config_root))
    own = Path(os.path.realpath(app_config_root(rt, app_id)))
    lexical = Path(os.path.abspath(path))
    real = Path(os.path.realpath(lexical))
    if root not in own.parents:
        raise LifecycleError(f"{app_id}'s config dir is not inside the config root; refusing to delete it")
    if real != lexical or os.path.islink(lexical):
        raise LifecycleError(f"{lexical} goes through a symlink; refusing to delete it")
    if real != own and own not in real.parents:
        raise LifecycleError(f"{lexical} is not {app_id}'s config dir; refusing to delete it")
    if not os.path.lexists(real):
        return False
    if not real.is_dir():
        raise LifecycleError(f"{lexical} is not a directory; refusing to delete it")
    _refuse_mounts(real)
    if os.path.ismount(real):  # a bind or volume mounted on the dir: empty it, the mount point stays
        for child in real.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
        return True
    shutil.rmtree(real)  # links inside are unlinked, never followed
    return True


def _refuse_mounts(top: Path) -> None:
    """Refuse when anything below ``top`` is a mount point or on another filesystem than ``top``.

    ``rmtree`` would otherwise delete into a bind-mounted share. Links are not followed (``lstat``).
    """
    dev = os.lstat(top).st_dev
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
        for name in (*dirnames, *filenames):
            child = os.path.join(dirpath, name)
            if os.path.ismount(child) or os.lstat(child).st_dev != dev:
                raise LifecycleError(f"{child} is a mount point or on another filesystem; refusing to delete "
                                     f"{top}")  # fmt: skip


def _remove_job(ctx: JobContext, p: dict[str, Any]) -> None:
    from stackhull.lifecycle.edge import trigger_apply  # edge imports redeploy
    from stackhull.lifecycle.route_takeover import close_open  # route_takeover imports this module

    remove_app(ctx, p["app"])
    # a normal removal ends the takeover undo window, at once: a job that dies in the steps below must not
    # leave an open row, or the next start would restore the external route of an app that is gone
    close_open(ctx.runtime, p["app"])
    # the route file must go even if the manager stops while the watchers are rewritten: record and queue it first
    trigger_apply(ctx.runtime)  # drop the app's route file
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    watchers.after_change(ctx)  # a watcher's own tiles drop the app that is gone (WP-272); its lock is in _remove_locks


def _remove_locks(p: dict[str, Any], rt: Any) -> list[str]:
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    # a watcher is held for the whole job: its tiles are rewritten after the removal, and an ``app:*`` lock
    # cannot be taken later while a name that sorts after it is held (Homepage need not consume the removed app)
    ids = sorted({p["app"], *reconcile.consumers_of(rt, p["app"]),
                  *(n.removeprefix("app:") for n in watchers.lock_names(rt))})  # fmt: skip
    return ["network", *(f"app:{a}" for a in ids), *shared_vpn.lock_names(rt, ids)]


register_kind("app.remove", _remove_job, locks=_remove_locks)
