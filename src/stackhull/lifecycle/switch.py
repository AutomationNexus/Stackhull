"""The ``app.switch`` job (WP-220a, D28): replace one member of a switch group with another, audited.

Phases (each recorded with ``switch_state.advance`` and a ``switch.phase`` activity row):

0. ``preflight``: no mutation. ``to`` is not installed, the group holds no other member or switch, the
   recipe exists, kernel modules, free space, ``preview_hash`` is fresh, ``to``'s images are pulled while
   ``from`` still runs.
1. ``stop``: ``stop_app(from)`` (intent ``stopped``, ADR-072); an already stopped ``from`` is skipped.
   No ``from`` container may still run.
2. ``snapshot``: a pinned ``switch:<from>-><to>`` set of ``from``.
3. ``record``: options, exposure, image refs and the sha256 of the recipe's required files.
4. ``remove``: ``remove_app(from)`` (config and secrets kept, links unlinked, ports released).
5. ``install``: ``to`` through the install path with ``pre_up`` = the transfer (WP-219).
6. ``verify``: after the health gate the carried key files are re-hashed; any change fails.
7. ``relink``: ``on_app_installed`` for ``to`` and ``from``'s former consumers (a failure is a warning).
8. ``follow-through``: the alias, unverified forwards, ``net.forward_check`` and ``dns.reconcile``.
9. ``parked``: state ``parked`` with ``window_end``; activity ``switch.parked`` and a notification.

A failure in 1..3 starts ``from`` again if it was running. A failure in 4..6 removes what ran of ``to``,
deletes a ``to`` config dir this job created, then reinstalls ``from`` from the row on its recorded image
refs (the full rollback job is WP-221). A cancel or a manager shutdown takes the same paths: they run
``ctx.shielded()``, so the job ends cancelled only once ``from`` is back. A restore that leaves ``from``
not installed (or ``to`` still installed) ends ``interrupted``, which keeps the group held; otherwise the row
ends ``failed``. Once ``to`` passed phase 6 the switch always parks: a failure or a cancel in 7..8 is a
warning. The switch row carries the job id from phase 1 on, so the startup sweep never marks a live
switch interrupted. File contents are keys: only paths and digests are logged.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stackhull.apps import switch as groups
from stackhull.backups import run as backup_run
from stackhull.core import activity, locks
from stackhull.core.jobs import JobCancelled, JobConflict, JobContext, register_kind
from stackhull.lifecycle import (
    exposure_default,
    gpu,
    install,
    records,
    shared_vpn,
    switch_names,
    switch_paths,
    switch_state,
)
from stackhull.lifecycle.health import PROJECT_LABEL
from stackhull.lifecycle.order import install_plan, removal_blockers
from stackhull.lifecycle.ownership import config_owner
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app, start_app, stop_app
from stackhull.lifecycle.remove import remove_app
from stackhull.lifecycle.transfer import apply_recipe, hash_files
from stackhull.links import reconcile
from stackhull.notify import emit
from stackhull.render.traefik import app_hosts

KIND = "app.switch"
DEFAULT_KEEP_DAYS = 7  # D28: the Phase E rollback window
PHASES = ("preflight", "stop", "snapshot", "record", "remove", "install", "verify", "relink",
          "follow-through", "parked")  # fmt: skip
FORWARD_KIND, DNS_KIND = "net.forward_check", "dns.reconcile"
_free_bytes = lambda path: shutil.disk_usage(path).free  # noqa: E731  (a seam for the tests)


@dataclass
class _Run:
    """What one switch knows while it runs."""

    from_id: str
    to_id: str
    group: str
    recipe: Any
    keep_days: int
    src_root: Path
    dst_root: Path
    sid: int | None = None
    phase: str = "preflight"
    was_running: bool = False
    wanted: bool = False
    dst_existed: bool = True
    key: dict[str, str] = field(default_factory=dict)  # src -> sha256 of the required files
    report: dict[str, Any] = field(default_factory=dict)
    restored: bool = False
    acknowledged: tuple[str, ...] = ()  # the apps whose risk the confirm acknowledged (WP-261g)


def _why(exc: BaseException) -> str:
    if isinstance(exc, JobCancelled):
        return "cancelled"
    return (str(exc) or type(exc).__name__)[:300]


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def preview_hash(rt: Any, from_id: str, to_id: str, keep_days: int = DEFAULT_KEEP_DAYS) -> str:
    """Return the hash a confirm must echo: ``switch_preview.build``'s (WP-220b).

    It covers every field the preview shows plus the installed state it read (``from``'s options without
    ``records.PRIVATE_OPTIONS``, exposure, image refs, the installed set), so a confirm made against a changed
    state, or for another window than the one shown, is refused.
    """
    from stackhull.lifecycle import switch_preview  # it imports this module's helpers

    try:
        return switch_preview.build(rt, from_id, to_id, keep_days).preview_hash
    except ValueError:  # no recipe: there is no preview to confirm (phase 0 refuses that before the hash)
        return ""


def _roots(rt: Any, from_id: str, to_id: str) -> tuple[Path, Path]:
    """Return ``from``'s and ``to``'s app roots ``<config_root>/<Name>`` (the retained and parked config).

    Recipe paths are relative to these roots; a single file's host path is ``switch_paths.resolve``'s.
    """
    return switch_paths.app_root(rt, from_id), switch_paths.app_root(rt, to_id)


def _running(rt: Any, app_id: str) -> list[str]:
    return sorted(c.name for c in rt.docker.list_containers({PROJECT_LABEL: f"cs-{app_id}"}) if c.state == "running")


def _probe(path: Path) -> Path:
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


def _hash(rt: Any, app_id: str, rels: list[str]) -> dict[str, str]:
    """Return ``{rel: sha256}`` of ``app_id``'s recipe paths where its mounts place them; an absent file is left out."""
    by_base: dict[Path, list[switch_paths.Resolved]] = {}
    for rel in rels:
        r = switch_paths.resolve(rt, app_id, rel)
        by_base.setdefault(r.base, []).append(r)
    out: dict[str, str] = {}
    for base, items in by_base.items():
        if not base.is_dir() or base.is_symlink():
            continue
        got = hash_files(base, [r.tail for r in items])
        out.update({r.rel: got[r.tail] for r in items if r.tail in got})
    return out


def _groups(rt: Any, run: _Run) -> list[tuple[Path, Path, list[tuple[Any, Any]]]]:
    """Split the recipe by the pinned roots its paths resolve to: ``[(src base, dst base, [(line, rebased)])]``.

    Without a ``mount_sources`` override both sides resolve to their app roots and the recipe is one group,
    copied (and undone on a failure) as a whole. Each rebased line keeps the recipe's kind and ``required``.
    """
    out: dict[tuple[Path, Path], list[tuple[Any, Any]]] = {}
    for f in run.recipe.files:
        s = switch_paths.resolve(rt, run.from_id, f.src)
        d = switch_paths.resolve(rt, run.to_id, f.dst)
        out.setdefault((s.base, d.base), []).append((f, f.model_copy(update={"src": s.tail, "dst": d.tail})))
    return [(sb, db, lines) for (sb, db), lines in out.items()]


def _unmounted_dst(rt: Any, to_id: str, files: Any) -> list[str]:
    """Return the recipe dsts that no config mount of ``to_id`` maps: its containers would never read them."""
    mounts = switch_paths.sources(rt, to_id)
    return [f.dst for f in files if not switch_paths.mounted(switch_paths.resolve(rt, to_id, f.dst), mounts)]


def _split_mounts(rt: Any, from_id: str, to_id: str, files: Any) -> list[str]:
    """Return the recipe paths whose subpath two containers of one app mount from different host dirs.

    Which copy the app reads is then a guess (BetterDesk's main and server share ``server``), so the switch
    refuses rather than carry the key to one of them.
    """
    out = [f"{from_id}:{f.src}" for f in files if switch_paths.resolve(rt, from_id, f.src).others]
    return out + [f"{to_id}:{f.dst}" for f in files if switch_paths.resolve(rt, to_id, f.dst).others]


def _size(rt: Any, app_id: str, files: Any) -> int:
    total = 0
    for f in files:
        p = switch_paths.resolve(rt, app_id, f.src).path
        if p.is_file() and not p.is_symlink():
            total += p.stat().st_size
        elif p.is_dir() and not p.is_symlink():
            for dirpath, _, names in os.walk(p):
                for n in names:
                    with contextlib.suppress(OSError):
                        total += (Path(dirpath) / n).lstat().st_size
    return total


# -- phase 0 ----------------------------------------------------------------------------------------------


def _install_refusals(rt: Any, to_id: str, acknowledged: Iterable[str] = ()) -> None:
    """Refuse now what ``install._install_one`` and the render would refuse after ``from`` is removed.

    Side-effect free: a missing one-shot input (a token the operator must enter), a GPU mode the host lost, a
    target that needs a domain (WP-262) and a target on a risky placement the confirm did not acknowledge (WP-261g):
    the install would refuse each only after ``from`` is gone.
    """
    m = rt.registry.get(to_id)
    if records.get_app(rt.db, to_id) is None and exposure_default.needs_domain(m, rt.settings):
        raise LifecycleError(exposure_default.needs_domain_message(m))
    install.require_risk_acknowledged(rt, [(to_id, None)], acknowledged)
    for spec in install.one_shot_inputs(rt, m):
        if not rt.secrets.exists(f"{to_id}.{spec.name}"):
            raise LifecycleError(f"{to_id} needs a {spec.name} token; get a fresh one and retry the switch")
    rec = records.get_app(rt.db, to_id)  # an earlier, removed install keeps its options
    if why := gpu.refusal(rt, gpu.mode_of(rec.options if rec else {})):
        raise LifecycleError(f"{to_id}: {why}")


def _preflight(ctx: JobContext, p: dict[str, Any]) -> _Run:
    """Refuse before any write; return the run plan."""
    rt = ctx.runtime
    ctx.step("switch: preflight")
    from_id, to_id = p.get("from"), p.get("to")
    if not from_id or not to_id or from_id == to_id:
        raise LifecycleError("a switch needs two different apps")
    keep = p.get("keep_days", DEFAULT_KEEP_DAYS)
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise LifecycleError("keep_days must be a whole number of days, at least 1")
    from_m, to_m = rt.registry.get(from_id), rt.registry.get(to_id)
    installed = records.installed_apps(rt.db)
    if from_id not in installed:
        raise LifecycleError(f"{from_id} is not installed")
    if to_id in installed:
        raise LifecycleError(f"{to_id} is already installed")
    if from_m.switch is None or to_m.switch is None or from_m.switch.group != to_m.switch.group:
        raise LifecycleError(f"{from_id} and {to_id} are not in one switch group")
    group = to_m.switch.group
    recipe = groups.recipe(rt.registry, from_id, to_id)
    if recipe is None:
        raise LifecycleError(f"{to_id} has no recipe to switch from {from_id}")
    if (busy := switch_state.active_for_group(rt.db, group)) is not None:
        raise LifecycleError(f"the {group} group already has a switch ({busy.from_app} -> {busy.to_app}, "
                             f"{busy.state}); roll it back or finalize it first")  # fmt: skip
    if to_m.switch.exclusive:
        for other in groups.members(rt.registry, group):
            if other not in (from_id, to_id) and other in installed:
                raise LifecycleError(f"{other} is also installed in the {group} group; remove it first")
    if blockers := removal_blockers(rt.registry, from_id, installed):
        raise LifecycleError(f"{from_id} is required by: {', '.join(blockers)}")
    if missing := install_plan(rt.registry, to_id, [a for a in installed if a != from_id])[:-1]:
        raise LifecycleError(f"{to_id} requires: {', '.join(missing)}; install them first")
    install._host_conflicts(ctx, to_id)
    install._preflight(ctx)
    install._kernel_modules(ctx, [to_id])
    acknowledged = tuple(p.get("acknowledge") or ())
    _install_refusals(rt, to_id, acknowledged)
    src, dst = _roots(rt, from_id, to_id)
    if p.get("preview_hash") != preview_hash(rt, from_id, to_id, keep):
        raise LifecycleError("the switch preview is stale: preview it again and confirm")
    if split := _split_mounts(rt, from_id, to_id, recipe.files):
        raise LifecycleError(f"the containers of one app mount {', '.join(split)} from different host dirs "
                             "(a mount_sources override on one of them); make them agree first")  # fmt: skip
    if stray := _unmounted_dst(rt, to_id, recipe.files):  # the validator's rule, against the stored overrides too
        raise LifecycleError(f"{to_id} mounts no config dir at {', '.join(stray)}: the carried file(s) would not be read")
    try:
        target, need, free = backup_run.space_need(rt, [from_id], False)
    except Exception as exc:  # backup_run._Fail: the target is not usable
        raise LifecycleError(f"the backup target is not usable for the switch snapshot ({_why(exc)})") from None
    if free < need:
        raise LifecycleError(f"the backup target needs {need} bytes free for the switch snapshot; {free} are free")
    carry = _size(rt, from_id, recipe.files)
    if carry:
        for where in sorted({_probe(switch_paths.resolve(rt, to_id, f.dst).path) for f in recipe.files}):
            if (room := _free_bytes(where)) < carry:
                raise LifecycleError(f"the config disk needs {carry} bytes free for the transfer; {room} are free")
    ctx.step("switch: pull")
    for spec in to_m.all_containers.values():  # while `from` still runs: the downtime is the copy, not a pull
        ref = f"{spec.image}@{rt.images.resolve(spec.image, spec.tag).digest}"
        if not rt.docker.pull_image(ref, on_line=ctx.log).ok:
            raise LifecycleError(f"{to_id}: pulling {spec.image} failed")
    return _Run(from_id, to_id, group, recipe, keep, src, dst, acknowledged=acknowledged)


# -- phases 1..6 ------------------------------------------------------------------------------------------


def _phase(ctx: JobContext, run: _Run, name: str) -> None:
    rt = ctx.runtime
    run.phase = name
    ctx.step(f"switch: {name}")
    ctx.check_cancel()
    switch_state.advance(rt.db, run.sid, name)
    activity.record(rt.db, actor="system", action="switch.phase", target=run.to_id,
                    detail={"switch_id": run.sid, "phase": name, "from": run.from_id})  # fmt: skip


def _stop(ctx: JobContext, run: _Run) -> None:
    rt = ctx.runtime
    run.wanted = records.wants_running(rt.db, run.from_id)
    run.was_running = bool(_running(rt, run.from_id))
    if run.was_running:
        stop_app(ctx, run.from_id)
    else:
        ctx.log(f"{run.from_id} is already stopped")
    if still := _running(rt, run.from_id):
        raise LifecycleError(f"{run.from_id} still runs after the stop ({', '.join(still)})")


def _record(ctx: JobContext, run: _Run, snapshot_id: str) -> None:
    rt = ctx.runtime
    rec = records.get_app(rt.db, run.from_id)
    dep = records.active_deployment(rt.db, run.from_id)
    required = [f.src for f in run.recipe.files if f.required and f.kind == "file"]
    run.key = _hash(rt, run.from_id, required)  # where from's containers read them (WP-230)
    if missing := [s for s in required if s not in run.key]:
        raise LifecycleError(f"{run.from_id}: required file(s) missing in its config: {', '.join(missing)}")
    run.report = {
        "options": rec.options, "exposure": rec.exposure, "auth_mode": rec.auth_mode,
        "images": dep.image_refs if dep else {}, "key_sha256": run.key, "keep_days": run.keep_days,
        "was_running": run.was_running, "desired_running": run.wanted, "snapshot_id": snapshot_id,
        "retained_path": str(run.src_root), "job_id": ctx.job_id,
    }  # fmt: skip
    switch_state.set_report(rt.db, run.sid, run.report)
    switch_state.advance(rt.db, run.sid, "record", retained_path=str(run.src_root))
    ctx.log(f"recorded {run.from_id}: {len(run.key)} key file hash(es)")


def _transfer(ctx: JobContext, run: _Run) -> None:
    """Copy the recipe cold as ``to``'s owner (the ``pre_up`` seam); no ``from`` container may run."""
    rt = ctx.runtime
    if running := _running(rt, run.from_id):  # one key holder at a time (D28)
        raise LifecycleError(f"{run.from_id} is running ({', '.join(running)}); refusing to copy its files")
    if not run.recipe.files:
        ctx.log("transfer: the recipe carries no files")
        return
    s, m = rt.settings, rt.registry.get(run.to_id)
    owner = config_owner(m, s)
    carried: list[str] = []
    not_carried: list[str] = []
    for src_base, dst_base, lines in _groups(rt, run):  # one group unless a mount_sources override splits it
        rep = apply_recipe(ctx, [b for _, b in lines], source_root=src_base, target_root=dst_base, owner=owner)
        dst_of = {b.dst: f.dst for f, b in lines}
        src_of = {b.src: f.src for f, b in lines}
        carried += [dst_of[d] for d in rep.carried]
        not_carried += [src_of[x] for x in rep.not_carried]
    run.report["carried"], run.report["not_carried"] = carried, not_carried


def _verify(ctx: JobContext, run: _Run) -> None:
    """Re-hash the carried key files where ``to``'s containers read them: a regenerated or unread key fails.

    Each dst resolves through ``to``'s config mounts (``switch_paths``), so the hash is of the file the target
    mounts, never of a copy beside it; a dst outside every config mount source fails as well.
    """
    rt = ctx.runtime
    dst_of = {f.src: f.dst for f in run.recipe.files if f.required and f.kind == "file"}
    mounts = switch_paths.sources(rt, run.to_id)
    if stray := [dst_of[s] for s in run.key
                 if not switch_paths.mounted(switch_paths.resolve(rt, run.to_id, dst_of[s]), mounts)]:  # fmt: skip
        raise LifecycleError(f"{run.to_id} does not mount the carried key file(s) {', '.join(stray)}")
    got = _hash(rt, run.to_id, [dst_of[s] for s in run.key]) if run.key else {}
    if changed := [dst_of[s] for s, h in run.key.items() if got.get(dst_of[s]) != h]:
        raise LifecycleError(f"{run.to_id}: the server regenerated its key ({', '.join(changed)} changed)")
    ctx.log(f"verified {len(run.key)} key file(s) unchanged where {run.to_id} reads them")


def _restart_from(ctx: JobContext, run: _Run) -> list[str]:
    """Undo phases 1..3: start ``from`` again if it was running (call it shielded from a cancel)."""
    if not run.was_running:
        return []
    try:
        start_app(ctx, run.from_id)
    except Exception as exc:
        return [f"start {run.from_id}: {_why(exc)}"]
    return []


def _restore_from(ctx: JobContext, run: _Run) -> list[str]:
    """Undo phases 4..6 until WP-221's rollback: remove ``to``, then reinstall ``from`` from the row.

    Call it shielded from a cancel (B1). ``from`` comes back on exactly the recorded image refs.
    """
    rt = ctx.runtime
    errors: list[str] = []
    ctx.step(f"switch: restore {run.from_id}")
    try:
        rec = records.get_app(rt.db, run.to_id)
        if (rec and rec.installed) or rt.docker.list_containers({PROJECT_LABEL: f"cs-{run.to_id}"}) \
                or (rt.paths.stacks / run.to_id).exists():  # fmt: skip
            remove_app(ctx, run.to_id)
    except Exception as exc:
        errors.append(f"remove {run.to_id}: {_why(exc)}")
    root = Path(os.path.abspath(rt.settings.paths.config_root))
    dst = Path(os.path.abspath(run.dst_root))
    if not run.dst_existed and dst.exists() and root in dst.parents and dst != Path(os.path.abspath(run.src_root)):
        shutil.rmtree(dst, ignore_errors=True)  # only a dir this job created
        ctx.log(f"deleted the config dir {run.to_id} got in this switch")
    try:
        r = run.report
        records.upsert_app(rt.db, run.from_id, options=r["options"], exposure=r["exposure"],
                           auth_mode=r["auth_mode"])  # fmt: skip  (mark_removed dropped workspace_configs)
        redeploy_app(ctx, run.from_id, installing=True, images=r.get("images") or None)
        if not r["desired_running"]:
            stop_app(ctx, run.from_id)
        run.restored = True
        ctx.log(f"reinstalled {run.from_id} from the switch row")
    except Exception as exc:
        errors.append(f"reinstall {run.from_id}: {_why(exc)}")
    for what, kind in (("dns", DNS_KIND), ("forward check", FORWARD_KIND)):  # names back, forwards re-checked
        try:
            _queue(rt, kind)
        except Exception as exc:
            errors.append(f"{what}: {_why(exc)}")
    return errors


def _held(rt: Any, run: _Run) -> bool:
    """Whether a failed switch must keep its group: ``from`` is not installed, or ``to`` still is."""
    try:
        installed = set(records.installed_apps(rt.db))
    except Exception:
        return True
    return run.from_id not in installed or run.to_id in installed


def _attempt(ctx: JobContext, what: str, fn: Any) -> bool:
    """Run one bookkeeping write; log a failure instead of raising (S4: each write on its own)."""
    try:
        fn()
    except Exception as exc:
        ctx.log(f"warning: {what} failed ({_why(exc)})")
        return False
    return True


def _fail(ctx: JobContext, run: _Run, exc: BaseException, errors: list[str] | None = None) -> None:
    """Record the failure. A restore that left ``from`` neither installed nor parked holds the group.

    That row is ``interrupted`` (it holds the group, ``switch_state.ACTIVE``) instead of ``failed``, which frees it.
    """
    rt = ctx.runtime
    msg = _why(exc)
    for e in errors or []:
        ctx.log(f"warning: {e}")
    state = "interrupted" if _held(rt, run) else "failed"
    report = {**run.report, "error": msg, "failed_phase": run.phase, "restored": run.restored,
              "restore_errors": errors or []}  # fmt: skip
    _attempt(ctx, "the switch report", lambda: switch_state.set_report(rt.db, run.sid, report))
    _attempt(ctx, f"the switch state {state}", lambda: switch_state.set_state(rt.db, run.sid, state))
    _attempt(ctx, "the switch.failed activity", lambda: activity.record(
        rt.db, actor="system", action="switch.failed", target=run.to_id,
        detail={"switch_id": run.sid, "phase": run.phase, "from": run.from_id, "error": msg, "state": state}))
    if state == "interrupted":
        ctx.log(f"{run.from_id} could not be restored: the {run.group} group stays held until it is rolled back")


def _core(ctx: JobContext, run: _Run) -> None:
    rt = ctx.runtime
    run.sid = switch_state.create(rt.db, group=run.group, from_app=run.from_id, to_app=run.to_id,
                                  job_id=ctx.job_id, phase="preflight",
                                  report={"keep_days": run.keep_days})  # fmt: skip
    activity.record(rt.db, actor="system", action="switch.started", target=run.to_id,
                    detail={"switch_id": run.sid, "from": run.from_id, "to": run.to_id, "job_id": ctx.job_id})
    try:
        _phase(ctx, run, "stop")
        _stop(ctx, run)
        _phase(ctx, run, "snapshot")
        snap = backup_run.snapshot_app(ctx, run.from_id, label=f"switch:{run.from_id}->{run.to_id}", pinned=True)
        switch_state.advance(rt.db, run.sid, "snapshot", snapshot_id=snap)
        _phase(ctx, run, "record")
        _record(ctx, run, snap)
    except BaseException as exc:  # a cancel too: `from` runs again before the job ends cancelled
        with ctx.shielded():
            _fail(ctx, run, exc, _restart_from(ctx, run))
        raise
    try:
        _phase(ctx, run, "remove")
        remove_app(ctx, run.from_id)
        _phase(ctx, run, "install")
        run.dst_existed = run.dst_root.exists()
        install._install_one(ctx, run.to_id, None, pre_up=lambda c: _transfer(c, run), acknowledged=run.acknowledged)
        _phase(ctx, run, "verify")
        _verify(ctx, run)
    except BaseException as exc:  # a cancel or a manager shutdown too: `from` is restored first
        with ctx.shielded():
            _fail(ctx, run, exc, _restore_from(ctx, run))
        raise


# -- phases 7..9 ------------------------------------------------------------------------------------------


def _alias(rt: Any, run: _Run) -> list[str]:
    """Keep every name DNS published for ``from`` (its host labels) as an alias of the group (D31).

    ``dns/desired.py`` publishes ``app_hosts`` for each installed app that is not internal, with or without a
    web route (the bundled betterdesk has none), so the alias covers exactly those labels until the operator
    removes it.
    """
    g = groups.GROUPS.get(run.group)
    from_m, to_m = rt.registry.get(run.from_id), rt.registry.get(run.to_id)
    if not (g and g.name) or not rt.settings.edge.domain or run.report.get("exposure") in (None, "internal"):
        return []
    own, held = set(app_hosts(to_m)), switch_names.held_hosts(rt)
    added = []
    for label in app_hosts(from_m):
        if label in own or label in held:
            continue
        try:
            switch_state.add_alias(rt.db, run.group, label, run.from_id, run.sid)
        except sqlite3.IntegrityError:
            continue
        added.append(label)
        activity.record(rt.db, actor="system", action="switch.alias_added", target=run.to_id,
                        detail={"switch_id": run.sid, "host_label": label})  # fmt: skip
    return added


def _unverify_forwards(rt: Any, app_id: str) -> int:
    """``to``'s forwards start ``open``: never a ``done`` or ``verified`` it did not earn itself."""
    from stackhull.net import forward  # forward imports the lifecycle modules

    n = 0
    for t in forward.targets(rt):
        if t.app == app_id and forward.state(rt, t)[0] != "open":
            forward.tick(rt, t, False, actor="system")
            n += 1
    return n


def _queue(rt: Any, kind: str) -> None:
    runner = getattr(rt, "runner", None)
    if runner is None or (kind == DNS_KIND and rt.settings.dns.mode == "off"):
        return
    with contextlib.suppress(JobConflict):  # one already queued does the same work
        runner.submit(kind, {"source": "trigger"}, actor="system")


def _follow(ctx: JobContext, run: _Run, consumers: list[str]) -> list[str]:
    from stackhull.lifecycle.edge import trigger_apply  # edge imports the lifecycle modules

    """Phases 7 and 8. Never raises: ``to`` is live and ``from`` removed, so every failure is a warning.

    After a cancel the remaining steps are skipped (each one a ``cancelled`` warning); the switch still parks.
    """
    rt = ctx.runtime
    warnings: list[str] = []

    degraded: list[str] = []

    def attempt(what: str, fn: Any) -> None:
        if ctx.cancel_token.cancelled:
            warnings.append(f"{what}: cancelled")
            return
        try:
            fn()
        except Exception as exc:  # JobCancelled is an Exception: a cancel inside a step lands here too
            warnings.append(f"{what}: {_why(exc)}")

    def relink(app_id: str) -> None:
        held = locks.held()
        peers = {x for c, _cap, pr in reconcile.desired_links(rt) for x in (c, pr) if app_id in (c, pr)}
        peers |= set(reconcile.peers_of(rt, [app_id]))
        missing = sorted(f"app:{x}" for x in {app_id, *peers} - {run.from_id} if f"app:{x}" not in held)
        if missing:  # never take a lock out of order or unlocked: the links sync later (doctor warns)
            raise LifecycleError("not run: " + "; ".join(f"{m} is not held by this switch" for m in missing))
        report = reconcile.on_app_installed(ctx, app_id, lock=False, strict=True)
        bad = [r for r in (report.results if report else []) if r.mode == "auto" and r.status == "error"]
        if bad:
            raise LifecycleError(f"{len(bad)} link(s) failed: {bad[0].error or 'error'}"[:300])

    attempt("relink", lambda: _phase(ctx, run, "relink"))
    for app_id in [run.to_id, *(c for c in consumers if c not in (run.to_id, run.from_id))]:
        n = len(warnings)
        attempt(f"relink {app_id}", lambda a=app_id: relink(a))
        if len(warnings) > n:
            degraded.append(app_id)
    run.report["degraded"], run.report["degraded_apps"] = bool(degraded), degraded
    attempt("follow-through", lambda: _phase(ctx, run, "follow-through"))
    for what, fn in (("alias", lambda: run.report.__setitem__("aliases", _alias(rt, run))),
                     ("forwards", lambda: _unverify_forwards(rt, run.to_id)),
                     ("edge", lambda: trigger_apply(rt)),
                     ("forward check", lambda: _queue(rt, FORWARD_KIND)),
                     ("dns", lambda: _queue(rt, DNS_KIND))):  # fmt: skip
        attempt(what, fn)
    for w in warnings:
        ctx.log(f"warning: {w}")
    return warnings


def _park(ctx: JobContext, run: _Run, warnings: list[str]) -> None:
    """Phase 9: the row ends ``parked``; each write is attempted on its own and a failure is logged."""
    rt = ctx.runtime
    end = _iso(datetime.now(UTC) + timedelta(days=run.keep_days))
    run.report["warnings"] = warnings
    _attempt(ctx, "the switch report", lambda: switch_state.set_report(rt.db, run.sid, run.report))
    _attempt(ctx, "the switch state parked",
             lambda: switch_state.set_state(rt.db, run.sid, "parked", phase="parked", window_end=end))
    _attempt(ctx, "the switch.parked activity", lambda: activity.record(
        rt.db, actor="system", action="switch.parked", target=run.to_id,
        detail={"switch_id": run.sid, "from": run.from_id, "window_end": end, "warnings": len(warnings)}))
    _attempt(ctx, "the switch_parked notification", lambda: emit(
        "switch_parked", from_app=run.from_id, to_app=run.to_id, window_end=end, job_id=ctx.job_id))
    ctx.log(f"switched {run.from_id} -> {run.to_id}; {run.from_id} is parked until {end}")


# -- the job ----------------------------------------------------------------------------------------------


def _locks(p: dict[str, Any], rt: Any) -> list[str]:
    """``network``, both apps, ``from``'s consumers and their link peers (the relink runs in the scope) and the tunnel set."""
    base = {p["from"], p["to"], *reconcile.consumers_of(rt, p["from"])}
    ids = sorted(base | set(reconcile.peers_of(rt, base)))  # the relink runs in this scope: every link peer too
    return ["network", *(f"app:{a}" for a in ids), *shared_vpn.lock_names(rt, ids)]


def _switch_job(ctx: JobContext, p: dict[str, Any]) -> None:
    """Run the switch, then refresh the watchers' tiles whatever happened (their locks are free by then)."""
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    before = set(records.installed_apps(ctx.runtime.db))
    try:
        _switch(ctx, p)
    finally:  # `from` left and `to` came, or a failed switch put `from` back: either way the tiles follow the set
        with ctx.shielded():
            watchers.after_change(ctx, before)


def _switch(ctx: JobContext, p: dict[str, Any]) -> None:
    from stackhull.lifecycle.edge import trigger_apply  # edge imports the lifecycle modules

    rt = ctx.runtime
    if not (isinstance(p.get("from"), str) and isinstance(p.get("to"), str)):
        raise LifecycleError("a switch needs the from and to app ids")
    consumers = reconcile.consumers_of(rt, p["from"])  # before the unlink drops their rows
    run: _Run | None = None
    try:
        with ctx.locked(*_locks(p, rt)):  # held through the relink and the park (WP-321b)
            run = _preflight(ctx, p)
            late = sorted(set(_locks(p, rt)) - set(locks.held()))
            if late:  # a link appeared since the lock set was computed (queued or in preflight): abort before any change
                raise LifecycleError(f"a link changed since the switch was planned ({', '.join(late)}); retry the switch")
            _core(ctx, run)
            warnings: list[str] = []
            try:
                warnings = _follow(ctx, run, consumers)  # inside the scope: the relink holds the locks of every peer
            except BaseException as exc:  # _follow never raises; a stray one must not leave the row running
                warnings.append(f"{run.phase}: {_why(exc)}")
                with ctx.shielded():
                    _park(ctx, run, warnings)
                raise
            with ctx.shielded():
                _park(ctx, run, warnings)
    except BaseException:
        if run is not None and run.restored:  # `from` is back: its route and links follow, even after a cancel
            with ctx.shielded():
                with contextlib.suppress(Exception):
                    trigger_apply(rt)
                for app_id in [run.from_id, *consumers]:
                    with contextlib.suppress(Exception):
                        reconcile.on_app_installed(ctx, app_id)
        raise
    ctx.check_cancel()  # a cancel cut the follow-through short: the switch parked, the job ends cancelled


register_kind(KIND, _switch_job, locks=lambda p, rt: [])  # _switch_job locks


# -- rollback (WP-221, D30) ---------------------------------------------------------------------------------
#
# 1. verify: ``from`` is restorable (its retained dir with the recorded key digests, else the pinned snapshot
#    passes ``restore.check``), not installed again, and nothing else holds the group; else refuse, ``to`` runs on.
# 2. stop ``to`` (no ``to`` container may still run) and take a pinned ``switch-rollback:<to>`` snapshot.
# 3. remove ``to``: its config is kept, it is the parked side now (``to_snapshot_id``).
# 4. the retained ``from`` dir is used as it is; only when it is unusable is the pinned snapshot restored.
# 5. reinstall ``from`` from the row on its recorded image refs (a newer bundled pin is reported, not taken).
# 6. relink, drop the aliases ``from`` owned (its own name comes back as an app name: no DNS delete), edge,
#    ``dns.reconcile`` and ``net.forward_check``; state ``rolled_back``.
#
# A failure in 2 starts ``to`` again and puts the prior state back. Once ``to`` is being removed (3..5) the steps
# run shielded; a failure there leaves the row ``interrupted`` (the group stays held) and a second rollback
# picks up where it stopped. Step 6 failures are warnings.

ROLLBACK_KIND, FINALIZE_KIND, EXPIRY = "app.switch.rollback", "app.switch.finalize", "switch.expiry"
ROLLBACK_FROM = ("parked", "interrupted")
FINALIZE_FROM = ("parked", "rolled_back")


@dataclass
class _Back:
    """What one rollback knows while it runs."""

    sw: switch_state.Switch
    report: dict[str, Any]
    use_snapshot: bool = False
    noop: bool = False  # interrupted before ``from`` was removed: there is nothing to restore
    to_was_running: bool = False
    warnings: list[str] = field(default_factory=list)


class _HeldCtx:
    """``ctx`` whose ``locked`` takes nothing: the rollback already holds ``app:<from>`` (locks never nest)."""

    def __init__(self, ctx: JobContext) -> None:
        self._ctx = ctx

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)

    @contextlib.contextmanager
    def locked(self, *names: str) -> Any:
        yield


def _row_for(rt: Any, p: dict[str, Any]) -> switch_state.Switch:
    sid = p.get("switch_id")
    if isinstance(sid, bool) or not isinstance(sid, int):
        raise LifecycleError("this job needs a switch id")
    sw = switch_state.get(rt.db, sid)
    if sw is None:
        raise LifecycleError(f"there is no switch {sid}")
    return sw


def _retained_ok(sw: switch_state.Switch, report: dict[str, Any], rt: Any = None) -> bool:
    """Whether ``from``'s retained dir is still what the switch recorded (the key digests match).

    The digests are compared where ``from``'s mounts place the files (``switch_paths``) when the row's retained
    path is ``from``'s app root; a row that recorded another dir (or no runtime) is hashed below that dir.
    """
    if not sw.retained_path:
        return False
    retained = Path(sw.retained_path)
    if retained.is_symlink() or not retained.is_dir():
        return False
    key = report.get("key_sha256") if isinstance(report.get("key_sha256"), dict) else {}
    if not key:  # nothing to compare: an empty dir is not the app's config
        return any(retained.iterdir())
    try:
        here = rt is not None and _same_path(switch_paths.app_root(rt, sw.from_app), retained)
    except Exception:  # an app that left the catalog: compare below the recorded dir
        here = False
    return (_hash(rt, sw.from_app, list(key)) if here else hash_files(retained, list(key))) == key


def _rollback_preflight(ctx: JobContext, sw: switch_state.Switch) -> _Back:
    """Step 1: refuse before any write."""
    from stackhull.backups import restore  # restore imports the lifecycle layer

    rt = ctx.runtime
    ctx.step("rollback: verify")
    if sw.state not in ROLLBACK_FROM:
        raise LifecycleError(f"switch {sw.id} is {sw.state}; only a parked or interrupted switch can be rolled back")
    back = _Back(sw, dict(sw.report))
    installed = set(records.installed_apps(rt.db))
    if sw.from_app in installed:
        if sw.state == "interrupted" and sw.to_app not in installed:
            back.noop = True  # the switch died before it removed `from`
            return back
        raise LifecycleError(f"{sw.from_app} is installed again; remove it or finalize the switch instead")
    m = rt.registry.get(sw.to_app)
    for other in groups.members(rt.registry, sw.group_id):
        if m.switch is not None and m.switch.exclusive and other not in (sw.from_app, sw.to_app) and other in installed:
            raise LifecycleError(f"{other} is installed in the {sw.group_id} group; remove it first")
    if sw.to_app in installed and (blockers := removal_blockers(rt.registry, sw.to_app, installed)):
        raise LifecycleError(f"{sw.to_app} is required by: {', '.join(blockers)}")
    if missing := install_plan(rt.registry, sw.from_app, [a for a in installed if a != sw.to_app])[:-1]:
        raise LifecycleError(f"{sw.from_app} requires: {', '.join(missing)}; install them first")
    if _retained_ok(sw, back.report, rt):
        return back
    why = "the switch took no snapshot"
    if sw.snapshot_id:
        try:
            restore.check(rt, sw.snapshot_id, sw.from_app)
            back.use_snapshot = True
            ctx.log(f"{sw.from_app}'s retained config does not match the switch record: its snapshot is restored")
            return back
        except Exception as exc:
            why = f"its snapshot is not usable ({_why(exc)})"
    raise LifecycleError(f"{sw.from_app} cannot be restored: its retained config is missing or changed and {why}; "
                         f"{sw.to_app} keeps running")  # fmt: skip


def _back_phase(ctx: JobContext, back: _Back, name: str) -> None:
    rt = ctx.runtime
    ctx.step(f"rollback: {name}")
    switch_state.advance(rt.db, back.sw.id, f"rollback-{name}")
    activity.record(rt.db, actor="system", action="switch.rollback_phase", target=back.sw.from_app,
                    detail={"switch_id": back.sw.id, "phase": name, "to": back.sw.to_app})  # fmt: skip


def _park_to(ctx: JobContext, back: _Back) -> None:
    """Run steps 2 and 3: stop ``to`` and snapshot it pinned (the remove is step 3, in ``_bring_back``)."""
    rt = ctx.runtime
    sw = back.sw
    to_live = records.get_app(rt.db, sw.to_app)
    if not ((to_live and to_live.installed) or rt.docker.list_containers({PROJECT_LABEL: f"cs-{sw.to_app}"})):
        ctx.log(f"{sw.to_app} is not installed: nothing to park")
        return
    _back_phase(ctx, back, "stop")
    back.to_was_running = bool(_running(rt, sw.to_app))
    if back.to_was_running:
        stop_app(ctx, sw.to_app)
    if still := _running(rt, sw.to_app):
        raise LifecycleError(f"{sw.to_app} still runs after the stop ({', '.join(still)})")
    _back_phase(ctx, back, "snapshot")
    snap = backup_run.snapshot_app(ctx, sw.to_app, label=f"switch-rollback:{sw.to_app}", pinned=True)
    switch_state.advance(rt.db, sw.id, "rollback-snapshot", to_snapshot_id=snap)
    back.report["to_retained_path"] = str(_roots(rt, sw.from_app, sw.to_app)[1])
    switch_state.set_report(rt.db, sw.id, back.report)


def _pin_note(rt: Any, app_id: str, images: dict[str, Any]) -> list[str]:
    """Report each container whose bundled tag moved since the switch recorded it (the recorded one is kept)."""
    m = rt.registry.get(app_id)
    out = []
    for key, ref in sorted(images.items()):
        spec = m.all_containers.get(key)
        tag = ref.get("tag") if isinstance(ref, dict) else None
        if spec is not None and tag and spec.tag and spec.tag != tag:
            out.append(f"{app_id} {key} came back on its recorded {tag}; the bundled pin is {spec.tag} "
                       "(an update moves it)")  # fmt: skip
    return out


KEPT_SUFFIX = ".cs-rollback-kept-"


def kept_path(sw: switch_state.Switch) -> Path | None:
    """Return the sibling a rollback moves a mismatched retained dir to (it is never deleted for the operator)."""
    return Path(f"{sw.retained_path}{KEPT_SUFFIX}{sw.id}") if sw.retained_path else None


def _keep_mismatched(ctx: JobContext, back: _Back) -> None:
    """Move ``from``'s changed retained dir aside before the snapshot restore writes over it (never auto-delete).

    A retry after an interruption finds the sibling already there: the original is kept once, and the dir in
    place is the earlier restore's partial output, which the restore writes again.
    """
    rt = ctx.runtime
    sw = back.sw
    kept = kept_path(sw)
    if kept is None or not os.path.lexists(sw.retained_path):
        return
    if not os.path.lexists(kept):
        os.rename(sw.retained_path, kept)
    note = (f"{sw.from_app}'s retained config did not match the switch record: it is kept unchanged at {kept}; "
            "delete it by hand once you no longer need it")  # fmt: skip
    if note not in back.warnings:
        back.warnings.append(note)
    ctx.log(note)
    back.report["from_kept_path"] = str(kept)
    switch_state.set_report(rt.db, sw.id, back.report)  # a later failure must not lose where it is


def _bring_back(ctx: JobContext, back: _Back) -> None:
    """Run steps 3..5 (shielded by the caller): remove ``to``, restore from the snapshot if needed, reinstall ``from``."""
    from stackhull.backups import restore  # restore imports the lifecycle layer

    rt = ctx.runtime
    sw, r = back.sw, back.report
    r.setdefault("to_retained_path", str(_roots(rt, sw.from_app, sw.to_app)[1]))
    _back_phase(ctx, back, "remove")
    remove_app(ctx, sw.to_app)  # config and secrets kept: `to` is the parked side now
    if back.use_snapshot:
        _back_phase(ctx, back, "restore")
        _keep_mismatched(ctx, back)
        restore._restore_app(_HeldCtx(ctx), sw.snapshot_id, sw.from_app, restore.lchown_fn())  # type: ignore[arg-type]
    _back_phase(ctx, back, "reinstall")
    rec = records.get_app(rt.db, sw.from_app)
    options = r["options"] if isinstance(r.get("options"), dict) else (rec.options if rec else {})
    exposure = r.get("exposure") or (rec.exposure if rec else None)
    auth_mode = r.get("auth_mode") or (rec.auth_mode if rec else None)
    records.upsert_app(rt.db, sw.from_app, options=options, exposure=exposure, auth_mode=auth_mode)
    images = r.get("images") if isinstance(r.get("images"), dict) else {}
    redeploy_app(ctx, sw.from_app, installing=True, images=images or None)
    if r.get("desired_running") is False:
        stop_app(ctx, sw.from_app)
    for note in _pin_note(rt, sw.from_app, images):
        back.warnings.append(note)
        ctx.log(note)


def _drop_aliases(rt: Any, back: _Back) -> list[str]:
    """Remove the aliases this switch gave ``from``: its labels are its own app names again (the DNS name stays).

    An alias an earlier switch kept is the operator's to remove (D31), even when it names the same app.
    """
    sw = back.sw
    dropped = []
    for a in switch_state.aliases(rt.db, sw.group_id):
        mine = a.from_app == sw.from_app and a.switch_id == sw.id
        if mine and switch_state.remove_alias(rt.db, a.host_label):
            dropped.append(a.host_label)
            activity.record(rt.db, actor="system", action="switch.alias_released", target=sw.from_app,
                            detail={"switch_id": sw.id, "host_label": a.host_label})  # fmt: skip
    return dropped


def _rollback_fail(ctx: JobContext, back: _Back, exc: BaseException, state: str, errors: list[str],
                   phase: str | None = None) -> None:
    rt = ctx.runtime
    msg = _why(exc)
    for e in errors:
        ctx.log(f"warning: {e}")
    report = {**back.report, "rollback_error": msg, "rollback_errors": errors}
    _attempt(ctx, "the switch report", lambda: switch_state.set_report(rt.db, back.sw.id, report))
    cols = {"phase": phase} if phase else {}
    _attempt(ctx, f"the switch state {state}", lambda: switch_state.set_state(rt.db, back.sw.id, state, **cols))
    _attempt(ctx, "the switch.rollback_failed activity", lambda: activity.record(
        rt.db, actor="system", action="switch.rollback_failed", target=back.sw.from_app,
        detail={"switch_id": back.sw.id, "error": msg, "state": state}))
    if state == "interrupted":
        ctx.log(f"{back.sw.from_app} is not back yet: the {back.sw.group_id} group stays held; roll back again")


def _rollback_core(ctx: JobContext, back: _Back) -> None:
    rt = ctx.runtime
    sw = back.sw
    prior = sw.state
    switch_state.set_state(rt.db, sw.id, "rolling_back", job_id=ctx.job_id)  # the startup sweep sees a live job
    activity.record(rt.db, actor="system", action="switch.rollback_started", target=sw.from_app,
                    detail={"switch_id": sw.id, "to": sw.to_app, "job_id": ctx.job_id})  # fmt: skip
    if back.noop:
        ctx.log(f"{sw.from_app} was never removed by switch {sw.id}: nothing to restore")
        if back.report.get("was_running") and not _running(rt, sw.from_app):
            with ctx.shielded():
                start_app(ctx, sw.from_app)
        elif not _running(rt, sw.from_app):
            back.warnings.append(f"{sw.from_app} is stopped; start it if you want it running")
        return
    try:
        _park_to(ctx, back)
    except BaseException as exc:  # a cancel too: `to` runs again and the row is what it was
        with ctx.shielded():
            errors = []
            if back.to_was_running:
                try:
                    start_app(ctx, sw.to_app)
                except Exception as again:
                    errors.append(f"start {sw.to_app}: {_why(again)}")
            if errors:
                _rollback_fail(ctx, back, exc, "interrupted", errors)
            else:  # the row is what it was, its phase too
                _rollback_fail(ctx, back, exc, prior, errors, phase=sw.phase)
        raise
    try:
        with ctx.shielded():  # once `to` goes, `from` comes back before the job ends
            _bring_back(ctx, back)
    except BaseException as exc:
        with ctx.shielded():
            _rollback_fail(ctx, back, exc, "interrupted", [])
        raise


def _rolled_back(ctx: JobContext, back: _Back, consumers: list[str]) -> None:
    """Step 6 and the final state; never raises (``from`` is back, every failure is a warning)."""
    from stackhull.lifecycle.edge import trigger_apply  # edge imports the lifecycle modules

    rt = ctx.runtime
    sw = back.sw
    dropped: list[str] = []
    for what, fn in (("aliases", lambda: dropped.extend(_drop_aliases(rt, back))),
                     *((f"relink {a}", lambda a=a: reconcile.on_app_installed(ctx, a))
                       for a in [sw.from_app, *(c for c in consumers if c not in (sw.from_app, sw.to_app))]),
                     ("edge", lambda: trigger_apply(rt)),
                     ("dns", lambda: _queue(rt, DNS_KIND)),
                     ("forward check", lambda: _queue(rt, FORWARD_KIND))):  # fmt: skip
        try:
            fn()
        except Exception as exc:
            back.warnings.append(f"{what}: {_why(exc)}")
    report = {k: v for k, v in back.report.items() if k not in ("rollback_error", "rollback_errors")}
    report.update(aliases_dropped=dropped, rollback_warnings=back.warnings, rollback_job_id=ctx.job_id)
    for w in back.warnings:
        ctx.log(f"warning: {w}")
    _attempt(ctx, "the switch report", lambda: switch_state.set_report(rt.db, sw.id, report))
    _attempt(ctx, "the switch state rolled_back",
             lambda: switch_state.set_state(rt.db, sw.id, "rolled_back", phase="rolled-back"))
    _attempt(ctx, "the switch.rolled_back activity", lambda: activity.record(
        rt.db, actor="system", action="switch.rolled_back", target=sw.from_app,
        detail={"switch_id": sw.id, "to": sw.to_app, "warnings": len(back.warnings)}))
    ctx.log(f"rolled back {sw.to_app} -> {sw.from_app}; {sw.to_app}'s config is parked until finalized")


def _rollback_locks(rt: Any, sw: switch_state.Switch) -> list[str]:
    ids = sorted({sw.from_app, sw.to_app, *reconcile.consumers_of(rt, sw.to_app)})
    return ["network", *(f"app:{a}" for a in ids), *shared_vpn.lock_names(rt, ids)]


def _rollback_job(ctx: JobContext, p: dict[str, Any]) -> None:
    """Run the rollback, then refresh the watchers' tiles (``to`` left and ``from`` came back)."""
    from stackhull.lifecycle import watchers  # watchers imports hookctx, which imports this

    before = set(records.installed_apps(ctx.runtime.db))
    try:
        _rollback(ctx, p)
    finally:
        with ctx.shielded():
            watchers.after_change(ctx, before)


def _rollback(ctx: JobContext, p: dict[str, Any]) -> None:
    rt = ctx.runtime
    sw = _row_for(rt, p)
    consumers = reconcile.consumers_of(rt, sw.to_app)  # before the unlink drops their rows
    with ctx.locked(*_rollback_locks(rt, sw)):  # released before the relink, which locks each link itself
        back = _rollback_preflight(ctx, switch_state.get(rt.db, sw.id) or sw)  # re-read under the locks
        _rollback_core(ctx, back)
    with ctx.shielded():
        _rolled_back(ctx, back, [] if back.noop else consumers)
    ctx.check_cancel()


# -- finalize (WP-221, D28) ---------------------------------------------------------------------------------


def parked_side(sw: switch_state.Switch) -> str:
    """Return the app whose data a finalize deletes: ``from`` while parked, ``to`` once rolled back."""
    return sw.to_app if sw.state == "rolled_back" else sw.from_app


def finalize_phrase(sw: switch_state.Switch) -> str:
    """Return the typed confirmation of a finalize: ``FINALIZE <the parked app>``."""
    return f"FINALIZE {parked_side(sw)}"


def _unpin(rt: Any, set_id: str) -> bool:
    with rt.db.transaction() as conn:
        return conn.execute("UPDATE backups SET pinned = 0 WHERE id = ? AND pinned != 0", (set_id,)).rowcount > 0


def _retire_secrets(rt: Any, app_id: str) -> list[str]:
    """Delete the parked app's own secrets (names only are returned and logged)."""
    names = [m.name for m in rt.secrets.list() if m.owner_app == app_id or m.name.startswith(f"{app_id}.")]
    return [n for n in names if rt.secrets.delete(n)]


HOLDS_DATA = ("parked", "interrupted", "running", "rolling_back", "rolled_back")


def _same_path(a: str | os.PathLike[str], b: str | os.PathLike[str]) -> bool:
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


def _claimed_by(rt: Any, sw: switch_state.Switch, side: str, path: str) -> list[int]:
    """Return the other switches that still rely on ``side``'s data at ``path`` (a finalize must not delete it)."""
    out = []
    for o in switch_state.list_(rt.db):
        if o.id == sw.id or o.state not in HOLDS_DATA:
            continue
        claims = []
        if o.from_app == side and o.retained_path:
            claims.append(o.retained_path)
        if o.to_app == side:
            to_path = o.report.get("to_retained_path") if isinstance(o.report, dict) else None
            if not to_path:
                try:
                    to_path = str(_roots(rt, o.from_app, o.to_app)[1])
                except Exception:  # an app that left the catalog: compare what the row holds only
                    to_path = None
            if to_path:
                claims.append(to_path)
        if any(switch_paths.inside(c, path) or switch_paths.inside(path, c) for c in claims):  # nested counts too
            out.append(o.id)
    return out


def _purge_path(rt: Any, side: str, stored: str | None) -> str | None:
    """Return what a finalize deletes: ``side``'s whole app root when the row recorded it or a dir below it.

    The app root holds every config mount without an override (BetterDesk's ``server`` and ``console``), so a
    row that recorded only one mount's dir still clears the rest. Anything else is passed on unchanged and
    ``purge_retained`` refuses it.
    """
    if not stored:
        return stored
    try:
        root = switch_paths.app_root(rt, side)
    except Exception:  # an app that left the catalog: only what the row holds
        return stored
    return str(root) if switch_paths.inside(stored, root) else stored


def _kept_overrides(rt: Any, side: str) -> list[str]:
    """Return ``side``'s config mount sources outside its app root (``mount_sources``): a finalize keeps them."""
    try:
        return [str(x) for x in switch_paths.outside_root(rt, side)]
    except Exception:
        return []


def _finalize_job(ctx: JobContext, p: dict[str, Any]) -> None:
    from stackhull.lifecycle.remove import purge_retained  # a peer of this module

    rt = ctx.runtime
    sw = _row_for(rt, p)
    side = parked_side(sw)
    with ctx.locked(f"app:{side}"):
        sw = switch_state.get(rt.db, sw.id) or sw
        if sw.state not in FINALIZE_FROM:
            raise LifecycleError(f"switch {sw.id} is {sw.state}; only a parked or rolled back switch can be finalized")
        if parked_side(sw) != side:  # a rollback ran while this job waited: the parked app changed
            raise LifecycleError(f"switch {sw.id} changed while the finalize waited; nothing is deleted, retry it")
        if p.get("app") is not None and p.get("app") != side:  # the route's typed phrase named this app
            raise LifecycleError(f"switch {sw.id} parks {side}, not {p.get('app')}; nothing is deleted")
        if side in records.installed_apps(rt.db):
            raise LifecycleError(f"{side} is installed again: its config is not parked; nothing is deleted")
        path = _purge_path(rt, side, sw.retained_path if sw.state == "parked" else sw.report.get("to_retained_path"))
        if path and (others := _claimed_by(rt, sw, side, path)):
            raise LifecycleError(f"switch {', '.join(map(str, others))} still relies on {side}'s config at {path}; "
                                 "nothing is deleted")  # fmt: skip
        ctx.step("finalize: config")
        deleted = purge_retained(rt, side, path) if path else False
        ctx.log(f"{'deleted' if deleted else 'found no'} parked config of {side}")
        kept = _kept_overrides(rt, side)
        for where in kept:
            ctx.log(f"kept {where}: an operator mount_sources dir of {side}, never deleted by Stackhull; remove it by hand")
        ctx.step("finalize: snapshot")
        sets = [sw.snapshot_id] if sw.state == "parked" else [sw.to_snapshot_id, sw.snapshot_id]
        unpinned = [s for s in sets if s and _unpin(rt, s)]
        ctx.step("finalize: secrets")
        retired = _retire_secrets(rt, side)
        ctx.log(f"retired {len(retired)} secret(s) of {side}")
        with ctx.shielded():
            report = {**sw.report, "finalized": {"app": side, "config_deleted": deleted, "unpinned": unpinned,
                                                 "secrets_retired": retired, "job_id": ctx.job_id,
                                                 "kept_mount_sources": kept}}  # fmt: skip
            switch_state.set_report(rt.db, sw.id, report)
            switch_state.set_state(rt.db, sw.id, "finalized", phase="finalized")
            activity.record(rt.db, actor="operator", action="switch.finalized", target=side,
                            detail={"switch_id": sw.id, "config_deleted": deleted, "unpinned": unpinned,
                                    "secrets_retired": len(retired)})  # fmt: skip
    ctx.log(f"finalized switch {sw.id}: {side}'s parked data is gone; aliases are kept")


# -- expiry (WP-221) ----------------------------------------------------------------------------------------


expired = switch_state.window_expired  # one rule for the sweep, the doctor, the preview and the API


def expiry_sweep(rt: Any) -> None:
    """Daily: mark each parked switch past its window once (report and activity). Deletes nothing (D28)."""
    for sw in switch_state.list_(rt.db, state="parked"):
        if expired(sw.window_end) and not sw.report.get("window_expired_at"):
            switch_state.set_report(rt.db, sw.id, {**sw.report, "window_expired_at": _iso(datetime.now(UTC))})
            activity.record(rt.db, actor="system", action="switch.window_expired", target=sw.from_app,
                            detail={"switch_id": sw.id, "window_end": sw.window_end})  # fmt: skip


def register_schedule(scheduler: Any) -> None:
    """Schedule the daily expiry mark (a few minutes of jitter)."""
    from stackhull.core.scheduler import Daily

    scheduler.register(EXPIRY, Daily("05:25", jitter=600), expiry_sweep)


register_kind(ROLLBACK_KIND, _rollback_job, locks=lambda p, rt: [])  # _rollback_job locks
register_kind(FINALIZE_KIND, _finalize_job, locks=lambda p, rt: [])  # _finalize_job locks
