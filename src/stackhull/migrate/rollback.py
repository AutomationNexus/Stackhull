"""Rollback: put v1 back until finalize (MIGRATION section 6, WP-40 part d).

The ledger is walked backwards over every step that started (``done``, ``failed`` or left ``running``)
and each undo runs. Step 5 goes app by app in reverse: ``compose down`` of ``cs-<id>`` (never ``-v``), the
v1 containers started or recreated with ``--pull never`` and re-probed (part b's ``cutover.restore``; a container
that was unhealthy in v1 before the migration is held to its step 1 baseline, WP-134). Step 6's
undo recreates v1's edge from the snapshot even when step 10 removed it. Before v1's Plex starts, its
``customCertificate*`` prefs go back to step 0's values (``plex_prefs``, WP-136). Step 2 has no undo of its own, so
the settings it changed are reset here from ``facts.prior_settings``. Ownership (D19), the network (R14),
imported secrets and certs, the backup and the snapshot stay. An undo that fails is logged and the walk
goes on; the run is then left as it was so the rollback can be run again. Names and counts only (S1).
Before v1's Stalwart starts, the keys step 5's ``configure`` set in its ``config.toml`` go back to step 0's
values (``stalwart_config``, WP-138). After the walk, v1's cert dumper output dir goes back to step 0's copy once the
recreated dumper has settled, and the cert consumers restart onto it (``cert_output``, WP-183, RISKS R71); a failure
there is reported like a failed undo (``cert_output``) and the rollback can be run again.
"""

from __future__ import annotations

from typing import Any

from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.systemd import Systemd
from stackhull.lifecycle import alloc, edge as lifecycle_edge, records
from stackhull.migrate import cert_output, cutover, edge, plex_prefs, stalwart_config
from stackhull.migrate.apply import LOCKS, STEPS, Env, Seams, StepError
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.reports import get_report
from stackhull.migrate.steps import s05_cutover, s08_links
from stackhull.migrate.steps.s07a_ownership import CHANGE_LIST
from stackhull.migrate.v1_reader import HostEnv

KIND = "migrate.rollback"
PHRASE = "roll back migration"
ALLOWED = ("stopped", "applied")
UNDOABLE = ("done", "failed", "running")
CUT_OVER = (*cutover.OPEN, "healthy", "configured")


class RollbackRefused(Exception):
    """The rollback cannot start; ``code`` is ``no_run``, ``not_allowed`` or ``running``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _forget(rt: Any, app_id: str) -> None:
    """Drop the manager's record and port/address rows of an app v1 has taken back."""
    if records.get_app(rt.db, app_id) is not None:
        records.mark_removed(rt.db, app_id)
    alloc.release_app(rt.db, app_id)


def _undo_apps(env: Env) -> None:
    """Restore v1 for every app the cutover touched, last app first; an app that stays down fails the step."""
    bad = []
    for app in reversed(s05_cutover._apps(env)):
        aid = app["app_id"]
        if env.ledger.data["apps"].get(aid, {}).get("state") not in CUT_OVER:
            continue
        env.ctx.check_cancel()
        with env.ctx.locked(f"app:{aid}"):
            if aid == "crossseed":  # step 5's configure split v1's own config.js in place (WP-118)
                s08_links.restore_config_js(env)
            if aid == plex_prefs.APP:  # step 6's cert hook set Stackhull's prefs in v1's own Preferences.xml (WP-136)
                cutover.targets(env, app)  # first: with no restore path cs-plex stays up, as before
                plex_prefs.restore(env, app)
            if aid == stalwart_config.APP:  # step 5's configure set Stackhull's keys in v1's own config.toml (WP-138)
                cutover.targets(env, app)  # first: with no restore path cs-stalwart stays up, as before
                stalwart_config.restore(env, app)
            if not cutover.restore(env, app, cutover.targets(env, app)):
                bad.append(aid)
                continue
            _forget(env.rt, aid)
        env.ledger.set_app(aid, "reverted")
    if bad:
        raise StepError("restore_failed", ", ".join(bad))


def _undo_edge(env: Env) -> None:
    if not edge.restore_edge(env):
        raise StepError("restore_failed", "edge")
    _forget(env.rt, lifecycle_edge.TRAEFIK)


def _undo_settings(env: Env) -> None:
    """Reset what step 2 changed: network (adopted, extras), paths and the domain."""
    prior = env.ledger.data["facts"].get("prior_settings")
    for group in ("network", "paths", "edge") if prior else ():
        env.rt.store.update(group, prior[group], actor="system")


def _undo(env: Env, step_id: str) -> None:
    step = next(s for s in STEPS if s.id == step_id)
    {"s2": _undo_settings, "s5": _undo_apps, "s6": _undo_edge}.get(step_id, step.undo or (lambda _e: None))(env)


def _restore_cert_output(env: Env) -> bool:
    """Put v1's cert output dir back after its dumper was recreated (WP-183); False (logged, checklisted) on failure."""
    env.ctx.step("restore v1's cert output")
    try:
        cert_output.restore(env)
    except cert_output.CertOutputError as exc:  # each failed dir is logged and checklisted by name already
        env.ctx.log(f"cert output: restore failed ({exc.code}); see the checklist, then run the rollback again")
        return False
    except Exception as exc:  # never aborts the rollback; recorded like a failed undo
        env.ctx.log(f"cert output: restore failed ({type(exc).__name__}); see the checklist")
        env.ledger.add_checklist("v1's cert output could not be restored: copy it back from the run's "
                                 f"v1/{cert_output.SNAP_DIR}/ (see v1/{cert_output.MANIFEST}), then run the rollback again")
        return False
    return True


def summary(led: Ledger) -> dict[str, Any]:
    """Return what stays behind: ownership counts per root, the change list path and the config tarball names."""
    tars = led.run_dir / "v1" / "configs"
    return {
        "ownership": led.data["ownership"], "ownership_list": str(led.run_dir / CHANGE_LIST),
        "config_tarballs": sorted(p.name for p in tars.glob("*.tar.gz")) if tars.is_dir() else [],
    }


def run_rollback(
    rt: Any, ctx: Any, *, systemd: Systemd | None = None, host: HostEnv | None = None, seams: Seams | None = None,
    report: dict[str, Any] | None = None,
) -> Ledger:  # fmt: skip
    """Undo the newest run; the run becomes ``rolled_back`` only when every undo worked."""
    led = Ledger.newest(rt.paths.root)
    if led is None:
        raise RollbackRefused("no_run", "there is no migration to roll back")
    if led.state not in ALLOWED and led.state != "running":
        raise RollbackRefused("not_allowed", f"the migration is {led.state}; nothing to roll back")
    report = report or get_report(rt.db, led.data["report_id"]) or {"plan": {}}
    env = Env(rt, ctx, report, led, systemd or Systemd(), host or HostEnv(), seams or Seams())
    failed = []
    with ctx.locked(*LOCKS):
        for step in reversed(STEPS):
            if led.step(step.id)["state"] not in UNDOABLE:
                continue
            ctx.check_cancel()
            ctx.step(f"undo {step.id} {step.title}")
            try:
                _undo(env, step.id)
            except Exception as exc:  # recorded; the walk goes on
                failed.append(step.id)
                ctx.log(f"step {step.id}: undo failed ({getattr(exc, 'code', type(exc).__name__)})")
                continue
            led.set_step(step.id, "reverted", led.step(step.id)["error"])
        if not _restore_cert_output(env):  # last: after every v1 container, the dumper too, is back (WP-183)
            failed.append(cert_output.SNAP_DIR)
        if failed:
            led.add_checklist(f"rollback incomplete ({', '.join(failed)}): fix it and run the rollback again")
            raise StepError("rollback_incomplete", ", ".join(failed))
        out = summary(led)
        led.note("rollback", out)
        for label, o in sorted(out["ownership"].items()):
            ctx.log(f"ownership {label}: {o['changed']} entries stay 911:911 (v1 runs as root, so this is safe)")
        ctx.log(f"ownership change list (manual revert): {out['ownership_list']}")
        ctx.log(f"config tarballs (manual last resort, not restored): {', '.join(out['config_tarballs']) or 'none'}")
        led.set_state("rolled_back")
    return led


def busy(rt: Any) -> bool:
    """Return True while a migration job is queued or running."""
    rows = rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE kind LIKE 'migrate.%' AND kind != 'migrate.dryrun' "
        "AND status IN ('queued','running') LIMIT 1").fetchone()
    return rows is not None


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    run_rollback(ctx.runtime, ctx)


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
