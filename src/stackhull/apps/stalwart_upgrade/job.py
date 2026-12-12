"""The Stalwart upgrade (WP-215e): P0 preflight, P1-P5, and the rollback (``action=rollback``).

The job kind is ``app.generation_upgrade`` (WP-233a, ``provider`` wires ``_upgrade`` and ``_rollback``); the old
``stalwart.upgrade`` kind is retired. The locks ``app:stalwart`` and ``network`` are taken inside the job
(``ctx.locked``, as ``app.switch`` does), so a rollback after the cutover can release them while
``backup.restore`` takes ``app:stalwart`` itself.
"""

from __future__ import annotations

from typing import Any

from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import UpgradeRefused
from stackhull.apps.stalwart_upgrade import preflight as pf
from stackhull.apps.stalwart_upgrade import steps
from stackhull.core import redaction
from stackhull.core.jobs import JobContext
from stackhull.lifecycle.hookctx import run_phase

LOCKS = ("app:stalwart", "network")
AFTER_CUTOVER = ("cutover", "verify", "rollback")
ALIVE = ("queued", "running")


Refused = UpgradeRefused  # the preflight (or the rollback's own check) refused; ``code`` is the first refusal's


def check(rt: Any) -> pf.Report:
    """Run P0 and raise ``Refused`` with every refusal and its fix."""
    rep = pf.preflight(rt)
    if not rep.ok:
        raise Refused(rep.refusals[0].code, "; ".join(f"{r.message} (fix: {r.fix})" for r in rep.refusals))
    return rep


def _alive(db: Any, job_id: int | None) -> bool:
    """Return True while the job that owns a row is still queued or running."""
    if job_id is None:
        return False
    r = db.connection().execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return r is not None and r[0] in ALIVE


def stuck_before_cutover(row: dict[str, Any]) -> bool:
    """Return True for a ``running`` row whose job died before the cutover (the exact cleanup applies)."""
    return row["state"] == "running" and row["phase"] not in AFTER_CUTOVER


def rollback_target(rt: Any) -> dict[str, Any]:
    """Return the row a manual rollback acts on, or raise ``Refused``.

    A ``running`` row whose job is no longer queued or running (the process died: the runner marks that job
    ``interrupted``) can be rolled back too (S7): before the cutover by the exact cleanup, after it through the
    restore. While its job is alive the rollback refuses.
    """
    row = su.latest(rt.db)
    if row is not None and row.get("finalized_at"):
        raise Refused("finalized", "the Stalwart upgrade is finalized: its snapshot was released, so it can no "
                                   "longer be rolled back")  # fmt: skip
    if row is not None and row["state"] == "running":
        if _alive(rt.db, row["job_id"]):
            raise Refused("running", "the Stalwart upgrade job is still running: wait for it to finish")
        if stuck_before_cutover(row):
            return row
    if row is None or row["state"] not in ("done", "failed", "restore_needed", "running") or not row["snapshot_id"]:
        raise Refused("nothing_to_roll_back", "no finished or failed Stalwart upgrade with a snapshot to roll back")
    if row["phase"] not in AFTER_CUTOVER:
        raise Refused("before_cutover", "that upgrade never reached the cutover; 0.15.5 is unchanged")
    return row


def _upgrade(ctx: JobContext) -> None:
    rt = ctx.runtime
    ctx.step("preflight")
    rep = check(rt)
    d = _dirs(rt, rep.data_dir)
    password = steps.admin_password(rt)
    failure: BaseException | None = None
    expect: dict[str, Any] = {}
    roles_note = ""
    with ctx.locked(*LOCKS):
        late = pf.recheck(rt)  # S6: another job may have moved Stalwart between P0 and the locks
        if late:
            raise Refused(late[0].code, "; ".join(f"{r.message} (fix: {r.fix})" for r in late))
        steps.wipe_stale(d)
        row = su.create(rt.db, ctx.job_id)
        before: str | None = None  # the 0.15 dir proof, taken once 0.15.5 is stopped (S5)
        try:
            ctx.step("P1 snapshot")
            su.update(rt.db, row, phase="snapshot")
            set_id = _snapshot(ctx)
            images = steps.running_images(rt)
            su.update(rt.db, row, snapshot_id=set_id, images=images)
            g1_images = steps.cutover_images(rt)  # resolved before the cutover: a registry failure rolls back exactly
            ctx.step("P1 dump the 0.15 config")
            expect = steps.p1_dump(ctx, d, password)
            su.update(rt.db, row, counts=su.counts(expect))  # N9: numbers only, the names stay in memory
            ctx.step("P1 stop Stalwart 0.15.5")
            _lifecycle().stop_app(ctx, su.APP)
            before = steps.tree_hash(d.live)
            ctx.step("P2 0.15 -> 0.16.27 on a copy")
            su.update(rt.db, row, phase="convert")
            steps.p2_convert(ctx, d)
            ctx.step("P3 0.16 -> 1.x (stalwart-migrate)")
            su.update(rt.db, row, phase="migrate")
            steps.p3_migrate(ctx, d)
        except BaseException as exc:
            ctx.log(f"failed before the cutover ({_why(exc)}); rolling back exactly")
            with ctx.shielded():
                su.update(rt.db, row, phase="rollback")
                same = steps.rollback_before(ctx, d, before)
                why = f"rolled back before the cutover ({_why(exc)})"
                if same is False:
                    snap = (su.get(rt.db, row) or {}).get("snapshot_id")
                    su.update(rt.db, row, state="restore_needed",
                              verdict=f"{why}; the 0.15 dir CHANGED while Stalwart was stopped, so 0.15.5 was not "
                                      f"restarted: restore {snap} with 'cs stalwart upgrade --rollback'")  # fmt: skip
                else:
                    su.update(rt.db, row, state="rolled_back",
                              verdict=f"{why}; " + ("the 0.15 dir is unchanged" if same else
                                                    "0.15.5 was not stopped yet and nothing was written to its dir"))  # fmt: skip
            raise
        try:
            ctx.step("P4 cutover to 1.2.x")
            su.update(rt.db, row, phase="cutover")
            steps.p4_cutover(ctx, g1_images)
            ctx.step("P5 verify")
            su.update(rt.db, row, phase="verify")
            problems = [redaction.redact(p) for p in steps.p5_verify(ctx, password, expect)]
            if problems:
                raise steps.UpgradeError("verify failed: " + "; ".join(problems))
            roles_note = _roles(ctx)
        except BaseException as exc:  # every failure after the cutover rolls back
            failure = exc
    if failure is not None:
        with ctx.shielded():
            _after(ctx, d, row, set_id, images, f"failed after the cutover ({_why(failure)})")
        raise failure
    steps.drop_work(d)
    su.update(rt.db, row, state="done",
              verdict=f"Stalwart 1.2.x: {len(expect['accounts'])} account(s) and {len(expect['dkim'])} DKIM "
                      f"selector(s) as on 0.15; snapshot {set_id} kept (pinned) for a rollback{roles_note}")  # fmt: skip
    ctx.log("upgraded to Stalwart 1.2.x")


def _roles(ctx: JobContext) -> str:
    """Run Stalwart's role-permission step once the cutover verified (WP-348a), best effort; return the verdict note.

    ``previous={}`` leaves it to the marker, so a step the verify's link sync already ran is a no-op. A failure is a
    warning line and the hook's own ``hook.failed`` row; it is never a reason to roll the cutover back (that loses
    the mail received since). The returned note (empty on success) goes on the verdict so the row says it (L3).
    """
    try:
        res = run_phase(ctx, su.APP, "post_update", {}, mode="update")
        if res.status in ("failed", "timeout"):
            why = redaction.redact(res.message) or res.status
            ctx.log(f"warning: the role-permission step did not run ({why})")
            return f"; role permissions NOT migrated: {why}"
    except Exception as exc:  # nothing here may undo a verified cutover
        why = redaction.redact(f"{type(exc).__name__}: {exc}")
        ctx.log(f"warning: the role-permission step did not run ({why})")
        return f"; role permissions NOT migrated: {why}"
    return ""


def _after(ctx: JobContext, d: steps.Dirs, row: int, set_id: str, images: dict[str, Any], why: str) -> None:
    rt = ctx.runtime
    su.update(rt.db, row, phase="rollback")
    try:
        steps.rollback_after(ctx, d, set_id, LOCKS, images)
    except BaseException as exc:
        su.update(rt.db, row, state="restore_needed",
                  verdict=f"{why}; the restore of {set_id} failed ({_why(exc)}): run "
                          f"'cs stalwart upgrade --rollback' again or restore {set_id} by hand")  # fmt: skip
        raise
    su.update(rt.db, row, state="rolled_back",
              verdict=f"{why}; restored {set_id}: mail received on 1.x since the cutover is lost")


def _rollback(ctx: JobContext) -> None:
    rt = ctx.runtime
    ctx.step("check")
    row = rollback_target(rt)
    d = _dirs(rt, pf.data_dir(rt))
    if stuck_before_cutover(row):
        ctx.log("the upgrade job died before the cutover; rolling back exactly")
        with ctx.shielded(), ctx.locked(*LOCKS):
            su.update(rt.db, row["id"], phase="rollback")
            steps.rollback_before(ctx, d, None)
            su.update(rt.db, row["id"], state="rolled_back",
                      verdict="the upgrade job died before the cutover: its work dir and g1 store are removed and "
                              "0.15.5 is started (the 0.15 dir was not re-proven)")  # fmt: skip
        return
    with ctx.shielded():
        _after(ctx, d, row["id"], row["snapshot_id"], row["images"], "rolled back by the operator")


def _dirs(rt: Any, live: str | None) -> steps.Dirs:
    try:
        return steps.Dirs.at(live or "", rt.settings.paths.config_root)
    except steps.UpgradeError as exc:
        raise Refused("data_dir", f"{exc} (fix: redeploy Stalwart, or remove a symlinked upgrade work dir)") from None


def _why(exc: BaseException) -> str:
    return redaction.redact(str(exc)) or type(exc).__name__


def _snapshot(ctx: JobContext) -> str:
    from stackhull.backups import run

    return run.snapshot_app(ctx, su.APP, label=su.LABEL, pinned=True)


def _lifecycle() -> Any:
    from stackhull.lifecycle import redeploy

    return redeploy
