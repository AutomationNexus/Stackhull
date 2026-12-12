"""Step 0, preconditions (MIGRATION section 5): confirmation, disk, write probes, backup, snapshot.

``confirm`` is the one function part d's API route and CLI verb both call before submitting the
job. The step itself then checks space, runs the write probes the dry-run could only infer, takes
the pinned manager backup and the v1 snapshot. Nothing before the backup changes v1 or Docker.
"""

from __future__ import annotations

import os
import shutil
import time
from datetime import UTC, datetime, timedelta
from collections.abc import Collection
from pathlib import Path
from typing import Any

from stackhull.backups.archive import measure
from stackhull.backups.run import list_sets, run_backup
from stackhull.migrate import mount_policy, space
from stackhull.core.checks import CheckContext
from stackhull.migrate.apply import REPORT_USED, RUN_IN_PROGRESS, Env, Step, StepError
from stackhull.migrate.reports import get_report, latest_report
from stackhull.migrate.snapshot import live_labels, prune, reclaimable, take_snapshot
from stackhull.net.network import adopt_network
from stackhull.net.preflight import check_bridge_host
from stackhull.storage.preflight import check_hardlink, check_root_squash

PHRASE = "migrate cognitivesystems"
MAX_REPORT_AGE = timedelta(hours=1)
HEADROOM = space.SNAPSHOT_HEADROOM
BACKUP_TIMEOUT = 3600.0
_FINISHED = ("succeeded", "failed", "cancelled", "interrupted")


class Refused(Exception):
    """The apply confirmation failed; ``code`` is stable for the API and CLI to map."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def confirm(
    db: Any, *, admin: bool, reauthed: bool = False, local_token: bool = False,
    phrase: str | None = None, yes: bool = False, report_id: str | None = None,
    now: datetime | None = None, unfinished: str | None = None, used: Collection[str] = (),
) -> dict[str, Any]:  # fmt: skip
    """Check the four apply conditions and return the stored report to apply, or raise ``Refused``.

    The caller is an admin who re-authenticated, or the local token; the phrase typed (or passed
    with ``--confirm``) is exactly ``PHRASE``; ``--yes`` never counts; the report is younger than
    an hour and has no blockers.

    ``unfinished`` is the report id of a ``running``/``stopped`` run (WP-117). The age limit is for
    starting a run: a resume uses that run's own report whatever its age, because the host has already
    moved on from what any dry-run could re-check, and the steps redo their own checks. Another report
    is refused until the run is resumed or rolled back.

    ``used`` is the report id of every earlier run (``ledger.used_report_ids``, WP-123): a report
    starts one run only, so after a rollback (or an applied or finalized run) the same report is
    refused with ``report_used`` and the operator runs the dry-run again. A resume is not affected.
    """
    if yes:
        raise Refused("yes_refused", "--yes is refused: type the confirmation phrase")
    if not (local_token or (admin and reauthed)):
        raise Refused("auth", "applying a migration needs an admin who just re-authenticated")
    if (phrase or "").strip() != PHRASE:
        raise Refused("phrase", f"type the phrase: {PHRASE}")
    if unfinished is not None:
        if report_id and report_id != unfinished:
            raise Refused("run_in_progress", RUN_IN_PROGRESS)
        resumed = get_report(db, unfinished)
        if resumed is None:
            raise Refused("no_report", "the report of the unfinished run is not stored: roll back first")
        return resumed
    report = get_report(db, report_id) if report_id else latest_report(db)
    if report is None:
        raise Refused("no_report", "run the dry-run first")
    try:
        made = datetime.fromisoformat(str(report["generated_at"]))
    except (KeyError, ValueError):
        raise Refused("report_stale", "the dry-run report has no usable timestamp") from None
    if made.tzinfo is None:
        made = made.replace(tzinfo=UTC)
    if (now or datetime.now(UTC)) - made >= MAX_REPORT_AGE:
        raise Refused("report_stale", "the dry-run report is older than 1 hour: run the dry-run again")
    if report["id"] in used:
        raise Refused("report_used", REPORT_USED)
    if report.get("blockers"):
        raise Refused("blockers", f"the dry-run report has {len(report['blockers'])} blocker(s)")
    return report


def _candidate(env: Env) -> Any:
    """Build the settings the migration will end with, read-only from the plan (not persisted)."""
    cur, plan = env.rt.settings, env.plan
    paths = cur.paths.model_copy(update={k: plan["settings"][k] for k in ("config_root", "data_root")
                                         if plan.get("settings", {}).get(k)})  # fmt: skip
    return cur.model_copy(update={
        "paths": paths, "network": adopt_network(plan["network"]["name"], env.rt.docker),
    })  # fmt: skip


def real_probes(env: Env) -> dict[str, tuple[bool, str]]:
    """Run WP-07's chown probe, the real hardlink test and WP-06's bridge-to-host probe."""
    ctx = CheckContext(_candidate(env), env.rt.docker, env.rt.paths, env.rt.bootstrap.port, env.rt.host)
    out = {}
    for name, fn in (("root_squash", check_root_squash), ("hardlink", check_hardlink),
                     ("bridge_host", check_bridge_host)):  # fmt: skip
        res = fn(ctx)
        out[name] = (res is None or res.status != "fail", "ok" if res is None else res.status)
    return out


def backup_pinned(env: Env, label: str = "pre-migration") -> str:
    """Take a pinned backup (``pre-migration``, or ``pre-finalize``) and return its set id.

    ``run_backup`` returns an already-running job's id without pinning it, so: wait for that job
    to finish, then check a new pinned set exists; if not, run our own pinned backup once more.
    The job's actor is ``system`` (``core.jobs.ACTORS`` is a closed set); the label names the migration.
    """
    rt, say = env.rt, env.ctx.log
    before = {s["id"] for s in list_sets(rt) if s["pinned"]}
    for attempt in (1, 2):
        job_id = run_backup(rt, pinned=True, label=label, actor="system")
        deadline = time.monotonic() + BACKUP_TIMEOUT
        while rt.runner.get(job_id).status not in _FINISHED:
            env.ctx.check_cancel()
            if time.monotonic() > deadline:
                raise StepError("backup_timeout")
            time.sleep(1.0)
        fresh = [s for s in list_sets(rt) if s["pinned"] and s["id"] not in before and s["status"] == "ok"]
        if fresh:
            return fresh[0]["id"]
        err = getattr(rt.runner.get(job_id), "error", None)
        say(f"backup attempt {attempt} produced no new pinned set" + (f": {err}" if err else ""))
    raise StepError("backup_failed", f"the pinned {label} backup failed" + (f": {err}" if err else ""))


def _free(path: Any) -> int:
    return shutil.disk_usage(path).free


def _dev(path: str) -> int:
    return os.stat(path).st_dev


def backup_target(rt: Any) -> Path:
    """Return ``backups.target``, or ``<state>/backups`` where the backup job writes without one."""
    paths = getattr(getattr(rt, "settings", None), "paths", None)
    target = getattr(paths, "backup_target", None)
    return Path(target) if target else Path(rt.paths.root) / "backups"


def disk_check(env: Env) -> list[tuple[Path, int]]:
    """Measure the whole run in full (MIGRATION section 5 step 0) and refuse it with the numbers if it does not fit.

    The check covers the snapshot, both pinned backups and their headroom, as the dry-run reported
    them. The older rolled-back snapshots it returns count as free; ``do`` removes them only once the
    run fits.
    """
    rt, led = env.rt, env.ledger
    m = space.Measure()
    snap = max(int(env.report.get("snapshot_estimate_bytes") or 0), space.snapshot_bytes(env.plan, rt.registry, m))
    include_db = bool(getattr(getattr(getattr(rt, "settings", None), "backups", None), "include_manager_db", True))
    backups = space.backup_bytes(Path(rt.paths.root), env.plan, rt.registry, include_db, m)
    try:
        found = reclaimable(rt.paths.root, lambda: live_labels(rt.docker), current=led.run_dir)
    except Exception:  # labels unreadable: nothing may be pruned
        found = []
    own = measure(led.run_dir / "v1")[0]  # a retried step 0 replaces its own snapshot first
    v = space.verdict(snap, backups, state_dir=rt.paths.root, target=backup_target(rt), free=env.seams.free_bytes or _free,
                      dev=_dev, reclaim=own + sum(n for _, n in found))  # fmt: skip
    led.note("disk", v)
    if not v["ok"]:
        why = space.explain(v)
        env.ctx.log(f"not enough disk space: {why}")
        raise StepError("disk_space", f"{why}; {space.FIX}")
    return found


def do(env: Env) -> None:
    """Root mounts, disk, write probes, pinned backup, v1 snapshot; a failure here changes nothing.

    The root-mount check runs first, on every attempt (a resumed run re-runs a failed step 0 whole).
    """
    led, say, sm = env.ledger, env.ctx.log, env.seams
    mount_policy.require_roots_unchanged(env)  # WP-169: before anything is measured, probed or written
    found = disk_check(env)
    probes = (sm.probes or real_probes)(env)
    led.note("probes", {k: v[1] for k, v in sorted(probes.items())})
    bad = sorted(k for k, v in probes.items() if not v[0])
    if bad:
        say(f"write probes failed: {', '.join(bad)}")
        raise StepError(f"probe_{bad[0]}")
    if found:  # older rolled-back runs' snapshots: superseded by this run's own (WP-129)
        led.note("pruned", [{"run": p.parent.name, "bytes": n} for p, n in found])
        prune(found, say)
    led.note("backup_set", (sm.backup or backup_pinned)(env))
    idx = take_snapshot(env.plan, led.run_dir, docker=env.rt.docker, registry=env.rt.registry, log=say)
    led.set_images(idx.images)
    led.note("snapshot", {"containers": len(idx.containers), "networks": len(idx.networks),
                          "configs": sum(map(len, idx.configs.values())), "bytes": idx.bytes,
                          "cert_output": idx.cert_output.get("status")})  # fmt: skip


STEP = Step("s0", "preconditions", do, None, pre_lock=True)
