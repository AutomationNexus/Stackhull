"""What needs the operator: one read-only, cached list built from facts Stackhull already stores (WP-332).

Each source is a function ``fn(ctx) -> list[Item]`` registered under a name; ``collect`` runs them one after another,
turns a raising source into one fixed-text ``source.error`` item, sorts and counts. Nothing here writes a row, a file
or a container, takes ``network`` or an ``app:*`` lock, or asks the network: every Docker call sits inside the 15 s
cache. A later WP adds a source by calling ``register(name, fn)`` from its own module; this core is not edited.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from stackhull.core.db import now_iso
from stackhull.core.logsetup import warn_limited
from stackhull.core.hoststats import SystemReader
from stackhull.core.redaction import redact
from stackhull.lifecycle import records, stack_net, status

log = logging.getLogger(__name__)

TTL_S = 15.0
SEVERITIES = ("critical", "warning", "info")
_clock: Callable[[], float] = time.monotonic  # test seam
_STALE_BACKUP = timedelta(hours=48)  # twice the daily schedule
_JOB_WINDOW = timedelta(hours=24)
_UPDATE_KINDS = frozenset({"update.apply", "update.rollback"})  # their mid-flight cut-off has its own item
# a queued job older than this means the workers are held by something that is not finishing
_QUEUE_STALL = timedelta(minutes=30)


@dataclass(frozen=True)
class Item:
    """One thing that needs attention (the API's ``AttentionItem``)."""

    id: str
    kind: str
    severity: str
    title: str
    detail: str
    app_id: str | None = None
    since: str | None = None
    action: tuple[str, str] | None = None  # (label, path starting with "/")

    def doc(self) -> dict[str, Any]:
        """Return the JSON shape; text that may carry stored or Docker text passes through ``redact``."""
        return {"id": self.id, "kind": self.kind, "severity": self.severity, "title": redact(self.title),
                "detail": redact(self.detail), "app_id": self.app_id, "since": self.since,
                "action": None if self.action is None else {"label": self.action[0], "to": self.action[1]}}  # fmt: skip


@dataclass(frozen=True)
class Ctx:
    """What a source gets: the runtime and the time of this build."""

    rt: Any
    now: datetime
    memo: dict[str, Any] = field(default_factory=dict)  # facts shared by the sources of one build


Source = Callable[[Ctx], list[Item]]
_SOURCES: dict[str, Source] = {}
_CACHE: dict[str, Any] = {"at": None, "doc": None}
_LOCK = threading.Lock()
_GEN = 0  # bumped by every finished build


def register(name: str, fn: Source) -> None:
    """Register a source; an existing name is replaced."""
    _SOURCES[name] = fn


def _dt(text: Any) -> datetime | None:
    try:
        d = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _first_line(text: Any, n: int = 200) -> str:
    """Redact first (a secret straddling the cut would otherwise survive half-masked), then cut."""
    return (redact(str(text or "")).strip().splitlines() or [""])[0][:n]


def _since(ts: Any) -> str | None:
    """Return ``ts`` unless it is empty or the daemon's never-started zero time."""
    return None if not ts or str(ts).startswith("0001-") else str(ts)


# -- Docker-backed sources -------------------------------------------------------------------------------------------


def _busy(rt: Any) -> set[str]:
    rows = rt.db.connection().execute(
        "SELECT DISTINCT app_id FROM jobs WHERE status IN ('queued','running') AND app_id IS NOT NULL")
    return {r["app_id"] for r in rows}


def _app_containers(ctx: Ctx) -> dict[str, list[Any]]:
    """Return the managed containers by app: one daemon list per build, shared by both app sources."""
    from stackhull.docker.controller import MANAGED_LABEL, label_value
    from stackhull.net.ports import APP_LABEL

    if "containers" not in ctx.memo:
        try:
            by_app: dict[str, list[Any]] = {}
            for c in ctx.rt.docker.list_containers({MANAGED_LABEL: "true"}, all=True):
                # a container rendered before the carve-out carries the predecessor's label only (adoption)
                if app := label_value(c.labels, APP_LABEL):
                    by_app.setdefault(app, []).append(c)
            ctx.memo["containers"] = by_app
        except Exception as exc:  # both sources report the same failure without a second daemon call
            ctx.memo["containers"] = exc
    got = ctx.memo["containers"]
    if isinstance(got, Exception):
        raise got
    return got


def _app_state(rt: Any, app_id: str, containers: list[Any]) -> tuple[str, list[Any]]:
    skip: frozenset[str] = frozenset()
    for m in rt.registry.all():
        if m.id == app_id:
            from stackhull.lifecycle import health

            skip = health.nonessential(m)
    rows = [{"Name": c.name, "State": c.state} for c in containers]
    return status._state(rows, skip), [c for c in containers if c.name not in skip] or containers


def _last_stop_time(rt: Any, app_id: str) -> str | None:
    job = status._last_job(rt.db, app_id)
    if job and (job["kind"].endswith("stop") or job["status"] == "failed"):
        return job["finished_at"]
    return None


def _app_sources(ctx: Ctx, want: str) -> list[Item]:
    rt = ctx.rt
    by_app = _app_containers(ctx)
    busy = _busy(rt)
    out: list[Item] = []
    for app_id in records.installed_apps(rt.db):
        if app_id in busy or not records.wants_running(rt.db, app_id):
            continue
        state, judged = _app_state(rt, app_id, by_app.get(app_id, []))
        act = ("Open app", f"/apps/{app_id}")
        if want == "exited" and state in ("stopped", "absent"):
            out.append(Item(f"app.exited:{app_id}", "app.exited", "critical", f"{app_id} is not running",
                            f"{app_id} should be running but its containers are {state}.", app_id,
                            _last_stop_time(rt, app_id), act))  # fmt: skip
        elif want == "unhealthy":
            sick = [c for c in judged if c.state == "running" and c.health == "unhealthy"]
            if state == "partial" or sick:
                since = _since((sick or [c for c in judged if c.state != "running"])[0].started_at)
                detail = "Some containers are down." if state == "partial" else "A container reports unhealthy."
                out.append(Item(f"app.unhealthy:{app_id}", "app.unhealthy", "warning", f"{app_id} is unhealthy",
                                detail, app_id, since, act))  # fmt: skip
    return out


def _app_unhealthy(ctx: Ctx) -> list[Item]:
    return _app_sources(ctx, "unhealthy")


def _app_exited(ctx: Ctx) -> list[Item]:
    return _app_sources(ctx, "exited")


def _vpn_namespace(ctx: Ctx) -> list[Item]:
    from stackhull.lifecycle import shared_vpn

    if not shared_vpn.deployed(ctx.rt):  # no member: no daemon inspect at all
        return []
    stuck = shared_vpn.stuck_members(ctx.rt) or []
    return [Item(f"vpn.namespace:{a}", "vpn.namespace", "critical", f"{a} lost the VPN tunnel",
                 f"{a} is not attached to the live VPN tunnel.", a, None, ("Open VPN settings", "/settings/vpn"))
            for a in sorted(stuck)]  # fmt: skip


def _vpn_tunnel(ctx: Ctx) -> list[Item]:
    """Report a running shared tunnel whose health check reads ``unhealthy`` once, not once per member.

    ``starting`` is deliberately silent: a tunnel that is still starting while it boots is normal, and the member
    source reports apps that are actually off the tunnel. A stopped tunnel stays the boot check's concern.
    """
    from stackhull.apps import vpn
    from stackhull.lifecycle import shared_vpn

    if not shared_vpn.deployed(ctx.rt):  # no member uses it: nothing to warn about
        return []
    state = ((ctx.rt.docker.inspect_container(vpn.SHARED_CONTAINER) or {}).get("State") or {})
    if not state.get("Running") or (state.get("Health") or {}).get("Status") != "unhealthy":
        return []
    return [Item("vpn.tunnel", "vpn.tunnel", "warning", "Shared VPN tunnel is unhealthy",
                 "The shared VPN tunnel is running but its health check reports unhealthy; apps routed through "
                 "it may lose connectivity.", None, None, ("Open apps", "/apps"))]  # fmt: skip


def _docker_unreachable(ctx: Ctx) -> list[Item]:
    """Report a lost Docker daemon as an alarm, from the one episode state the scheduler tick also feeds.

    ``collect`` records each ``DockerUnavailable`` (and each daemon answer) in :mod:`stackhull.lifecycle.docker_watch`
    before this source runs, and the background tick keeps it current without a panel; a build that reaches Docker
    again ends the episode. The ``docker_unreachable`` event is emitted once, as the episode opens.
    """
    from stackhull.lifecycle import docker_watch

    if not docker_watch.down():
        return []
    return [Item("docker.unreachable", "docker.unreachable", docker_watch.severity(), "Docker daemon is unreachable",
                 "Containers could not be checked; monitoring is degraded.", None, None,
                 ("Open the doctor", "/system/doctor"))]  # fmt: skip


# -- database and file sources ---------------------------------------------------------------------------------------


def _job_failed(ctx: Ctx) -> list[Item]:
    conn = ctx.rt.db.connection()
    cutoff = (ctx.now - _JOB_WINDOW).isoformat(timespec="seconds").replace("+00:00", "Z")
    groups: dict[tuple[str, str | None], list[Any]] = {}
    for r in conn.execute("SELECT id, kind, app_id, finished_at, error FROM jobs WHERE status = 'failed'"
                          " AND finished_at >= ? ORDER BY id", (cutoff,)):  # fmt: skip
        groups.setdefault((r["kind"], r["app_id"]), []).append(r)
    out = []
    for (kind, app_id), rows in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        later = conn.execute(
            "SELECT 1 FROM jobs WHERE kind = ? AND app_id IS ? AND status = 'succeeded' AND id > ? LIMIT 1",
            (kind, app_id, rows[-1]["id"])).fetchone()  # fmt: skip
        if later:
            continue
        err = _first_line(rows[-1]["error"])
        n = len(rows)
        detail = f"{n} failed in the last 24 hours" + (f"; latest: {err}" if err else "")
        query = {"status": "failed", "kind": kind, **({"app_id": app_id} if app_id else {})}  # the Jobs page filters
        out.append(Item(f"job.failed:{kind}:{app_id or ''}".rstrip(":"), "job.failed", "warning", f"{kind} failed",
                        detail, app_id, min(r["finished_at"] for r in rows),
                        ("Open jobs", f"/jobs?{urlencode(query)}")))  # fmt: skip
    return out


def _jobs_interrupted(ctx: Ctx) -> list[Item]:
    """Report jobs a manager stop or restart cut off, grouped by (kind, app) like ``_job_failed``.

    A queued system job of a replayable kind runs again at the next start and never lands here; what does is an
    operator's queued action, a job that had already started, or a row too old or too redacted to run again. A
    later success of the same kind for the same app clears the group; an interrupted update is also cleared by a
    later successful rollback (the advised way out), never the other way round: an update that found nothing to do
    still succeeds. A started update or rollback
    of an app that ``update.interrupted`` reports is left to that item (one warning, whose advice is a rollback).
    Any other one is reported here: one that died before it left a restore point open, or a rollback of an applied
    update.
    """
    from stackhull.core.jobs import RETRIABLE
    from stackhull.core.redaction import MASK

    conn = ctx.rt.db.connection()
    cutoff = (ctx.now - _JOB_WINDOW).isoformat(timespec="seconds").replace("+00:00", "Z")
    groups: dict[tuple[str, str | None], list[Any]] = {}
    try:
        restoring = _interrupted_updates(ctx)
    except Exception:  # the update item cannot tell: list every row here rather than hide one
        restoring = {}
    for r in conn.execute("SELECT id, kind, app_id, params_json, started_at, finished_at FROM jobs"
                          " WHERE status = 'interrupted' AND finished_at >= ? ORDER BY id", (cutoff,)):  # fmt: skip
        if r["kind"] in _UPDATE_KINDS and r["started_at"] and r["app_id"] in restoring:
            continue  # ``update.interrupted`` reports this app: it says to roll back, not to retry
        groups.setdefault((r["kind"], r["app_id"]), []).append(r)
    out = []
    for (kind, app_id), rows in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        clears = [kind, "update.rollback"] if kind == "update.apply" else [kind, kind]  # one way only
        later = conn.execute(
            "SELECT 1 FROM jobs WHERE kind IN (?, ?) AND app_id IS ? AND status = 'succeeded' AND id > ? LIMIT 1",
            (*clears, app_id, rows[-1]["id"])).fetchone()  # fmt: skip
        if later:
            continue
        n = len(rows)
        lost = ("it had started, so part of its work may be done and part not"
                if rows[-1]["started_at"]
                else "it had not started, so none of its work was done")  # fmt: skip
        if not rows[-1]["started_at"] and any(r["started_at"] for r in rows[:-1]):
            lost += "; an earlier one had started, so its work may be partial"
        masked = MASK in str(rows[-1]["params_json"])  # its stored copy is redacted: a retry would run the mask
        again = ("Retry it from the Jobs page" if kind in RETRIABLE and not masked
                 else "Repeat the action that started it")  # fmt: skip
        detail = (f"{n} interrupted by a manager stop or restart in the last 24 hours; latest: {lost}. "
                  f"{again} if it is still wanted.")  # fmt: skip
        query = {"status": "interrupted", "kind": kind, **({"app_id": app_id} if app_id else {})}
        out.append(Item(f"jobs.interrupted:{kind}:{app_id or ''}".rstrip(":"), "jobs.interrupted", "warning",
                        f"{kind} was interrupted", detail, app_id, min(r["finished_at"] for r in rows),
                        ("Open jobs", f"/jobs?{urlencode(query)}")))  # fmt: skip
    return out


def _jobs_stalled(ctx: Ctx) -> list[Item]:
    """Report the oldest queued job once it waits past :data:`_QUEUE_STALL`, with what holds the workers."""
    conn = ctx.rt.db.connection()
    oldest = conn.execute("SELECT kind, created_at FROM jobs WHERE status = 'queued' ORDER BY created_at, id LIMIT 1"
                          ).fetchone()  # fmt: skip
    if oldest is None or not oldest["created_at"]:
        return []
    since = _parse(oldest["created_at"])
    if since is None:
        return []
    waited = ctx.now - since
    if waited < _QUEUE_STALL:
        return []
    running = conn.execute("SELECT kind, started_at FROM jobs WHERE status = 'running' ORDER BY started_at, id"
                           ).fetchall()  # fmt: skip
    minutes = int(waited.total_seconds() // 60)
    if not running:
        held = "no job is running"
    else:
        # a long job is not a fault: say how long it has run, so the operator can judge it before acting
        started = _parse(running[0]["started_at"])
        run_min = int((ctx.now - started).total_seconds() // 60) if started else None
        held = f"{running[0]['kind']} has been running" + (f" for {run_min} minutes" if run_min is not None else "")
        if len(running) > 1:
            held += f" (with {', '.join(r['kind'] for r in running[1:])})"
    detail = (f"A {oldest['kind']} job has waited {minutes} minutes to start while {held}; if that job normally "
              f"takes this long, this clears when it finishes.")  # fmt: skip
    return [Item("jobs.stalled", "jobs.stalled", "warning", "Jobs are waiting to start", detail, None,
                 oldest["created_at"], ("Open jobs", "/jobs?status=running"))]


def _jobs_overdue(ctx: Ctx) -> list[Item]:
    """Report a running job past the limit its kind declares; it clears by itself once the job stops running.

    Only the time the job worked counts: the waits for a lock its log records (it runs, but another job holds what
    it needs) are left out, so a job queued behind a long backup is not called overdue.
    """
    from stackhull.core.jobs import DEADLINES_S, lock_wait_s

    runner = getattr(ctx.rt, "runner", None)
    out = []
    for row in ctx.rt.db.connection().execute(
            "SELECT id, kind, app_id, started_at FROM jobs WHERE status = 'running' ORDER BY id"):  # fmt: skip
        limit = DEADLINES_S.get(row["kind"])
        if limit is None:
            continue
        started = _parse(row["started_at"])
        if started is None:
            continue
        ran = (ctx.now - started).total_seconds()
        if ran < limit:
            continue
        try:  # the log is read only for a job already past its limit by the wall clock
            waited = lock_wait_s(runner.read_log(row["id"])[0], ctx.now) if runner is not None else 0.0
        except OSError:
            waited = 0.0
        ran -= waited
        if ran < limit:
            continue
        minutes, expected = int(ran // 60), limit // 60
        who = f"App {row['app_id']} has" if row["app_id"] else "This job has"
        lock = f" (not counting {int(waited // 60)} minutes waiting for a lock)" if waited >= 60 else ""
        if runner is None:
            advice = "If it is stuck, cancel it where it runs."
        elif runner.runs_here(row["id"]):
            advice = "If it is stuck, cancel it from the Jobs page; the job stops at its next step."
        else:
            advice = ("It runs in another process (a command-line run), so the Jobs page cannot cancel it; "
                      "if it is stuck, stop that command.")  # fmt: skip
        detail = f"{who} worked {minutes} minutes{lock}, past its expected limit of {expected} minutes. {advice}"
        out.append(Item(f"jobs.overdue:{row['id']}", "jobs.overdue", "warning",
                        f"Job {row['id']} ({row['kind']}) has run past its expected time", detail,
                        row["app_id"], _since(row["started_at"]), ("Open jobs", "/jobs")))  # fmt: skip
    return out


def _interrupted_updates(ctx: Ctx) -> dict[str, dict[str, Any]]:
    """Return the installed apps with an open interrupted-update restore point, by app id, once per build.

    ``update.interrupted`` reports exactly these, and ``jobs.interrupted`` leaves their started update rows to it,
    so the two sources read one answer and cannot drift apart.
    """
    from stackhull.updates import apply  # inside: updates imports lifecycle

    if "interrupted_updates" not in ctx.memo:
        found: dict[str, dict[str, Any]] = {}
        for app_id in sorted(records.installed_apps(ctx.rt.db)):
            snap = apply.interrupted_restore_point(ctx.rt, app_id)
            if snap is not None:
                found[app_id] = snap
        ctx.memo["interrupted_updates"] = found
    return ctx.memo["interrupted_updates"]


def _update_interrupted(ctx: Ctx) -> list[Item]:
    """Report each installed app whose newest update stopped mid-flight and was not restored since.

    The manager died during the update, or while the update's rollback put the old version back, so the stack on
    disk, the config and the containers may be any mix of the two while the database still names the old one.
    Nothing restores it on its own. The item is exactly ``--rollback``'s source being an open interrupted snapshot
    (``apply.interrupted_restore_point``): a rollback, a later update that applies or a redeploy that succeeds
    clears it (a backup restore does not: it puts back the config only), as does the stack being back on its
    recorded render before any rollback started.
    """
    out = []
    for app_id, snap in _interrupted_updates(ctx).items():
        job = snap.get("job_id")
        how = "was being rolled back when the manager stopped" if snap.get("outcome") == "rolling_back" \
            else "stopped before it finished"  # fmt: skip
        detail = (f"The update of {app_id}{f' (job {job})' if job else ''} {how}, so the app may "
                  f"run a mix of the old and new version. Restore the previous version with "
                  f"`cs update {app_id} --rollback`, or Roll back on the app's Actions tab.")  # fmt: skip
        out.append(Item(f"update.interrupted:{app_id}", "update.interrupted", "warning",
                        f"Update of {app_id} was interrupted", detail, app_id, snap.get("created_at"),
                        ("Open app", f"/apps/{app_id}")))  # fmt: skip
    return out


def _parse(value: Any) -> datetime | None:
    """Parse a stored ISO timestamp; anything unreadable is ``None``."""
    try:
        when = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return when.replace(tzinfo=UTC) if when.tzinfo is None else when


def _update_available(ctx: Ctx) -> list[Item]:
    from stackhull.updates import policy

    rt = ctx.rt
    installed = set(records.installed_apps(rt.db))
    rows = rt.db.connection().execute(
        "SELECT DISTINCT app_id FROM updates WHERE"
        " (available_digest IS NOT NULL AND available_digest IS NOT held_digest)"
        " OR (available_tag IS NOT NULL AND available_tag IS NOT held_tag)")  # fmt: skip
    apps = {r["app_id"] for r in rows} & installed
    apps = {a for a in apps if policy.profile_of(rt, a) in policy.ANNOUNCING}  # a manual or pinned app stays quiet
    if not apps:
        return []
    manual = status._manual_only(rt, apps)  # every offer is one the schedule never applies
    safe = {a for a in apps - manual if policy.profile_of(rt, a) == "safe"}  # the schedule applies them
    off = apps - manual - safe  # offers the schedule would take, on apps whose auto-update is off
    n = len(apps)
    detail = (f"{n} app{' has' if n == 1 else 's have'} an update"
              f" \u2014 {len(safe)} auto, {len(manual)} manual only, {len(off)} auto-update off")
    return [Item("update.available", "update.available", "info", "App updates available", detail, None, None,
                 ("Review updates", "/settings/updates"))]  # fmt: skip


def _selfupdate_available(ctx: Ctx) -> list[Item]:
    from stackhull.updates import selfupdate

    latest = selfupdate.peek_latest()
    if not selfupdate.newer(latest):
        return []
    return [Item("selfupdate.available", "selfupdate.available", "info", "Stackhull update available",
                 f"Version {latest} is available.", None, None, ("Open self-update", "/system/self-update"))]  # fmt: skip


def _selfupdate_failed(ctx: Ctx) -> list[Item]:
    from stackhull.updates import selfupdate

    rows = selfupdate.all_results(ctx.rt.paths)
    if not rows or rows[-1].get("state") not in ("failed", "rolled_back"):
        return []
    doc = rows[-1]
    return [Item("selfupdate.failed", "selfupdate.failed", "warning", "The last self-update did not finish",
                 f"The last self-update ended {doc['state']}.", None, _iso_ts(doc["ts"]),
                 ("Open self-update", "/system/self-update"))]  # fmt: skip


def _iso_ts(ts: Any) -> str:
    """Return a result file's compact ``YYYYMMDDTHHMMSSZ`` stem in the ISO form the other kinds use."""
    try:
        return datetime.strptime(str(ts), "%Y%m%dT%H%M%SZ").strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return str(ts)


def _cert_expiring(ctx: Ctx) -> list[Item]:
    from stackhull.certs.store import CertStore

    out = []
    for row in CertStore(ctx.rt).rows():
        until = _dt(row.get("not_after")) if row.get("not_after") else None
        if until is None or row.get("staging") or (row.get("version") or 0) <= 0:
            continue
        left = until - ctx.now
        if left >= timedelta(days=14):
            continue
        crit = left < timedelta(days=3)
        days = max(left.days, 0)
        detail = "The certificate has expired." if left <= timedelta(0) else f"Expires in {days} day(s)."
        if row.get("last_error"):
            detail += f" Last renewal error: {_first_line(row['last_error'])}"
        out.append(Item(f"cert.expiring:{row['name']}", "cert.expiring", "critical" if crit else "warning",
                        f"Certificate {row['name']} is expiring", detail, None, row.get("not_after"),
                        ("Open domain settings", "/settings/domain")))  # fmt: skip
    return out


def _backup_stale(ctx: Ctx) -> list[Item]:
    """Whole-host sets only (``scope = 'all'``): a per-app snapshot (app switch, Stalwart upgrade) is not a backup."""
    rt = ctx.rt
    if rt.settings.backups.schedule is None:
        return []
    conn = rt.db.connection()
    last = conn.execute("SELECT ts, status FROM backups WHERE scope = 'all' ORDER BY ts DESC LIMIT 1").fetchone()
    if last is None:
        return []
    good = conn.execute("SELECT ts FROM backups WHERE scope = 'all' AND status IN ('ok','partial')"
                        " ORDER BY ts DESC LIMIT 1").fetchone()  # fmt: skip
    when = _dt(good["ts"]) if good else None
    if last["status"] == "failed":
        detail = "The newest backup failed."
    elif when and ctx.now - when > _STALE_BACKUP:  # whatever the newest row says (a full disk leaves 'incomplete')
        detail = "No backup has completed in the last 48 hours."
    else:
        return []
    return [Item("backup.stale", "backup.stale", "warning", "Backups need attention", detail, None,
                 good["ts"] if good else None, ("Open backups", "/settings/backups"))]  # fmt: skip


def _disk_low(ctx: Ctx) -> list[Item]:
    path = ctx.rt.settings.paths.data_root
    got = SystemReader().disk(str(path))
    if not got or got[0] <= 0:
        return []
    total, free = got
    pct = (total - free) * 100 / total
    if pct < 90:
        return []
    return [Item("disk.low:data", "disk.low", "critical" if pct >= 95 else "warning", "Data disk is almost full",
                 f"The data disk is {pct:.0f}% full.", None, None, ("Open storage", "/settings/storage"))]  # fmt: skip


def _net_segment(ctx: Ctx) -> list[Item]:
    db = ctx.rt.db
    phase = stack_net.phase(db)
    if phase in stack_net.NO_PHASE:
        return []
    failed = db.connection().execute("SELECT COUNT(*) FROM net_segmentation WHERE status = 'failed'").fetchone()[0]
    act = ("Open network settings", "/settings/network")
    if failed or phase == "partial":
        return [Item("net.segment", "net.segment", "warning", "Network segmentation incomplete",
                     f"{failed} app(s) failed to move to their stack network." if failed
                     else "The segmentation job finished partly.", None, None, act)]  # fmt: skip
    if phase == "pending" and records.installed_apps(db):
        return [Item("net.segment", "net.segment", "info", "Network segmentation pending",
                     "Installed apps have not moved to per-stack networks yet.", None, None, act)]
    return []


for _n, _f in (("app.unhealthy", _app_unhealthy), ("app.exited", _app_exited), ("vpn.namespace", _vpn_namespace),
               ("vpn.tunnel", _vpn_tunnel),
               ("job.failed", _job_failed), ("update.available", _update_available),
               ("selfupdate.available", _selfupdate_available), ("selfupdate.failed", _selfupdate_failed),
               ("cert.expiring", _cert_expiring), ("backup.stale", _backup_stale), ("disk.low", _disk_low),
               ("net.segment", _net_segment), ("docker.unreachable", _docker_unreachable),
               ("jobs.stalled", _jobs_stalled), ("jobs.overdue", _jobs_overdue),
               ("jobs.interrupted", _jobs_interrupted), ("update.interrupted", _update_interrupted)):  # fmt: skip
    register(_n, _f)


# -- the registry run and the cache ----------------------------------------------------------------------------------


def _check(item: Any) -> dict[str, Any]:
    """Return the item's JSON shape, or raise when it breaks the contract (the source then becomes ``source.error``)."""
    if not isinstance(item, Item) or item.severity not in SEVERITIES:
        raise TypeError("bad attention item")
    if not all(isinstance(x, str) for x in (item.id, item.kind, item.title, item.detail)):
        raise TypeError("bad attention item text")
    if not all(x is None or isinstance(x, str) for x in (item.app_id, item.since)):
        raise TypeError("bad attention item text")
    if item.action is not None and not (len(item.action) == 2 and all(isinstance(x, str) for x in item.action)
                                        and item.action[1].startswith("/")):  # fmt: skip
        raise TypeError("bad attention action")
    return item.doc()


def collect(rt: Any, *, now: datetime | None = None) -> dict[str, Any]:
    """Run every source once, serially; return ``generated_at``, the sorted ``items`` and the ``counts``.

    A ``DockerUnavailable`` is reported once by the ``docker.unreachable`` source instead of one ``source.error``
    row per daemon-backed source, and it feeds the daemon episode the background tick also drives.
    """
    from stackhull.docker.controller import DockerUnavailable
    from stackhull.lifecycle import docker_watch

    ctx = Ctx(rt, now or datetime.now(UTC))
    docs: list[dict[str, Any]] = []
    daemon = _SOURCES.get("docker.unreachable")  # last: it reports the episode the checks below record
    daemon_down = False
    daemon_errors = False  # any DockerUnavailable this build, even one after the list answered

    def failed(name: str, exc: Exception) -> None:
        warn_limited(log, f"attention:{name}", "attention source %s failed: %s", name,
                     redact(f"{type(exc).__name__}: {exc}"))  # fmt: skip

    def source_error(name: str) -> dict[str, Any]:
        return Item(f"source.error:{name}", "source.error", "info", f"Could not check {name}",
                    "This check failed; see the manager log.").doc()  # fmt: skip

    for name, fn in list(_SOURCES.items()):
        if fn is daemon:
            continue
        try:
            docs.extend([_check(i) for i in fn(ctx)])  # all of a source's items or none
        except Exception as exc:  # a source must never take the route down
            failed(name, exc)
            # the daemon is down only when the container list itself failed; another call's DockerUnavailable after
            # a list that answered (a one-off inspect error) is that source's own error, not an episode step
            listed = isinstance(ctx.memo.get("containers"), dict)
            daemon_errors = daemon_errors or isinstance(exc, DockerUnavailable)
            if isinstance(exc, DockerUnavailable) and daemon is not None and not listed:
                if not daemon_down:
                    docker_watch.note_down()  # one episode step per build, not one per failing source
                daemon_down = True
                continue  # the one daemon-down item reports it
            docs.append(source_error(name))
    if daemon is not None:
        if not daemon_errors and isinstance(ctx.memo.get("containers"), dict):
            # the daemon answered every call this build: any episode ends. A build where the list answered but a
            # later call could not reach it neither opens nor ends one, so a slow daemon does not flap the episode.
            docker_watch.note_ok()
        try:
            docs.extend([_check(i) for i in daemon(ctx)])
        except Exception as exc:  # it runs outside the loop, so it keeps the same guarded contract
            failed("docker.unreachable", exc)
            docs.append(source_error("docker.unreachable"))
    docs.sort(key=lambda d: (SEVERITIES.index(d["severity"]), d["kind"], d["id"]))
    counts = {s: sum(1 for d in docs if d["severity"] == s) for s in SEVERITIES}
    return {"generated_at": now_iso(), "items": docs, "counts": counts}


def attention(rt: Any) -> dict[str, Any]:
    """Return the document, at most 15 s old.

    The lock is held while building, so callers queue behind one build. A caller that queued while a build ran gets
    that build's document (the generation moved) instead of building again; otherwise it serves a fresh cache or
    rebuilds. The cache time is taken before the build starts.
    """
    global _GEN
    seen = _GEN
    with _LOCK:
        if _GEN != seen and _CACHE["doc"] is not None:
            return _CACHE["doc"]
        at = _CACHE["at"]
        if at is None or _clock() - at >= TTL_S:
            started = _clock()
            doc = collect(rt)
            _CACHE.update(doc=doc, at=started)
            _GEN += 1
        return _CACHE["doc"]


def reset_cache() -> None:
    """Forget the cached document and any daemon-down episode (tests)."""
    from stackhull.lifecycle import docker_watch

    with _LOCK:
        _CACHE.update(at=None, doc=None)
        docker_watch.reset()
