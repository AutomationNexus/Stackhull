"""The manual rollback of the last self-update.

One step back only: the venv the last successful update replaced is kept (``selfupdate._prune``), and so is
that update's pre-swap copy of ``cs.db`` (``selfupdate/<ts>/cs.db``). A rollback swaps ``current`` back to
the previous venv. When the update's new version migrated the database (the live ``schema_version`` lists
an id the backup does not), the old version would refuse that database (``DatabaseTooNew``), so the
pre-update copy is restored, after the live database is backed up under the rollback's own id.

It is refused (409, with the reason) when a later change cannot be undone by putting the old database back.
Without a database restore: an app install or removal, an app switch, an app generation upgrade or a v1
migration since the update (``RISKY_JOBS``). With one ("Refuse if risky"): any job whose kind
is not in the ``SAFE_JOBS`` allowlist (read-only probes and daemon-start or scheduled hooks a restore redoes)
and whose ``CONDITIONALLY_SAFE`` predicate finds a change in its activity rows (the reason lists the kinds, with
the predicate's reason for a conditional one), and any change
to the security state since the update (the admin row, TOTP, recovery codes, a revoked session), which a
restore would bring back. Otherwise the operator is told how many jobs and activity rows a restore would
lose, and that settings changed since the update are reverted. The same kind and lock as the update run it
(``system.self_update``, ``action: rollback``), and the same detached finisher, started from the running
(newer) venv, which knows rollbacks. The finisher checks every refusal again right before it stops the unit;
one that fires ends the rollback ``failed`` with nothing touched. A rollback whose old version does not come
up healthy is undone: the newer venv and the live database come back. Its activity is ``system.self_rollback``.

A job kind is normally harmless to forget because the normal path restores the pre-update database, which takes
the job's ledger rows with it: a forgetting only matters when the database is kept (an update that migrated
nothing). There, a kind the old code cannot run is harmless: ``net.grant_expire`` writes only
to ``net_grants`` / the grant ties a tool holds, none of which a 1.6.x database has a handler or a table for, so
an inherited ``job.net.grant_expire.start`` row is only history and its next run (whose kind the old code never
submits) never touches Docker. ``net.stack_reconcile`` is not safe in that sense and stays ``REVERTIBLE``:
its run leaves apps on the ``cs-<stack>`` networks a 1.6.x host cannot see, so the rollback reverts them first.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from stackhull import __version__
from stackhull.core import activity, naming
from stackhull.core import paths as state_paths
from stackhull.core.db import Database
from stackhull.core.jobs import JobContext
from stackhull.core.paths import StatePaths, ensure_dir
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core.unit import UNIT_NAME
from stackhull.updates import selftest, selfupdate

log = logging.getLogger(__name__)

ACTION = "rollback"
# Jobs whose effects outlive a database restore (containers, volumes, a v1 host): a rollback after one is
# refused. The job runner records ``job.<kind>.start`` for every job, and activity is append-only.
RISKY_JOBS: dict[str, str] = {
    "job.app.install.start": "an app was installed",
    "job.app.remove.start": "an app was removed",
    "job.app.switch.start": "an app switch ran",
    "job.app.switch.rollback.start": "an app switch was rolled back",
    "job.app.switch.finalize.start": "an app switch was finalized",
    "job.app.generation_upgrade.start": "an app generation upgrade ran",
    "job.stalwart.upgrade.start": "an app generation upgrade ran",
    "job.migrate.apply.start": "a v1 migration ran",
    "job.migrate.rollback.start": "a v1 migration was rolled back",
    "job.migrate.finalize.start": "a v1 migration was finalized",
    "job.app.close_ports.start": "an app stopped publishing its legacy host ports",  # the layout changed
}
# Job kinds whose run since the update a DATABASE RESTORE may forget: they only read (probes, checks) or
# re-derive from the database and the live host what they record, so the restored database is reconverged by
# their next run. Every other kind refuses a restoring rollback; when in doubt, a kind is not here.
SAFE_JOBS = frozenset({
    "system.self_update",  # the update itself, a later try that failed before its swap, this rollback
    "health.sweep",  # reports only, never restarts
    "net.forward_check",  # probes the forwards, records forward.* activity
    "vpn.ipv6_watch",  # detection only
    "vpn.verify",  # read-only leak checks
    "update.check",  # advisory registry HEADs into the updates table
    "system.drift_check",  # report, never fix
    "auth.login_check",  # runs an app's login_check hook (check mode)
    "credentials.verify",  # one read-only login per secret, the verdict recorded
    "mounts.reconcile",  # reads the database's intent, writes only the mount-hold file; reconverges
    # the daemon-start and scheduled housekeeping every update restart runs (a rollback was always refused)
    "cert.safety_net",  # never issues; its only possible database write is a status flip the next run redoes
    "jobs.prune",  # trims finished jobs
    "edge.reconcile",  # re-renders derived edge files from the database
    "app.pcd_check",  # judges profilarr's mirror by outcome; records the verdict the next run redoes
    # the net-grant expiry drafts no Docker layout of its own. A restored 1.6.x database has no
    # ``net_grants`` table and 1.6.x registers no such kind, so the row a restore forgets is only history; a live
    # grant join cannot outlive the segmentation revert that a ``net.segment`` / ``net.stack_reconcile`` row
    # already forces before a 1.6.x swap.
    "net.grant_expire",
})
# the stack-network jobs are not safe as they stand (the restored DB and 1.6.1 know nothing of the
# ``cs-<stack>`` networks the apps run on), but the rollback can undo them first (``segment.revert``). They are
# dropped from the refusal when the caller is about to revert; a strict refusal still lists them. ``net.stack_reconcile`` stays
# here (not in ``SAFE_JOBS``) for that reason: it is the revert, not a whitelist, that makes
# its run forgettable. ``net.segment.retry`` is not a job kind, only the schedule that submits ``net.segment``.
REVERTIBLE = frozenset({"net.segment", "net.stack_reconcile"})
SEGMENT_RUNS = ("job.net.segment.start", "job.net.stack_reconcile.start")
SEGMENT_MIGRATION = 2110  # 2110_stack_networks.sql: a backup without it is a pre-segmentation (1.6.x) database
SEGMENT_NOT_REVERTED = "the stack-network migration has not been reverted"
SEGMENT_REVERT_WARNING = ("the stack-network migration is reverted first: every app is recreated on the shared "
                          "network (short downtime per app)")


# ``DISTINCT +action``: the planner would otherwise walk ``idx_activity_action_id`` end to end to avoid the DISTINCT
# sort; this way the ``ts`` range on ``idx_activity_ts_action`` (a covering index) bounds the scan to the
# rows since the update.
RAN_SQL = "SELECT DISTINCT +action FROM activity WHERE ts >= ? AND action LIKE 'job.%.start'"
_ROWS_SQL = "SELECT id, action, detail_json FROM activity WHERE ts >= ? AND action LIKE ? ORDER BY id"


def _rows(conn: sqlite3.Connection, since: str, *patterns: str) -> list[tuple[str, Any]]:
    """Return the ``(action, detail_json)`` activity rows since ``since`` matching any LIKE pattern, in order."""
    out: list[tuple[int, str, Any]] = []
    for pat in patterns:
        out.extend((int(r[0]), str(r[1]), r[2]) for r in conn.execute(_ROWS_SQL, (since, pat)))
    return [(a, d) for _i, a, d in sorted(out)]


def _detail(raw: Any) -> dict[str, Any] | None:
    try:
        d = json.loads(raw) if raw else {}
    except (TypeError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def _count(d: dict[str, Any], *keys: str) -> int:
    """Return the sum of the integer counts ``keys`` of ``d``; raises on a non-integer (the caller fails closed)."""
    total = 0
    for k in keys:
        v = d.get(k, 0)
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(k)
        total += v
    return total


def _login_guard_safe(conn: sqlite3.Connection, since: str) -> str | None:
    for _action, raw in _rows(conn, since, "app.auth_mode"):
        d = _detail(raw)
        if d is None or d.get("reason") == "login_off":
            return "an app's own login was found off and its edge auth changed"
    return None


def _login_policy_safe(conn: sqlite3.Connection, since: str) -> str | None:
    """``auth.login_policy`` runs at every daemon start and every 15 minutes (the NETSEG gate).

    A run that only enrolled or re-judged apps writes ``login_policy`` rows a restored database re-judges; one that
    moved an app to its own login changed the edge, which a restore would put back behind the StackHull sign-in.
    An operator's manual switch writes a reasonless ``app.auth_mode`` row too (``app_settings``), but the operator's
    choice is not an app's login being verified, so only a reasonless ``system`` row is refused.
    """
    sql = "SELECT action, detail_json, actor FROM activity WHERE ts >= ? AND action LIKE ? ORDER BY id"
    for _action, raw, actor in conn.execute(sql, (since, "app.auth_mode")):
        d = _detail(raw)
        if d is None:
            return "an app's own login was verified and its edge auth changed"
        reason = d.get("reason")
        if reason in ("own login verified", "setup finished") or (reason is None and actor == "system"):
            return "an app's own login was verified and its edge auth changed"
    return None


def _adguard_dot_safe(conn: sqlite3.Connection, since: str) -> str | None:
    if _rows(conn, since, "adguard.dot.%"):
        return "AdGuard DoT/DoQ setup changed"
    return None


def _dns_safe(conn: sqlite3.Connection, since: str) -> str | None:
    rows = _rows(conn, since, "dns.reconciled", "dns.pending_applied")
    if not rows:
        return "no recorded result (the run may have changed records)"
    for _action, raw in rows:
        d = _detail(raw)
        try:
            if d is None or _count(d, "applied", "failed") > 0:
                return "a run applied or failed DNS changes"
        except ValueError:
            return "an unreadable run result"
    if len(_rows(conn, since, "job.dns.reconcile.start")) > 1:
        # the LAN step's counts are kept for the latest run only, so an earlier run's LAN change is not provable
        return "more than one run since the update (an earlier run's LAN changes are not recorded)"
    try:  # the LAN step's counts are stored in dns_state (not in activity): the latest run only
        lan = conn.execute("SELECT value, updated_at FROM dns_state WHERE key = 'lan_last'").fetchone()
        if lan is not None and lan[0] and str(lan[1]) >= since:
            d = _detail(lan[0])
            if d is None or _count(d, "added", "removed", "adopted", "failed") > 0:
                return "a run changed the LAN rewrites"
    except (sqlite3.Error, ValueError):
        return "an unreadable LAN result"
    return None


def _links_safe(conn: sqlite3.Connection, since: str) -> str | None:
    if _rows(conn, since, "link.%"):
        return "a link changed"
    return None


def _state_value(conn: sqlite3.Connection, key: str) -> Any:
    """Return a ``net_segment_state`` value, decoded; ``None`` when it has no row."""
    row = conn.execute("SELECT value FROM net_segment_state WHERE key = ?", (key,)).fetchone()
    if row is None or row[0] is None:
        return None
    try:
        return json.loads(row[0])
    except (TypeError, ValueError):
        return str(row[0])


def _segment_safe(conn: sqlite3.Connection, since: str) -> str | None:
    """Undo a stack-network run by ``segment.revert`` when the revert marker is newer than it.

    The marker is the ISO time the revert finished (``net_segment_state.reverted``); a ``net.segment`` or
    ``net.stack_reconcile`` run after it moved apps again and the revert must run once more. No table means the
    migration never ran here, so nothing is at stake.
    """
    if not _has(conn, "net_segment_state"):
        return None
    marker = _state_value(conn, "reverted")
    marker = marker if isinstance(marker, str) and marker else None
    row = conn.execute("SELECT max(ts) FROM activity WHERE action IN (SELECT value FROM json_each(?))",
                       (json.dumps(SEGMENT_RUNS),)).fetchone()  # fmt: skip
    last = str(row[0]) if row and row[0] else None
    if marker is None or (last is not None and marker < last):
        return SEGMENT_NOT_REVERTED
    return None


def _stalwart_exchange_safe(conn: sqlite3.Connection, since: str) -> str | None:
    """Safe only while Stalwart's Exchange service is off (a restore cannot turn it back off)."""
    on = False
    for _action, raw in _rows(conn, since, "hook.stalwart.exchange"):
        d = _detail(raw)
        if d is None or not isinstance(d.get("enabled"), bool):
            return "the outcome of an Exchange toggle could not be read"
        on = d["enabled"]  # the latest row: a later disable turns it back off
    return "Stalwart's Exchange service is on: run `cs stalwart exchange disable` first" if on else None


def _vpn_boot_safe(conn: sqlite3.Connection, since: str) -> str | None:
    rows = _rows(conn, since, "job.vpn.boot_check.start", "vpn.boot_check", "vpn.boot_tunnel_down")
    pending, results = False, 0
    for action, raw in rows:  # a start row opens a check; a result row (done or tunnel down) closes it
        if action == "job.vpn.boot_check.start":
            if pending:
                return "no recorded result (a boot check started and never finished)"
            pending = True
            continue
        pending = False
        if action == "vpn.boot_check":
            results += 1
            d = _detail(raw)
            if d is None or d.get("fixed") != []:
                return "the boot check fixed a member's tunnel"
    if pending:
        return "no recorded result (a boot check started and may be mid-cascade)"
    return None if results else "no recorded result"


# Kinds that run on a schedule or at start and are a no-op unless their activity rows say otherwise: kind ->
# predicate over the activity since the update (and, for DNS, the stored LAN result), ``None``: nothing changed.
# A row a predicate cannot read counts as a change (fail closed).
CONDITIONALLY_SAFE: dict[str, Callable[[sqlite3.Connection, str], str | None]] = {
    "auth.login_guard": _login_guard_safe,
    "auth.login_policy": _login_policy_safe,
    "adguard.dot_reconcile": _adguard_dot_safe,
    "dns.reconcile": _dns_safe,
    "links.sync": _links_safe,
    "vpn.boot_check": _vpn_boot_safe,
    "stalwart.exchange": _stalwart_exchange_safe,  # only while Exchange is off
    **{kind: _segment_safe for kind in REVERTIBLE},  # safe once ``segment.revert`` has run
}
SECURITY_SQL = {  # the security state a restore would bring back (0120_auth.sql, 0530_totp.sql)
    "admin": "SELECT id, username, argon2id_hash, password_changed_at FROM admin ORDER BY id",
    "admin_totp": "SELECT id, enabled, enrolled_at FROM admin_totp ORDER BY id",  # not last_step: every login
    "admin_recovery_codes": "SELECT id, hash, used_at FROM admin_recovery_codes ORDER BY id",
}
SECURITY_CHANGED = ("security_changed: the admin password, TOTP, recovery codes or sessions changed since the "
                    "update; restoring the database would bring the old ones back")  # fmt: skip
# An installed app stored on ``sso+strict``: an older release does not know that login mode, so its edge render
# refuses the app and the edge config (and with it certificate renewal) stops. Checked on the live database whether
# or not a restore follows, so a rollback never relies on which release first knew the mode.
STRICT_LOGIN = "sso+strict"
_STRICT_SQL = "SELECT id FROM apps WHERE installed = 1 AND auth_mode = ? ORDER BY id"


def strict_login_refusal(conn: sqlite3.Connection) -> str | None:
    """Return the ``strict_login`` reason naming the installed apps stored on ``sso+strict``, else ``None``."""
    if not _has(conn, "apps"):
        return None
    ids = [str(r[0]) for r in conn.execute(_STRICT_SQL, (STRICT_LOGIN,))]
    if not ids:
        return None
    verb = "uses" if len(ids) == 1 else "use"
    return (f"strict_login: {', '.join(ids)} {verb} the {STRICT_LOGIN} login mode, which the release a rollback returns "
            "to cannot render (its edge config and certificate renewals would stop); switch each to sso+bypass or "
            "app first, signed in to the panel with PUT /api/apps/<app>/auth-mode and {\"mode\": \"sso+bypass\"} "
            "(or \"app\", which the app's Require StackHull login switch sets when turned off), then roll back")  # fmt: skip


class RollbackRefused(selfupdate.SelfUpdateError):  # the refusal shown to the operator
    """The rollback cannot run; the message says why."""


@dataclass
class Preview:
    """What a rollback would do now; ``refused_reason`` is set when it cannot run."""

    available: bool = False
    to_version: str | None = None  # the version a rollback returns to (the update's ``from``)
    from_version: str | None = None  # the running version (the update's ``to``)
    finished: float | None = None  # when the update finished (epoch seconds)
    db_restore: bool | None = None  # the pre-update database would be restored
    refused_reason: str | None = None
    changed_since: dict[str, int] | None = None  # jobs and activity rows a restore would lose
    update_ts: str | None = None
    warning: str | None = None
    segment_revert: bool = False  # the stack networks are reverted before the swap

    def out(self) -> dict[str, Any]:
        """Return the API shape."""
        return asdict(self)


def iso(ts: str) -> str:
    """``20261122T100000Z`` -> ``2026-11-22T10:00:00Z`` (the database's timestamps)."""
    return f"{ts[0:4]}-{ts[4:6]}-{ts[6:8]}T{ts[9:11]}:{ts[11:13]}:{ts[13:15]}Z"


def _iso_epoch(t: float) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def schema_ids(conn: sqlite3.Connection) -> set[int]:
    """Return the migration ids a database records."""
    if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_version'").fetchone():
        return set()
    return {int(r[0]) for r in conn.execute("SELECT version FROM schema_version")}


def backup_ids(path: Path) -> set[int] | None:
    """Return the migration ids of the backup at ``path`` (read-only, never changed); ``None``: unreadable."""
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            return schema_ids(conn)
        finally:
            conn.close()
    except (sqlite3.Error, ValueError, OSError):
        return None


def _ro(path: Path, immutable: bool) -> sqlite3.Connection:
    uri = path.resolve().as_uri() + ("?mode=ro&immutable=1" if immutable else "?mode=ro")
    return sqlite3.connect(uri, uri=True)


def _has(conn: sqlite3.Connection, table: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def security_digest(conn: sqlite3.Connection) -> str:
    """Return a stable sha256 of the admin row, TOTP state and recovery codes (a missing table is empty)."""
    h = hashlib.sha256()
    for table, sql in SECURITY_SQL.items():
        rows = [list(r) for r in conn.execute(sql)] if _has(conn, table) else []
        h.update(json.dumps([table, rows], default=str).encode())
    return h.hexdigest()


def _live_sessions(conn: sqlite3.Connection, now: str) -> set[str]:
    if not _has(conn, "sessions"):
        return set()
    return {str(r[0]) for r in conn.execute("SELECT id_hash FROM sessions WHERE expires_at > ?", (now,))}


def security_changed(live: sqlite3.Connection, backup: Path) -> bool:
    """Return True when a restore of ``backup`` would bring back other credentials or a revoked session.

    The admin row, TOTP and recovery codes compare by ``security_digest``. A session the backup holds (not
    expired) that the live database no longer has was revoked (or evicted) since: restoring would revive it.
    Sessions created since are not a change here: a restore only drops them. An unreadable backup counts.
    """
    try:
        old = _ro(backup, immutable=True)
        try:
            now = now_iso()
            return security_digest(old) != security_digest(live) or bool(
                _live_sessions(old, now) - _live_sessions(live, now))
        finally:
            old.close()
    except (sqlite3.Error, ValueError, OSError):
        return True


def now_iso() -> str:
    """Return now as the database's ISO-8601 ``Z`` text (tests replace it)."""
    return _iso_epoch(time.time())


def unsafe_kinds(conn: sqlite3.Connection, since: str, *, revertible_ok: bool = False) -> list[str]:
    """Return the job kinds that started since ``since`` and a restore may not forget (activity is append-only).

    A kind outside ``SAFE_JOBS`` and ``CONDITIONALLY_SAFE`` is listed by name; a conditional kind whose
    predicate reports a change (or raises) is listed as ``kind (reason)``. ``revertible_ok`` drops the kinds
    ``segment.revert`` undoes before the swap; every other predicate still runs.
    """
    rows = conn.execute(RAN_SQL, (since,))
    ran = {str(r[0])[4:-6] for r in rows} - SAFE_JOBS
    if revertible_ok:
        ran -= REVERTIBLE
    out = sorted(ran - CONDITIONALLY_SAFE.keys())
    for kind in sorted(ran & CONDITIONALLY_SAFE.keys()):
        try:
            why = CONDITIONALLY_SAFE[kind](conn, since)
        except (sqlite3.Error, ValueError, TypeError, KeyError):
            why = "its result could not be read"
        if why is not None:
            out.append(f"{kind} ({why})")
    return sorted(out)


def refusal(conn: sqlite3.Connection, backup: Path, uts: str, restore: bool, *,
            revertible_ok: bool = False) -> tuple[str, str] | None:  # fmt: skip
    """Return ``(code, reason)`` when a later change refuses the rollback of the update ``uts``, else ``None``.

    Without a database restore: ``RISKY_JOBS`` and the switch/generation tables (``risky_change``). With one,
    also every job kind outside ``SAFE_JOBS`` (``risky_jobs``) and a changed security state (``security_changed``).
    ``revertible_ok`` (the preview) lets the stack-network kinds through: the job reverts them first.
    Always, an installed app stored on ``sso+strict`` (``strict_login``): the operator switches it away first.
    """
    since = iso(uts)
    if restore and (kinds := unsafe_kinds(conn, since, revertible_ok=revertible_ok)):
        return "risky_jobs", (f"risky_jobs: {', '.join(kinds)} ran since the update; a database restore cannot "
                              "undo what they changed")  # fmt: skip
    if (risk := _risk(conn, since)) is not None:
        return "risky_change", f"{risk} since the update; a rollback cannot undo that"
    if (strict := strict_login_refusal(conn)) is not None:
        return "strict_login", strict
    if restore and security_changed(conn, backup):
        return "security_changed", SECURITY_CHANGED
    return None


def _risk(conn: sqlite3.Connection, since: str) -> str | None:
    row = conn.execute("SELECT action FROM activity WHERE ts >= ? AND action IN (SELECT value FROM json_each(?)) "
                       "ORDER BY id LIMIT 1", (since, json.dumps(sorted(RISKY_JOBS)))).fetchone()  # fmt: skip
    if row:
        return RISKY_JOBS[str(row[0])]
    for table, what in (("switches", "an app switch ran"), ("app_generation_upgrades", "an app generation upgrade ran")):
        exists = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
        sql = {"switches": "SELECT 1 FROM switches WHERE created_at >= ? LIMIT 1",
               "app_generation_upgrades": "SELECT 1 FROM app_generation_upgrades WHERE created_at >= ? LIMIT 1"}[table]  # fmt: skip
        if exists and conn.execute(sql, (since,)).fetchone():
            return what
    return None


def _busy(conn: sqlite3.Connection, exclude_job: int | None) -> bool:
    row = conn.execute("SELECT count(*) FROM jobs WHERE status IN ('queued','running') AND id != ?",
                       (-1 if exclude_job is None else exclude_job,)).fetchone()  # fmt: skip
    return bool(row[0])


def preview(rt: Any, opt: Path, *, running: str | None = None, exclude_job: int | None = None) -> Preview:
    """Return whether the last update can be rolled back now, to what, and what a restore would lose."""
    paths: StatePaths = rt.paths
    running = running or __version__
    p = Preview(from_version=running)
    point = selfupdate.last_ok_update(paths)
    if point is None:
        p.refused_reason = "no successful self-update to roll back"
        return p
    prev, new, uts = str(point.get("from")), str(point.get("to")), str(point["ts"])
    p.to_version, p.update_ts, p.finished = prev, uts, point.get("finished")
    if point.get("reverted"):
        p.refused_reason = f"the update to {new} was already rolled back"
        return p
    if new != running:
        p.refused_reason = f"the running version {running} is not the one the last update installed ({new})"
        return p
    p.refused_reason = _state_refusal(rt, paths, opt, prev, new, exclude_job)
    if p.refused_reason:
        return p
    conn = rt.db.connection()
    backup = paths.selfupdate / uts / naming.DB_FILE
    old_ids = backup_ids(backup)
    if old_ids is None:
        p.refused_reason = "the pre-update database backup is gone; a rollback could not undo the update's migrations"
        return p
    p.db_restore = bool(schema_ids(conn) - old_ids)
    since = _iso_epoch(backup.stat().st_mtime)  # the copy is taken right before the swap
    p.changed_since = {
        "jobs": int(conn.execute("SELECT count(*) FROM jobs WHERE created_at > ?", (since,)).fetchone()[0]),
        "activity": int(conn.execute("SELECT count(*) FROM activity WHERE ts > ?", (since,)).fetchone()[0]),
    }
    # a stack-network run after the update is undone first, so the preview may pass where refusal would not.
    # Only when the rollback lands on a version that predates segmentation: the database goes back and its copy
    # has no 2110 migration. Between two segment-aware versions nothing is reverted and the strict check applies.
    revertible = bool(p.db_restore) and SEGMENT_MIGRATION not in old_ids
    # Defensive consistency: the window is the plan timestamp, as in ``refusal`` (the finisher's strict check). The
    # two can only differ if a run starts between the plan ts and the backup copy (the backup's mtime is later),
    # which is practically unreachable (only the pre-segmentation daemon runs then), but must still agree.
    window = iso(uts)
    p.segment_revert = (revertible and bool(_rows(conn, window, *SEGMENT_RUNS))
                        and _segment_safe(conn, window) is not None)  # fmt: skip
    if (refused := refusal(conn, backup, uts, bool(p.db_restore), revertible_ok=revertible)) is not None:
        p.refused_reason = refused[1]
        return p
    p.available = True
    if p.db_restore:
        c = p.changed_since
        p.warning = (f"the update migrated the database: the pre-update copy is restored, so every setting changed "
                     f"since the update is reverted, and {c['jobs']} job(s) and {c['activity']} activity row(s) "
                     "since the update are lost (the live database is backed up first)")  # fmt: skip
    else:
        p.warning = "the database is kept as it is (the update did not migrate it)"
    if p.segment_revert:
        p.warning = f"{p.warning}; {SEGMENT_REVERT_WARNING}"
    return p


def _state_refusal(rt: Any, paths: StatePaths, opt: Path, prev: str, new: str, exclude_job: int | None) -> str | None:
    if selfupdate.in_progress(paths):
        return "a self-update or rollback is in progress"
    if selfupdate.migration_running(paths.root):
        return "a migration is running"
    if _busy(rt.db.connection(), exclude_job):
        return "a job is queued or running; try again when it has finished"
    installed = selfupdate.installed_version(opt)
    if installed is None:
        return "this is not a venv-swap install; nothing to swap back to"
    if installed != new:
        return f"the installed venv ({installed}) is not the one the last update installed ({new})"
    if not (opt / f"venv-{prev}" / "bin").is_dir():
        return f"the previous version's venv (venv-{prev}) is gone"
    for version, role in ((prev, "the service would start after the swap"), (new, "starts the rollback finisher")):
        if (missing := _missing_exec(opt, version)) is not None:
            return f"missing_executable: {missing}, which {role}"
    return _state_dir_refusal(opt, prev)


def _same_dir(a: Path, b: Path) -> bool:
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except OSError:
        return a == b


def _state_dir_refusal(opt: Path, prev: str, env: Mapping[str, str] | None = None) -> str | None:
    """Refuse when the unit sets ``HULL_STATE_DIR`` to a dir the previous version, which ignores it, would not use.

    A version that predates the variable resolves ``CS_STATE_DIR``, ``cs.toml`` or the default instead, so after
    the swap it would open another state dir. Whether ``venv-<prev>`` reads the variable is read from its code.
    """
    env = os.environ if env is None else env
    hull = env.get(state_paths.NEXT_ENV_VAR)
    if not hull:
        return None
    try:
        other = state_paths.state_dir({k: v for k, v in env.items() if k != state_paths.NEXT_ENV_VAR})
    except ValueError:
        other = None
    if other is not None and _same_dir(Path(hull), other):
        return None
    for code in (opt / f"venv-{prev}").glob("lib/python*/site-packages/stackhull/core/paths.py"):
        try:
            if state_paths.NEXT_ENV_VAR in code.read_text(encoding="utf-8", errors="replace"):
                return None
        except OSError:
            continue
    return (f"{state_paths.NEXT_ENV_VAR} is set ({hull}), but version {prev} does not read it and would use "
            f"{other or 'another state dir'}; set {state_paths.ENV_VAR} to the same dir, or remove "
            f"{state_paths.NEXT_ENV_VAR}, before rolling back")  # fmt: skip


def _missing_exec(opt: Path, version: str) -> str | None:
    """Return what is wrong when ``venv-<version>`` lacks the executable a rollback launches, else ``None``."""
    exe = opt / f"venv-{version}" / "bin" / naming.INTERNAL_EXEC
    if exe.is_file() and os.access(exe, os.X_OK):
        return None
    return f"venv-{version} has no runnable bin/{naming.INTERNAL_EXEC}"


def run_job(ctx: JobContext, params: dict[str, Any], opt: Path) -> None:
    """Run ``system.self_update`` with ``action: rollback``: check again, write the plan, start the finisher."""
    rt, rts = ctx.runtime, str(params["ts"])
    if params.get("confirm") is not True:
        raise RollbackRefused("a rollback needs confirm")
    p = preview(rt, opt, exclude_job=ctx.job_id)
    if not p.available:
        raise RollbackRefused(str(p.refused_reason))
    ctx.log(f"self-update rollback {p.from_version} -> {p.to_version}: {p.warning}")
    if p.segment_revert:  # the host must be the 1.6.1 layout before the venv and database go back
        from stackhull.lifecycle import segment  # lifecycle imports the updates tree

        ctx.step("segment_revert")
        try:
            segment.revert(rt, ctx)
        except segment.SegmentRevertError as exc:
            raise RollbackRefused(f"the stack-network revert did not complete: {exc}") from None
        backup = rt.paths.selfupdate / str(p.update_ts) / naming.DB_FILE
        if (strict := refusal(rt.db.connection(), backup, str(p.update_ts), bool(p.db_restore))) is not None:
            raise RollbackRefused(strict[1])  # a later change, or one the revert could not settle
    selfupdate.save_rollback(rt.paths, rts, **{
        "from": p.from_version, "to": p.to_version, "state": "pending", "collected": False, "update_ts": p.update_ts,
        "db_restore": bool(p.db_restore), "changed_since": p.changed_since, "job_id": ctx.job_id})  # fmt: skip
    try:
        Systemd().run_transient(naming.selfrollback_unit(rts),
                                [str(opt / f"venv-{p.from_version}" / "bin" / naming.INTERNAL_EXEC), "_selfupdate-finish", rts])  # fmt: skip
    except SystemdError as exc:
        selfupdate.save_rollback(rt.paths, rts, state="failed", reason="finisher_not_started", collected=True)
        raise selfupdate.SelfUpdateError("could not start the finisher") from exc
    ctx.log(f"the finisher {naming.selfrollback_unit(rts)} takes over; the service restarts shortly")


def _backup_live(paths: StatePaths, rts: str) -> bool:
    if not paths.db.is_file():
        return False
    ensure_dir(paths.selfupdate / rts)
    dest = paths.selfupdate / rts / naming.DB_FILE
    os.close(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
    selftest.copy_db(paths.db, dest)
    return True


def finisher_refusal(paths: StatePaths, opt: Path, doc: dict[str, Any]) -> tuple[str, str] | None:
    """Re-run the state, busy and risk refusals right before the finisher stops the unit (the daemon still runs).

    ``busy``: a migration or another job (not the rollback's own); ``state_changed``: the rollback point, the
    venvs, the backup or the restore decision moved; else ``refusal``'s code. ``None``: go on.
    """
    cur, prev, uts, restore = str(doc["from"]), str(doc["to"]), str(doc["update_ts"]), bool(doc.get("db_restore"))
    if selfupdate.migration_running(paths.root):
        return "busy", "busy: a migration is running"
    point = selfupdate.last_ok_update(paths)
    if point is None or str(point["ts"]) != uts or point.get("reverted"):
        return "state_changed", "state_changed: the last update is no longer the one this rollback undoes"
    if selfupdate.installed_version(opt) != cur or not (opt / f"venv-{prev}" / "bin").is_dir():
        return "state_changed", "state_changed: the installed venvs changed since the rollback was queued"
    if (missing := _missing_exec(opt, prev)) is not None:
        return "state_changed", f"state_changed: {missing} since the rollback was queued"
    backup = paths.selfupdate / uts / naming.DB_FILE
    if (old_ids := backup_ids(backup)) is None or not paths.db.is_file():
        return "state_changed", "state_changed: the pre-update database backup is gone"
    conn = _ro(paths.db, immutable=False)
    try:
        if _busy(conn, doc.get("job_id")):
            return "busy", "busy: a job is queued or running"
        if bool(schema_ids(conn) - old_ids) != restore:
            return "state_changed", "state_changed: whether the database must be restored changed"
        return refusal(conn, backup, uts, restore)
    finally:
        conn.close()


def _record_ok(paths: StatePaths, doc: dict[str, Any]) -> None:
    """Record ``system.self_rollback`` in the database the old version now runs on (it may not know rollbacks).

    Also a rollback the finisher refused before touching anything (the running daemon collects only at start).
    """
    db = Database(paths.db)
    try:
        activity.record(db, actor="system", action="system.self_rollback", target=str(doc.get("to")),
                        detail=selfupdate.rollback_detail(doc))  # fmt: skip
    finally:
        db.close()


def finish_rollback(
    rts: str, paths: StatePaths, opt: Path, health: selfupdate.Health, systemd: Systemd,
    sleep: Callable[[float], None], clock: Callable[[], float], wait: float, settle: float,
) -> str:  # fmt: skip
    """Run the rollback ``rts`` (under the self-update lock) and return ``ok``, ``rolled_back`` or ``failed``.

    ``rolled_back`` here means the rollback itself was undone: the newer version runs again on its own database.
    """
    doc = selfupdate.save_rollback(paths, rts)
    cur, prev, uts, restore = str(doc["from"]), str(doc["to"]), str(doc["update_ts"]), bool(doc.get("db_restore"))
    sleep(settle)
    try:
        held = finisher_refusal(paths, opt, doc)
    except (sqlite3.Error, OSError, ValueError, KeyError) as exc:
        held = ("state_changed", f"state_changed: could not check again ({type(exc).__name__})")
    if held is not None:  # nothing was stopped, swapped or restored
        done = selfupdate.save_rollback(paths, rts, state="failed", reason=held[0], refused_reason=held[1],
                                        finished=time.time(), collected=True)  # fmt: skip
        try:
            _record_ok(paths, done)  # the daemon still runs and collects only at startup: record it now
        except (sqlite3.Error, OSError):
            log.warning("self-update rollback %s: the activity row was not recorded", rts)
        return "failed"
    selfupdate.save_rollback(paths, rts, state="running")
    reason, backed_up = None, False
    try:
        systemd.stop(UNIT_NAME)
        backed_up = _backup_live(paths, rts)
        if restore:
            selfupdate._restore_db(paths, uts, True)
        selfupdate._swap(opt, f"venv-{prev}")
        systemd.start(UNIT_NAME)
        reason = selfupdate._wait_healthy(prev, health, systemd, sleep, clock, wait)
    except (SystemdError, OSError, selfupdate.SelfUpdateError, sqlite3.Error) as exc:
        log.warning("self-update rollback %s: %s", rts, type(exc).__name__)
        reason = "unit_failed" if isinstance(exc, SystemdError) else "error"
    if reason is None:
        selfupdate._save(paths, uts, reverted=rts)
        done = selfupdate.save_rollback(paths, rts, state="ok", finished=time.time(), collected=True)
        try:
            _record_ok(paths, done)
        except (sqlite3.Error, OSError):
            log.warning("self-update rollback %s: the activity row was not recorded", rts)
        selfupdate.prune_backups(paths, protect={rts})
        return "ok"

    def put_back() -> None:
        selfupdate._swap(opt, f"venv-{cur}")
        if backed_up:
            selfupdate._restore_db(paths, rts, True)

    back = selfupdate.undo(systemd, put_back, lambda: selfupdate._wait_healthy(cur, health, systemd, sleep, clock, wait))
    state = "rolled_back" if back is None else "failed"
    selfupdate.save_rollback(paths, rts, state=state, reason=reason, rollback_reason=back, finished=time.time())
    return state
