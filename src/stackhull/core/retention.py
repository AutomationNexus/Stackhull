"""Retention for every stored table, plus the nightly orphan-file sweep and WAL checkpoint.

``activity`` is append-only and is never pruned: a ``DELETE`` there aborts inside the database, and
``register`` refuses any rule that names it. Every other table is classified as:

* ``prune``     - a rule lives in this module and the nightly ``jobs.prune`` runs it;
* ``owned``     - another module prunes it (named in ``owner``), with the rule in words;
* ``bounded``   - its own code caps it (for example, a row replaced per target);
* ``permanent`` - configuration, rollback state or a history that must stay.

A unit test fails for a table nobody classified.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

ACTIVITY = "activity"
KINDS = ("prune", "owned", "bounded", "permanent")
# a row-less job file older than this is an orphan; at most this many are removed per nightly run
ORPHAN_AGE_DAYS = 7
ORPHAN_MAX = 5000
_ORPHAN_RE = re.compile(r"^(\d+)\.(log|lock)$")
# auth.WINDOW (core/auth.py:499): a login lockout's counting window
_LOGIN_WINDOW_DAYS = 900.0 / 86400
# login_challenges' five-minute TTL plus a minute of slack for a run that races a live login
_CHALLENGE_AGE_DAYS = 6 / 1440


@dataclass(frozen=True)
class Rule:
    """A prune rule: delete rows older than ``age_days`` and/or beyond ``max_rows``, unless protected.

    ``column`` holds the age timestamp (ISO-8601 text, or epoch seconds when ``numeric``). ``where`` is
    an explicit delete predicate for a rule whose age test spans two columns; it may use the named
    parameters ``:cutoff`` and ``:now``. ``where_protected`` is a SQL expression that is true for a row
    that must never be deleted; it may use ``:now``. A rule with neither ``age_days`` nor ``max_rows``
    is refused at registration.
    """

    age_days: float | None = None
    max_rows: int | None = None
    where_protected: str = "0"
    column: str = "created_at"
    numeric: bool = False
    where: str | None = None
    ordered_by: str = "rowid"


@dataclass(frozen=True)
class Entry:
    """One table's classification: its ``kind``, a one-line ``reason``, and a rule or owner if any."""

    table: str
    kind: str
    reason: str
    rule: Rule | None = None
    owner: str | None = None


TABLES: dict[str, Entry] = {}


def register(entry: Entry) -> None:
    """Add ``entry`` to the registry; a duplicate, a bad kind or a rule naming ``activity`` raises.

    This runs at import time for every table below, so a rule accidentally added for ``activity``
    fails the import instead of reaching a production host.
    """
    if entry.table == ACTIVITY and entry.rule is not None:
        raise ValueError("activity is append-only; no retention rule may name it")
    if entry.kind not in KINDS:
        raise ValueError(f"{entry.table}: unknown retention kind {entry.kind!r}")
    if entry.kind == "prune":
        if entry.rule is None:
            raise ValueError(f"{entry.table}: a prune entry needs a rule")
        if entry.rule.age_days is None and entry.rule.max_rows is None:
            raise ValueError(f"{entry.table}: a prune rule needs age_days or max_rows")
    if entry.table in TABLES:
        raise ValueError(f"{entry.table}: already classified")
    TABLES[entry.table] = entry


def unclassified(tables: Iterable[str]) -> set[str]:
    """Return the table names that no registry entry classifies."""
    return set(tables) - set(TABLES)


def _classify() -> None:
    for entry in (
        Entry("activity", "permanent",
              "append-only history; DELETE/UPDATE triggers abort and self-rollback reads its job rows"),
        Entry("addresses", "permanent", "installed state: one row per address"),
        Entry("admin", "permanent", "one admin row; credential state"),
        Entry("admin_recovery_codes", "permanent", "ten single-use hashes; a burned row stays as history"),
        Entry("admin_totp", "permanent", "one TOTP row; credential state"),
        Entry("app_generation_upgrades", "permanent",
              "snapshot_id and finalized_at drive a 7-day rollback window"),
        Entry("app_generations", "permanent", "one row per app generation"),
        Entry("apps", "permanent", "one row per installed app"),
        Entry("backups", "owned", "GFS from settings; failed sets after 24 h", owner="backups/run.py"),
        Entry("cert_assignments", "permanent", "one row per certificate consumer"),
        Entry("certs", "permanent", "one row per certificate"),
        Entry("custom_apps", "permanent", "one row per custom app"),
        Entry("deployment_files", "permanent",
              "the per-file stack baseline of a deployment; kept while a rollback can re-activate it"),
        Entry("deployments", "permanent", "history: one row per app revision/deploy"),
        Entry("dns_backups", "owned", "the newest 20 snapshots", owner="dns/store.py"),
        Entry("dns_manual", "permanent", "operator-declared records"),
        Entry("dns_pending", "permanent", "the review queue; bounded by the records a guard held back"),
        Entry("dns_state", "permanent", "small stored facts"),
        Entry("external_route_takeovers", "owned", "closed rows older than the 7-day undo window",
              owner="lifecycle/route_takeover.py"),
        Entry("external_routes", "permanent", "one row per external route"),
        Entry("forward_cells", "bounded", "replaced per target on every forward check"),
        Entry("jobs", "owned",
              "finished rows older than 30 days, never the newest 200; a quiet kind's succeeded "
              "scheduler run after 1 day", owner="core/jobs.py"),
        Entry("links", "permanent", "one row per link"),
        Entry("login_challenges", "prune", "challenges older than the 5-minute TTL plus a minute",
              Rule(column="created_at", age_days=_CHALLENGE_AGE_DAYS)),
        Entry("login_limit", "prune", "failures quiet for a whole window whose lock has ended",
              Rule(column="last_fail", age_days=_LOGIN_WINDOW_DAYS, numeric=True,
                   where_protected="until > :now")),
        Entry("login_policy", "permanent", "one row per app; its presence is the done flag"),
        Entry("migrate_reports", "owned", "the newest 20 reports", owner="migrate/reports.py"),
        Entry("net_grants", "prune", "revoked grants older than 30 days",
              Rule(column="revoked_at", age_days=30, where_protected="revoked_at IS NULL")),
        Entry("net_segment_state", "permanent", "rollback state snapshots; deleted by key"),
        Entry("net_segmentation", "permanent", "one row per stack"),
        Entry("notify_channels", "permanent", "configuration; one row per channel"),
        Entry("ports", "permanent", "installed state: one row per port"),
        Entry("runtime_state", "permanent",
              "small durable facts; each row is deleted by the module that owns its key"),
        Entry("schema_version", "permanent", "one row per applied migration"),
        Entry("secrets_index", "permanent", "names and metadata; one row per secret"),
        Entry("sessions", "prune", "expired sessions; a live session never matches",
              Rule(column="expires_at", age_days=0)),
        Entry("settings", "permanent", "configuration; one row per key"),
        Entry("setup_install_plan", "permanent", "one plan; start replaces its rows"),
        Entry("setup_tokens", "prune",
              "used tokens and unused expired tokens older than 30 days; an unexpired token is kept",
              Rule(column="used_at", age_days=30,
                   where="(used_at IS NOT NULL AND used_at <= :cutoff) "
                         "OR (used_at IS NULL AND expires_at <= :cutoff)")),
        Entry("stack_networks", "permanent", "one row per stack network; drives subnets"),
        Entry("stalwart_upgrades", "permanent", "frozen history; never written again after its backfill"),
        Entry("stats_container", "owned", "1 day and 200 000 rows", owner="core/stats_history.py"),
        Entry("stats_host", "owned", "7 days and 12 000 rows", owner="core/stats_history.py"),
        Entry("switch_aliases", "permanent", "switch rollback window"),
        Entry("switches", "permanent", "window_end, snapshot_id and retained_path drive a rollback window"),
        Entry("updates", "permanent", "one row per (app, container)"),
    ):
        register(entry)


_classify()


def _prune_entries() -> list[Entry]:
    return [entry for entry in TABLES.values() if entry.kind == "prune"]


def _params(rule: Rule, now: datetime) -> dict[str, Any]:
    """Return the ``:now`` and ``:cutoff`` bind values for ``rule`` at ``now``."""
    if rule.numeric:
        now_value = now.timestamp()
        cutoff: Any = now_value - (rule.age_days or 0.0) * 86400
    else:
        now_value = now.isoformat(timespec="seconds").replace("+00:00", "Z")
        cutoff = (now - timedelta(days=rule.age_days or 0.0)).isoformat(
            timespec="seconds").replace("+00:00", "Z")
    return {"now": now_value, "cutoff": cutoff}


def _delete(conn: Any, table: str, rule: Rule, params: dict[str, Any]) -> int:
    """Delete the rows ``rule`` matches from ``table`` and return how many; plain ``DELETE`` only."""
    parts: list[str] = []
    if rule.where is not None:
        parts.append(f"({rule.where})")
    else:
        parts.append(f"{rule.column} <= :cutoff")
    if rule.max_rows is not None:
        # bandit still flags this f-string (B608); the table and column come from the fixed registry only
        parts.append(
            f"rowid NOT IN (SELECT rowid FROM {table} ORDER BY {rule.ordered_by} DESC LIMIT :max_rows)")  # nosec B608
    where = "(" + " OR ".join(parts) + ")"
    if rule.where_protected and rule.where_protected != "0":
        where += f" AND NOT ({rule.where_protected})"
    sql = f"DELETE FROM {table} WHERE {where}"  # nosec B608 - identifiers come from the fixed registry
    bind = dict(params)
    if rule.max_rows is not None:
        bind["max_rows"] = int(rule.max_rows)
    return max(0, conn.execute(sql, bind).rowcount)


def run(rt: Any, *, log_msg: Callable[[str], None] | None = None,
        now: datetime | None = None) -> dict[str, int]:
    """Run every prune rule, each in its own transaction; return the deleted count per table.

    One failing rule is logged and does not stop the others, and it is reported through ``log_msg``
    (the job log). ``activity`` has no rule and is never named here.
    """
    current = now or datetime.now(UTC)
    counts: dict[str, int] = {}
    for entry in _prune_entries():
        assert entry.table != ACTIVITY  # defense in depth; register() already refuses it
        try:
            params = _params(entry.rule, current)
            with rt.db.transaction() as conn:
                n = _delete(conn, entry.table, entry.rule, params)
        except Exception as exc:
            log.exception("retention: pruning %s failed", entry.table)
            if log_msg is not None:
                log_msg(f"pruning {entry.table} failed: {type(exc).__name__}")
            continue
        counts[entry.table] = n
        if log_msg is not None:
            log_msg(f"pruned {n} {entry.table} rows")
    return counts


def sweep_orphan_job_files(rt: Any, *, now: datetime | None = None) -> int:
    r"""Delete row-less job ``*.log``/``*.lock`` files older than 7 days; return how many.

    Only a regular file (never a symlink) named ``^\d+\.(log|lock)$`` whose id has no ``jobs`` row
    is a candidate; ``runner.lock`` never matches. At most :data:`ORPHAN_MAX` are removed per run.
    """
    ids = {int(row[0]) for row in rt.db.connection().execute("SELECT id FROM jobs")}
    cutoff = (now or datetime.now(UTC)).timestamp() - ORPHAN_AGE_DAYS * 86400
    jobs_dir: Path = rt.paths.jobs
    removed = 0
    try:
        entries = list(os.scandir(jobs_dir))
    except OSError as exc:  # visible in the log, without a path or a secret
        log.warning("retention: could not read the jobs directory: %s", type(exc).__name__)
        return 0
    for entry in entries:
        if removed >= ORPHAN_MAX:
            break
        match = _ORPHAN_RE.match(entry.name)
        if match is None or int(match.group(1)) in ids:
            continue
        try:
            if not entry.is_file(follow_symlinks=False):  # a symlink is not a regular file
                continue
            if entry.stat(follow_symlinks=False).st_mtime >= cutoff:
                continue
            os.unlink(entry.path)
        except OSError as exc:
            log.warning("retention: could not remove %s: %s", entry.name, type(exc).__name__)
            continue
        removed += 1
    return removed


def checkpoint(rt: Any, *, log_msg: Callable[[str], None] | None = None) -> bool:
    """``PRAGMA wal_checkpoint(TRUNCATE)`` outside any transaction; return False when blocked.

    The first result column is 1 when a reader or writer was active. A blocked checkpoint is a
    skipped one, logged at info, never an error.
    """
    row = rt.db.connection().execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    busy = int(row[0]) if row is not None else 1
    if busy:
        log.info("wal checkpoint skipped: a reader or writer was active")
        if log_msg is not None:
            log_msg("checkpoint skipped: a reader or writer was active")
        return False
    if log_msg is not None:
        log_msg("wal checkpointed and truncated")
    return True
