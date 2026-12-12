"""The 60-second host and per-container stats history.

The live ``GET /api/system/stats`` route answers from a lazy sampler that only runs while somebody
polls. This module is the durable half: the ``system.stats_sample`` schedule takes one
:class:`HostStats` reading and one :class:`StatsSampler` round every minute, writes them to
``stats_host`` and ``stats_container``, and prunes both in the same run. It runs inline on the
scheduler thread and queues no job: one job a minute would bury every real job in the list, and
the stored rows are the record. ``GET /api/system/stats/history`` reads it back, bucket-averaged
to at most :data:`MAX_POINTS` points per series.

The job keeps its own :class:`HostStats` and :class:`StatsSampler` on the runtime, so it never
touches ``app.state.host_stats`` (the live endpoint's reader) or ``app.state.stats_sampler`` (the
lazy, poll-driven one). One failed source never fails the job: a host or container error is logged
and the other half still records.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from stackhull.apps.registry import RegistryError
from stackhull.core.hoststats import HostStats
from stackhull.core.scheduler import Interval
from stackhull.docker.stats import StatsSampler

log = logging.getLogger(__name__)

KIND = "system.stats_sample"
EVERY_S = 60
HOST_RETENTION_S = 7 * 24 * 3600
CONTAINER_RETENTION_S = 24 * 3600
HOST_CAP = 12_000
CONTAINER_CAP = 200_000
MAX_POINTS = 240  # the most points the history endpoint returns per series


def _clock() -> float:
    """Return the current epoch seconds (tests patch this)."""
    return time.time()


def _host(rt: Any) -> HostStats:
    """Return the runtime's private host reader, creating it on first use."""
    reader = getattr(rt, "stats_history_host", None)
    if reader is None:
        reader = rt.stats_history_host = HostStats()
    return reader


def _sampler(rt: Any) -> StatsSampler:
    """Return the runtime's private container sampler, creating it on first use (never ``app.state``)."""
    sampler = getattr(rt, "stats_history_sampler", None)
    if sampler is None:
        sampler = rt.stats_history_sampler = StatsSampler(rt.docker)
    return sampler


def _host_row(rt: Any) -> dict[str, Any] | None:
    """Read the host figures once; ``None`` when ``/proc`` is unavailable (on Windows, in tests)."""
    doc = _host(rt).read({"data": rt.settings.paths.data_root})
    if not doc.get("available"):
        return None
    mem = doc.get("memory") or {}
    load = doc.get("load") or {}
    disk = next((d for d in doc.get("disks", []) if d.get("name") == "data"), None)
    return {
        "cpu_percent": doc.get("cpu_percent"),
        "mem_used": mem.get("used"),
        "mem_total": mem.get("total"),
        "load1": load.get("one"),
        "load5": load.get("five"),
        "load15": load.get("fifteen"),
        "disk_used": disk.get("used") if disk else None,
        "disk_total": disk.get("total") if disk else None,
    }


def _app_rows(rt: Any) -> dict[str, dict[str, Any]]:
    """Sample one round and aggregate each app's containers into one row (the table's key is ``(at, app)``)."""
    sampler = _sampler(rt)
    if not sampler.tick():
        # The container list failed, so the cache still holds the previous round. Recording it at this
        # timestamp would chart stale figures as fresh; no rows leaves a gap the range chart breaks on.
        log.warning("stats history: container round skipped (docker list failed)")
        return {}
    grouped: dict[str, dict[str, Any]] = {}
    for row in sampler.cached_rows():
        app = row.get("app")
        if not app:
            continue  # a managed container without the app label cannot key a row
        agg = grouped.setdefault(app, {"cpu": [], "mem_used": 0, "mem_limit": 0, "rx": 0, "tx": 0})
        if (cpu := row.get("cpu_percent")) is not None:
            agg["cpu"].append(cpu)
        agg["mem_used"] += row.get("memory_used") or 0
        agg["mem_limit"] += row.get("memory_limit") or 0
        agg["rx"] += row.get("net_rx_bytes") or 0
        agg["tx"] += row.get("net_tx_bytes") or 0
    return {
        app: {
            "cpu_percent": round(sum(g["cpu"]), 1) if g["cpu"] else None,
            "mem_used": g["mem_used"],
            "mem_limit": g["mem_limit"],
            "net_rx_bytes": g["rx"],
            "net_tx_bytes": g["tx"],
        }
        for app, g in grouped.items()
    }


def _prune(conn: Any, now: float) -> None:
    """Drop expired rows, then keep only the newest ``HOST_CAP`` / ``CONTAINER_CAP`` rows (oldest first)."""
    conn.execute("DELETE FROM stats_host WHERE at < ?", (now - HOST_RETENTION_S,))
    conn.execute("DELETE FROM stats_container WHERE at < ?", (now - CONTAINER_RETENTION_S,))
    conn.execute(
        "DELETE FROM stats_host WHERE rowid NOT IN "
        "(SELECT rowid FROM stats_host ORDER BY at DESC LIMIT ?)",
        (HOST_CAP,),
    )
    conn.execute(
        "DELETE FROM stats_container WHERE rowid NOT IN "
        "(SELECT rowid FROM stats_container ORDER BY at DESC LIMIT ?)",
        (CONTAINER_CAP,),
    )


def sample(rt: Any) -> dict[str, int]:
    """Take one reading of the host and the containers, store it, and prune; never raises on a source."""
    at = _clock()
    host: dict[str, Any] | None = None
    try:
        host = _host_row(rt)
    except Exception:
        log.warning("stats history: host sample failed", exc_info=True)
    apps: dict[str, dict[str, Any]] = {}
    try:
        apps = _app_rows(rt)
    except Exception:
        log.warning("stats history: container sample failed", exc_info=True)
    with rt.db.transaction() as conn:
        if host is not None:
            conn.execute(
                "INSERT INTO stats_host(at, cpu_percent, mem_used, mem_total, load1, load5, "
                "load15, disk_used, disk_total) VALUES (?,?,?,?,?,?,?,?,?)",
                (at, host["cpu_percent"], host["mem_used"], host["mem_total"], host["load1"],
                 host["load5"], host["load15"], host["disk_used"], host["disk_total"]),
            )  # fmt: skip
        for app, row in apps.items():
            conn.execute(
                "INSERT OR REPLACE INTO stats_container(at, app, cpu_percent, mem_used, mem_limit, "
                "net_rx_bytes, net_tx_bytes) VALUES (?,?,?,?,?,?,?)",
                (at, app, row["cpu_percent"], row["mem_used"], row["mem_limit"],
                 row["net_rx_bytes"], row["net_tx_bytes"]),
            )  # fmt: skip
        _prune(conn, at)
    return {"host": 0 if host is None else 1, "apps": len(apps)}


def _run(rt: Any) -> None:
    """Sample on the scheduler thread; a failed source is logged inside ``sample`` and never raises."""
    sample(rt)


def register_schedule(scheduler: Any) -> None:
    """Sample every 60 seconds, inline (no job row: the stored samples are the record)."""
    scheduler.register(KIND, Interval(EVERY_S), _run)


# -- history reads (the endpoint) ----------------------------------------------------------


def _known(rt: Any, app: str) -> bool:
    """Say whether the runtime's registry still knows ``app``."""
    try:
        rt.registry.get(app)
    except RegistryError:
        return False
    return True


def host_points(rt: Any, since: float, bucket: int) -> list[dict[str, Any]]:
    """Host rows newer than ``since``, bucket-averaged onto ``bucket`` seconds."""
    rows = rt.db.connection().execute(
        "SELECT at, cpu_percent, mem_used, mem_total FROM stats_host WHERE at >= ? ORDER BY at",
        (since,),
    ).fetchall()
    groups: dict[int, dict[str, Any]] = {}
    for r in rows:
        g = groups.setdefault(int(r["at"] // bucket), {"cpu": [], "used": 0, "total": 0, "n": 0})
        if r["cpu_percent"] is not None:
            g["cpu"].append(r["cpu_percent"])
        g["used"] += r["mem_used"]
        g["total"] += r["mem_total"]
        g["n"] += 1
    out = []
    for b in sorted(groups):
        g = groups[b]
        used, total, n = g["used"], g["total"], g["n"]
        out.append({
            "at": b * bucket,
            "cpu_percent": round(sum(g["cpu"]) / len(g["cpu"]), 1) if g["cpu"] else None,
            "mem_percent": round(100.0 * used / total, 1) if total else None,
            "mem_used": int(round(used / n)),
            "mem_total": int(round(total / n)),
        })  # fmt: skip
    return out


def app_series(rt: Any, since: float, bucket: int, only: str | None = None) -> list[dict[str, Any]]:
    """Per-app container rows newer than ``since``, bucket-averaged; unknown apps are dropped."""
    rows = rt.db.connection().execute(
        "SELECT at, app, cpu_percent, mem_used, net_rx_bytes, net_tx_bytes FROM stats_container "
        "WHERE at >= ? AND (? IS NULL OR app = ?) ORDER BY app, at",
        (since, only, only),
    ).fetchall()
    by_app: dict[str, list[Any]] = {}
    for r in rows:
        by_app.setdefault(r["app"], []).append(r)
    out = []
    for app in sorted(by_app):
        if not _known(rt, app):
            continue
        out.append({"app": app, "points": _downsample_app(by_app[app], bucket)})
    return out


def _downsample_app(rows: list[Any], bucket: int) -> list[dict[str, Any]]:
    groups: dict[int, dict[str, Any]] = {}
    for r in rows:
        g = groups.setdefault(int(r["at"] // bucket),
                              {"cpu": [], "used": 0, "rx": 0, "tx": 0, "n": 0})  # fmt: skip
        if r["cpu_percent"] is not None:
            g["cpu"].append(r["cpu_percent"])
        g["used"] += r["mem_used"]
        g["rx"] += r["net_rx_bytes"]
        g["tx"] += r["net_tx_bytes"]
        g["n"] += 1
    out = []
    for b in sorted(groups):
        g = groups[b]
        out.append({
            "at": b * bucket,
            "cpu_percent": round(sum(g["cpu"]) / len(g["cpu"]), 1) if g["cpu"] else None,
            "mem_used": int(round(g["used"] / g["n"])),
            "net_rx_bytes": int(round(g["rx"] / g["n"])),
            "net_tx_bytes": int(round(g["tx"] / g["n"])),
        })  # fmt: skip
    return out


# No job kind: the schedule action returns None (see the module docstring).
