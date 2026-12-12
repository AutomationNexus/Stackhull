"""The lazy container stats sampler.

It samples only while somebody polled in the last ``IDLE`` seconds: every ``INTERVAL`` seconds it
takes one one-shot stats document per running managed container (at most ``WORKERS`` at once) and
caches the figures. ``poll`` returns the cache and its age; a request never waits on the daemon.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from stackhull.docker.controller import MANAGED_LABEL
from stackhull.net.ports import APP_LABEL

log = logging.getLogger(__name__)

INTERVAL = 5.0
IDLE = 60.0
WORKERS = 4
_LOCK = threading.Lock()


def parse(doc: dict[str, Any]) -> dict[str, Any]:
    """Pick the figures out of one stats document; memory excludes the page cache as ``docker stats`` does."""
    cpu, mem = doc.get("cpu_stats") or {}, doc.get("memory_stats") or {}
    detail = mem.get("stats") or {}
    # cgroup v1 also has a non-hierarchical inactive_file; the CLI takes total_inactive_file there
    cache = detail.get("total_inactive_file", detail.get("inactive_file", 0)) or 0
    usage, limit = mem.get("usage") or 0, mem.get("limit") or 0
    used = usage - cache if cache < usage else usage
    nets = (doc.get("networks") or {}).values()
    io = (doc.get("blkio_stats") or {}).get("io_service_bytes_recursive") or []
    block = {"read": 0, "write": 0}
    for entry in io:
        op = str(entry.get("op", "")).lower()
        if op in block:
            block[op] += entry.get("value", 0) or 0
    usage = cpu.get("cpu_usage") or {}
    return {
        "cpu": (usage.get("total_usage", 0), cpu.get("system_cpu_usage", 0),
                cpu.get("online_cpus") or len(usage.get("percpu_usage") or []) or 1),  # fmt: skip
        "memory_used": used, "memory_limit": limit,
        "memory_percent": round(100.0 * used / limit, 1) if limit else None,
        "net_rx_bytes": sum(n.get("rx_bytes", 0) for n in nets),
        "net_tx_bytes": sum(n.get("tx_bytes", 0) for n in nets),
        "block_read_bytes": block["read"], "block_write_bytes": block["write"],
    }


def cpu_percent(prev: tuple[int, int, int] | None, cur: tuple[int, int, int]) -> float | None:
    """CPU % over two consecutive samples (container delta over host delta, times the CPU count)."""
    if prev is None or cur[1] <= prev[1] or cur[0] < prev[0]:
        return None
    return round(100.0 * (cur[0] - prev[0]) / (cur[1] - prev[1]) * cur[2], 1)


class StatsSampler:
    """Samples while polled; ``stop`` ends the thread (called at shutdown)."""

    def __init__(self, docker: Any, *, clock: Callable[[], float] = time.monotonic,
                 wait: Callable[[float], bool] | None = None, interval: float = INTERVAL,
                 idle: float = IDLE, workers: int = WORKERS) -> None:  # fmt: skip
        self._docker, self._clock = docker, clock
        self._interval, self._idle, self._workers = interval, idle, workers
        self._lock = threading.Lock()
        self._halt = threading.Event()
        self._wait = wait or self._halt.wait
        self._thread: threading.Thread | None = None
        self._polled = float("-inf")
        self._reset()

    def _reset(self) -> None:
        self._cache: dict[str, dict[str, Any]] = {}
        self._cpu: dict[str, tuple[int, int, int]] = {}
        self._at: float | None = None

    @property
    def running(self) -> bool:
        """Whether the sampler thread is alive."""
        with self._lock:
            return self._thread is not None

    def poll(self) -> tuple[list[dict[str, Any]], float | None]:
        """Mark a poll, wake the sampler and return ``(cached rows, seconds since they were sampled)``."""
        with self._lock:
            self._polled = self._clock()
            if self._thread is None and not self._halt.is_set():
                self._thread = threading.Thread(target=self._loop, name="cs-stats", daemon=True)
                self._thread.start()
            age = None if self._at is None else max(self._clock() - self._at, 0.0)
            return [dict(r) for r in self._cache.values()], age

    def cached_rows(self) -> list[dict[str, Any]]:
        """Return a copy of the rows from the last tick (empty before the first one)."""
        with self._lock:
            return [dict(r) for r in self._cache.values()]

    def stop(self) -> None:
        """Stop sampling for good and wait for the thread."""
        self._halt.set()
        with self._lock:
            thread = self._thread
        if thread is not None:
            thread.join(timeout=10)

    def _loop(self) -> None:
        while not self._halt.is_set():
            with self._lock:
                if self._clock() - self._polled > self._idle:  # nobody polled for a while: sleep until the next poll
                    self._thread = None
                    self._reset()
                    return
            self.tick()
            if self._wait(self._interval):
                break
        with self._lock:
            self._thread = None

    def tick(self) -> bool:
        """Take one round of samples now (the loop calls this; tests call it directly).

        Returns ``False`` when the container list could not be read. The cache then still holds the
        previous round, so a caller that records samples by timestamp must treat the round as a gap
        instead of re-stamping stale figures as fresh.
        """
        try:
            found = self._docker.list_containers({MANAGED_LABEL: "true"}, all=False)
        except Exception as exc:
            log.warning("stats: cannot list containers: %s", type(exc).__name__)
            return False

        def one(c: Any) -> tuple[Any, dict | None]:
            try:
                return c, self._docker.stats(c.name)
            except Exception as exc:  # the container may have just stopped
                log.debug("stats: %s: %s", c.name, type(exc).__name__)
                return c, None

        with ThreadPoolExecutor(max_workers=self._workers, thread_name_prefix="cs-stats-call") as pool:
            results = list(pool.map(one, found))
        cache: dict[str, dict[str, Any]] = {}
        cpu: dict[str, tuple[int, int, int]] = {}
        for c, doc in results:
            if not doc:
                continue
            row = parse(doc)
            cpu[c.name] = row.pop("cpu")
            cache[c.name] = {"name": c.name, "app": (c.labels or {}).get(APP_LABEL),
                             "cpu_percent": cpu_percent(self._cpu.get(c.name), cpu[c.name]), **row}  # fmt: skip
        with self._lock:
            self._cache, self._cpu, self._at = cache, cpu, self._clock()
        return True


def sampler_for(app: Any, docker: Any) -> StatsSampler:
    """Return the app's sampler, creating it on first use."""
    with _LOCK:
        if getattr(app.state, "stats_sampler", None) is None:
            app.state.stats_sampler = StatsSampler(docker)
        return app.state.stats_sampler
