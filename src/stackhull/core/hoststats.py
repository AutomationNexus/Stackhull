"""Host CPU, memory, load, uptime and disk usage from ``/proc`` and ``statvfs``.

All reads go through an injectable reader, so the tests feed sample files and need neither
Linux nor ``psutil``. Paths are handled as POSIX strings on every OS.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

from stackhull.core.mountinfo import find_mount, read_table

STALE = 30.0  # seconds after which the previous CPU sample is too old to diff against
SETTLE = 0.25  # the gap between the two samples of a first reading
REMOTE_FS = frozenset({"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "fuse.sshfs"})
LOCAL_ONLY = frozenset({"backup"})  # a remote mount could hang statvfs; its usage is not read


class SystemReader:
    """The real reader: text files and ``os.statvfs``; a missing source answers ``None``."""

    def read_text(self, path: str) -> str | None:
        """Return the file's text, or ``None`` when it cannot be read."""
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            return None

    def disk(self, path: str) -> tuple[int, int] | None:
        """Return ``(total, free)`` bytes of the filesystem holding ``path``, or ``None``."""
        try:
            st = os.statvfs(path)
        except (OSError, AttributeError):  # AttributeError: no statvfs on Windows
            return None
        return st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize


def _cpu_times(text: str | None) -> tuple[int, int] | None:
    """Return ``(idle, total)`` jiffies from the aggregate ``cpu`` line of ``/proc/stat``."""
    for line in (text or "").splitlines():
        if line.startswith("cpu "):
            try:
                f = [int(x) for x in line.split()[1:9]]
            except ValueError:
                return None
            return (f[3] + f[4], sum(f)) if len(f) >= 5 else None
    return None


def _meminfo(text: str | None) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in (text or "").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            out[key] = int(parts[0]) * 1024  # the kernel reports kB
    return out


def _remote(reader: Any, path: str) -> bool:
    """Say whether ``path`` lies on a network filesystem (the longest mount point wins).

    The table read and the path-boundary match live in ``core.mountinfo``; which types
    count as remote is this caller's policy.
    """
    record = find_mount(read_table(reader.read_text).records, path)
    return record is not None and record.fstype in REMOTE_FS


def resources(reader: Any, roots: Mapping[str, str], *, gpu_path: str = "/dev/dri",
              isdir: Callable[[str], bool] = os.path.isdir) -> dict[str, Any]:  # fmt: skip
    """Return the setup wizard's host document: cores, memory, per-root disk usage and GPU presence.

    ``gpu`` is ``None`` when there is no ``/proc`` to confirm a Linux host, otherwise whether
    ``/dev/dri`` exists. Every figure that cannot be read is ``None`` (or an empty list), so the
    wizard shows what it knows and never invents the rest.
    """
    mem = _meminfo(reader.read_text("/proc/meminfo"))
    total = mem.get("MemTotal")
    memory = {"total": total, "available": min(mem.get("MemAvailable", 0), total)} if total else None
    disks = []
    for name, path in roots.items():
        d = reader.disk(path)
        if d is not None and d[0] > 0:
            disks.append({"name": name, "path": path, "total": d[0], "used": d[0] - d[1],
                          "free": d[1], "percent": round(100.0 * (d[0] - d[1]) / d[0], 1)})  # fmt: skip
    proc = reader.read_text("/proc/stat")
    cores = sum(1 for ln in (proc or "").splitlines() if ln[:3] == "cpu" and ln[3:4].isdigit()) or None
    return {"cpu_count": cores, "memory": memory, "disks": disks,
            "gpu": None if proc is None else isdir(gpu_path)}  # fmt: skip


class HostStats:
    """Reads the host figures; the CPU percentage is the change since the previous reading."""

    def __init__(self, reader: Any = None, *, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:  # fmt: skip
        self.reader = reader or SystemReader()
        self._clock, self._sleep = clock, sleep
        self._lock = threading.Lock()
        self._prev: tuple[float, int, int] | None = None
        self._pct: float | None = None

    def _cpu(self) -> float | None:
        prev = self._prev
        if prev is None or self._clock() - prev[0] > STALE:
            first = _cpu_times(self.reader.read_text("/proc/stat"))
            if first is None:
                return None
            prev = (self._clock(), *first)
            self._sleep(SETTLE)
        cur = _cpu_times(self.reader.read_text("/proc/stat"))
        if cur is None:
            return None
        self._prev = (self._clock(), *cur)
        idle, total = cur[0] - prev[1], cur[1] - prev[2]
        if total > 0:
            self._pct = round(min(max(100.0 * (1 - idle / total), 0.0), 100.0), 1)
        return self._pct

    def read(self, roots: Mapping[str, str]) -> dict[str, Any]:
        """Return the host document; ``available`` is false without ``/proc``.

        ``roots`` maps a name to the path whose filesystem usage is reported.
        """
        r = self.reader
        mem = _meminfo(r.read_text("/proc/meminfo"))
        with self._lock:
            pct = self._cpu()
        if pct is None or "MemTotal" not in mem:
            return {"available": False, "cpu_percent": None, "cpu_count": None, "memory": None,
                    "load": None, "uptime_seconds": None, "disks": []}  # fmt: skip
        total, avail = mem["MemTotal"], min(mem.get("MemAvailable", 0), mem["MemTotal"])
        load = (r.read_text("/proc/loadavg") or "").split()[:3]
        up = (r.read_text("/proc/uptime") or "").split()[:1]
        disks = []
        for name, path in roots.items():
            if name in LOCAL_ONLY and _remote(r, path):
                continue
            if (d := r.disk(path)) is not None and d[0] > 0:
                disks.append({"name": name, "path": path, "total": d[0], "used": d[0] - d[1],
                              "free": d[1], "percent": round(100.0 * (d[0] - d[1]) / d[0], 1)})  # fmt: skip
        cores = sum(1 for ln in (r.read_text("/proc/stat") or "").splitlines() if ln[:3] == "cpu" and ln[3:4].isdigit())
        return {
            "available": True, "cpu_percent": pct, "cpu_count": cores or None,
            "memory": {"total": total, "available": avail, "used": total - avail,
                       "percent": round(100.0 * (total - avail) / total, 1)},  # fmt: skip
            "load": dict(zip(("one", "five", "fifteen"), (float(x) for x in load), strict=False)) or None,
            "uptime_seconds": float(up[0]) if up else None,
            "disks": disks,
        }  # fmt: skip
