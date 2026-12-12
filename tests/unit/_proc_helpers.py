"""A fake ``/proc`` reader for the host stats tests; it never touches the real host."""

from __future__ import annotations

from pathlib import Path

PROC = Path(__file__).resolve().parent.parent / "fixtures" / "proc"


def sample(name: str) -> str:
    """Return one fixture file's text."""
    return (PROC / name).read_text(encoding="utf-8")


class Reader:
    """Serves ``/proc`` files from the fixtures; ``/proc/stat`` answers the given samples in turn."""

    def __init__(self, stats=("stat_1.txt", "stat_2.txt"), disks=None, *, proc=True) -> None:
        self.stats = list(stats)
        self.disks = {"/srv/cs/config": (1000, 400)} if disks is None else disks
        self.proc = proc
        self.disk_calls: list[str] = []

    def read_text(self, path: str):
        """Return the fixture for ``path``, or ``None`` (the last ``/proc/stat`` sample repeats)."""
        if not self.proc:
            return None
        if path == "/proc/stat":
            return sample(self.stats.pop(0) if len(self.stats) > 1 else self.stats[0])
        name = {"/proc/meminfo": "meminfo.txt", "/proc/loadavg": "loadavg.txt",
                "/proc/uptime": "uptime.txt", "/proc/self/mountinfo": "mountinfo.txt"}.get(path)  # fmt: skip
        return sample(name) if name else None

    def disk(self, path: str):
        """Return ``(total, free)`` for a configured path."""
        self.disk_calls.append(path)
        return self.disks.get(path)
