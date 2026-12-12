"""Host CPU, memory, load, uptime and disk figures from fixture ``/proc`` files."""

from __future__ import annotations

from _proc_helpers import Reader

from stackhull.core import hoststats
from stackhull.core.hoststats import HostStats, SystemReader


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


def stats(reader, clock=None):
    clock = clock or Clock()
    return HostStats(reader, clock=clock, sleep=clock.sleep), clock


def test_fixture_figures():
    reader = Reader(disks={"/srv/cs/config": (1000, 400), "/srv/cs/data": (2000, 2000)})
    doc = stats(reader)[0].read({"config": "/srv/cs/config", "data": "/srv/cs/data"})
    assert doc["available"] is True
    assert doc["cpu_percent"] == 50.0  # 400 jiffies between the samples, 200 of them idle
    assert doc["cpu_count"] == 2
    assert doc["memory"] == {"total": 8 * 2**30, "available": 2 * 2**30, "used": 6 * 2**30, "percent": 75.0}
    assert doc["load"] == {"one": 0.52, "five": 0.40, "fifteen": 0.30}
    assert doc["uptime_seconds"] == 3600.5
    assert doc["disks"] == [
        {"name": "config", "path": "/srv/cs/config", "total": 1000, "used": 600, "free": 400, "percent": 60.0},
        {"name": "data", "path": "/srv/cs/data", "total": 2000, "used": 0, "free": 2000, "percent": 0.0},
    ]


def test_no_proc_is_unavailable_not_an_error():
    doc = stats(Reader(proc=False))[0].read({"config": "/srv/cs/config"})
    assert doc == {"available": False, "cpu_percent": None, "cpu_count": None, "memory": None,
                   "load": None, "uptime_seconds": None, "disks": []}  # fmt: skip


def test_a_missing_meminfo_is_unavailable():
    class NoMem(Reader):
        def read_text(self, path):
            return None if path == "/proc/meminfo" else super().read_text(path)

    assert stats(NoMem())[0].read({})["available"] is False


def test_second_reading_diffs_against_the_first_without_waiting():
    reader = Reader(stats=("stat_1.txt", "stat_2.txt", "stat_2.txt", "stat_1.txt"))
    host, clock = stats(reader)
    host.read({})
    assert clock.sleeps == [hoststats.SETTLE]  # the first reading takes two samples
    clock.now += 5
    again = host.read({})  # reads stat_2 (as the previous), then stat_1 (counters went backwards)
    assert clock.sleeps == [hoststats.SETTLE]
    assert again["cpu_percent"] == 50.0  # a non-increasing total keeps the last figure


def test_a_stale_previous_sample_is_not_used():
    host, clock = stats(Reader())
    host.read({})
    clock.now += hoststats.STALE + 1
    host.read({})
    assert clock.sleeps == [hoststats.SETTLE, hoststats.SETTLE]


def test_remote_backup_target_is_not_read_but_local_roots_are():
    reader = Reader(disks={"/mnt/nas/backups": (1000, 1), "/mnt/usb/backups": (1000, 500),
                           "/mnt/nas/data": (1000, 500)})  # fmt: skip
    doc = stats(reader)[0].read({"data": "/mnt/nas/data", "backup": "/mnt/nas/backups"})
    assert [d["name"] for d in doc["disks"]] == ["data"]  # only the backup target is spared
    assert "/mnt/nas/backups" not in reader.disk_calls
    doc = stats(Reader(disks={"/mnt/usb/backups": (1000, 500)}))[0].read({"backup": "/mnt/usb/backups"})
    assert [d["name"] for d in doc["disks"]] == ["backup"]


def test_the_real_reader_answers_none_for_what_is_missing(tmp_path):
    reader = SystemReader()
    assert reader.read_text(str(tmp_path / "missing")) is None
    assert reader.disk(str(tmp_path / "missing")) is None
    total, free = reader.disk(str(tmp_path)) or (1, 0)  # absent on Windows: None is allowed there
    assert total > 0 and free >= 0


def test_resources_reads_cores_memory_disks_and_the_gpu():
    reader = Reader(disks={"/srv/cs/config": (1000, 400), "/srv/cs/data": (2000, 500)})
    doc = hoststats.resources(reader, {"config": "/srv/cs/config", "data": "/srv/cs/data"},
                              isdir=lambda p: p == "/dev/dri")
    assert doc["cpu_count"] == 2
    assert doc["memory"] == {"total": 8 * 2**30, "available": 2 * 2**30}
    assert doc["disks"] == [
        {"name": "config", "path": "/srv/cs/config", "total": 1000, "used": 600, "free": 400, "percent": 60.0},
        {"name": "data", "path": "/srv/cs/data", "total": 2000, "used": 1500, "free": 500, "percent": 75.0},
    ]
    assert doc["gpu"] is True


def test_resources_without_proc_truthfully_knows_nothing():
    doc = hoststats.resources(Reader(proc=False, disks={}), {"data": "/srv/cs/data"})
    assert doc == {"cpu_count": None, "memory": None, "disks": [], "gpu": None}
