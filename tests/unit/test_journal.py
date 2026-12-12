"""The narrow journal reader (``core/journal.py``)."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from stackhull.core import journal


class FakeProc:
    """A fake ``journalctl``: ``stdout`` yields the scripted bytes lines, then EOF."""

    def __init__(self, lines=(), *, returncode=0, hang=False) -> None:
        self.stdout = iter([line if isinstance(line, bytes) else line.encode() for line in lines])
        self._rc, self.hang, self.returncode = returncode, hang, None
        self.terminated = self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout=None):
        if self.hang and timeout is not None and self.returncode is None:
            raise subprocess.TimeoutExpired("journalctl", timeout)
        self.returncode = self._rc
        return self.returncode


def _entry(**fields) -> bytes:
    return json.dumps(fields).encode() + b"\n"


def _install(monkeypatch, lines, *, returncode=0):
    seen: dict = {}

    def fake_popen(argv, **kwargs):
        seen["argv"], seen["kwargs"] = argv, kwargs
        return FakeProc(lines, returncode=returncode)

    monkeypatch.setattr(journal, "JOURNALCTL", "/usr/bin/journalctl")
    monkeypatch.setattr(journal, "_POPEN", fake_popen)
    return seen


@pytest.mark.parametrize(
    ("tail", "since", "follow", "tail_flags"),
    [
        (200, None, False, []),
        (3, None, True, ["--follow"]),
        (0, 60, False, ["--since=-60s"]),
        (7, 86400, True, ["--follow", "--since=-86400s"]),
    ],
)
def test_argv_is_the_exact_documented_list(tail, since, follow, tail_flags):
    argv = journal._argv("/usr/bin/journalctl", tail, since, follow)
    assert argv == [
        "/usr/bin/journalctl", "--unit", "stackhull.service", "--output=json",
        "--no-pager", f"--lines={tail}", *tail_flags,
    ]  # fmt: skip


def test_open_journal_uses_no_shell_and_discards_stderr(monkeypatch):
    seen = _install(monkeypatch, [])
    journal.open_journal(tail=5, since=30, follow=True)
    kwargs = seen["kwargs"]
    assert kwargs["shell"] is False
    assert kwargs["stdin"] is subprocess.DEVNULL and kwargs["stderr"] is subprocess.DEVNULL
    assert kwargs["stdout"] is subprocess.PIPE
    assert seen["argv"] == [
        "/usr/bin/journalctl", "--unit", "stackhull.service", "--output=json",
        "--no-pager", "--lines=5", "--follow", "--since=-30s",
    ]  # fmt: skip


def test_message_forms_prefix_and_timestamp(monkeypatch):
    _install(monkeypatch, [
        _entry(MESSAGE="<4>warn", __REALTIME_TIMESTAMP="1700000000000000", PRIORITY="4"),
        _entry(MESSAGE=[104, 105], PRIORITY="6"),
        _entry(PRIORITY="x"),
        b"not json\n",
        b"[1, 2]\n",
        _entry(MESSAGE="a\n<7>b"),
    ])  # fmt: skip
    got = list(journal.open_journal(tail=10, since=None, follow=False))
    assert [(name, chunk) for name, chunk, _ in got] == [
        ("daemon", b"warn\n"),
        ("daemon", b"hi\n"),
        ("daemon", b"\n"),
        ("daemon", b"a\nb\n"),
    ]
    assert got[0][2] == {"ts": "2023-11-14T22:13:20.000000+00:00", "priority": 4}
    assert got[1][2]["priority"] == 6
    assert got[2][2] == {"ts": None, "priority": None}


def test_close_terminates_then_kills_a_stubborn_child(monkeypatch):
    proc = FakeProc([], hang=True)
    monkeypatch.setattr(journal, "_POPEN", lambda argv, **kw: proc)
    monkeypatch.setattr(journal, "JOURNALCTL", "/usr/bin/journalctl")
    stream = journal.open_journal(tail=1, since=None, follow=False)
    stream.close()
    assert proc.terminated and proc.killed
    stream.close()  # idempotent
    assert proc.terminated and proc.killed


def test_a_child_that_ends_nonzero_before_any_entry_is_unavailable(monkeypatch):
    _install(monkeypatch, [], returncode=1)
    with pytest.raises(journal.JournalUnavailable):
        list(journal.open_journal(tail=1, since=None, follow=False))


def test_a_child_that_ends_nonzero_after_entries_still_yields_them(monkeypatch):
    _install(monkeypatch, [_entry(MESSAGE="x")], returncode=1)
    got = list(journal.open_journal(tail=1, since=None, follow=False))
    assert [chunk for _, chunk, _ in got] == [b"x\n"]


def test_available_needs_linux_and_a_journalctl(monkeypatch):
    monkeypatch.setattr(journal, "JOURNALCTL", "/usr/bin/journalctl")
    monkeypatch.setattr(journal.sys, "platform", "linux")
    assert journal.available() is True
    monkeypatch.setattr(journal.sys, "platform", "win32")
    assert journal.available() is False
    monkeypatch.setattr(journal.sys, "platform", "linux")
    monkeypatch.setattr(journal, "JOURNALCTL", None)
    assert journal.available() is False


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="absolute journalctl lookup is Linux-only")
def test_journalctl_resolves_to_an_absolute_executable():
    assert journal.JOURNALCTL is None or journal.JOURNALCTL.startswith("/")


def _one(**fields):
    return journal._parse(_entry(**fields))


def test_a_null_message_becomes_the_placeholder_and_is_marked_truncated():
    name, chunk, extra = _one(MESSAGE=None, PRIORITY="6")
    assert chunk == journal.TOO_LONG.encode() + b"\n" and extra["truncated"] is True


def test_list_messages_decode_or_join():
    assert _one(MESSAGE=[104, 105])[1] == b"hi\n"
    assert _one(MESSAGE=["a", "b"])[1] == b"a\nb\n"
    assert _one(MESSAGE=[{"x": 1}]) is None
    assert "truncated" not in _one(MESSAGE="plain")[2]


def test_entries_older_than_the_since_cutoff_are_dropped_and_unparseable_kept():
    old, new = 1_000_000_000_000_000, 2_000_000_000_000_000
    assert journal._parse(_entry(MESSAGE="o", __REALTIME_TIMESTAMP=str(old)), 1_500_000_000_000_000) is None
    assert journal._parse(_entry(MESSAGE="n", __REALTIME_TIMESTAMP=str(new)), 1_500_000_000_000_000)
    assert journal._parse(_entry(MESSAGE="u", __REALTIME_TIMESTAMP="junk"), 1_500_000_000_000_000)
    assert journal._parse(_entry(MESSAGE="m"), 1_500_000_000_000_000)


def test_close_closes_stdout_and_a_wait_that_times_out_does_not_raise(caplog):
    class Pipe:
        closed = False

        def close(self):
            self.closed = True

    class Stuck(FakeProc):
        def __init__(self):
            super().__init__([])
            self.stdout = Pipe()

        def wait(self, timeout=None):
            raise subprocess.TimeoutExpired("journalctl", timeout)

    proc = Stuck()
    journal.JournalStream(proc).close()
    assert proc.stdout.closed and proc.terminated and proc.killed
    assert any("did not exit" in r.getMessage() for r in caplog.records)

    done = FakeProc([])
    done.stdout = Pipe()
    done.returncode = 0
    journal.JournalStream(done).close()
    assert done.stdout.closed


def test_since_reaches_the_stream_as_a_cutoff(monkeypatch):
    _install(monkeypatch, [])
    assert journal.open_journal(tail=1, since=None, follow=False)._cutoff is None
    assert journal.open_journal(tail=1, since=3600, follow=False)._cutoff is not None
