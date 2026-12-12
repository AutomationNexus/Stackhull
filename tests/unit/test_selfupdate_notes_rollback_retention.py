"""Packaged release notes, the manual rollback, backup retention and the automatic update."""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import sqlite3
import struct
import threading
import time
import tomllib
import urllib.request
import urllib.response
import zipfile
from email.message import Message
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from _http_stub import Stub

from stackhull import notify
from stackhull.core import activity
from stackhull.core import paths as state_paths
from stackhull.core.db import Database
from stackhull.core.jobs import JobConflict
from stackhull.updates import apply, release_notes, self_auto, selfrollback
from stackhull.updates import selfupdate as su

TS = "20261023T100000Z"  # the update
RTS = "20261024T100000Z"  # the rollback
ROOT = Path(__file__).resolve().parents[2]


# --- the release notes file -------------------------------------------------------------------------------


def _shipped_version() -> str:
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return cfg["project"]["version"]


def _rkey(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def test_the_packaged_notes_parse_with_release_headings_newest_first():
    text = release_notes.packaged_text()
    notes = release_notes.parse(text)
    assert notes, "the notes file has at least one ## X.Y.Z section"
    keys = [_rkey(n.version) for n in notes]
    assert keys == sorted(keys, reverse=True) and len(set(keys)) == len(keys)
    assert release_notes.packaged() == notes
    assert (ROOT / "src" / release_notes.MEMBER.replace("/", "/")).is_file()


def test_the_packaged_notes_cover_the_shipped_version_and_nothing_newer():
    shipped = _shipped_version()
    notes = release_notes.packaged()
    assert shipped in {n.version for n in notes}, "the shipped version needs its own notes section"
    assert all(_rkey(n.version) <= _rkey(shipped) for n in notes), "a packaged section is newer than the release"


@pytest.mark.parametrize("old", [None, "1.0.1", "1.0.0"])
def test_the_notes_range_is_never_empty_on_a_hop_inside_the_shipped_line(old):
    shipped = _shipped_version()
    got = release_notes.between(release_notes.packaged(), old, shipped)
    assert got and got[0].version == shipped
    assert release_notes.risk(got[0].text) is None  # no line is a Breaking/Migration warning


def test_the_notes_file_is_packaged_in_the_wheel_and_the_sdist():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["hatch"]["build"]["targets"]
    wheel, sdist = cfg["wheel"], cfg["sdist"]
    assert "src/stackhull" in wheel["packages"]  # the member path inside the wheel is MEMBER
    member = "src/" + release_notes.MEMBER
    assert not any(Path(member).match(x) or member == x for x in wheel.get("exclude", []))
    assert "src" in sdist["include"] and not any(member.startswith(x) for x in sdist.get("exclude", []))


@pytest.mark.parametrize("bad, why", [
    ("## 1.2\n", "not a release version"), ("## latest\n", "not a release version"),
    ("## 1.0.0\n\n## 1.1.0\n", "newest first"), ("## 1.0.0\n\n## 1.0.0\n", "newest first"),
])  # fmt: skip
def test_parse_refuses_bad_headings_and_order(bad, why):
    with pytest.raises(release_notes.NotesError, match=why):
        release_notes.parse(bad)


def test_parse_keeps_subheadings_and_skips_the_intro():
    notes = release_notes.parse("# Title\nintro\n\n## 1.1.0\n### Fixed\n- a\n\n## 1.0.0\n- b\n")
    assert [(n.version, n.text) for n in notes] == [("1.1.0", "### Fixed\n- a"), ("1.0.0", "- b")]


def test_parse_strips_control_characters_but_keeps_newline_and_tab():
    """F-234a 8: an escape sequence or a bell in a wheel's notes never reaches a terminal."""
    notes = release_notes.parse("## 1.0.0\n- a\x1b[2Jb\x07c\x7f\x9bd\te\x00\r\n- f\rg\n")
    assert notes[0].text == "- a[2Jbcd\te\n- fg"


def test_between_is_above_old_up_to_and_including_new():
    notes = release_notes.parse("## 1.3.0\nc\n## 1.2.0\nb\n## 1.1.0\na\n## 1.0.0\nz\n")
    assert [n.version for n in release_notes.between(notes, "1.1.0", "1.3.0")] == ["1.3.0", "1.2.0"]
    assert [n.version for n in release_notes.between(notes, None, "1.2.0")] == ["1.2.0"]
    assert [n.version for n in release_notes.between(notes, "1.1.0rc1", "1.2.0+local")] == ["1.2.0"]
    assert release_notes.between(notes, "1.0.0", "nonsense") == []
    long = release_notes.parse("## 1.0.0\n" + "x" * 20000)
    assert len(release_notes.between(long, None, "1.0.0")[0].text) == release_notes.TEXT_CAP


# --- the preview, out of the target's wheel ------------------------------------------------------------------


def wheel_bytes(notes: str | None = "## 2.0.0\n- big\n## 1.0.0\n- old\n", size: int | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("stackhull/__init__.py", "")
        if notes is not None:
            z.writestr(release_notes.MEMBER, notes if size is None else "x" * size)
    return buf.getvalue()


class Opener:
    def __init__(self, data: bytes) -> None:
        self.data, self.urls = data, []

    def open(self, url, timeout):
        self.urls.append(url)
        return io.BytesIO(self.data)


def doc(data: bytes, sha: str | None = None, url="https://files.pythonhosted.org/p/stackhull-2.0.0-py3-none-any.whl"):
    return {"urls": [{"packagetype": "bdist_wheel", "url": url, "size": len(data),
                      "digests": {"sha256": sha or hashlib.sha256(data).hexdigest()}}]}  # fmt: skip


@pytest.fixture(autouse=True)
def fresh_caches(monkeypatch):
    monkeypatch.setattr(release_notes, "_PREVIEW", {})
    monkeypatch.setitem(su._LATEST, "version", None)
    monkeypatch.setitem(su._LATEST, "at", 0.0)
    monkeypatch.setattr(su, "_RELEASE_INFO", {})
    monkeypatch.setattr(release_notes, "_INFLIGHT", {})


def test_notes_from_wheel_reads_one_member_in_memory():
    assert [n.version for n in release_notes.notes_from_wheel(wheel_bytes())] == ["2.0.0", "1.0.0"]
    for data, why in ((wheel_bytes(None), "carries no release notes"), (b"not a zip", "not a wheel"),
                      (wheel_bytes(size=release_notes.NOTES_CAP + 1), "larger than the cap")):  # fmt: skip
        with pytest.raises(release_notes.NotesError, match=why):
            release_notes.notes_from_wheel(data)


def test_preview_checks_the_sha256_before_opening_the_wheel_and_caches():
    data = wheel_bytes()
    o = Opener(data)
    notes, reason = release_notes.preview("2.0.0", "1.0.0", release_doc=lambda v: doc(data), opener=o)
    assert reason is None and [n.version for n in notes] == ["2.0.0"] and len(o.urls) == 1
    assert release_notes.cached_preview("2.0.0", "1.0.0")[0] == notes
    release_notes.preview("2.0.0", "1.0.0", release_doc=lambda v: doc(data), opener=o)
    assert len(o.urls) == 1  # reused within the hour
    assert release_notes.cached_preview("3.0.0", "1.0.0") is None  # never downloads


@pytest.mark.parametrize("make, why", [
    (lambda d: doc(d, sha="0" * 64), "does not match its published sha256"),
    (lambda d: doc(d, url="https://evil.example.com/stackhull-2.0.0-py3-none-any.whl"), "no wheel"),
    (lambda d: {"urls": []}, "no wheel"),
    (lambda d: {**doc(d), "urls": [{**doc(d)["urls"][0], "size": release_notes.WHEEL_CAP + 1}]}, "larger than"),
])  # fmt: skip
def test_preview_refuses_and_says_why(make, why):
    data = wheel_bytes()
    notes, reason = release_notes.preview("2.0.0", "1.0.0", release_doc=lambda v: make(data), opener=Opener(data))
    assert notes is None and why in reason


class Answer(urllib.request.BaseHandler):
    """Stands in for ``HTTPSHandler``: every request gets ``code`` (a 302 points somewhere else)."""

    def __init__(self, code: int, body: bytes = b"") -> None:
        self.code, self.body, self.urls = code, body, []

    def https_open(self, req):
        self.urls.append(req.full_url)
        hdrs = Message()
        hdrs["Location"] = "https://evil.example.com/stackhull-2.0.0-py3-none-any.whl"
        resp = urllib.response.addinfourl(io.BytesIO(self.body), hdrs, req.full_url, code=self.code)
        resp.msg = "Found" if self.code == 302 else "OK"
        return resp


def test_the_preview_opener_never_follows_a_redirect():
    """F-234a 4: no redirect handler; a 3xx is "redirect refused" and the Location is never fetched."""
    data = wheel_bytes()
    answer = Answer(302)
    o = release_notes.build_opener(https=answer)
    assert not any(isinstance(h, urllib.request.HTTPRedirectHandler) for h in o.handlers)
    notes, reason = release_notes.preview("2.0.0", "1.0.0", release_doc=lambda v: doc(data), opener=o)
    assert (notes, reason) == (None, "redirect refused") and len(answer.urls) == 1
    notes, reason = release_notes.preview("2.0.1", "1.0.0", release_doc=lambda v: doc(data),
                                          opener=release_notes.build_opener(https=Answer(200, data)))  # fmt: skip
    assert reason is None and [n.version for n in notes] == ["2.0.0"]


class Trickle:
    """A response that sends one byte every 4 seconds of a fake clock, on a socket whose timeouts are kept."""

    def __init__(self, clock: dict) -> None:
        self.clock, self.status, self.timeouts = clock, 200, []
        self.fp = SimpleNamespace(raw=SimpleNamespace(_sock=SimpleNamespace(settimeout=self.timeouts.append)))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read1(self, n):
        self.clock["t"] += 4.0
        return b"x"


def test_a_trickling_download_ends_at_the_overall_deadline():
    """F-234a 7: one 30 s deadline; each read's socket timeout is what is left, at most 15 s."""
    clock = {"t": 0.0}
    resp = Trickle(clock)
    opener = SimpleNamespace(open=lambda url, timeout: resp)
    with pytest.raises(release_notes.NotesError, match="timed out"):
        release_notes._download("https://files.pythonhosted.org/p/x.whl", opener, release_notes.PREVIEW_TIMEOUT,
                                10**6, clock=lambda: clock["t"])  # fmt: skip
    assert resp.timeouts == [15.0, 15.0, 15.0, 15.0, 14.0, 10.0, 6.0, 2.0] and clock["t"] == 32.0


def many_entries(n: int) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i in range(n - 1):
            z.writestr(f"f{i}", "")
        z.writestr(release_notes.MEMBER, "## 1.0.0\n- a\n")
    return buf.getvalue()


def test_a_wheel_with_too_many_entries_is_refused_before_the_zip_is_parsed(monkeypatch):
    """F-234a 14: the end record's count is read first; ``ZipFile`` never sees the directory."""
    assert release_notes.entry_count(wheel_bytes()) == 2
    ok, big = many_entries(release_notes.MAX_ENTRIES), many_entries(release_notes.MAX_ENTRIES + 1)
    assert release_notes.entry_count(big) == release_notes.MAX_ENTRIES + 1
    assert [n.version for n in release_notes.notes_from_wheel(ok)] == ["1.0.0"]

    def never(*a, **kw):
        raise AssertionError("ZipFile parsed a wheel that has too many entries")

    monkeypatch.setattr(release_notes.zipfile, "ZipFile", never)
    with pytest.raises(release_notes.NotesError, match="too many entries"):
        release_notes.notes_from_wheel(big)


def test_a_zip64_entry_count_is_read_from_the_zip64_record(monkeypatch):
    monkeypatch.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", 3)  # the writer adds the ZIP64 records past this
    data = bytearray(many_entries(5))
    at = data.rfind(b"PK\x05\x06")
    struct.pack_into("<HH", data, at + 8, 0xFFFF, 0xFFFF)  # what a writer puts there past 65535 entries
    assert release_notes.entry_count(bytes(data)) == 5
    with pytest.raises(release_notes.NotesError, match="not a wheel"):
        release_notes.entry_count(b"PK\x05\x06" + b"\xff" * 18)


def test_concurrent_previews_of_one_version_download_it_once():
    """F-234a 13: single flight; the others wait and read the cached result."""
    data, go = wheel_bytes(), threading.Event()

    class Slow(Opener):
        def open(self, url, timeout):
            go.wait(5)
            return super().open(url, timeout)

    o, out = Slow(data), []
    threads = [threading.Thread(target=lambda: out.append(release_notes.preview(
        "2.0.0", "1.0.0", release_doc=lambda v: doc(data), opener=o))) for _ in range(4)]  # fmt: skip
    for t in threads:
        t.start()
    time.sleep(0.2)
    go.set()
    for t in threads:
        t.join(10)
    assert len(out) == 4 and all(r is None for _, r in out) and len(o.urls) == 1


def test_preview_caps_the_download_and_survives_a_network_error():
    data = wheel_bytes()
    notes, reason = release_notes.preview("2.0.0", "1.0.0", release_doc=lambda v: doc(data), opener=Opener(data), cap=10)
    assert notes is None and "larger than the preview cap" in reason

    def down(v):
        raise OSError("offline")

    notes, reason = release_notes.preview("2.0.1", "1.0.0", release_doc=down)
    assert notes is None and "OSError" in reason


# --- versions, bumps, the latest cache, upload time, notices --------------------------------------------------


def test_bump_and_newer():
    assert su.bump("1.3.1", "1.3.2") == "patch" and su.bump("1.3.1", "1.4.1") == "minor"
    assert su.bump("1.3.1", "2.1.1") == "major" and su.bump("1.3.1", "1.3.1") is None
    assert su.bump("1.3.1", None) is None and su.bump("1.3.1", "1.3.0") is None
    assert su.newer("1.3.2", "1.3.1") and not su.newer(None, "1.3.1") and not su.newer("garbage", "1.3.1")


def test_cached_latest_reuses_the_answer_and_an_error_is_none(monkeypatch):
    calls = []
    monkeypatch.setattr(su, "latest_version", lambda timeout=5.0: calls.append(1) or "9.9.9")
    assert su.cached_latest() == "9.9.9" and su.cached_latest() == "9.9.9" and len(calls) == 1
    assert su.cached_latest(refresh=True) == "9.9.9" and len(calls) == 2

    def down(timeout=5.0):
        raise OSError("x")

    monkeypatch.setattr(su, "latest_version", down)
    assert su.cached_latest(refresh=True) is None


def test_uploaded_at_is_the_newest_wheel_upload():
    d = {"info": {"version": "1.4.1"}, "urls": [
        {"packagetype": "bdist_wheel", "upload_time_iso_8601": "2026-11-20T10:00:00.000000Z"},
        {"packagetype": "sdist", "upload_time_iso_8601": "2026-11-21T10:00:00.000000Z"}]}  # fmt: skip
    assert su.uploaded_at("1.4.1", doc=lambda v: d) == datetime(2026, 11, 20, 10, tzinfo=UTC).timestamp()
    assert su.uploaded_at("1.4.2", doc=lambda v: {"urls": []}) is None


def test_release_info_sees_a_yank_and_never_caches_for_good():
    """F-234a 9: a known answer is read again after an hour, an unknown one after a few minutes."""
    calls = []

    def d(v):
        calls.append(v)
        return {"urls": [{"packagetype": "bdist_wheel", "upload_time_iso_8601": "2026-11-20T10:00:00.000000Z",
                          "yanked": len(calls) > 1}]}  # fmt: skip

    up = datetime(2026, 11, 20, 10, tzinfo=UTC).timestamp()
    assert su.release_info("1.4.1", doc=d) == {"uploaded": up, "yanked": False}
    assert su.release_info("1.4.1", doc=d)["yanked"] is False and len(calls) == 1
    su._RELEASE_INFO["1.4.1"] = (time.monotonic() - su.LATEST_TTL - 1, su._RELEASE_INFO["1.4.1"][1])
    assert su.release_info("1.4.1", doc=d)["yanked"] is True and len(calls) == 2

    def down(v):
        calls.append(v)
        raise OSError("offline")

    assert su.release_info("1.4.2", doc=down) is None and su.release_info("1.4.2", doc=down) is None
    assert calls.count("1.4.2") == 1 and su.release_info_cached("1.4.2")
    su._RELEASE_INFO["1.4.2"] = (time.monotonic() - su.UNKNOWN_TTL - 1, None)
    su.release_info("1.4.2", doc=down)
    assert calls.count("1.4.2") == 2
    assert su.release_info("9.9.9", doc=d, cached_only=True) is None and "9.9.9" not in calls
    assert not su.release_info_cached("9.9.9")


def test_notices_are_recorded_once_per_version(state_dir):
    assert su.mark_notice(state_dir, "notified", "1.4.1") is True
    assert su.mark_notice(state_dir, "notified", "1.4.1") is False
    assert su.notices(state_dir) == {"notified": ["1.4.1"], "seen": []}
    assert not list(state_dir.selfupdate.glob("*.json"))  # never read as a result file by any version


# --- results, retention, the collector -------------------------------------------------------------------------


def test_rollback_results_live_outside_the_glob_older_versions_read(state_dir):
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "ok"})
    su.save_rollback(state_dir, RTS, **{"from": "1.1.0", "to": "1.0.0", "state": "ok"})
    assert [p.name for p in state_dir.selfupdate.glob("*.json")] == [f"{TS}.json"]
    assert [(d["ts"], d["kind"]) for d in su.all_results(state_dir)] == [(TS, "update"), (RTS, "rollback")]
    su.save_rollback(state_dir, "20261025T100000Z", state="pending")
    assert su.in_progress(state_dir)


def test_prune_backups_keeps_the_newest_three_and_the_rollback_point(state_dir):
    names = [f"2026102{i}T100000Z" for i in range(7)]
    for n in names:
        (state_dir.selfupdate / n).mkdir(parents=True)
    su._save(state_dir, names[0], **{"from": "1.0.0", "to": "1.1.0", "state": "ok"})
    for n in names[1:]:
        su._save(state_dir, n, **{"from": "1.1.0", "to": "1.2.0", "state": "failed"})
    gone = su.prune_backups(state_dir)
    assert gone == names[1:4]
    assert sorted(d.name for d in state_dir.selfupdate.iterdir() if d.is_dir()) == [names[0], *names[4:]]


@pytest.fixture
def seen(monkeypatch):
    got: list[tuple[str, dict]] = []
    monkeypatch.setattr(notify, "SINKS", [lambda name, data: got.append((name, data))])
    return got


def rt_for(state_dir, **settings):
    db = Database(state_dir.db)
    db.migrate()
    updates = SimpleNamespace(self_update_auto=settings.get("auto", True), window=None)
    return SimpleNamespace(db=db, paths=state_dir, settings=SimpleNamespace(updates=updates), runner=None)


def test_a_failed_rollback_is_collected_as_self_rollback_and_a_failure(state_dir, seen):
    rt = rt_for(state_dir)
    su.save_rollback(state_dir, RTS, **{"from": "1.1.0", "to": "1.0.0", "state": "rolled_back", "reason": "timeout",
                                        "update_ts": TS, "collected": False})  # fmt: skip
    su.save_rollback(state_dir, "20261025T100000Z", **{"state": "ok", "collected": True})
    assert su.collect_results(rt) == 1 and su.collect_results(rt) == 0
    rows = activity.list_recent(rt.db, action="system.self_rollback")
    assert len(rows) == 1 and rows[0].detail["result"] == "rolled_back" and rows[0].detail["update"] == TS
    assert [n for n, _ in seen] == ["job_failed"]
    rt.db.close()


# --- the manual rollback ----------------------------------------------------------------------------------------


def venv(opt, version, exe=True):
    """A venv directory; ``exe`` adds the long entry point a rollback launches."""
    (opt / f"venv-{version}" / "bin").mkdir(parents=True, exist_ok=True)
    if exe:
        path = opt / f"venv-{version}" / "bin" / "stackhull"
        path.write_text("#!/bin/sh\n")
        path.chmod(0o755)


@pytest.fixture
def host(tmp_path, state_dir, monkeypatch):
    """1.0.0 -> 1.1.0 finished ok; the pre-update backup exists; the running version is 1.1.0."""
    opt = tmp_path / "opt"
    for v in ("1.0.0", "1.1.0"):
        venv(opt, v)
    rt = rt_for(state_dir)
    (state_dir.selfupdate / TS).mkdir(parents=True)
    dst = sqlite3.connect(state_dir.selfupdate / TS / "cs.db")
    rt.db.connection().backup(dst)
    dst.close()
    su._save(state_dir, TS, **{"from": "1.0.0", "to": "1.1.0", "state": "ok", "collected": True, "finished": 1.0})
    current = {"venv": "venv-1.1.0"}
    monkeypatch.setattr(selfrollback, "__version__", "1.1.0")  # the job checks against the running version
    monkeypatch.setattr(su, "installed_version", lambda o: current["venv"].removeprefix("venv-"))
    monkeypatch.setattr(su, "_swap", lambda o, name: current.update(venv=name))
    yield SimpleNamespace(rt=rt, opt=opt, current=current, paths=state_dir)
    rt.db.close()


def preview(host, **kw):
    return selfrollback.preview(host.rt, host.opt, running="1.1.0", **kw)


def migrate_live(host):
    host.rt.db.connection().execute("INSERT INTO schema_version VALUES (9990, '2026-01-01T00:00:00Z')")
    host.rt.db.connection().commit()


def test_a_rollback_without_a_migration_keeps_the_database(host):
    p = preview(host)
    assert p.available and p.to_version == "1.0.0" and p.from_version == "1.1.0" and p.db_restore is False
    assert p.update_ts == TS and set(p.changed_since) == {"jobs", "activity"} and "kept" in p.warning


def test_a_migrated_database_is_restored_and_the_loss_is_counted(host):
    migrate_live(host)
    p = preview(host)
    assert p.available and p.db_restore is True and "restored" in p.warning and "activity row" in p.warning


@pytest.mark.parametrize("action, why", [
    ("job.app.install.start", "an app was installed"), ("job.app.switch.start", "an app switch ran"),
    ("job.app.generation_upgrade.start", "generation upgrade"), ("job.migrate.apply.start", "a v1 migration ran"),
])  # fmt: skip
def test_a_change_a_restore_cannot_undo_refuses_the_rollback(host, action, why):
    activity.record(host.rt.db, actor="operator", action=action, target="x")
    p = preview(host)
    assert not p.available and why in p.refused_reason and "cannot undo" in p.refused_reason


def test_a_restoring_rollback_allows_only_the_safe_job_kinds_and_lists_the_others(host):
    """F-234a 3: "Refuse if risky": with a restore, any kind outside ``SAFE_JOBS`` refuses; without one, not."""
    for kind in ("health.sweep", "vpn.verify", "system.self_update", "net.forward_check"):
        activity.record(host.rt.db, actor="scheduler", action=f"job.{kind}.start", target="x")
    for kind in ("backup.run", "cert.renew", "backup.run"):
        activity.record(host.rt.db, actor="scheduler", action=f"job.{kind}.start", target="x")
    assert preview(host).available  # no restore: only RISKY_JOBS refuse, as before
    migrate_live(host)
    p = preview(host)
    assert not p.available and p.refused_reason.startswith("risky_jobs: backup.run, cert.renew ran since the update")
    assert {"system.self_update", "health.sweep"} <= selfrollback.SAFE_JOBS


SESSION = "INSERT INTO sessions (id_hash, kind, login_id, created_at, last_seen, expires_at) VALUES (?, 'admin', ?, ?, ?, ?)"


def on_backup(host, sql, args=()):
    """Write to the pre-update copy and close (the finisher reads it immutable: no -wal may be left)."""
    c = sqlite3.connect(host.paths.selfupdate / TS / "cs.db")
    try:
        c.execute(sql, args)
        c.commit()
    finally:
        c.close()


def on_live(host, sql, args=()):
    host.rt.db.connection().execute(sql, args)
    host.rt.db.connection().commit()


def test_a_restoring_rollback_refuses_when_the_security_state_changed(host):
    """F-234a 2: a restore would bring back the old password, TOTP, recovery codes or a revoked session."""
    migrate_live(host)
    p = preview(host)
    assert p.available and "every setting changed since the update is reverted" in p.warning
    totp = "INSERT INTO admin_totp (id, enabled, enrolled_at, last_step) VALUES (1, 1, '2026-10-01T00:00:00Z', ?)"
    on_backup(host, totp, (3,))
    on_live(host, totp, (7,))  # a login since moved last_step: not a change
    on_live(host, SESSION, ("new", "l2", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z", "2099-01-01T00:00:00Z"))
    on_backup(host, SESSION, ("gone", "l1", "2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z"))
    assert preview(host).available  # a session created since, and one that expired since, are not a change
    on_backup(host, SESSION, ("revoked", "l3", "2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z", "2099-01-01T00:00:00Z"))
    assert preview(host).refused_reason == selfrollback.SECURITY_CHANGED
    on_backup(host, "DELETE FROM sessions WHERE id_hash='revoked'")
    assert preview(host).available
    on_live(host, "UPDATE admin_totp SET enabled=0")
    assert preview(host).refused_reason == selfrollback.SECURITY_CHANGED
    on_live(host, "UPDATE admin_totp SET enabled=1")
    on_live(host, "INSERT INTO admin_recovery_codes (hash) VALUES ('h')")
    assert preview(host).refused_reason == selfrollback.SECURITY_CHANGED
    on_live(host, "DELETE FROM admin_recovery_codes")
    on_live(host, "INSERT INTO admin (id, username, argon2id_hash, password_changed_at) VALUES (1, 'admin', 'h', ?)",
            ("2026-11-01T00:00:00Z",))  # fmt: skip
    p = preview(host)
    assert not p.available and p.refused_reason.startswith("security_changed:")


def test_a_security_change_does_not_refuse_a_rollback_that_keeps_the_database(host):
    host.rt.db.connection().execute("INSERT INTO admin (id, username, argon2id_hash, password_changed_at) "
                                    "VALUES (1, 'admin', 'h', '2026-11-01T00:00:00Z')")  # fmt: skip
    host.rt.db.connection().commit()
    assert preview(host).available


APP_ROW = ("INSERT INTO apps (id, installed, auth_mode, created_at, updated_at) "
           "VALUES (?, ?, ?, '2026-10-01T00:00:00Z', '2026-10-01T00:00:00Z')")  # fmt: skip


@pytest.mark.parametrize("restore", [False, True])
def test_an_installed_app_on_the_strict_login_refuses_the_rollback_until_it_is_switched(host, restore):
    """An older release cannot render ``sso+strict``: the rollback names the apps and how to switch them first."""
    if restore:
        migrate_live(host)
    on_live(host, APP_ROW, ("better-ccflare", 1, "sso+strict"))
    on_live(host, APP_ROW, ("old-app", 0, "sso+strict"))  # not installed: nothing renders it, nothing to switch
    p = preview(host)
    assert not p.available and p.refused_reason.startswith("strict_login: better-ccflare uses the sso+strict")
    assert "old-app" not in p.refused_reason
    assert "PUT /api/apps/<app>/auth-mode" in p.refused_reason and "sso+bypass" in p.refused_reason
    backup = host.paths.selfupdate / TS / "cs.db"
    assert selfrollback.refusal(host.rt.db.connection(), backup, TS, restore)[0] == "strict_login"  # the finisher's
    ctx = SimpleNamespace(runtime=host.rt, job_id=None, log=lambda m: None)
    with pytest.raises(selfrollback.RollbackRefused, match="strict_login"):
        selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    on_live(host, "UPDATE apps SET auth_mode = 'sso+bypass' WHERE id = 'better-ccflare'")
    assert preview(host).available


def test_a_risky_change_before_the_update_does_not_count(host):
    host.rt.db.connection().execute("INSERT INTO activity (ts, actor, action, target, detail_json) VALUES (?,?,?,?,?)",
                                    ("2026-10-01T00:00:00Z", "operator", "job.app.install.start", "x", "{}"))  # fmt: skip
    host.rt.db.connection().commit()
    assert preview(host).available


def test_refusals_name_the_reason(host):
    host.current["venv"] = "venv-1.0.0"
    assert "not the one the last update installed" in preview(host).refused_reason
    host.current["venv"] = "venv-1.1.0"
    assert "is not the one the last update installed" in selfrollback.preview(host.rt, host.opt, running="1.0.0").refused_reason
    shutil.rmtree(host.opt / "venv-1.0.0")
    assert "venv-1.0.0) is gone" in preview(host).refused_reason
    venv(host.opt, "1.0.0")
    (host.paths.selfupdate / TS / "cs.db").unlink()
    assert "backup is gone" in preview(host).refused_reason
    su._save(host.paths, TS, reverted=RTS)
    assert "already rolled back" in preview(host).refused_reason


def test_rollback_refuses_when_the_target_lacks_its_executable(host):
    (host.opt / "venv-1.0.0" / "bin" / "stackhull").unlink()
    venv(host.opt, "1.0.0", exe=False)  # an older venv that only has some other entry point
    (host.opt / "venv-1.0.0" / "bin" / "cs").write_text("#!/bin/sh\n")
    reason = preview(host).refused_reason
    assert reason.startswith("missing_executable: venv-1.0.0 has no runnable bin/stackhull")
    assert "after the swap" in reason
    venv(host.opt, "1.0.0")
    assert preview(host).available
    if os.name == "posix":  # a file that cannot run is refused too (Windows has no exec bit)
        (host.opt / "venv-1.0.0" / "bin" / "stackhull").chmod(0o644)
        assert preview(host).refused_reason.startswith("missing_executable: venv-1.0.0")


def test_rollback_refuses_when_the_running_venv_cannot_start_the_finisher(host):
    (host.opt / "venv-1.1.0" / "bin" / "stackhull").unlink()
    reason = preview(host).refused_reason
    assert reason.startswith("missing_executable: venv-1.1.0 has no runnable bin/stackhull")
    assert "finisher" in reason


def test_rollback_refuses_when_the_previous_version_would_ignore_hull_state_dir(host, monkeypatch):
    monkeypatch.delenv("HULL_STATE_DIR", raising=False)
    assert preview(host).available
    monkeypatch.setenv("HULL_STATE_DIR", "/srv/hull-state")  # differs from what CS_STATE_DIR or the default give
    reason = preview(host).refused_reason
    assert reason.startswith("HULL_STATE_DIR is set (/srv/hull-state), but version 1.0.0 does not read it")
    monkeypatch.delenv("HULL_STATE_DIR")
    monkeypatch.setenv("HULL_STATE_DIR", str(state_paths.state_dir()))  # what the earlier version resolves
    assert preview(host).available  # the same dir either way: nothing to refuse
    monkeypatch.setenv("HULL_STATE_DIR", "/srv/hull-state")
    code = host.opt / "venv-1.0.0" / "lib" / "python3.13" / "site-packages" / "stackhull" / "core" / "paths.py"
    code.parent.mkdir(parents=True)
    code.write_text('NEXT_ENV_VAR = "HULL_STATE_DIR"\n')
    assert preview(host).available  # that version reads the variable too


def test_nothing_to_roll_back_and_a_busy_queue(host):
    jid = host.rt.db.connection().execute(
        "INSERT INTO jobs (kind, status, created_at, actor, log_path) VALUES ('x', 'running', ?, 'operator', 'x.log')",
        ("2026-11-01T00:00:00Z",)).lastrowid  # fmt: skip
    host.rt.db.connection().commit()
    assert "a job is queued or running" in preview(host).refused_reason
    assert preview(host, exclude_job=jid).available  # the rollback's own job
    su._save(host.paths, TS, state="failed")
    assert preview(host).refused_reason == "no successful self-update to roll back"


def test_the_rollback_job_needs_confirm_and_checks_again(host):
    ctx = SimpleNamespace(runtime=host.rt, job_id=None, log=lambda m: None)
    with pytest.raises(selfrollback.RollbackRefused, match="confirm"):
        selfrollback.run_job(ctx, {"ts": RTS}, host.opt)
    activity.record(host.rt.db, actor="operator", action="job.app.remove.start", target="x")
    with pytest.raises(selfrollback.RollbackRefused, match="an app was removed"):
        selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    assert not su.result_file(host.paths, RTS, rollback=True).exists()


def test_the_rollback_job_writes_the_plan_and_starts_the_finisher_from_the_running_venv(host, monkeypatch):
    started = []
    monkeypatch.setattr(selfrollback.Systemd, "run_transient", lambda self, unit, argv: started.append((unit, argv)))
    ctx = SimpleNamespace(runtime=host.rt, job_id=None, log=lambda m: None)
    selfrollback.run_job(ctx, {"ts": RTS, "confirm": True}, host.opt)
    plan = su.results(host.paths, rollback=True)[0]
    assert (plan["from"], plan["to"], plan["state"], plan["update_ts"]) == ("1.1.0", "1.0.0", "pending", TS)
    unit, argv = started[0]
    assert unit == f"cs-selfrollback-{RTS}" and argv[1:] == ["_selfupdate-finish", RTS]
    assert Path(argv[0]).parts[-3:] == ("venv-1.1.0", "bin", "stackhull")  # the long entry point every venv ships


class Systemd:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def stop(self, unit):
        self.calls.append("stop")

    def start(self, unit):
        self.calls.append("start")

    def is_active(self, unit):
        return True


def run_finisher(host, health_for, systemd=None, meanwhile=None, job_id=None, health=None):
    plan = preview(host, exclude_job=job_id)
    su.save_rollback(host.paths, RTS, **{"from": "1.1.0", "to": "1.0.0", "state": "pending", "collected": False,
                                         "update_ts": TS, "db_restore": bool(plan.db_restore), "job_id": job_id})  # fmt: skip
    if meanwhile is not None:  # something the daemon (still running) did between the job and the finisher
        meanwhile(host)
    host.rt.db.close()  # the daemon is stopped while the finisher swaps
    t = {"now": 0.0}

    def probe():
        return {"status": "ok", "version": health_for(host.current["venv"])}

    state = selfrollback.finish_rollback(RTS, host.paths, host.opt, health or probe, systemd or Systemd(),
                                         lambda s: t.update(now=t["now"] + s), lambda: t["now"], 20, 0)  # fmt: skip
    host.rt.db = Database(host.paths.db)
    return state


def ids(path):
    c = sqlite3.connect(path)
    try:
        return {r[0] for r in c.execute("SELECT version FROM schema_version")}
    finally:
        c.close()


def test_a_healthy_rollback_restores_the_pre_update_database_and_records_activity(host):
    migrate_live(host)
    assert run_finisher(host, lambda venv: venv.removeprefix("venv-")) == "ok"
    assert host.current["venv"] == "venv-1.0.0" and 9990 not in ids(host.paths.db)
    assert 9990 in ids(host.paths.selfupdate / RTS / "cs.db")  # the live database was backed up first
    assert su.results(host.paths)[0]["reverted"] == RTS
    doc = su.results(host.paths, rollback=True)[0]
    assert (doc["state"], doc["collected"]) == ("ok", True)
    rows = activity.list_recent(host.rt.db, action="system.self_rollback")
    assert len(rows) == 1 and rows[0].detail["db_restore"] is True
    assert preview(host).refused_reason  # one step back only


def test_a_rollback_to_a_daemon_without_ready_still_reports_ok(host):
    """The rollback path gets ``http_health`` too, and an old daemon without ``/ready`` still passes."""
    migrate_live(host)
    stub = Stub({"/api/health": [(200, b'{"status":"ok","version":"1.0.0"}')]})  # /ready is a 404
    try:
        state = run_finisher(host, lambda venv: "1.0.0", health=su.http_health(stub.port))
    finally:
        stub.close()
    assert state == "ok"
    assert "/api/health/ready" in stub.seen and "/api/health" in stub.seen


def test_an_unhealthy_old_version_swaps_back_and_restores_the_live_database(host):
    migrate_live(host)
    assert run_finisher(host, lambda venv: "1.1.0") == "rolled_back"  # 1.0.0 never answers as itself
    assert host.current["venv"] == "venv-1.1.0" and 9990 in ids(host.paths.db)
    doc = su.results(host.paths, rollback=True)[0]
    assert doc["reason"] == "wrong_version" and "reverted" not in su.results(host.paths)[0]


def test_an_undo_that_fails_still_starts_the_unit_and_records_the_error(host, monkeypatch):
    """F-234a 6: the undo's swap raises; the unit is started all the same and the class name is recorded."""
    migrate_live(host)

    def swap(o, name):
        if name == "venv-1.1.0":
            raise PermissionError("denied")
        host.current.update(venv=name)

    monkeypatch.setattr(su, "_swap", swap)
    sd = Systemd()
    assert run_finisher(host, lambda venv: "1.1.0", systemd=sd) == "failed"
    assert sd.calls == ["stop", "start", "stop", "start"]
    doc = su.results(host.paths, rollback=True)[0]
    assert (doc["state"], doc["reason"], doc["rollback_reason"]) == ("failed", "wrong_version", "PermissionError")


def queued(db):
    jid = db.connection().execute("INSERT INTO jobs (kind, status, created_at, actor, log_path) "
                                  "VALUES ('x', 'queued', ?, 'operator', 'x.log')", ("2026-11-01T00:00:00Z",)).lastrowid
    db.connection().commit()
    return jid


@pytest.mark.parametrize("meanwhile, code", [
    (lambda h: activity.record(h.rt.db, actor="scheduler", action="job.dns.reconcile.start", target="x"), "risky_jobs"),
    (lambda h: activity.record(h.rt.db, actor="operator", action="job.app.install.start", target="x"), "risky_jobs"),
    (lambda h: queued(h.rt.db), "busy"),
    (lambda h: su._save(h.paths, TS, reverted="x"), "state_changed"),
    (lambda h: shutil.rmtree(h.opt / "venv-1.0.0"), "state_changed"),
    (lambda h: (h.opt / "venv-1.0.0" / "bin" / "stackhull").unlink(), "state_changed"),
])  # fmt: skip
def test_the_finisher_checks_again_right_before_the_stop_and_touches_nothing(host, meanwhile, code):
    """F-234a 15: a refusal found by the finisher ends ``failed`` before the unit is stopped."""
    migrate_live(host)
    sd = Systemd()
    assert run_finisher(host, lambda venv: venv.removeprefix("venv-"), systemd=sd, meanwhile=meanwhile) == "failed"
    assert sd.calls == [] and host.current["venv"] == "venv-1.1.0" and 9990 in ids(host.paths.db)
    assert not (host.paths.selfupdate / RTS).exists()  # the live database was not even backed up
    doc = su.results(host.paths, rollback=True)[0]
    assert (doc["state"], doc["reason"], doc["collected"]) == ("failed", code, True)
    assert doc["refused_reason"].startswith(f"{code}:")
    rows = activity.list_recent(host.rt.db, action="system.self_rollback")
    assert len(rows) == 1 and rows[0].detail["result"] == "failed" and rows[0].detail["reason"] == code


def test_the_finisher_does_not_count_the_rollback_job_itself_as_busy(host):
    jid = queued(host.rt.db)
    migrate_live(host)
    assert run_finisher(host, lambda venv: venv.removeprefix("venv-"), job_id=jid) == "ok"


def test_finish_dispatches_a_rollback_plan(host, monkeypatch):
    got = []
    monkeypatch.setattr(selfrollback, "finish_rollback", lambda ts, *a: got.append(ts) or "ok")
    su.save_rollback(host.paths, RTS, state="pending")
    assert su.finish(RTS, paths=host.paths, opt=host.opt, health=lambda: None, systemd=Systemd()) == "ok"
    assert got == [RTS]


# --- the automatic update ---------------------------------------------------------------------------------------

NOW = datetime(2026, 11, 22, 3, 30, tzinfo=UTC)
OLD = (NOW - timedelta(days=2)).timestamp()


def info(monkeypatch, uploaded, yanked=False):
    monkeypatch.setattr(su, "release_info", lambda v, doc=None, cached_only=False: None if uploaded is None else {
        "uploaded": uploaded, "yanked": yanked})  # fmt: skip


@pytest.fixture
def auto(state_dir, monkeypatch):
    rt = rt_for(state_dir)
    rt.submitted = []

    def submit(kind, params, *, app_id=None, actor):
        rt.submitted.append((kind, dict(params), actor))
        return 11

    rt.runner = SimpleNamespace(submit=submit)
    monkeypatch.setattr(apply, "window_end", lambda text, now: NOW + timedelta(hours=1))
    info(monkeypatch, OLD)
    monkeypatch.setattr(su, "latest_version", lambda timeout=5.0: "1.0.1")
    monkeypatch.setattr(self_auto, "_now", lambda: NOW)
    yield rt
    rt.db.close()


def gate(rt, target="1.0.1"):
    return self_auto.gates(rt, target, running="1.0.0", now=NOW)


def test_all_gates_pass_for_an_old_enough_patch_inside_the_window(auto):
    assert gate(auto) is None and gate(auto, "1.1.0") is None


def test_the_gates_hold_it(auto, monkeypatch):
    assert gate(auto, None) == "up_to_date" and gate(auto, "1.0.0") == "up_to_date"
    assert gate(auto, "2.0.0") == "major"
    for target in ("1.0.2rc1", "1.0.2+local"):
        assert gate(auto, target) == "unsafe_target", target
    info(monkeypatch, OLD, yanked=True)
    assert gate(auto) == "yanked"
    info(monkeypatch, NOW.timestamp() - 3600)
    assert gate(auto) == "too_new"
    info(monkeypatch, None)
    assert gate(auto) == "upload_time_unknown"
    monkeypatch.setattr(apply, "window_end", lambda text, now: NOW + timedelta(minutes=9))
    assert gate(auto) == "outside_window"
    monkeypatch.setattr(apply, "window_end", lambda text, now: None)
    assert gate(auto) == "outside_window"
    auto.settings.updates.self_update_auto = False
    assert gate(auto) == "off"


def test_running_work_holds_it(auto, monkeypatch):
    conn = auto.db.connection()
    conn.execute("INSERT INTO jobs (kind, status, created_at, actor, log_path) VALUES ('x','queued',?, 'operator', 'x.log')",
                 ("2026-11-22T03:00:00Z",))  # fmt: skip
    conn.commit()
    assert gate(auto) == "job_running"
    conn.execute("DELETE FROM jobs")
    conn.commit()
    from stackhull.migrate import ledger

    monkeypatch.setattr(ledger, "is_unfinalized", lambda root: True)
    assert gate(auto) == "migration_unfinalized"
    monkeypatch.setattr(ledger, "is_unfinalized", lambda root: False)
    su._save(auto.paths, TS, state="running")
    assert gate(auto) == "in_progress"


@pytest.mark.parametrize("table, state, reason", [
    ("switches", "interrupted", "switch_active"), ("app_generation_upgrades", "restore_needed", "generation_upgrade_active"),
])  # fmt: skip
def test_a_risky_switch_or_generation_upgrade_holds_it(auto, monkeypatch, table, state, reason):
    real = self_auto._count

    def count(rt, sql, args=()):
        return 1 if f"FROM {table} " in sql else real(rt, sql, args)

    monkeypatch.setattr(self_auto, "_table", lambda rt, name: True)
    monkeypatch.setattr(self_auto, "_count", count)
    assert gate(auto) == reason


def test_a_release_that_failed_or_was_rolled_back_is_not_retried(auto):
    su._save(auto.paths, TS, **{"from": "1.0.0", "to": "1.0.1", "state": "rolled_back"})  # an older result
    assert gate(auto) == "failed_before"
    su._save(auto.paths, TS, state="ok")
    su.save_rollback(auto.paths, RTS, **{"from": "1.0.1", "to": "1.0.0", "state": "ok"})
    assert gate(auto) == "failed_before"


def test_only_a_failure_after_the_swap_suppresses_the_release_and_the_status_says_which(auto):
    """F-234a 10: a failure before the swap (busy, a build, index lag) is retried by the next tick."""
    su._save(auto.paths, TS, **{"from": "1.0.0", "to": "1.0.1", "state": "failed", "reason": "busy"})
    assert gate(auto) is None
    su._save(auto.paths, TS, swapped=True, reason="timeout")
    assert gate(auto) == "failed_before"
    out = self_auto.status(auto, "1.0.1", running="1.0.0")
    assert out["blocked"] == "failed_before" and out["reason"].endswith(f"the update to 1.0.1 ({TS}) failed after its swap (timeout)")


@pytest.fixture
def job(auto, tmp_path, monkeypatch):
    """``_job`` up to the finisher: the build only creates the venv, ``start`` is recorded."""
    opt = tmp_path / "opt"
    monkeypatch.setattr(su, "install_root", lambda: opt)
    monkeypatch.setattr(su, "migration_running", lambda root=None: False)
    monkeypatch.setattr(su, "plan", lambda o, **kw: su.Plan(kw["ts"], "1.0.0", "1.0.1"))
    monkeypatch.setattr(su, "build_venv", lambda p, o, paths, emit_log: (o / f"venv-{p.target}" / "bin").mkdir(parents=True, exist_ok=True))
    auto.started = []
    monkeypatch.setattr(su, "start", lambda p, o, paths: auto.started.append(p))
    auto.opt = opt
    return auto


def run_job(rt, job_id, **params):
    su._job_locked(SimpleNamespace(runtime=rt, job_id=job_id, log=lambda m: None), {"ts": TS, **params})


def test_a_run_is_held_right_before_the_swap_when_another_job_started(job):
    """F-234a 5: a manual run checks the other jobs after the build; the current version is left alone."""
    other = queued(job.db)
    with pytest.raises(su.SelfUpdateError, match="not installed: another job"):
        run_job(job, other + 1)
    doc = su.results(job.paths)[0]
    assert (doc["state"], doc["reason"], doc["auto"], doc["collected"]) == ("failed", "busy", False, True)
    assert not (job.opt / "venv-1.0.1").exists() and job.started == [] and "swapped" not in doc
    run_job(job, other)  # its own job is not "another"
    assert len(job.started) == 1


def test_an_automatic_run_is_held_when_the_window_closed_meanwhile(job, monkeypatch):
    monkeypatch.setattr(apply, "window_end", lambda text, now: NOW - timedelta(minutes=1))
    run_job(job, None)  # a manual run ignores the window
    assert len(job.started) == 1
    with pytest.raises(su.SelfUpdateError, match="window closed"):
        run_job(job, None, auto=True)
    assert su.results(job.paths)[0]["reason"] == "window_closed" and len(job.started) == 1
    monkeypatch.setattr(apply, "window_end", lambda text, now: NOW + timedelta(hours=1))
    from stackhull.migrate import ledger

    monkeypatch.setattr(ledger, "is_unfinalized", lambda root: True)
    with pytest.raises(su.SelfUpdateError, match="not installed"):
        run_job(job, None, auto=True)
    assert su.results(job.paths)[0]["reason"] == "busy"


def test_a_job_conflict_in_the_tick_is_logged_and_skipped(auto, seen):
    """F-234a 11."""
    def busy(kind, params, *, app_id=None, actor):
        raise JobConflict("a self-update job is queued")

    auto.runner.submit = busy
    assert self_auto.tick(auto, running="1.0.0", now=NOW) is None
    assert activity.list_recent(auto.db, action="system.self_update.auto") == []


def test_the_notice_is_marked_only_after_the_emit_and_a_failing_sink_still_marks_it(auto, monkeypatch):
    """F-234a 12: the emit runs before the mark; a crash before the mark would notify again next tick."""
    order = []

    def emit(event, **data):
        order.append(list(su.notices(auto.paths)["notified"]))
        raise RuntimeError("sink down")

    monkeypatch.setattr(self_auto, "emit", emit)
    assert self_auto.notify_available(auto, "1.0.1", running="1.0.0") is True
    assert order == [[]] and su.notices(auto.paths)["notified"] == ["1.0.1"]
    assert self_auto.notify_available(auto, "1.0.1", running="1.0.0") is False and len(order) == 1


def test_tick_notifies_once_and_queues_only_the_self_update_as_the_scheduler(auto, seen):
    assert self_auto.tick(auto, running="1.0.0", now=NOW) == 11
    assert auto.submitted == [(su.KIND, {"ts": auto.submitted[0][1]["ts"], "version": "1.0.1", "auto": True}, "scheduler")]
    assert seen == [("self_update_available", {"version": "1.0.1", "current": "1.0.0", "bump": "patch"})]
    assert activity.list_recent(auto.db, action="system.self_update.auto")[0].actor == "scheduler"
    auto.settings.updates.self_update_auto = False
    assert self_auto.tick(auto, running="1.0.0", now=NOW) is None and len(auto.submitted) == 1
    assert len(seen) == 1  # once per version


def test_a_major_is_announced_but_never_auto_applied(auto, seen, monkeypatch):
    monkeypatch.setattr(su, "latest_version", lambda timeout=5.0: "2.0.0")
    assert self_auto.tick(auto, running="1.0.0", now=NOW) is None and auto.submitted == []
    assert seen[0][1]["bump"] == "major"


def test_conformance_the_scheduled_tick_never_submits_a_generation_upgrade(auto, monkeypatch):
    """Invariant 1: whatever the tick sees, it submits nothing but ``system.self_update``."""
    for latest in ("1.0.1", "1.1.0", "2.0.0", None):
        monkeypatch.setattr(su, "latest_version", lambda timeout=5.0, v=latest: v)
        su._LATEST["at"] = 0.0
        self_auto.tick(auto, running="1.0.0", now=NOW)
        su._LATEST["at"] = 0.0
    assert auto.submitted and {k for k, _, _ in auto.submitted} == {su.KIND}
    source = Path(self_auto.__file__).read_text(encoding="utf-8")
    assert "generation_upgrade\"" not in source and "app.generation_upgrade'" not in source
    assert ".submit(" in source and source.count(".submit(") == 1 and "selfupdate.KIND" in source


def test_status_explains_what_holds_it(auto):
    assert self_auto.status(auto, "2.0.0", running="1.0.0") == {
        "enabled": True, "blocked": "major", "reason": self_auto.REASONS["major"]}  # fmt: skip
    assert self_auto.status(auto, None, running="1.0.0") == {"enabled": True, "blocked": None, "reason": None}


def test_the_status_never_asks_pypi(auto, monkeypatch):
    """F-234a 9: GET status reads cached values only; a release not read yet is ``not_checked``."""
    asked = []
    monkeypatch.setattr(su, "release_info", lambda v, doc=None, cached_only=False: asked.append(cached_only) or {
        "uploaded": OLD, "yanked": False})  # fmt: skip
    out = self_auto.status(auto, "1.0.1", running="1.0.0")
    assert (out["blocked"], out["reason"], asked) == ("not_checked", self_auto.REASONS["not_checked"], [])
    su._RELEASE_INFO["1.0.1"] = (time.monotonic(), {"uploaded": OLD, "yanked": False})
    assert self_auto.status(auto, "1.0.1", running="1.0.0")["blocked"] is None and asked == [True]


# --- the housekeeping every update restart runs must not refuse a restoring rollback ---------------------


def ran(host, *kinds, **rows):
    """Record ``job.<kind>.start`` for each kind, then the activity rows ``{action: [detail, ...]}`` (``__`` is a dot)."""
    for kind in kinds:
        activity.record(host.rt.db, actor="scheduler", action=f"job.{kind}.start", target="x")
    for action, details in rows.items():
        for d in details:
            activity.record(host.rt.db, actor="system", action=action.replace("__", "."), target="x", detail=d)


def test_the_restart_housekeeping_does_not_refuse_a_restoring_rollback(host):
    migrate_live(host)
    ran(host, "cert.safety_net", "jobs.prune", "edge.reconcile", "app.pcd_check")
    assert {"cert.safety_net", "jobs.prune", "edge.reconcile", "app.pcd_check"} <= selfrollback.SAFE_JOBS
    p = preview(host)
    assert p.available and p.db_restore is True


@pytest.mark.parametrize("kind, quiet, changing, why", [
    ("auth.login_guard", {}, {"app__auth_mode": [{"from": "app", "to": "sso", "reason": "login_off"}]}, "login"),
    ("auth.login_policy", {}, {"app__auth_mode": [{"from": "sso", "to": "app", "reason": "own login verified"}]},
     "own login was verified"),
    ("adguard.dot_reconcile", {}, {"adguard__dot__bound": [{}]}, "AdGuard"),
    ("dns.reconcile", {"dns__reconciled": [{"applied": 0, "failed": 0, "status": "ok"}]},
     {"dns__reconciled": [{"applied": 2, "failed": 0}]}, "applied or failed"),
    ("dns.reconcile", {"dns__reconciled": [{"applied": 0, "failed": 0}]},
     {"dns__reconciled": [{"applied": 0, "failed": 1}]}, "applied or failed"),
    ("dns.reconcile", {"dns__reconciled": [{"applied": 0, "failed": 0}]},
     {"dns__pending_applied": [{"applied": 1, "failed": 0}]}, "applied or failed"),
    ("links.sync", {}, {"link__off": [{}]}, "link changed"),
    ("vpn.boot_check", {"vpn__boot_check": [{"fixed": []}]}, {"vpn__boot_check": [{"fixed": ["qbit"]}]}, "fixed"),
])  # fmt: skip
def test_a_conditional_kind_is_safe_when_it_changed_nothing_and_refused_when_it_did(host, kind, quiet, changing, why):
    migrate_live(host)
    ran(host, kind, **quiet)
    p = preview(host)
    assert p.available, p.refused_reason
    ran(host, **changing)
    p = preview(host)
    assert not p.available and p.refused_reason.startswith(f"risky_jobs: {kind} (") and why in p.refused_reason


def test_a_login_guard_that_saw_only_an_operator_auth_change_is_safe(host):
    migrate_live(host)
    ran(host, "auth.login_guard", app__auth_mode=[{"from": "sso", "to": "app", "reason": "operator"}])
    assert preview(host).available


def test_a_conditional_kind_without_its_result_row_or_with_an_unreadable_one_is_refused(host):
    migrate_live(host)
    for kind in ("dns.reconcile", "vpn.boot_check"):  # a crashed run records no result
        ran(host, kind)
    p = preview(host)
    assert not p.available and "dns.reconcile (no recorded result" in p.refused_reason
    assert "vpn.boot_check (no recorded result" in p.refused_reason
    con = host.rt.db.connection()
    ran(host, dns__reconciled=[{"applied": "many", "failed": 0}])
    con.execute("INSERT INTO activity(ts, actor, action, target, detail_json) VALUES "
                "('2999-01-01T00:00:00Z', 'system', 'vpn.boot_check', 'x', 'not json')")
    con.commit()
    p = preview(host)
    assert not p.available and "dns.reconcile (an unreadable run result)" in p.refused_reason
    assert "vpn.boot_check (the boot check fixed" in p.refused_reason


def test_the_dns_lan_step_counts_when_it_changed_rewrites(host):
    migrate_live(host)
    ran(host, "dns.reconcile", dns__reconciled=[{"applied": 0, "failed": 0}])
    con = host.rt.db.connection()
    sql = "INSERT OR REPLACE INTO dns_state(key, value, updated_at) VALUES ('lan_last', ?, '2999-01-01T00:00:00Z')"
    con.execute(sql, ('{"added": 0, "removed": 0, "adopted": 0, "failed": 0}',))
    con.commit()
    assert preview(host).available
    con.execute(sql, ('{"added": 2, "removed": 0}',))
    con.commit()
    p = preview(host)
    assert not p.available and "LAN rewrites" in p.refused_reason


def test_two_dns_runs_since_the_update_refuse_a_restoring_rollback(host):
    # lan_last keeps the latest run only, so an earlier run's LAN change cannot be ruled out (fail closed)
    migrate_live(host)
    ran(host, "dns.reconcile", dns__reconciled=[{"applied": 0, "failed": 0}])
    assert preview(host).available
    ran(host, "dns.reconcile", dns__reconciled=[{"applied": 0, "failed": 0}])
    p = preview(host)
    assert not p.available and "dns.reconcile (more than one run" in p.refused_reason


def test_cert_issue_backup_and_update_apply_still_refuse_with_the_housekeeping_around_them(host):
    migrate_live(host)
    ran(host, "cert.safety_net", "cert.issue", "backup.run", "update.apply", "jobs.prune")
    p = preview(host)
    assert not p.available
    assert p.refused_reason.startswith("risky_jobs: backup.run, cert.issue, update.apply ran since the update")


def test_a_login_policy_run_at_the_update_restart_does_not_refuse_the_rollback(host):
    """The daemon-start and 15-minute ``auth.login_policy`` run is housekeeping, like the other periodic runs."""
    migrate_live(host)
    ran(host, "auth.login_policy", "auth.login_policy")
    assert preview(host).available
    ran(host, app__auth_mode=[{"from": "sso", "to": "app", "reason": "operator"}])  # an operator's own change
    assert preview(host).available
    ran(host, app__auth_mode=[{"from": "forward", "to": "app", "reason": "own login verified"}])
    p = preview(host)
    assert not p.available and "auth.login_policy (" in p.refused_reason


def test_an_operators_manual_auth_switch_does_not_refuse_the_rollback(host):
    """The manual switch writes a reasonless row too, but the operator's own choice is not a verified login."""
    migrate_live(host)
    activity.record(host.rt.db, actor="operator", action="app.auth_mode", target="other",
                    detail={"from": "sso", "to": "app"})
    ran(host, "auth.login_policy")
    assert preview(host).available


@pytest.mark.parametrize("detail", [
    {"from": "sso", "to": "app", "reason": "setup finished"},
    {"from": "sso", "to": "app"},  # an older row with no reason at all
])
def test_a_staged_install_switch_that_finished_setup_is_risky_like_a_verified_login(host, detail):
    """The policy's staged switch changed the edge, so a restore must refuse as it does for a verified login."""
    migrate_live(host)
    ran(host, "auth.login_policy", app__auth_mode=[detail])
    p = preview(host)
    assert not p.available and p.refused_reason.startswith("risky_jobs: auth.login_policy (")
