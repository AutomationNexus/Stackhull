"""WP-183: v1's cert dumper output dir is saved at step 0 and written back at the end of a rollback (RISKS R71).

Synthetic names and paths only (example.com). The fake daemon stands in for v1; a wrapped ``v1_start`` /
``v1_scoped_up_no_deps`` plays the dumper, which re-dumps (here: an "expired" leaf) whenever it starts.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from _edge_helpers import DUMPER, edge_world
from _lifecycle_helpers import StubCtx

from stackhull.apps.registry import Registry
from stackhull.core.systemd import Systemd
from stackhull.migrate import cert_output, rollback, space
from stackhull.migrate import edge as medge
from stackhull.migrate.apply import StepError
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.steps import s05_cutover, s06_edge, s10_removals

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes, owners and symlinks")
CURRENT, EXPIRED = b"-----BEGIN CERTIFICATE-----\ncurrent\n", b"-----BEGIN CERTIFICATE-----\nexpired\n"
AFTER_START_NS = 1_900_000_000 * 10**9  # later than any StartedAt the fake daemon (from 1_800_000_000) stamps


def fake_time(monkeypatch, on_sleep=None):
    """Replace the module's clock and sleep: sleeping advances the clock (no real wait); ``on_sleep(n)`` runs per sleep."""
    t = SimpleNamespace(now=0.0, sleeps=[])

    def sleep(s):
        t.now += s
        t.sleeps.append(s)
        if on_sleep:
            on_sleep(len(t.sleeps))

    monkeypatch.setattr(cert_output, "clock", lambda: t.now)
    monkeypatch.setattr(cert_output, "sleep", sleep)
    return t


def out_dir(tmp_path: Path) -> Path:
    """A v1-shaped dumper output dir: one domain subdir with cert/key, plus a top-level file."""
    d = tmp_path / "v1cfg" / "shared" / "ssl"
    (d / "example.com").mkdir(parents=True)
    (d / "example.com" / "cert.pem").write_bytes(CURRENT)
    (d / "example.com" / "key.pem").write_bytes(b"key-bytes\n")
    (d / "README").write_bytes(b"dumped\n")
    return d


def inspects(d: Path, *, consumer: str = "Alpha") -> dict:
    bind = lambda src, dst: {"Type": "bind", "Source": str(src), "Destination": dst}  # noqa: E731
    return {
        DUMPER: {"Mounts": [bind(d.parent.parent / "Traefik" / "acme.json", "/traefik/acme.json"), bind(d, "/output")]},
        consumer: {"Mounts": [bind(d / "example.com", "/certs"), bind(d.parent.parent / "alpha", "/config")]},
        "Traefik": {"Mounts": [bind(d, "/ssl")]},  # the edge itself is never a consumer
        "Other": {"Mounts": [bind(d.parent.parent / "other", "/config")]},
    }


def tree(d: Path) -> dict[str, bytes | None]:
    return {p.relative_to(d).as_posix(): (None if p.is_dir() else p.read_bytes()) for p in sorted(d.rglob("*"))}


# ---------------------------------------------------------------- capture


def test_capture_copies_the_dir_and_records_its_entries(tmp_path):
    d, snap = out_dir(tmp_path), tmp_path / "run" / "v1"
    snap.mkdir(parents=True)
    logs = []
    out = cert_output.capture(snap, inspects(d), logs.append)
    assert out["status"] == "saved"
    (f,) = out["folders"]
    assert f["dir"] == str(d) and f["dumpers"] == [DUMPER] and f["consumers"] == ["Alpha"] and f["files"] == 3
    assert "entries" not in f  # the summary (index.json, the ledger) never carries the entry list
    man = cert_output.load(snap)
    assert [e["path"] for e in man["folders"][0]["entries"]] == [".", "example.com", "README", "example.com/cert.pem",
                                                                 "example.com/key.pem"]  # fmt: skip
    assert tree(snap / "cert_output" / "01") == tree(d)
    assert any("saved (3 files" in line for line in logs)


def test_capture_without_a_dumper_records_none(tmp_path):
    snap = tmp_path / "v1"
    snap.mkdir()
    out = cert_output.capture(snap, {"Alpha": {"Mounts": []}})
    assert out == {"status": "none", "folders": []}
    assert cert_output.load(snap) == {"status": "none", "folders": []}
    assert not (snap / "cert_output").exists()


def test_capture_of_a_missing_or_huge_dir_is_recorded_not_raised(tmp_path, monkeypatch):
    snap = tmp_path / "v1"
    snap.mkdir()
    out = cert_output.capture(snap, inspects(tmp_path / "gone"))
    assert out["status"] == "partial" and out["folders"][0]["status"] == "missing"
    monkeypatch.setattr(cert_output, "MAX_ENTRIES", 2)
    out = cert_output.capture(snap, inspects(out_dir(tmp_path)))
    assert out["folders"][0]["status"] == "too_large" and not (snap / "cert_output" / "01").exists()


@posix_only
def test_capture_records_modes_owners_mtimes_and_links(tmp_path):
    d, snap = out_dir(tmp_path), tmp_path / "v1"
    snap.mkdir()
    os.chmod(d / "example.com" / "key.pem", 0o640)
    os.symlink("example.com/cert.pem", d / "latest.pem")
    os.utime(d / "README", ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
    cert_output.capture(snap, inspects(d))
    ents = {e["path"]: e for e in cert_output.load(snap)["folders"][0]["entries"]}
    assert ents["example.com/key.pem"]["mode"] == 0o640
    assert ents["latest.pem"] == {**ents["latest.pem"], "type": "link", "target": "example.com/cert.pem"}
    assert ents["README"]["mtime_ns"] == 1_600_000_000_000_000_000
    assert ents["README"]["uid"] == os.getuid()
    assert not (snap / "cert_output" / "01" / "latest.pem").exists()  # a link is recorded, not copied


def test_take_snapshot_saves_the_dumper_output_and_indexes_it(tmp_path):
    from test_migrate_snapshot import plan_of
    from v1_fixture import build_v1

    from stackhull.migrate.snapshot import take_snapshot

    fx = build_v1(tmp_path)
    d = out_dir(tmp_path)
    fx.docker.containers["Traefik_cert_dumper"].inspect_extra["Mounts"] = [
        {"Type": "bind", "Source": str(d), "Destination": "/output", "RW": True}]
    plan = plan_of(fx, tmp_path)
    assert plan["edge"]["cert_output"] == [str(d)]  # the dry-run's plan names the dir
    run = tmp_path / "run"
    run.mkdir()
    before = tree(d)
    idx = take_snapshot(plan, run, docker=fx.docker, registry=Registry.load())
    assert idx.cert_output["status"] == "saved" and idx.cert_output["folders"][0]["dir"] == str(d)
    saved = json.loads((run / "v1" / "index.json").read_text("utf-8"))
    assert saved["cert_output"] == idx.cert_output
    assert tree(run / "v1" / "cert_output" / "01") == before == tree(d)  # v1's dir is only read
    if sys.platform != "win32":
        assert stat.S_IMODE((run / "v1" / "cert_output" / "01" / "example.com" / "key.pem").stat().st_mode) == 0o600


def test_the_dry_run_reports_the_dir_it_would_save_and_counts_it(tmp_path):
    from v1_fixture import build_v1

    from stackhull.migrate.dryrun import Probes, run_dry_run
    from stackhull.migrate.readonly import ReadOnlyDocker

    fx = build_v1(tmp_path)
    d = out_dir(tmp_path)
    fx.docker.containers["Traefik_cert_dumper"].inspect_extra["Mounts"] = [
        {"Type": "bind", "Source": str(d), "Destination": "/output", "RW": True}]
    before = tree(d)
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None)).to_dict()  # fmt: skip
    lines = [ln for s in rep["sections"] for ln in s["lines"] if "cert output the snapshot keeps" in ln]
    assert lines == [f"cert output the snapshot keeps for a rollback: {d} (3 files, {len(CURRENT) + 10 + 7} bytes)"]
    data = next(s["data"]["cert_output"] for s in rep["sections"] if "cert_output" in s.get("data", {}))
    assert data == [{"dir": str(d), "files": 3, "bytes": len(CURRENT) + 17}]
    assert tree(d) == before
    plain = dict(rep["plan"], edge={**rep["plan"]["edge"], "cert_output": []})
    m = space.Measure()
    assert space.snapshot_bytes(rep["plan"], Registry.load(), m) - space.snapshot_bytes(plain, Registry.load(), m) == len(CURRENT) + 17


def test_the_dry_run_says_none_without_a_dumper_output(tmp_path):
    from v1_fixture import build_v1

    from stackhull.migrate.dryrun import Probes, run_dry_run
    from stackhull.migrate.readonly import ReadOnlyDocker

    fx = build_v1(tmp_path)
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None)).to_dict()  # fmt: skip
    assert rep["plan"]["edge"]["cert_output"] == []
    assert any(ln == "cert output the snapshot keeps for a rollback: none (no cert dumper output dir)"
               for s in rep["sections"] for ln in s["lines"])  # fmt: skip


# ---------------------------------------------------------------- restore_tree, settle


def saved(tmp_path):
    d, snap = out_dir(tmp_path), tmp_path / "run" / "v1"
    snap.mkdir(parents=True)
    cert_output.capture(snap, inspects(d))
    return d, snap / "cert_output" / "01", cert_output.load(snap)["folders"][0]["entries"]


def test_restore_tree_makes_the_dir_exact_and_touches_nothing_outside(tmp_path):
    d, copy, entries = saved(tmp_path)
    want = tree(d)
    (d / "example.com" / "cert.pem").write_bytes(EXPIRED)  # the dumper's pick after a rollback
    (d / "example.com" / "cert.pfx").write_bytes(b"pfx")  # a file the snapshot does not have
    (d / "old.example.com").mkdir()
    (d / "old.example.com" / "cert.pem").write_bytes(EXPIRED)
    (d / "README").unlink()
    sibling = d.parent / "keep.txt"
    sibling.write_bytes(b"outside")
    counts = cert_output.restore_tree(d, copy, entries)
    assert tree(d) == want
    assert counts["removed"] == 3 and counts["written"] == 2  # cert.pfx, old.example.com and its file; cert.pem, README
    assert sibling.read_bytes() == b"outside"
    assert cert_output.matches(d, copy, entries)
    assert cert_output.restore_tree(d, copy, entries) == {"removed": 0, "written": 0, "attrs": 0, "owners_skipped": 0}


def test_restore_tree_rewrites_in_place(tmp_path):
    d, copy, entries = saved(tmp_path)
    p = d / "example.com" / "cert.pem"
    ino = os.stat(p).st_ino
    p.write_bytes(EXPIRED)
    cert_output.restore_tree(d, copy, entries)
    assert p.read_bytes() == CURRENT and (sys.platform == "win32" or os.stat(p).st_ino == ino)


@posix_only
def test_restore_tree_puts_modes_mtimes_and_links_back(tmp_path):
    d = out_dir(tmp_path)
    os.chmod(d / "example.com" / "key.pem", 0o640)
    os.symlink("example.com/cert.pem", d / "latest.pem")
    snap = tmp_path / "run" / "v1"
    snap.mkdir(parents=True)
    cert_output.capture(snap, inspects(d))
    before = {p: os.lstat(p) for p in [d, *d.rglob("*")]}
    entries = cert_output.load(snap)["folders"][0]["entries"]
    os.chmod(d / "example.com" / "key.pem", 0o666)
    (d / "latest.pem").unlink()
    os.symlink("elsewhere.pem", d / "latest.pem")
    (d / "example.com" / "cert.pem").write_bytes(EXPIRED)
    (d / "extra").write_bytes(b"x")
    cert_output.restore_tree(d, snap / "cert_output" / "01", entries)
    assert os.readlink(d / "latest.pem") == "example.com/cert.pem"
    for p, st in before.items():
        now = os.lstat(p)
        assert (stat.S_IMODE(now.st_mode), now.st_uid, now.st_gid) == (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid), p
        if not stat.S_ISLNK(st.st_mode):
            assert now.st_mtime_ns == st.st_mtime_ns, p


def test_restore_tree_refuses_a_bad_dir_or_entry(tmp_path):
    d, copy, entries = saved(tmp_path)
    with pytest.raises(cert_output.CertOutputError) as ei:
        cert_output.restore_tree(Path(d.anchor), copy, entries)
    assert ei.value.code == "bad_dir"
    with pytest.raises(cert_output.CertOutputError) as ei:
        cert_output.restore_tree(d, copy, [*entries, {**entries[-1], "path": "../escape"}])
    assert ei.value.code == "bad_manifest"


def test_settle_waits_for_a_quiet_window(tmp_path, monkeypatch):
    d = out_dir(tmp_path)
    t = [0.0]
    writes = iter([1, 2])  # the dumper writes on the first two polls, then stays idle

    def sleep(s):
        t[0] += s
        n = next(writes, None)
        if n:
            (d / f"f{n}").write_bytes(b"x" * n)

    monkeypatch.setattr(cert_output, "clock", lambda: t[0])
    monkeypatch.setattr(cert_output, "sleep", sleep)
    assert cert_output.settle(d, quiet=10, limit=60)
    assert t[0] >= 4 + 10  # quiet counted from the last change
    t[0] = 0.0
    writes = iter(range(1, 1000))
    assert not cert_output.settle(d, quiet=10, limit=30)  # a dir that never settles


# ---------------------------------------------------------------- rollback


class Ctx(StubCtx):
    @contextmanager
    def locked(self, *names):
        yield

    def progress(self, *a, **k):
        pass


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(medge.lifecycle_edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(medge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(medge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(medge, "http_status", lambda a, p, h: 200)
    monkeypatch.setattr(cert_output, "QUIET", 0.0)
    fake_time(monkeypatch)
    w.ctx = w.env.ctx = Ctx(w.rt)
    w.env.systemd = Systemd(run=lambda argv: SimpleNamespace(returncode=0, stdout="", stderr=""))
    w.out = out_dir(tmp_path)
    w.want = tree(w.out)
    cert_output.capture(w.led.run_dir / "v1", inspects(w.out))
    w.order = []
    docker = w.docker
    real_start, real_up, real_stop = docker.v1_start, docker.v1_scoped_up_no_deps, docker.v1_stop

    def dump():  # the dumper on start: picks the expired leaf and adds a file
        (w.out / "example.com" / "cert.pem").write_bytes(EXPIRED)
        (w.out / "stale.example.com").mkdir(exist_ok=True)
        os.utime(w.out / "example.com" / "cert.pem", ns=(AFTER_START_NS, AFTER_START_NS))  # after the fake StartedAt
        w.order.append("dump")

    def v1_start(name):
        real_start(name)
        w.order.append(("start", name))
        if name == DUMPER:
            dump()

    def v1_stop(name, timeout=30):
        real_stop(name, timeout)
        w.order.append(("stop", name))

    def v1_up(service, **kw):
        res = real_up(service, **kw)
        w.order.append(("up", service))
        if service == DUMPER.lower():
            dump()
        return res

    monkeypatch.setattr(docker, "v1_start", v1_start)
    monkeypatch.setattr(docker, "v1_stop", v1_stop)
    monkeypatch.setattr(docker, "v1_scoped_up_no_deps", v1_up)
    return w


def cut_over(x, through="s10"):
    x.led.set_app("alpha", "pending")
    x.led.set_state("stopped")
    for step, mod in (("s5", s05_cutover), ("s6", s06_edge), ("s10", s10_removals)):
        x.led.set_step(step, "running")
        mod.do(x.env)
        x.led.set_step(step, "done")
        if step == through:
            break
    x.order.clear()


def run(x):
    return rollback.run_rollback(x.rt, x.ctx, systemd=x.env.systemd, report=x.env.report)


@pytest.mark.parametrize("through", ["s6", "s10"])
def test_rollback_writes_the_saved_output_back_after_the_dumper_dumped(x, through):
    cut_over(x, through)
    led = run(x)
    assert led.state == "rolled_back"
    assert tree(x.out) == x.want  # the expired leaf and the extra dir are gone
    assert "dump" in x.order  # the recreated dumper did dump ...
    after = x.order[x.order.index("dump") + 1:]
    assert ("stop", "Alpha") in after and after[-1] == ("start", "Alpha")  # ... and the consumer restarted after it
    fact = led.data["facts"]["cert_output"]
    assert fact["status"] == "done" and fact["folders"][0]["restarted"] == ["Alpha"]
    assert fact["folders"][0]["written"] >= 1 and fact["folders"][0]["removed"] == 1
    assert "restore v1's cert output" in x.ctx.steps
    assert not [ln for ln in x.ctx.lines if CURRENT.decode().strip() in ln or "key-bytes" in ln]  # no file bytes logged


def test_a_dumper_this_run_never_stopped_leaves_the_dir_alone(x):
    cut_over(x, "s5")
    (x.out / "renewed.pem").write_bytes(b"v1 renewed meanwhile")
    led = run(x)
    assert led.state == "rolled_back"
    assert (x.out / "renewed.pem").exists()
    assert led.data["facts"]["cert_output"]["folders"] == [{"dir": str(x.out), "status": "untouched"}]


def test_a_snapshot_from_before_the_cert_output_copy_rolls_back_as_before(x):
    (x.led.run_dir / "v1" / cert_output.MANIFEST).unlink()
    cut_over(x)
    led = run(x)
    assert led.state == "rolled_back"
    assert any("taken before the cert-output copy existed" in ln for ln in x.ctx.lines)
    assert led.data["facts"]["cert_output"] == {"status": "no_copy"}
    assert cert_output.NO_COPY_HINT in led.data["checklist"]


def test_a_dumper_that_keeps_rewriting_fails_only_this_part_and_stays_retryable(x, monkeypatch):
    cut_over(x)

    def settle(top, **kw):  # the dumper writes the expired leaf again inside every quiet window
        (top / "example.com" / "cert.pem").write_bytes(EXPIRED)
        return True

    real_settle = cert_output.settle
    monkeypatch.setattr(cert_output, "settle", settle)
    with pytest.raises(StepError) as ei:
        run(x)
    assert ei.value.code == "rollback_incomplete" and "cert_output" in str(ei.value)
    led = Ledger.newest(x.rt.paths.root)
    assert led.state != "rolled_back"
    assert all(led.step(s)["state"] == "reverted" for s in ("s5", "s6", "s10"))  # the rest of the rollback ran
    assert "Alpha" in x.docker.containers and "traefik" in x.docker.containers
    assert led.data["facts"]["cert_output"]["folders"][0] == {"dir": str(x.out), "status": "failed", "error": "rewritten"}
    hint = [c for c in led.data["checklist"] if "cert output" in c]
    assert hint and "rewritten" in hint[0] and "cert_output/01" in hint[0].replace(os.sep, "/") and "Alpha" in hint[0]
    assert any("cert output: restore failed (rewritten)" in ln for ln in x.ctx.lines)
    monkeypatch.setattr(cert_output, "settle", real_settle)
    assert run(x).state == "rolled_back"  # run again: only the cert output part is left, and it passes
    assert tree(x.out) == x.want


def test_a_consumer_that_does_not_restart_is_reported_by_name(x, monkeypatch):
    cut_over(x)
    real = x.docker.v1_start

    def v1_start(name):
        if name == "Alpha" and ("stop", "Alpha") in x.order[-1:]:
            raise RuntimeError("boom")
        real(name)

    monkeypatch.setattr(x.docker, "v1_start", v1_start)
    with pytest.raises(StepError):
        run(x)
    led = Ledger.newest(x.rt.paths.root)
    assert led.data["facts"]["cert_output"]["folders"][0]["error"] == "consumer_restart"
    assert tree(x.out) == x.want  # the files themselves were put back


def test_restart_consumers_skips_a_stopped_one_and_names_a_failed_one(monkeypatch):
    t = fake_time(monkeypatch)
    state = {"Alpha": True, "Beta": False, "Gamma": True}
    seen = []

    class Docker:
        def inspect_container(self, name):
            return {"State": {"Running": state[name]}}

        def v1_stop(self, name):
            seen.append(("stop", name))
            state[name] = False

        def v1_start(self, name):
            seen.append(("start", name))
            state[name] = name != "Gamma"  # Gamma does not come back up

    logs = []
    assert cert_output.restart_consumers(Docker(), ["Alpha", "Beta", "Gamma"], logs.append) == (["Alpha"], ["Gamma"])
    assert seen == [("stop", "Alpha"), ("start", "Alpha"), ("stop", "Gamma"), ("start", "Gamma")]
    assert logs == ["cert output: Beta is not running; not restarted",
                    "cert output: Gamma is not running 60 s after its restart"]  # fmt: skip
    assert t.now >= cert_output.CONSUMER_WAIT  # Gamma was waited for, on the fake clock



# ---------------------------------------------------------------- review fixes (stub env, fake clock: no real sleep)

STARTED = "2030-01-01T00:00:00.500000000Z"


class Led:
    def __init__(self, run_dir, facts):
        self.run_dir, self.data = run_dir, {"facts": facts, "checklist": []}

    def add_checklist(self, item):
        self.data["checklist"].append(item)

    def note(self, key, value):
        self.data["facts"][key] = value


class Dock:
    """The v1 dumper and one consumer; ``v1_start`` brings a container up after ``boot`` polls."""

    def __init__(self, boot=0):
        self.state, self.calls, self.boot, self.polls = {DUMPER: True, "Alpha": True}, [], boot, {}

    def inspect_container(self, name):
        self.polls[name] = self.polls.get(name, 0) + 1
        if self.state.get(name) == "booting" and self.polls[name] > self.boot:
            self.state[name] = True
        return {"State": {"Running": self.state.get(name) is True, "StartedAt": STARTED}}

    def v1_stop(self, name):
        self.calls.append(("stop", name))
        self.state[name] = False

    def v1_start(self, name):
        self.calls.append(("start", name))
        self.state[name], self.polls[name] = "booting" if self.boot else True, 0


def stub_env(tmp_path, docker=None, d=None, **capture_kw):
    d = d or out_dir(tmp_path)
    run_dir = tmp_path / "run"
    (run_dir / "v1").mkdir(parents=True)
    cert_output.capture(run_dir / "v1", inspects(d), **capture_kw)
    logs = []
    env = SimpleNamespace(rt=SimpleNamespace(docker=docker or Dock()), ctx=SimpleNamespace(log=logs.append),
                          ledger=Led(run_dir, {"edge": {"stopping": [DUMPER]}}))  # fmt: skip
    return env, d, logs


def dump_expired(d):
    (d / "example.com" / "cert.pem").write_bytes(EXPIRED)
    (d / "extra.pem").write_bytes(b"x")
    ns = cert_output.started_ns(STARTED) + 10**9
    os.utime(d / "example.com" / "cert.pem", ns=(ns, ns))


def test_started_ns_reads_dockers_timestamps():
    assert cert_output.started_ns("2030-01-01T00:00:00.5Z") == 1_893_456_000_500_000_000
    assert cert_output.started_ns(STARTED) == 1_893_456_000_500_000_000
    assert cert_output.started_ns("2030-01-01T01:00:00+01:00") == 1_893_456_000 * 10**9
    assert cert_output.started_ns("0001-01-01T00:00:00Z") is None and cert_output.started_ns("soon") is None


# 1. late dump: a quiet dir is not a dump


def test_a_late_first_dump_is_waited_for_before_the_restore(tmp_path, monkeypatch):
    holder = {}
    t = fake_time(monkeypatch, on_sleep=lambda n: n == 5 and dump_expired(holder["d"]))  # quiet for 8 s, then dumps
    env, d, logs = stub_env(tmp_path)
    holder["d"] = d
    want = tree(d)
    fact = cert_output.restore(env)
    assert len(t.sleeps) > 5  # the old quiet-only check would have restored at once, before this dump
    assert tree(d) == want  # the late expired leaf and its extra file are gone
    assert fact["status"] == "done" and fact["folders"][0]["status"] == "restored"
    assert env.ledger.data["checklist"] == []
    assert env.rt.docker.calls == [("stop", "Alpha"), ("start", "Alpha")]


def test_no_fresh_dump_restores_anyway_watches_longer_and_says_so(tmp_path, monkeypatch):
    t = fake_time(monkeypatch)
    env, d, logs = stub_env(tmp_path)
    (d / "example.com" / "cert.pem").write_bytes(EXPIRED)  # an old-dated change, not a dump after StartedAt
    os.utime(d / "example.com" / "cert.pem", ns=(10**18, 10**18))
    want = {**tree(d), "example.com/cert.pem": CURRENT}
    fact = cert_output.restore(env)
    assert tree(d) == want
    assert t.now >= cert_output.DUMP_WAIT + 2 * cert_output.QUIET  # the bound, then two quiet windows
    assert fact["status"] == "partial" and fact["folders"][0]["status"] == "restored_no_dump_seen"
    (hint,) = env.ledger.data["checklist"]
    assert "had not re-dumped yet" in hint and "expired cert" in hint and "Alpha" in hint
    assert any("no fresh dump" in ln for ln in logs)
    assert env.ledger.data["facts"]["cert_output"] == fact


# 2. a symlinked output dir


@posix_only
def test_a_symlinked_output_dir_is_captured_and_restored_through_its_target(tmp_path, monkeypatch):
    fake_time(monkeypatch)
    real = out_dir(tmp_path)
    link = tmp_path / "v1cfg" / "ssl-link"
    os.symlink(real, link)
    outside = tmp_path / "outside.pem"
    outside.write_bytes(b"not v1's")
    env, _, _ = stub_env(tmp_path, d=link)
    f = cert_output.load(env.ledger.run_dir / "v1")["folders"][0]
    assert (f["dir"], f["link"], f["target"], f["status"]) == (str(link), True, os.path.realpath(real), "saved")
    want = tree(real)
    dump_expired(real)
    os.symlink(outside, real / "latest.pem")  # a link inside the dir is removed, never written through
    assert cert_output.restore(env)["status"] == "done"
    assert tree(real) == want and os.path.islink(link) and outside.read_bytes() == b"not v1's"


@posix_only
@pytest.mark.parametrize("target", ["/", "dangling"])
def test_a_symlink_to_no_sane_dir_is_unprotected_and_checklisted(tmp_path, monkeypatch, target):
    fake_time(monkeypatch)
    link = tmp_path / "v1cfg" / "ssl"
    link.parent.mkdir(parents=True)
    os.symlink("/" if target == "/" else tmp_path / "nowhere", link)
    env, _, logs = stub_env(tmp_path, d=link)
    f = cert_output.load(env.ledger.run_dir / "v1")["folders"][0]
    assert f["status"] == "unprotected_symlink" and f["link"] is True
    fact = cert_output.restore(env)  # not a failure: a re-run could not fix it
    assert fact["folders"][0]["status"] == "not_saved_unprotected_symlink" and fact["status"] == "partial"
    assert any("unprotected_symlink" in c for c in env.ledger.data["checklist"])


def test_sane_dir_refuses_roots_system_dirs_and_forbidden_roots(tmp_path):
    assert cert_output.sane_dir(tmp_path / "a" / "ssl")
    assert not cert_output.sane_dir(Path(tmp_path.anchor))
    assert not cert_output.sane_dir("relative/ssl")
    assert not cert_output.sane_dir(tmp_path / "data", forbidden=[str(tmp_path / "data")])
    if sys.platform != "win32":
        assert not any(cert_output.sane_dir(p) for p in ("/", "/srv", "/etc/ssl", "/usr/local/ssl", "/proc/1"))


# 3. free space before any truncation; one write, flushed and fsynced


def test_too_little_free_space_fails_the_dir_before_anything_changes(tmp_path, monkeypatch):
    fake_time(monkeypatch)
    env, d, _ = stub_env(tmp_path)
    dump_expired(d)
    before = tree(d)
    monkeypatch.setattr(cert_output, "disk_free", lambda p: cert_output.SPACE_MARGIN)  # the margin, not the bytes too
    with pytest.raises(cert_output.CertOutputError) as ei:
        cert_output.restore(env)
    assert ei.value.code == "no_space"
    assert tree(d) == before  # nothing removed, nothing truncated
    assert env.ledger.data["facts"]["cert_output"]["folders"][0] == {"dir": str(d), "status": "failed", "error": "no_space"}
    assert any("(no_space)" in c for c in env.ledger.data["checklist"])


def test_each_rewritten_file_is_fsynced(tmp_path, monkeypatch):
    d, copy, entries = saved(tmp_path)
    (d / "example.com" / "cert.pem").write_bytes(EXPIRED)
    (d / "README").unlink()
    synced, real = [], os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(fd) or real(fd))
    assert cert_output.restore_tree(d, copy, entries)["written"] == 2
    assert len(synced) == 2


def test_a_damaged_copy_is_refused_before_anything_changes(tmp_path):
    d, copy, entries = saved(tmp_path)
    dump_expired(d)
    before = tree(d)
    (copy / "README").unlink()
    with pytest.raises(cert_output.CertOutputError) as ei:
        cert_output.restore_tree(d, copy, entries)
    assert ei.value.code == "copy_damaged" and tree(d) == before


# 4. no copy and not-saved dirs: a fact and a checklist item, still rolled back


def test_a_dir_step0_could_not_save_is_a_fact_and_a_checklist_item(x, monkeypatch):
    monkeypatch.setattr(cert_output, "MAX_ENTRIES", 2)
    cert_output.capture(x.led.run_dir / "v1", inspects(x.out))  # too large for the copy
    cut_over(x)
    led = run(x)
    assert led.state == "rolled_back"  # a re-run could not fix it
    fact = led.data["facts"]["cert_output"]
    assert fact["status"] == "partial" and fact["folders"] == [{"dir": str(x.out), "status": "not_saved_too_large"}]
    assert any("not saved at step 0 (too_large)" in c and "Plex/Stalwart" in c for c in led.data["checklist"])


def test_a_missing_dir_at_step0_is_still_checklisted(tmp_path, monkeypatch):
    fake_time(monkeypatch)
    env, _, _ = stub_env(tmp_path, d=tmp_path / "gone")
    fact = cert_output.restore(env)
    assert fact["folders"][0]["status"] == "not_saved_missing"
    assert any("(missing)" in c for c in env.ledger.data["checklist"])


# 5. consumers: on or inside the dir; a parent bind only for the dry-run's cert consumers; never / or the data root


def test_consumer_matching_is_narrow(tmp_path):
    d = out_dir(tmp_path)
    bind = lambda src, dst="/x": {"Type": "bind", "Source": str(src), "Destination": dst}  # noqa: E731
    ins = {
        DUMPER: {"Mounts": [bind(d, "/output")]},
        "Plex": {"Mounts": [bind(d)]},
        "Stalwart": {"Mounts": [bind(d / "example.com")]},
        "SFTPGo": {"Mounts": [bind(d.parent)]},  # holds the dir: a cert consumer of the dry-run
        "Backup": {"Mounts": [bind(d.parent)]},  # holds the dir too, but reads no certs
        "Root": {"Mounts": [bind(Path(tmp_path.anchor))]},
        "Data": {"Mounts": [bind(tmp_path)]},
    }
    (f,) = cert_output.discover(ins, parent_ok={"SFTPGo", "Root", "Data"}, forbidden=[str(tmp_path)])
    assert f["consumers"] == ["Plex", "SFTPGo", "Stalwart"]
    (f,) = cert_output.discover(ins)
    assert f["consumers"] == ["Plex", "Stalwart"]


def test_the_snapshot_passes_the_dry_runs_cert_consumers():
    from stackhull.migrate.snapshot import cert_consumer_containers

    plan = {"edge": {"cert_consumers": ["plex"]}, "apps": [
        {"app_id": "plex", "v1_container": "Plex", "sidecars": [{"v1_container": "Plex_helper"}]},
        {"app_id": "sftpgo", "v1_container": "SFTPGo"}]}  # fmt: skip
    assert cert_consumer_containers(plan) == {"Plex", "Plex_helper"}
    assert cert_consumer_containers({}) == set()


def test_a_consumer_is_waited_for_after_its_restart(monkeypatch):
    t = fake_time(monkeypatch)
    docker = Dock(boot=3)
    assert cert_output.restart_consumers(docker, ["Alpha"], lambda _m: None) == (["Alpha"], [])
    assert 0 < t.now < cert_output.CONSUMER_WAIT


# 6. small ones


@posix_only
def test_matches_compares_modes(tmp_path):
    d, copy, entries = saved(tmp_path)
    assert cert_output.matches(d, copy, entries)
    os.chmod(d / "example.com" / "key.pem", 0o666)
    assert not cert_output.matches(d, copy, entries)


@posix_only
def test_an_owner_a_non_root_run_cannot_set_is_counted(tmp_path, monkeypatch):
    d, copy, entries = saved(tmp_path)
    entries = [{**e, "uid": e["uid"] + 1} if e["path"] == "README" else e for e in entries]

    def chown(*a, **k):
        raise PermissionError("not root")

    monkeypatch.setattr(os, "chown", chown)
    assert cert_output.restore_tree(d, copy, entries)["owners_skipped"] == 1


def test_capture_copies_again_once_after_a_file_vanished(tmp_path, monkeypatch):
    t = fake_time(monkeypatch)
    d, snap = out_dir(tmp_path), tmp_path / "v1"
    snap.mkdir()
    real, calls = cert_output._copy_one, []

    def flaky(*a):
        calls.append(1)
        if len(calls) == 1:
            raise FileNotFoundError("renamed by the dumper")
        return real(*a)

    monkeypatch.setattr(cert_output, "_copy_one", flaky)
    assert cert_output.capture(snap, inspects(d))["status"] == "saved"
    assert t.sleeps == [cert_output.CAPTURE_RETRY]
    calls.clear()
    monkeypatch.setattr(cert_output, "_copy_one", lambda *a: (_ for _ in ()).throw(FileNotFoundError("gone")))
    out = cert_output.capture(snap, inspects(d))
    assert out["folders"][0]["status"] == "failed" and out["folders"][0]["reason"] == "FileNotFoundError"
