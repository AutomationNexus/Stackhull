"""The digest check, its rows, events, schedule and settings validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from stackhull import notify
from stackhull.core.jobs import JobRunner
from stackhull.core.locks import LockBusy, acquire
from stackhull.core.scheduler import Interval
from stackhull.core.settings import Settings
from stackhull.docker.images import HELPER_IMAGES
from stackhull.docker.registry_client import HeadResult, RegistryError
from stackhull.lifecycle import records
from stackhull.updates import check

OLD = "sha256:" + "11" * 32
NEW = "sha256:" + "22" * 32
NEWER = "sha256:" + "33" * 32


class FakeClient:
    """Answers ``head_manifest`` from a dict of ref -> digest or exception; records the refs."""

    def __init__(self, answers, hook=None):
        self.answers, self.refs, self.hook = answers, [], hook

    def head_manifest(self, ref):
        self.refs.append(ref)
        if self.hook:
            self.hook(ref)
        answer = self.answers[ref]
        if isinstance(answer, Exception):
            raise answer
        return HeadResult(answer, "application/vnd.oci.image.index.v1+json")


def deploy(rt, app_id, refs):
    records.upsert_app(rt.db, app_id, options={}, exposure="lan", auth_mode="app")
    records.mark_installed(rt.db, app_id, 1)
    dep = records.insert_deployment(
        rt.db, app_id, image_refs={k: {"repo": r, "tag": t, "digest": d} for k, (r, t, d) in refs.items()},
        render_hash="h",
    )  # fmt: skip
    records.activate(rt.db, dep)
    return dep


@pytest.fixture
def rt(life, tmp_path):
    (tmp_path / "apps").mkdir()
    rt = life.build()
    rt.runner = JobRunner(rt)
    yield rt
    rt.runner.stop(timeout=5)


@pytest.fixture
def events(monkeypatch):
    got = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: got.append((event, data))])
    return got


def rows(rt, app_id="a"):
    cur = rt.db.connection().execute("SELECT * FROM updates WHERE app_id = ? ORDER BY container", (app_id,))
    return {r["container"]: dict(r) for r in cur}


def test_rows_for_up_to_date_available_and_error(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD), "db": ("example.test/db", "2", OLD),
                     "x": ("example.test/x", "3", OLD)})  # fmt: skip
    client = FakeClient({"example.test/a:1": OLD, "example.test/db:2": NEW,
                         "example.test/x:3": RegistryError("not_found", "image or tag not found", status=404)})  # fmt: skip
    results = check.check_app(rt, "a", client=client)
    assert {r.container: r.result for r in results} == {
        "main": "up_to_date", "db": "available", "x": "error:not_found"}  # fmt: skip
    r = rows(rt)
    assert r["main"]["available_digest"] is None and r["main"]["last_result"] == "up_to_date"
    assert (r["db"]["current_digest"], r["db"]["available_digest"]) == (OLD, NEW)
    assert r["x"]["last_result"] == "error:not_found" and r["x"]["checked_at"]


def test_an_error_keeps_the_previous_digests_and_a_fix_clears_them(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEW}))
    boom = RegistryError("network", "registry unreachable")
    check.check_app(rt, "a", client=FakeClient({"example.test/a:1": boom}))
    r = rows(rt)["main"]
    assert (r["current_digest"], r["available_digest"]) == (OLD, NEW)  # the badge survives
    assert r["last_result"] == "error:network"
    check.check_app(rt, "a", client=FakeClient({"example.test/a:1": OLD}))
    assert rows(rt)["main"]["available_digest"] is None


def test_the_comparison_is_against_the_pinned_digest_only(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    (r,) = check.check_app(rt, "a", client=FakeClient({"example.test/a:1": OLD}))
    assert r.result == "up_to_date"  # whatever a running container might report
    (r,) = check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEW}))
    assert (r.result, r.current_digest, r.available_digest) == ("available", OLD, NEW)


def test_stale_rows_are_deleted(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO updates(app_id, container, image, tag) VALUES ('a','gone','i','t')")
    check.check_app(rt, "a", client=FakeClient({"example.test/a:1": OLD}))
    assert set(rows(rt)) == {"main"}


def test_uninstalled_apps_are_pruned_by_the_job(rt, monkeypatch):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    with rt.db.transaction() as conn:
        conn.execute("INSERT INTO apps(id, installed, options_json, exposure, auth_mode, created_at,"
                     " updated_at) VALUES ('old', 0, '{}', 'lan', 'app', 'n', 'n')")  # fmt: skip
        conn.execute("INSERT INTO updates(app_id, container, image, tag) VALUES ('old','main','i','t')")
    monkeypatch.setattr(check, "make_client", lambda rt: FakeClient({"example.test/a:1": OLD}))
    rec = rt.runner.run_inline(check.KIND, {}, actor="operator")
    assert rec.status == "succeeded"
    assert rows(rt, "old") == {} and "main" in rows(rt)


def test_discarded_when_the_deployment_changed(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})

    def redeploy(_ref):
        deploy(rt, "a", {"main": ("example.test/a", "2", NEW)})

    (r,) = check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEWER}, hook=redeploy))
    assert r.result == "discarded" and rows(rt) == {}


def test_a_busy_app_lock_gives_skipped_busy(rt, monkeypatch):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})

    def busy(*a, **k):
        raise LockBusy("app:a")

    monkeypatch.setattr(check, "acquire", busy)
    (r,) = check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEW}))
    assert r.result == "skipped (busy)" and rows(rt) == {}


def test_update_available_is_emitted_once_per_new_digest(rt, events):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    for answer in (NEW, NEW, NEWER, OLD):
        check.check_app(rt, "a", client=FakeClient({"example.test/a:1": answer}))
    assert [(e, d["digest"]) for e, d in events] == [("update_available", NEW),
                                                     ("update_available", NEWER)]  # fmt: skip
    assert events[0][1]["app"] == "a" and events[0][1]["container"] == "main"


def test_a_failing_sink_does_not_break_the_check(rt, monkeypatch):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})

    def bad(event, data):
        raise RuntimeError("sink down")

    monkeypatch.setattr(notify, "SINKS", [bad])
    (r,) = check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEW}))
    assert r.result == "available" and rows(rt)["main"]["available_digest"] == NEW


def test_a_429_skips_that_host_for_the_rest_of_the_run(rt):
    deploy(rt, "a", {"main": ("limited.example.test/a", "1", OLD), "w": ("limited.example.test/w", "1", OLD),
                     "o": ("other.example.test/o", "1", OLD)})  # fmt: skip
    client = FakeClient({"limited.example.test/a:1": RegistryError("rate_limited", "slow down", 5, 429),
                         "other.example.test/o:1": OLD})  # fmt: skip
    results = check.check_app(rt, "a", client=client)
    assert client.refs == ["limited.example.test/a:1", "other.example.test/o:1"]  # w never requested
    by = {r.container: r for r in results}
    assert by["w"].result == "error:rate_limited" and by["w"].requested is False
    assert by["o"].result == "up_to_date"


def test_helper_images_are_never_requested(rt):
    ref = HELPER_IMAGES["probe-musl"].ref
    named, _, digest = ref.partition("@")
    repo, _, tag = named.rpartition(":")
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD), "h": (repo, tag, digest)})
    client = FakeClient({"example.test/a:1": OLD})
    check.check_app(rt, "a", client=client)
    assert client.refs == ["example.test/a:1"] and set(rows(rt)) == {"main"}


def test_probes_run_outside_transactions_and_the_app_lock(rt):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    depth = {"n": 0}
    real = rt.db.transaction

    class Spy:
        def __enter__(self):
            depth["n"] += 1
            self.inner = real()
            return self.inner.__enter__()

        def __exit__(self, *exc):
            depth["n"] -= 1
            return self.inner.__exit__(*exc)

    rt.db.transaction = Spy
    seen = []

    def hook(_ref):
        seen.append(depth["n"])
        with acquire("app:a", timeout=0, owner="probe-spy", paths=rt.paths):
            pass  # the app lock is free while the request is out

    check.check_app(rt, "a", client=FakeClient({"example.test/a:1": NEW}, hook=hook))
    assert seen == [0]


def test_a_second_run_check_returns_the_same_job_id(rt):
    first = check.run_check(rt, actor="operator")
    assert check.run_check(rt, actor="operator") == first
    assert check.run_check(rt, "a", actor="operator") == first  # one at a time, whatever the scope
    job = rt.runner.get(first)
    assert job.kind == "update.check" and job.status == "queued"


def test_the_job_fails_only_when_every_request_failed(rt, monkeypatch):
    deploy(rt, "a", {"main": ("example.test/a", "1", OLD)})
    deploy(rt, "b", {"main": ("example.test/b", "1", OLD)})
    boom = RegistryError("network", "registry unreachable")
    monkeypatch.setattr(check, "make_client", lambda rt: FakeClient(
        {"example.test/a:1": boom, "example.test/b:1": boom}))  # fmt: skip
    assert rt.runner.run_inline(check.KIND, {}, actor="operator").status == "failed"
    monkeypatch.setattr(check, "make_client", lambda rt: FakeClient(
        {"example.test/a:1": boom, "example.test/b:1": OLD}))  # fmt: skip
    assert rt.runner.run_inline(check.KIND, {}, actor="operator").status == "succeeded"


class Sched:
    def __init__(self):
        self.entries = {}

    def register(self, name, trigger, action):
        self.entries[name] = (trigger, action)


def test_register_schedule_uses_the_six_hour_default(rt):
    s = Sched()
    check.register_schedule(s)
    trigger, action = s.entries["updates.check"]
    spec = trigger(Settings())
    assert isinstance(spec, Interval) and spec.seconds == 6 * 3600
    assert trigger(Settings(updates={"schedule": "30m"})).seconds == 1800
    assert trigger(Settings(updates={"schedule": None})) is None
    job_id = action(rt)
    assert rt.runner.get(job_id).actor == "scheduler"


@pytest.mark.parametrize("bad", ["10m", "14m", "0h", "8d", "169h", "6", "six hours", "1.5h", ""])
def test_intervals_the_settings_refuse(bad):
    with pytest.raises(ValidationError):
        Settings(updates={"schedule": bad})


@pytest.mark.parametrize("good", ["15m", "90m", "6h", "168h", "10080m"])
def test_intervals_the_settings_accept(good):
    assert Settings(updates={"schedule": good}).updates.schedule == good
