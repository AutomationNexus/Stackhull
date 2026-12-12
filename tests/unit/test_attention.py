"""WP-332: ``GET /api/system/attention`` and the ``lifecycle.attention`` registry."""

from __future__ import annotations

import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from _api_helpers import make_api

from stackhull.api.deps import PUBLIC_ROUTES
from stackhull.docker.controller import LEGACY_MANAGED_LABEL, LEGACY_PREFIX, MANAGED_LABEL, ContainerSummary, DockerUnavailable
from stackhull.lifecycle import attention, records
from stackhull.net.ports import APP_LABEL
from stackhull.updates import selfupdate

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def iso(delta: timedelta) -> str:
    return (NOW + delta).isoformat(timespec="seconds").replace("+00:00", "Z")


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    saved = dict(attention._SOURCES)
    attention.reset_cache()
    monkeypatch.setattr(attention, "_clock", lambda: 0.0)
    yield
    attention._SOURCES.clear()
    attention._SOURCES.update(saved)
    attention.reset_cache()


@pytest.fixture
def api(cli):
    return make_api(cli)


def only(rt, kind, now=NOW):
    """Run just one registered source's kind through ``collect`` with the others silenced."""
    saved = dict(attention._SOURCES)
    try:
        attention._SOURCES.clear()
        attention._SOURCES[kind] = saved[kind]
        return attention.collect(rt, now=now)["items"]
    finally:
        attention._SOURCES.update(saved)


def install(rt, app_id, state="running"):
    records.upsert_app(rt.db, app_id, options={}, exposure="lan", auth_mode="none")
    with rt.db.transaction() as c:
        c.execute("UPDATE apps SET installed = 1, desired_state = ? WHERE id = ?", (state, app_id))


def containers(rt, monkeypatch, *rows):
    out = [ContainerSummary(name=n, id=n, image="i", state=s, status=st, labels={MANAGED_LABEL: "true", APP_LABEL: a},
                            started_at="2026-12-01T00:00:00Z", health="unhealthy" if "unhealthy" in st else None) for a, n, s, st in rows]  # fmt: skip
    monkeypatch.setattr(rt.docker, "list_containers", lambda labels, all=True: out)


def job(rt, kind, status, finished, app_id=None, error=None):
    with rt.db.transaction() as c:
        c.execute("INSERT INTO jobs(kind, app_id, status, created_at, finished_at, actor, error, log_path)"
                  " VALUES (?,?,?,?,?,'system',?,'l')", (kind, app_id, status, finished or iso(timedelta(0)), finished, error))  # fmt: skip


# -- contract, sorting, auth -------------------------------------------------------------------------------------


def test_contract_keys_and_counts(api):
    job(api.rt, "app.update", "failed", iso(timedelta(0)).replace("2026", "2999"), "sonarr", "boom")
    r = api.client().get("/api/system/attention")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"generated_at", "items", "counts"}
    assert body["items"], "the seeded failed job must show"
    for it in body["items"]:
        assert set(it) == {"id", "kind", "severity", "title", "detail", "app_id", "since", "action"}
        assert it["action"] is None or it["action"]["to"].startswith("/")
    for sev in ("critical", "warning", "info"):
        assert body["counts"][sev] == sum(1 for i in body["items"] if i["severity"] == sev)


def test_sorting_is_stable(api):
    def mk(sev, kind, id_):
        return lambda ctx: [attention.Item(id_, kind, sev, "t", "d")]

    attention._SOURCES.clear()
    for i, (sev, kind, id_) in enumerate([("info", "a", "z"), ("critical", "z", "1"), ("warning", "b", "2"),
                                          ("warning", "b", "1"), ("warning", "a", "9")]):  # fmt: skip
        attention.register(f"s{i}", mk(sev, kind, id_))
    first = attention.collect(api.rt, now=NOW)["items"]
    assert [(i["severity"], i["kind"], i["id"]) for i in first] == [
        ("critical", "z", "1"), ("warning", "a", "9"), ("warning", "b", "1"), ("warning", "b", "2"), ("info", "a", "z")]
    assert attention.collect(api.rt, now=NOW)["items"] == first


def test_requires_auth(api):
    assert api.client(token=False).get("/api/system/attention").status_code == 401
    assert ("GET", "/api/system/attention") not in PUBLIC_ROUTES


# -- registry, cache -------------------------------------------------------------------------------------------


def test_failing_source_becomes_fixed_source_error(api):
    def bad(ctx):
        raise RuntimeError("password=hunter2-planted")

    attention._SOURCES.clear()
    attention.register("bad", bad)
    attention.register("ok", lambda ctx: [attention.Item("x", "x", "info", "t", "d")])
    items = attention.collect(api.rt, now=NOW)["items"]
    assert sorted(i["kind"] for i in items) == ["source.error", "x"]
    err = next(i for i in items if i["kind"] == "source.error")
    assert err["title"] == "Could not check bad" and "RuntimeError" not in str(items)
    assert "hunter2" not in str(items)


def test_cache_runs_each_source_once_per_window(api, monkeypatch):
    calls = []
    attention._SOURCES.clear()
    attention.register("c", lambda ctx: calls.append(1) or [])
    now = [100.0]
    monkeypatch.setattr(attention, "_clock", lambda: now[0])
    attention.attention(api.rt)
    now[0] = 110.0
    attention.attention(api.rt)
    assert len(calls) == 1
    now[0] = 116.0
    attention.attention(api.rt)
    assert len(calls) == 2


def test_ten_threads_build_once(api):
    calls = []
    attention._SOURCES.clear()

    def slow(ctx):
        calls.append(1)
        time.sleep(0.2)
        return []

    attention.register("c", slow)
    gate = threading.Barrier(10)

    def go():
        gate.wait()
        attention.attention(api.rt)

    ts = [threading.Thread(target=go) for _ in range(10)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    assert len(calls) == 1


def _five_callers(rt):
    gate = threading.Barrier(5)
    docs, waits = [], []

    def go():
        gate.wait()
        t0 = time.monotonic()
        docs.append(attention.attention(rt))
        waits.append(time.monotonic() - t0)

    ts = [threading.Thread(target=go) for _ in range(5)]
    [x.start() for x in ts]
    [x.join() for x in ts]
    return docs, waits


def _slow_clocked_source(monkeypatch, now):
    calls = []

    def slow(ctx):
        calls.append(1)
        time.sleep(0.2)
        now[0] += 100.0  # the build outlives the TTL
        return []

    monkeypatch.setattr(attention, "_clock", lambda: now[0])
    attention._SOURCES.clear()
    attention.register("c", slow)
    return calls


def test_cold_callers_queued_behind_a_build_share_its_document(api, monkeypatch):
    calls = _slow_clocked_source(monkeypatch, [0.0])
    docs, _ = _five_callers(api.rt)
    assert len(calls) == 1 and len(docs) == 5 and all(d is docs[0] for d in docs)


def test_warm_but_stale_callers_share_one_rebuild(api, monkeypatch):
    now = [0.0]
    calls = _slow_clocked_source(monkeypatch, now)
    attention.attention(api.rt)  # warm: build 1
    now[0] = 500.0  # stale
    calls.clear()
    docs, _ = _five_callers(api.rt)
    assert len(calls) == 1 and all(d is docs[0] for d in docs)


def test_no_document_older_than_the_ttl_is_served(api, monkeypatch):
    now = [0.0]
    calls = []
    monkeypatch.setattr(attention, "_clock", lambda: now[0])
    attention._SOURCES.clear()
    attention.register("c", lambda ctx: calls.append(1) or [])
    first = attention.attention(api.rt)
    now[0] = 3600.0  # an idle hour
    second = attention.attention(api.rt)
    assert len(calls) == 2 and second is not first


def test_cache_time_is_taken_before_the_build(api, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(attention, "_clock", lambda: now[0])
    attention._SOURCES.clear()
    attention.register("c", lambda ctx: now.__setitem__(0, 20.0) or [])  # a build that takes 20 s
    attention.attention(api.rt)
    assert attention._CACHE["at"] == 0.0


def test_a_malformed_item_becomes_a_source_error(api):
    attention._SOURCES.clear()
    attention.register("bad", lambda ctx: [attention.Item("x", "x", "loud", "t", "d")])
    attention.register("ext", lambda ctx: [attention.Item("y", "y", "info", "t", "d", None, None, ("l", "https://x"))])
    kinds = [i["kind"] for i in attention.collect(api.rt, now=NOW)["items"]]
    assert kinds == ["source.error", "source.error"]


def test_a_secret_straddling_the_cut_is_masked(api):
    from stackhull.core import redaction

    secret = "Qz7Lm2Xv9RkTp4Wn8YbHc3Jd"  # starts before char 200 of the line and runs past it
    redaction.register_secret_value(secret)
    try:
        job(api.rt, "backup.run", "failed", iso(-timedelta(hours=1)), None, "x" * 195 + secret)
        out = str(only(api.rt, "job.failed"))
    finally:
        redaction.reset()
    assert "Qz7Lm" not in out and "Qz7" not in out


def test_a_failing_source_logs_through_warn_limited(api, monkeypatch):
    seen = []
    monkeypatch.setattr(attention, "warn_limited", lambda log, key, msg, *a, **k: seen.append((key, a)))

    def bad(ctx):
        raise RuntimeError("boom")

    attention._SOURCES.clear()
    attention.register("bad", bad)
    attention.collect(api.rt, now=NOW)
    attention.collect(api.rt, now=NOW)
    assert [k for k, _ in seen] == ["attention:bad", "attention:bad"]


def test_a_bad_app_id_or_since_is_a_source_error(api):
    attention._SOURCES.clear()
    attention.register("dt", lambda ctx: [attention.Item("x", "x", "info", "t", "d", None, NOW)])
    attention.register("ap", lambda ctx: [attention.Item("y", "y", "info", "t", "d", 7, None)])
    kinds = [i["kind"] for i in attention.collect(api.rt, now=NOW)["items"]]
    assert kinds == ["source.error", "source.error"]


def test_one_bad_item_drops_the_whole_source(api):
    attention._SOURCES.clear()
    attention.register("half", lambda ctx: [attention.Item("a", "a", "info", "t", "d"),
                                            attention.Item("b", "b", "loud", "t", "d")])  # fmt: skip
    assert [i["id"] for i in attention.collect(api.rt, now=NOW)["items"]] == ["source.error:half"]


# -- one test per kind ------------------------------------------------------------------------------------------


def test_app_unhealthy_and_exited(api, monkeypatch):
    rt = api.rt
    for a in ("p", "u", "s", "g", "off", "busy"):
        install(rt, a, "stopped" if a == "off" else "running")
    containers(rt, monkeypatch, ("p", "cs-p-main", "running", "Up"), ("p", "cs-p-db", "exited", "Exited"),
               ("u", "cs-u-main", "running", "Up 1 hour (unhealthy)"), ("s", "cs-s-main", "exited", "Exited"),
               ("g", "cs-g-main", "running", "Up"), ("off", "cs-off-main", "exited", "Exited"),
               ("busy", "cs-busy-main", "exited", "Exited"))  # fmt: skip
    job(rt, "app.restart", "running", None, "busy")
    unhealthy = {i["id"]: i for i in only(rt, "app.unhealthy")}
    assert set(unhealthy) == {"app.unhealthy:p", "app.unhealthy:u"}
    assert unhealthy["app.unhealthy:p"]["since"] == "2026-12-01T00:00:00Z"
    assert unhealthy["app.unhealthy:p"]["action"]["to"] == "/apps/p"
    exited = {i["id"]: i for i in only(rt, "app.exited")}
    assert set(exited) == {"app.exited:s"}  # stopped; "off" wants stopped, "busy" has a job
    assert exited["app.exited:s"]["severity"] == "critical"
    install(rt, "gone")  # no containers at all reads absent
    assert "app.exited:gone" in {i["id"] for i in only(rt, "app.exited")}


def test_unhealthy_comes_from_the_driver_health_through_the_fake(api, monkeypatch):
    from stackhull.docker.fake import FakeDocker

    fake = FakeDocker()
    for a in ("sick", "fine", "booting"):
        install(api.rt, a)
        fake.add_container(f"cs-{a}-main", labels={MANAGED_LABEL: "true", APP_LABEL: a})
    fake.set_health("cs-sick-main", "unhealthy")
    fake.set_health("cs-fine-main", "healthy")
    fake.set_health("cs-booting-main", "starting")
    monkeypatch.setattr(api.rt.docker, "list_containers", fake.list_containers)
    assert [i["id"] for i in only(api.rt, "app.unhealthy")] == ["app.unhealthy:sick"]
    assert only(api.rt, "app.exited") == []


def test_a_container_carrying_only_the_predecessor_labels_still_names_its_app(api, monkeypatch):
    """An adopted host can still run a container rendered before the carve-out; it must never read as absent."""
    rt = api.rt
    install(rt, "legacy")
    install(rt, "current")
    rows = [ContainerSummary(name="cs-legacy-main", id="1", image="i", state="running", status="Up",
                             labels={LEGACY_MANAGED_LABEL: "true", f"{LEGACY_PREFIX}app": "legacy"},
                             started_at="2026-12-01T00:00:00Z"),
            ContainerSummary(name="cs-current-main", id="2", image="i", state="running", status="Up",
                             labels={MANAGED_LABEL: "true", APP_LABEL: "current"},
                             started_at="2026-12-01T00:00:00Z")]  # fmt: skip
    monkeypatch.setattr(rt.docker, "list_containers", lambda labels, all=True: rows)
    doc = attention.collect(rt, now=NOW)
    assert doc["counts"]["critical"] == 0
    assert [i["id"] for i in doc["items"] if i["kind"] in ("app.exited", "app.unhealthy")] == []


def test_a_never_started_container_has_no_since(api, monkeypatch):
    install(api.rt, "p")
    rows = [ContainerSummary("cs-p-main", "1", "i", "running", "Up", {MANAGED_LABEL: "true", APP_LABEL: "p"},
                             "0001-01-01T00:00:00Z", health="unhealthy")]  # fmt: skip
    monkeypatch.setattr(api.rt.docker, "list_containers", lambda labels, all=True: rows)
    assert only(api.rt, "app.unhealthy")[0]["since"] is None


def test_exited_since_is_the_last_stop_jobs_finish_time(api, monkeypatch):
    install(api.rt, "s")
    containers(api.rt, monkeypatch, ("s", "cs-s-main", "exited", "Exited"))
    assert only(api.rt, "app.exited")[0]["since"] is None
    job(api.rt, "app.stop", "succeeded", iso(-timedelta(hours=5)), "s")
    assert only(api.rt, "app.exited")[0]["since"] == iso(-timedelta(hours=5))


def test_one_container_list_per_build(api, monkeypatch):
    install(api.rt, "s")
    calls = []
    monkeypatch.setattr(api.rt.docker, "list_containers", lambda labels, all=True: calls.append(1) or [])
    saved = dict(attention._SOURCES)
    attention._SOURCES.clear()
    attention._SOURCES["app.unhealthy"] = saved["app.unhealthy"]
    attention._SOURCES["app.exited"] = saved["app.exited"]
    attention.collect(api.rt, now=NOW)
    assert len(calls) == 1


def test_vpn_namespace(api, monkeypatch):
    from stackhull.lifecycle import shared_vpn

    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: ["a", "b"])
    monkeypatch.setattr(shared_vpn, "stuck_members", lambda rt: ["b", "a"])
    items = only(api.rt, "vpn.namespace")
    assert [i["id"] for i in items] == ["vpn.namespace:a", "vpn.namespace:b"]
    assert items[0]["severity"] == "critical" and items[0]["action"]["to"] == "/settings/vpn"
    monkeypatch.setattr(shared_vpn, "stuck_members", lambda rt: None)
    assert only(api.rt, "vpn.namespace") == []


def test_vpn_namespace_real_wrapper_and_no_members_means_no_inspect(api, monkeypatch):
    from stackhull.lifecycle import shared_vpn

    rt = api.rt
    inspected = []

    def inspect(name, **kw):
        inspected.append(name)
        return {"State": {"Running": True, "StartedAt": "2026-12-01T00:00:00Z"}, "Id": "g"} if "gluetun" in name else {}

    monkeypatch.setattr(rt.docker, "inspect_container", inspect)
    assert only(rt, "vpn.namespace") == [] and inspected == []  # nothing deployed: no daemon call
    install(rt, "a")
    monkeypatch.setattr(shared_vpn, "deployed", lambda r: ["a"])
    monkeypatch.setattr(shared_vpn, "_mount_held", lambda r: set())
    assert [i["id"] for i in only(rt, "vpn.namespace")] == ["vpn.namespace:a"]  # the real stuck_members and _stuck
    assert len(inspected) == 2

    def attached(name, **kw):  # the member runs, started after the tunnel and joined to it
        if "gluetun" in name:
            return {"State": {"Running": True, "StartedAt": "2026-12-01T00:00:00Z"}, "Id": "g"}
        return {"State": {"Running": True, "StartedAt": "2026-12-02T00:00:00Z"}, "HostConfig": {"NetworkMode": "container:g"}}

    monkeypatch.setattr(rt.docker, "inspect_container", attached)
    assert only(rt, "vpn.namespace") == []


def test_an_unhealthy_tunnel_is_reported_once(api, monkeypatch):
    from stackhull.lifecycle import shared_vpn

    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: ["a", "b"])
    state = {"Running": True, "StartedAt": "2026-12-01T00:00:00Z", "Health": {"Status": "unhealthy"}}
    monkeypatch.setattr(api.rt.docker, "inspect_container", lambda name, **kw: {"Id": "g", "State": state})
    items = only(api.rt, "vpn.tunnel")
    assert [i["id"] for i in items] == ["vpn.tunnel"]  # one item for the tunnel, not one per member
    assert items[0]["severity"] == "warning" and items[0]["app_id"] is None
    assert "VPN" in items[0]["title"] and items[0]["action"]["to"] == "/apps"
    state["Health"]["Status"] = "starting"  # normal while it boots: deliberately silent
    assert only(api.rt, "vpn.tunnel") == []
    state["Health"]["Status"] = "healthy"
    assert only(api.rt, "vpn.tunnel") == []


def test_no_tunnel_or_no_members_is_never_inspected(api, monkeypatch):
    from stackhull.lifecycle import shared_vpn

    calls = []
    monkeypatch.setattr(api.rt.docker, "inspect_container", lambda name, **kw: calls.append(name))
    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: [])
    assert only(api.rt, "vpn.tunnel") == []
    assert calls == []  # a host without a shared VPN never touches the daemon for this
    monkeypatch.setattr(shared_vpn, "deployed", lambda rt: ["a"])
    monkeypatch.setattr(api.rt.docker, "inspect_container",
                        lambda name, **kw: {"Id": "g", "State": {"Running": False, "Health": {"Status": "unhealthy"}}})
    assert only(api.rt, "vpn.tunnel") == []  # a stopped tunnel is not running-unhealthy


def test_job_failed_grouping_clearing_and_window(api):
    rt = api.rt
    for h in (1, 2):
        job(rt, "app.update", "failed", iso(-timedelta(hours=h)), "a", f"first line {h}\nsecond")
    job(rt, "app.update", "failed", iso(-timedelta(hours=25)), "old", "x")
    job(rt, "app.update", "failed", iso(-timedelta(hours=3)), "fixed", "x")
    job(rt, "app.update", "succeeded", iso(-timedelta(hours=1)), "fixed")
    job(rt, "app.update", "cancelled", iso(-timedelta(hours=1)), "c")
    items = only(rt, "job.failed")
    assert [i["app_id"] for i in items] == ["a"]
    assert "2 failed" in items[0]["detail"] and "first line 2" in items[0]["detail"]
    assert "second" not in items[0]["detail"]
    assert items[0]["since"] == iso(-timedelta(hours=2))


def test_job_failed_links_to_the_jobs_filter(api):
    """The action opens the Jobs center on exactly this failure group (WP-331 renamed the activity page away)."""
    rt = api.rt
    job(rt, "app.install", "failed", iso(-timedelta(hours=1)), "p", "boom")
    job(rt, "backup.run", "failed", iso(-timedelta(hours=1)), None, "boom")
    job(rt, "odd&kind=x#y", "failed", iso(-timedelta(hours=1)), None, "boom")
    actions = {i["id"]: i["action"] for i in only(rt, "job.failed")}
    assert actions["job.failed:app.install:p"] == {"label": "Open jobs", "to": "/jobs?status=failed&kind=app.install&app_id=p"}
    assert actions["job.failed:backup.run"]["to"] == "/jobs?status=failed&kind=backup.run"  # no app_id when it is None
    assert actions["job.failed:odd&kind=x#y"]["to"] == "/jobs?status=failed&kind=odd%26kind%3Dx%23y"  # values escaped


def test_job_failed_detail_is_redacted(api):
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    job(api.rt, "backup.run", "failed", iso(-timedelta(hours=1)), None, f"auth failed token={token}")
    assert token not in str(only(api.rt, "job.failed"))


def test_update_available(api, monkeypatch):
    rt = api.rt
    assert only(rt, "update.available") == []
    install(rt, "a")
    with rt.db.transaction() as c:
        c.execute("INSERT INTO updates(app_id, container, image, tag, available_digest) VALUES ('a','main','i','1','sha256:x')")
        c.execute("INSERT INTO updates(app_id, container, image, tag, available_digest) VALUES ('nope','main','i','1','sha256:x')")
    items = only(rt, "update.available")
    assert len(items) == 1 and items[0]["id"] == "update.available" and items[0]["severity"] == "info"
    assert items[0]["detail"] == "1 app has an update \u2014 0 auto, 1 manual only, 0 auto-update off"  # a digest-only move
    from stackhull.lifecycle import status as lc_status

    monkeypatch.setattr(lc_status, "_manual_only", lambda rt_, apps: set())
    assert only(rt, "update.available")[0]["detail"] == "1 app has an update \u2014 1 auto, 0 manual only, 0 auto-update off"
    from stackhull.updates import policy

    monkeypatch.setattr(policy, "profile_of", lambda rt_, app: "notify")
    assert only(rt, "update.available")[0]["detail"] == "1 app has an update \u2014 0 auto, 0 manual only, 1 auto-update off"


def test_a_rolled_back_offer_does_not_count(api):
    rt = api.rt
    install(rt, "a")
    with rt.db.transaction() as c:  # the digest the operator rolled back from: held, no longer an update
        c.execute("INSERT INTO updates(app_id, container, image, tag, available_digest, held_digest)"
                  " VALUES ('a','main','i','1','sha256:x','sha256:x')")
        c.execute("INSERT INTO updates(app_id, container, image, tag, available_tag, held_tag)"
                  " VALUES ('a','side','i','1','2.0','2.0')")
    assert only(rt, "update.available") == []


def test_update_available_accounts_for_every_app(api, monkeypatch):
    rt = api.rt
    from stackhull.lifecycle import status as lc_status
    from stackhull.updates import policy

    for app in ("a", "b", "c"):
        install(rt, app)
        with rt.db.transaction() as c:
            c.execute("INSERT INTO updates(app_id, container, image, tag, available_digest)"
                      " VALUES (?, 'main', 'i', '1', 'sha256:x')", (app,))
    monkeypatch.setattr(lc_status, "_manual_only", lambda rt_, apps: {"c"} & set(apps))
    monkeypatch.setattr(policy, "profile_of", lambda rt_, app: "safe" if app == "a" else "notify")
    assert only(rt, "update.available")[0]["detail"] == "3 apps have an update \u2014 1 auto, 1 manual only, 1 auto-update off"


def test_selfupdate_available_never_asks_the_network(api, monkeypatch):
    asked = []
    monkeypatch.setattr(selfupdate, "latest_version", lambda *a, **k: asked.append(1) or "999.0.0")
    monkeypatch.setitem(selfupdate._LATEST, "at", 0.0)
    monkeypatch.setitem(selfupdate._LATEST, "version", None)
    assert only(api.rt, "selfupdate.available") == []
    monkeypatch.setitem(selfupdate._LATEST, "version", "999.0.0")
    assert [i["id"] for i in only(api.rt, "selfupdate.available")] == ["selfupdate.available"]
    monkeypatch.setitem(selfupdate._LATEST, "version", "0.0.1")
    assert only(api.rt, "selfupdate.available") == []
    assert asked == []


def test_selfupdate_failed(api, monkeypatch):
    docs: list = []
    monkeypatch.setattr(selfupdate, "all_results", lambda paths: docs)
    assert only(api.rt, "selfupdate.failed") == []
    docs[:] = [{"state": "failed", "ts": "20261203T010000Z"}]
    items = only(api.rt, "selfupdate.failed")
    assert items[0]["since"] == "2026-12-03T01:00:00Z" and items[0]["severity"] == "warning"
    docs[:] = [{"state": "rolled_back", "ts": "1"}]
    assert len(only(api.rt, "selfupdate.failed")) == 1
    docs.append({"state": "ok", "ts": "2"})
    assert only(api.rt, "selfupdate.failed") == []


def cert(rt, name, delta, *, staging=0, version=1, last_error=None):
    with rt.db.transaction() as c:
        c.execute("INSERT INTO certs(name, not_after, version, staging, last_error, updated_at) VALUES (?,?,?,?,?,?)",
                  (name, None if delta is None else iso(delta), version, staging, last_error, iso(timedelta(0))))  # fmt: skip


def test_cert_expiring(api):
    rt = api.rt
    cert(rt, "w13", timedelta(days=13, hours=1), last_error="dns failed")
    cert(rt, "c2", timedelta(days=2, hours=1))
    cert(rt, "dead", -timedelta(days=1))
    cert(rt, "ok20", timedelta(days=20))
    cert(rt, "stg", timedelta(days=1), staging=1)
    cert(rt, "none", None)
    got = {i["id"]: i["severity"] for i in only(rt, "cert.expiring")}
    assert got == {"cert.expiring:w13": "warning", "cert.expiring:c2": "critical", "cert.expiring:dead": "critical"}


def backup(rt, status, delta, n=[0], scope="all"):  # noqa: B006 - intentional cross-call counter keeping ids unique
    n[0] += 1
    with rt.db.transaction() as c:
        c.execute("INSERT INTO backups(id, ts, scope, path, status) VALUES (?,?,?,?,?)",
                  (f"b{n[0]}", iso(delta), scope, "p", status))  # fmt: skip


def test_backup_stale(api):
    rt = api.rt
    assert only(rt, "backup.stale") == []  # no rows
    backup(rt, "ok", -timedelta(hours=47))
    assert only(rt, "backup.stale") == []
    backup(rt, "failed", -timedelta(hours=1))
    items = only(rt, "backup.stale")
    assert len(items) == 1 and items[0]["since"] == iso(-timedelta(hours=47))
    rt.store.update("backups", {"schedule": None}, actor="operator")
    assert only(rt, "backup.stale") == []


def test_backup_stale_when_the_newest_row_is_incomplete(api):
    backup(api.rt, "ok", -timedelta(hours=49))
    backup(api.rt, "incomplete", -timedelta(hours=1))
    assert len(only(api.rt, "backup.stale")) == 1
    backup(api.rt, "ok", -timedelta(hours=2))  # a recent good full set clears it
    assert only(api.rt, "backup.stale") == []


def test_a_per_app_snapshot_is_not_a_backup(api):
    backup(api.rt, "ok", -timedelta(hours=49))
    backup(api.rt, "ok", -timedelta(hours=1), scope="sonarr")
    assert len(only(api.rt, "backup.stale")) == 1


def test_backup_stale_after_48_hours(api):
    backup(api.rt, "ok", -timedelta(hours=49))
    assert len(only(api.rt, "backup.stale")) == 1


@pytest.mark.parametrize(("pct", "sev"), [(89, None), (90, "warning"), (95, "critical")])
def test_disk_low(api, monkeypatch, pct, sev):
    class Reader:
        def disk(self, path):
            return 100, 100 - pct

    monkeypatch.setattr(attention, "SystemReader", Reader)
    got = [i["severity"] for i in only(api.rt, "disk.low")]
    assert got == ([sev] if sev else [])


def test_net_segment(api):
    rt = api.rt
    from stackhull.lifecycle import stack_net

    assert only(rt, "net.segment") == []  # pending, nothing installed
    install(rt, "a")
    assert [i["severity"] for i in only(rt, "net.segment")] == ["info"]
    stack_net.set_phase(rt.db, "partial")
    assert [i["severity"] for i in only(rt, "net.segment")] == ["warning"]
    stack_net.set_phase(rt.db, "done")
    assert only(rt, "net.segment") == []
    stack_net.set_app_state(rt.db, "a", "s", "n", "failed", error="x")
    assert [i["severity"] for i in only(rt, "net.segment")] == ["warning"]
    stack_net.set_phase(rt.db, "reverted")
    assert only(rt, "net.segment") == []


# -- read-only and Docker down ----------------------------------------------------------------------------------


def test_read_does_not_write(api):
    rt = api.rt
    job(rt, "app.update", "failed", iso(timedelta(0)).replace("2026", "2999"), "a", "x")
    q = ("SELECT (SELECT COUNT(*) FROM jobs), (SELECT COUNT(*) FROM activity), (SELECT COUNT(*) FROM settings),"
         " (SELECT group_concat(status) FROM jobs)")  # fmt: skip
    before = tuple(rt.db.connection().execute(q).fetchone())
    assert api.client().get("/api/system/attention").status_code == 200
    assert tuple(rt.db.connection().execute(q).fetchone()) == before


def test_a_lost_daemon_is_one_item_not_a_source_error_per_check(api, monkeypatch):
    def down(*a, **k):
        raise DockerUnavailable("socket /var/run/docker.sock secret-path")

    monkeypatch.setattr(api.rt.docker, "list_containers", down)
    monkeypatch.setattr(api.rt.docker, "inspect_container", down)
    from stackhull.lifecycle import shared_vpn

    monkeypatch.setattr(shared_vpn, "deployed", lambda r: ["a"])
    install(api.rt, "a")
    job(api.rt, "app.update", "failed", iso(timedelta(0)).replace("2026", "2999"), "a", "x")
    r = api.client().get("/api/system/attention")
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["id"] for i in items if i["kind"] == "docker.unreachable"] == ["docker.unreachable"]
    assert [i for i in items if i["kind"] == "source.error"] == []  # the one item reports the loss
    assert "job.failed" in [i["kind"] for i in items]
    assert "secret-path" not in r.text


def test_a_lost_docker_daemon_is_a_warning_that_turns_critical(api, monkeypatch):
    from stackhull import notify

    events: list[str] = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: events.append(event)])

    def down(*a, **k):
        raise DockerUnavailable("The Docker daemon is not reachable.")

    from stackhull.lifecycle import docker_watch

    clock = [1000.0]
    monkeypatch.setattr(docker_watch, "_clock", lambda: clock[0])
    install(api.rt, "a")
    for name in ("list_containers", "inspect_container"):
        monkeypatch.setattr(api.rt.docker, name, down)
    first = attention.collect(api.rt, now=NOW)
    assert [(i["severity"], i["kind"]) for i in first["items"] if i["kind"] == "docker.unreachable"] == [
        ("warning", "docker.unreachable")]
    assert first["counts"]["warning"] == 1 and first["counts"]["critical"] == 0
    assert [e for e in events] == ["docker_unreachable"]  # one event as the episode opens

    for _ in range(4):  # a busy panel rebuilds every 15 s: a minute of builds is not the escalation window
        clock[0] += 15
        busy = attention.collect(api.rt, now=NOW)
        assert [i["severity"] for i in busy["items"] if i["kind"] == "docker.unreachable"] == ["warning"]
    clock[0] = 1000.0 + docker_watch.CRITICAL_AFTER_S  # the episode has now lasted the whole window
    third = attention.collect(api.rt, now=NOW)
    assert [i["severity"] for i in third["items"] if i["kind"] == "docker.unreachable"] == ["critical"]
    assert events == ["docker_unreachable"]  # the escalation does not repeat the event

    # a build that reaches Docker ends the episode; the next loss opens a new one with its own event
    monkeypatch.setattr(api.rt.docker, "list_containers", lambda labels, all=True: [])
    monkeypatch.setattr(api.rt.docker, "inspect_container", lambda name, **k: None)
    recovered = attention.collect(api.rt, now=NOW)
    assert [i for i in recovered["items"] if i["kind"] == "docker.unreachable"] == []
    for name in ("list_containers", "inspect_container"):
        monkeypatch.setattr(api.rt.docker, name, down)
    again = attention.collect(api.rt, now=NOW)
    assert [i["severity"] for i in again["items"] if i["kind"] == "docker.unreachable"] == ["warning"]
    assert events == ["docker_unreachable", "docker_unreachable"]


def test_a_daemon_error_after_a_list_that_answered_opens_no_episode(api, monkeypatch):
    """The container list reached Docker this build: one inspect's DockerUnavailable is that source's error only."""
    from stackhull import notify
    from stackhull.lifecycle import docker_watch, shared_vpn

    events: list[str] = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: events.append(event)])

    def down(*a, **k):
        raise DockerUnavailable("The Docker daemon is not reachable.")

    install(api.rt, "a")
    monkeypatch.setattr(api.rt.docker, "list_containers", lambda labels, all=True: [])
    monkeypatch.setattr(api.rt.docker, "inspect_container", down)
    monkeypatch.setattr(shared_vpn, "deployed", lambda r: ["a"])
    doc = attention.collect(api.rt, now=NOW)
    assert [i for i in doc["items"] if i["kind"] == "docker.unreachable"] == []
    assert "source.error:vpn.tunnel" in [i["id"] for i in doc["items"]]
    assert not docker_watch.down() and events == []


def test_a_slow_daemon_does_not_end_an_open_episode_each_build(api, monkeypatch):
    """The list answers but an inspect cannot reach the daemon: the episode the tick opened stays open, no new event."""
    from stackhull import notify
    from stackhull.lifecycle import docker_watch, shared_vpn

    events: list[str] = []
    monkeypatch.setattr(notify, "SINKS", [lambda event, data: events.append(event)])

    def down(*a, **k):
        raise DockerUnavailable("The Docker daemon is not reachable.")

    docker_watch.note_down()  # the scheduled check opened the episode
    install(api.rt, "a")
    monkeypatch.setattr(api.rt.docker, "list_containers", lambda labels, all=True: [])
    monkeypatch.setattr(api.rt.docker, "inspect_container", down)
    monkeypatch.setattr(shared_vpn, "deployed", lambda r: ["a"])
    for _ in range(2):
        doc = attention.collect(api.rt, now=NOW)
        assert docker_watch.down()
        assert [i["id"] for i in doc["items"] if i["kind"] == "docker.unreachable"] == ["docker.unreachable"]
    assert events == ["docker_unreachable"]  # opened once; never ended and reopened
    monkeypatch.setattr(api.rt.docker, "inspect_container", lambda name, **k: None)
    attention.collect(api.rt, now=NOW)  # every call answered: the episode ends
    assert not docker_watch.down()


def test_a_raising_daemon_source_is_a_source_error_not_a_failed_route(api):
    def bad(ctx):
        raise RuntimeError("boom")

    attention._SOURCES["docker.unreachable"] = bad
    doc = attention.collect(api.rt, now=NOW)
    assert [i["kind"] for i in doc["items"] if i["id"] == "source.error:docker.unreachable"] == ["source.error"]


def test_a_single_failing_source_stays_info(api):
    def bad(ctx):
        raise RuntimeError("boom")

    attention._SOURCES.clear()
    attention.register("bad", bad)
    doc = attention.collect(api.rt, now=NOW)
    assert doc["counts"] == {"critical": 0, "warning": 0, "info": 1}
    assert doc["items"][0]["kind"] == "source.error"


def test_openapi_and_types_carry_attention():
    from pathlib import Path

    types = Path(__file__).resolve().parents[2] / "frontend" / "src" / "api" / "types.ts"
    assert "Attention" in types.read_text(encoding="utf-8")


# -- jobs.stalled ----------------------------------------------------------------------------------------------------


def queued(rt, kind, created, status="queued", started=None):
    with rt.db.transaction() as c:
        c.execute("INSERT INTO jobs(kind, status, created_at, started_at, actor, log_path)"
                  " VALUES (?,?,?,?,'system','l')", (kind, status, created, started))  # fmt: skip


def test_a_queue_that_does_not_move_is_reported_and_clears_when_it_drains(api):
    rt = api.rt
    queued(rt, "backup.run", iso(timedelta(minutes=-120)), status="running", started=iso(timedelta(minutes=-120)))
    queued(rt, "app.update", iso(timedelta(minutes=-10)))
    assert only(rt, "jobs.stalled") == []  # a short wait is normal
    queued(rt, "app.restart", iso(timedelta(minutes=-45)))
    (item,) = only(rt, "jobs.stalled")
    assert (item["id"], item["severity"], item["action"]["to"]) == ("jobs.stalled", "warning", "/jobs?status=running")
    assert "app.restart job has waited 45 minutes" in item["detail"]
    # a long job is named with its runtime and the item says it may simply still be working
    assert "backup.run has been running for 120 minutes" in item["detail"]
    assert "normally takes this long" in item["detail"]
    with rt.db.transaction() as c:
        c.execute("UPDATE jobs SET status = 'succeeded'")
    assert only(rt, "jobs.stalled") == []


# -- jobs.overdue ----------------------------------------------------------------------------------------------------


def overdue_id(rt):
    return rt.db.connection().execute("SELECT id FROM jobs").fetchone()[0]


def test_a_running_job_past_its_deadline_is_reported_and_clears_when_it_stops(api):
    rt = api.rt
    queued(rt, "health.sweep", iso(timedelta(minutes=-20)), status="running", started=iso(timedelta(minutes=-20)))
    (item,) = only(rt, "jobs.overdue")
    assert item["id"] == f"jobs.overdue:{overdue_id(rt)}"
    assert (item["kind"], item["severity"]) == ("jobs.overdue", "warning")
    assert "health.sweep" in item["title"]
    assert "worked 20 minutes" in item["detail"] and "15 minutes" in item["detail"]
    assert "waiting for a lock" not in item["detail"]
    # no worker of this manager runs it, so the Jobs page cannot cancel it: the advice says so
    assert "another process" in item["detail"] and "cannot cancel it" in item["detail"]
    assert item["action"] == {"label": "Open jobs", "to": "/jobs"}
    with rt.db.transaction() as c:
        c.execute("UPDATE jobs SET status = 'succeeded'")
    assert only(rt, "jobs.overdue") == []


def test_a_running_job_within_its_deadline_is_not_reported(api):
    queued(api.rt, "health.sweep", iso(timedelta(minutes=-14)), status="running", started=iso(timedelta(minutes=-14)))
    assert only(api.rt, "jobs.overdue") == []


def test_the_deadline_boundary_itself_is_reported(api):
    queued(api.rt, "health.sweep", iso(timedelta(minutes=-15)), status="running", started=iso(timedelta(minutes=-15)))
    (item,) = only(api.rt, "jobs.overdue")
    assert "15 minutes" in item["detail"]


def test_just_past_the_deadline_is_reported(api):
    queued(api.rt, "health.sweep", iso(timedelta(minutes=-16)), status="running", started=iso(timedelta(minutes=-16)))
    (item,) = only(api.rt, "jobs.overdue")
    assert "16 minutes" in item["detail"]


def test_finished_jobs_are_never_overdue(api):
    rt = api.rt
    for status in ("succeeded", "failed", "cancelled", "interrupted"):
        queued(rt, "health.sweep", iso(timedelta(minutes=-120)), status=status, started=iso(timedelta(minutes=-120)))
    assert only(rt, "jobs.overdue") == []


def test_a_running_kind_without_a_deadline_is_never_reported(api):
    queued(api.rt, "backup.run", iso(timedelta(hours=-6)), status="running", started=iso(timedelta(hours=-6)))
    assert only(api.rt, "jobs.overdue") == []


def test_a_running_job_with_an_unreadable_start_time_is_skipped(api):
    queued(api.rt, "health.sweep", iso(timedelta(minutes=-20)), status="running", started="not-a-time")
    assert only(api.rt, "jobs.overdue") == []


def test_overdue_detail_names_the_app(api):
    rt = api.rt
    with rt.db.transaction() as c:
        c.execute("INSERT INTO jobs(kind, app_id, status, created_at, started_at, actor, log_path)"
                  " VALUES ('links.sync','sonarr','running',?,?,'system','l')",
                  (iso(timedelta(minutes=-90)), iso(timedelta(minutes=-90))))  # fmt: skip
    (item,) = only(rt, "jobs.overdue")
    assert item["app_id"] == "sonarr" and "sonarr" in item["detail"] and "15 minutes" in item["detail"]


def test_kinds_whose_runtime_grows_with_data_or_link_speed_have_no_limit(api):
    rt = api.rt
    for kind in ("backup.verify", "backup.run", "update.apply", "app.redeploy", "app.install"):
        queued(rt, kind, iso(timedelta(hours=-6)), status="running", started=iso(timedelta(hours=-6)))
    assert only(rt, "jobs.overdue") == []


def overdue_log(rt, *lines):
    """Write the running job's log as ``JobContext.log`` would: ``<time> <text>`` per line."""
    rt.runner.log_path(overdue_id(rt)).write_text("".join(f"{iso(d)} {t}\n" for d, t in lines))


def test_time_spent_waiting_for_a_lock_does_not_count(api):
    rt = api.rt
    queued(rt, "links.sync", iso(timedelta(minutes=-40)), status="running", started=iso(timedelta(minutes=-40)))
    overdue_log(rt, (timedelta(minutes=-40), "waiting for lock app:web"))  # still waiting: a backup holds it
    assert only(rt, "jobs.overdue") == []
    overdue_log(rt, (timedelta(minutes=-40), "waiting for lock app:web"),
                (timedelta(minutes=-12), "got lock app:web"))  # fmt: skip
    assert only(rt, "jobs.overdue") == []  # 40 minutes running, 28 of them waiting: 12 worked, inside the 15
    overdue_log(rt, (timedelta(minutes=-40), "waiting for lock app:web"),
                (timedelta(minutes=-38), "got lock app:web"))  # fmt: skip
    (item,) = only(rt, "jobs.overdue")
    assert "worked 38 minutes (not counting 2 minutes waiting for a lock)" in item["detail"]


def test_a_job_this_manager_runs_is_cancelled_from_the_jobs_page(api, monkeypatch):
    rt = api.rt
    queued(rt, "health.sweep", iso(timedelta(minutes=-20)), status="running", started=iso(timedelta(minutes=-20)))
    monkeypatch.setattr(rt.runner, "runs_here", lambda job_id: job_id == overdue_id(rt))
    (item,) = only(rt, "jobs.overdue")
    assert "If it is stuck, cancel it from the Jobs page; the job stops at its next step." in item["detail"]


# -- jobs.interrupted ------------------------------------------------------------------------------------------------


def interrupted(rt, kind, finished, app_id=None, started=None):
    with rt.db.transaction() as c:
        c.execute("INSERT INTO jobs(kind, app_id, status, created_at, started_at, finished_at, actor, log_path)"
                  " VALUES (?,?,'interrupted',?,?,?,'operator','l')", (kind, app_id, finished, started, finished))  # fmt: skip


def test_an_interrupted_job_is_reported_until_the_same_kind_succeeds(api):
    rt = api.rt
    interrupted(rt, "app.redeploy", iso(-timedelta(hours=2)), "web")
    interrupted(rt, "app.redeploy", iso(-timedelta(hours=1)), "web")
    interrupted(rt, "app.redeploy", iso(-timedelta(hours=25)), "old")  # outside the 24 hour window
    (item,) = only(rt, "jobs.interrupted")
    assert (item["id"], item["kind"], item["severity"], item["app_id"]) == (
        "jobs.interrupted:app.redeploy:web", "jobs.interrupted", "warning", "web")
    assert item["since"] == iso(-timedelta(hours=2))
    assert "2 interrupted" in item["detail"] and "none of its work was done" in item["detail"]
    assert "Retry it from the Jobs page" in item["detail"]
    assert item["action"]["to"] == "/jobs?status=interrupted&kind=app.redeploy&app_id=web"
    job(rt, "app.redeploy", "succeeded", iso(-timedelta(minutes=30)), "other")  # another app does not clear it
    assert len(only(rt, "jobs.interrupted")) == 1
    job(rt, "app.redeploy", "succeeded", iso(-timedelta(minutes=10)), "web")
    assert only(rt, "jobs.interrupted") == []


def test_an_interrupted_job_that_had_started_says_its_work_may_be_partial(api):
    rt = api.rt
    interrupted(rt, "migrate.apply", iso(-timedelta(hours=1)), started=iso(-timedelta(hours=1, minutes=5)))
    (item,) = only(rt, "jobs.interrupted")
    assert item["id"] == "jobs.interrupted:migrate.apply" and item["app_id"] is None
    assert "part of its work may be done" in item["detail"]
    assert "Repeat the action that started it" in item["detail"]  # not a kind the Jobs page can retry


def test_an_interrupted_group_describes_its_latest_job(api):
    rt = api.rt
    interrupted(rt, "app.redeploy", iso(-timedelta(hours=2)), "web", started=iso(-timedelta(hours=2, minutes=1)))
    interrupted(rt, "app.redeploy", iso(-timedelta(hours=1)), "web")  # the latest never started
    (item,) = only(rt, "jobs.interrupted")
    assert "latest: it had not started" in item["detail"]
    assert "an earlier one had started" in item["detail"]
    interrupted(rt, "app.redeploy", iso(-timedelta(minutes=30)), "web", started=iso(-timedelta(minutes=31)))
    (item,) = only(rt, "jobs.interrupted")
    assert "latest: it had started" in item["detail"] and "an earlier one" not in item["detail"]


def test_a_started_update_is_left_to_the_update_item_only_while_that_item_shows(api, monkeypatch):
    """One warning for an update the rollback advice covers; any other started update still shows here."""
    from stackhull.updates import apply

    rt = api.rt
    install(rt, "web")
    install(rt, "db")
    monkeypatch.setattr(apply, "interrupted_restore_point",  # an open restore point for web only
                        lambda r, app_id: {"job_id": 1, "outcome": "interrupted"} if app_id == "web" else None)
    started = iso(-timedelta(hours=1, minutes=5))
    interrupted(rt, "update.apply", iso(-timedelta(hours=1)), "web", started=started)
    interrupted(rt, "update.rollback", iso(-timedelta(minutes=55)), "web", started=started)
    interrupted(rt, "update.apply", iso(-timedelta(minutes=50)), "db", started=started)  # no restore point left open
    interrupted(rt, "update.rollback", iso(-timedelta(minutes=45)), "db", started=started)  # e.g. of an applied one
    ids = sorted(i["id"] for i in only(rt, "jobs.interrupted"))
    assert ids == ["jobs.interrupted:update.apply:db", "jobs.interrupted:update.rollback:db"]
    assert [i["id"] for i in only(rt, "update.interrupted")] == ["update.interrupted:web"]


def test_a_rollback_that_succeeds_clears_an_interrupted_update(api, monkeypatch):
    """The advised way out of an interrupted update is a rollback; once it succeeds, no retry warning is left."""
    from stackhull.updates import apply

    rt = api.rt
    install(rt, "web")
    monkeypatch.setattr(apply, "interrupted_restore_point", lambda r, app_id: None)  # the rollback closed it
    interrupted(rt, "update.apply", iso(-timedelta(hours=1)), "web", started=iso(-timedelta(hours=1, minutes=5)))
    assert [i["id"] for i in only(rt, "jobs.interrupted")] == ["jobs.interrupted:update.apply:web"]
    job(rt, "app.redeploy", "succeeded", iso(-timedelta(minutes=40)), "web")  # another kind does not clear it
    assert len(only(rt, "jobs.interrupted")) == 1
    job(rt, "update.rollback", "succeeded", iso(-timedelta(minutes=30)), "web")
    assert only(rt, "jobs.interrupted") == []


def test_an_update_that_succeeds_does_not_clear_an_interrupted_rollback(api, monkeypatch):
    """An update can succeed without touching the app (nothing to do), so it never stands in for the rollback."""
    from stackhull.updates import apply

    rt = api.rt
    install(rt, "web")
    monkeypatch.setattr(apply, "interrupted_restore_point", lambda r, app_id: None)
    interrupted(rt, "update.rollback", iso(-timedelta(hours=1)), "web", started=iso(-timedelta(hours=1, minutes=5)))
    job(rt, "update.apply", "succeeded", iso(-timedelta(minutes=30)), "web")
    assert [i["id"] for i in only(rt, "jobs.interrupted")] == ["jobs.interrupted:update.rollback:web"]


def test_a_queued_update_cut_off_before_it_started_is_still_listed(api, monkeypatch):
    from stackhull.updates import apply

    rt = api.rt
    install(rt, "web")
    monkeypatch.setattr(apply, "interrupted_restore_point", lambda r, app_id: {"job_id": 1, "outcome": "interrupted"})
    interrupted(rt, "update.apply", iso(-timedelta(minutes=40)), "web")
    (item,) = only(rt, "jobs.interrupted")
    assert item["id"] == "jobs.interrupted:update.apply:web" and "none of its work was done" in item["detail"]


def test_a_failing_update_check_hides_no_interrupted_row(api, monkeypatch):
    from stackhull.updates import apply

    def boom(r, app_id):
        raise RuntimeError("unreadable snapshot")

    install(api.rt, "web")
    monkeypatch.setattr(apply, "interrupted_restore_point", boom)
    interrupted(api.rt, "update.apply", iso(-timedelta(hours=1)), "web", started=iso(-timedelta(hours=1, minutes=5)))
    assert [i["id"] for i in only(api.rt, "jobs.interrupted")] == ["jobs.interrupted:update.apply:web"]


def test_interrupted_jobs_sit_beside_the_stalled_queue_source():
    assert {"jobs.stalled", "jobs.overdue", "jobs.interrupted"} <= set(attention._SOURCES)
