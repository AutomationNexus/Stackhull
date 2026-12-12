"""``app.close_ports`` is the one place a grandfathered internal app's host ports are closed.

The job clears ``publish_legacy``, redeploys and checks; a redeploy or a check that fails puts the flag and the
ports back. A move to ``lan`` or ``domain`` clears the flag as well (the ports follow the exposure from then on).
The kind changes what the host publishes, so the self-rollback counts it as risky, never as safe.
"""

from __future__ import annotations

import json
import sqlite3

import pytest
from _api_helpers import make_api
from _cli_helpers import configure
from _lifecycle_helpers import StubCtx
from _move_helpers import binds, declared, make_world, place

from stackhull.apps.registry import Registry
from stackhull.core import activity, jobs
from stackhull.lifecycle import alloc, edge, exposure_move, records
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.updates import selfrollback

KIND = "app.close_ports"
PLEX = {"container": "main", "container_port": 32400, "proto": "tcp", "host_port": 64209, "forward": "optional"}


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    return make_world(life, tmp_path, monkeypatch)


def grandfather(rt, app_id="plex"):
    """Leave ``app_id`` as migration 2140 leaves an internal app that published: the flag on, its ports published."""
    m = place(rt, app_id, "internal")
    assert binds(rt, m) == set()  # a fresh internal install publishes nothing
    records.set_publish_legacy(rt.db, app_id, 1)
    alloc.allocate_app(rt, m, {}, "internal")
    assert binds(rt, m) == declared(m) != set()
    rt.acts.clear()
    return m


def flag(rt, app_id="plex"):
    return records.get_app(rt.db, app_id).publish_legacy


# -- the job ------------------------------------------------------------------------------------------


def test_the_job_clears_the_flag_and_redeploys(world):
    m = grandfather(world)
    ctx = StubCtx(world)
    edge.close_ports(ctx, "plex")
    assert flag(world) is False and binds(world, m) == set()
    assert world.acts == [("redeploy_app", "plex")]
    assert "plex: stopped publishing its legacy host ports" in ctx.text
    assert records.get_app(world.db, "plex").exposure == "internal"  # it stays where it is


def test_an_app_with_no_flag_has_nothing_to_close(world):
    m = place(world, "plex", "lan")
    ctx = StubCtx(world)
    edge.close_ports(ctx, "plex")
    assert ctx.text == "plex: it publishes no legacy host ports"
    assert binds(world, m) >= declared(m) and ("redeploy_app", "plex") not in world.acts


def test_an_app_that_is_not_installed_is_refused(world):
    with pytest.raises(LifecycleError, match="^plex is not installed$"):
        edge.close_ports(StubCtx(world), "plex")


def test_a_redeploy_that_fails_puts_the_flag_and_the_ports_back(world, monkeypatch):
    m = grandfather(world)
    real, calls = edge.redeploy_app, []

    def flaky(ctx, app_id):
        calls.append(app_id)
        real(ctx, app_id)  # it allocates: the ports are closed by now
        if len(calls) == 1:
            raise RuntimeError("compose up failed")

    monkeypatch.setattr(edge, "redeploy_app", flaky)
    ctx = StubCtx(world)
    with pytest.raises(RuntimeError, match="compose up failed"):
        edge.close_ports(ctx, "plex")
    assert calls == ["plex", "plex"]  # the close, then the restore
    assert flag(world) is True and binds(world, m) == declared(m)
    assert "plex: putting its legacy host ports back" in ctx.text


def test_a_check_that_fails_puts_them_back_too(world, monkeypatch):
    m = grandfather(world)
    real, calls = edge.check_app_edge, []

    def check(*a, **kw):  # the check after the close fails; the one after the restore is the real one
        calls.append(kw)
        return ["host port 64209 is still published"] if len(calls) == 1 else real(*a, **kw)

    monkeypatch.setattr(edge, "check_app_edge", check)
    with pytest.raises(LifecycleError, match="^Plex's host ports were put back: host port 64209 is still published$"):
        edge.close_ports(StubCtx(world), "plex")
    assert calls[0] == {"ports": True}  # the close is checked on the ports it should have dropped
    assert flag(world) is True and binds(world, m) == declared(m)
    assert world.acts == [("redeploy_app", "plex"), ("redeploy_app", "plex")]


@pytest.mark.parametrize("exposure", ["lan", "domain"])
def test_a_move_off_internal_clears_the_flag(world, exposure):
    m = grandfather(world)
    edge.set_app_edge(StubCtx(world), "plex", exposure=exposure, acknowledge=["plex"])
    rec = records.get_app(world.db, "plex")
    assert (rec.exposure, rec.publish_legacy) == (exposure, False)
    assert binds(world, m) >= declared(m)  # published by the exposure now, not by the flag
    edge.set_app_edge(StubCtx(world), "plex", exposure="internal", acknowledge=["plex"])
    assert flag(world) is False and binds(world, m) == set()  # and a move back publishes nothing


def test_the_address_view_lists_the_grandfathered_ports_until_they_are_closed(world):
    m = grandfather(world)
    seen = exposure_move.view(world, m, records.get_app(world.db, "plex"))
    assert seen["publish_legacy"] is True
    assert [{k: p[k] for k in PLEX} for p in seen["legacy_ports"]] == [PLEX]
    assert all(p["families"] for p in seen["legacy_ports"])
    by = {o["exposure"]: o for o in seen["options"]}
    assert by["internal"]["current"] and by["internal"]["published"] == [PLEX] and by["internal"]["would_close"] == []
    assert by["lan"]["published"] == [PLEX] and by["lan"]["would_close"] == []
    edge.close_ports(StubCtx(world), "plex")
    seen = exposure_move.view(world, m, records.get_app(world.db, "plex"))
    assert (seen["publish_legacy"], seen["legacy_ports"]) == (False, [])
    by = {o["exposure"]: o for o in seen["options"]}
    assert by["internal"]["published"] == [] and by["lan"]["published"] == [PLEX]


def test_a_move_to_internal_shows_the_ports_it_would_close(world):
    m = place(world, "plex", "lan")
    seen = exposure_move.view(world, m, records.get_app(world.db, "plex"))
    by = {o["exposure"]: o for o in seen["options"]}
    assert by["internal"]["published"] == [] and by["internal"]["would_close"] == [PLEX]
    assert by["internal"]["risks"] == ["internal_ports_closed"]
    assert "64209/tcp" in by["internal"]["messages"]["internal_ports_closed"]


# -- the kind: registered, and risky for a self-rollback -------------------------------------------------


def test_the_kind_is_registered_and_never_quiet():
    assert KIND in jobs._KINDS and jobs._KINDS[KIND].quiet is False


def test_the_kind_is_risky_and_never_safe(world):
    assert selfrollback.RISKY_JOBS[f"job.{KIND}.start"] == "an app stopped publishing its legacy host ports"
    assert KIND not in selfrollback.SAFE_JOBS and KIND not in selfrollback.CONDITIONALLY_SAFE
    activity.record(world.db, actor="operator", action=f"job.{KIND}.start", target="plex", detail={})
    assert selfrollback.unsafe_kinds(world.db.connection(), "2000-01-01T00:00:00Z") == [KIND]


# -- the route ------------------------------------------------------------------------------------------


@pytest.fixture
def api(cli, cheap_hash):
    built = make_api(cli, apps={})
    built.rt.registry = Registry.load()
    return built


def installed(rt, legacy, app_id="plex"):
    m = rt.registry.get(app_id)
    records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode=m.auth.default)
    records.mark_installed(rt.db, app_id, 1)
    records.set_publish_legacy(rt.db, app_id, legacy)
    alloc.allocate_app(rt, m, {}, "internal")
    return m


def queued(rt):
    q = "SELECT kind, app_id, params_json FROM jobs ORDER BY id"
    return [(r["kind"], r["app_id"], json.loads(r["params_json"])) for r in rt.db.connection().execute(q)]


def close(built, app_id="plex", **kw):
    return built.client(**kw).post(f"/api/apps/{app_id}/ports/close")


def test_the_route_queues_the_job_for_a_grandfathered_app(api):
    installed(api.rt, 1)
    r = close(api)
    assert r.status_code == 202, r.text
    assert queued(api.rt) == [(KIND, "plex", {"app": "plex"})]
    assert records.get_app(api.rt.db, "plex").publish_legacy is True  # the job clears it, not the route


def test_the_route_answers_409_when_there_is_nothing_to_close(api):
    installed(api.rt, 0)
    r = close(api)
    assert r.status_code == 409, r.text
    assert r.json()["message"] == "Plex publishes no legacy host ports: nothing to close"
    assert queued(api.rt) == []


def test_the_route_refuses_an_unknown_or_not_installed_app_and_a_caller_with_no_token(api):
    assert close(api, "nope").status_code == 404
    assert close(api).status_code in (404, 409) and queued(api.rt) == []
    installed(api.rt, 1)
    assert close(api, token=False).status_code == 401 and queued(api.rt) == []


def test_the_route_is_sensitive_and_answers_202(api):
    op = api.app.openapi()["paths"]["/api/apps/{app_id}/ports/close"]["post"]
    assert op["x-sensitive"] is True and "202" in op["responses"]


def test_the_exposure_view_and_the_app_list_carry_the_flag(api):
    installed(api.rt, 1)
    seen = api.client().get("/api/apps/plex/exposure").json()
    assert seen["publish_legacy"] is True
    assert [{k: p[k] for k in PLEX} for p in seen["legacy_ports"]] == [PLEX]
    listed = {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}
    assert listed["plex"]["publish_legacy"] is True and listed["sonarr"]["publish_legacy"] is False


# -- the CLI --------------------------------------------------------------------------------------------


@pytest.fixture
def shell(cli):
    rt = cli.build(apps={})
    rt.registry = Registry.load()
    configure(rt)
    return cli


def test_the_cli_queues_the_same_job(shell):
    installed(shell.rt, 1)
    assert shell.run("app", "close-ports", "plex", "--no-wait") == 0
    assert queued(shell.rt) == [(KIND, "plex", {"app": "plex"})]


def test_the_cli_reports_the_409(shell, capsys):
    installed(shell.rt, 0)
    assert shell.run("app", "close-ports", "plex", "--no-wait") != 0
    assert "publishes no legacy host ports" in capsys.readouterr().err and queued(shell.rt) == []


def test_the_cli_lists_the_grandfathered_ports_read_only(shell, capsys):
    assert shell.run("app", "legacy-ports") == 0
    assert capsys.readouterr().out.strip() == "no internal app publishes legacy host ports"
    installed(shell.rt, 1)
    installed(shell.rt, 0, "qbittorrent")  # internal with no flag: it publishes nothing and is not listed
    assert shell.run("app", "legacy-ports", "--json") == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert {k: row[k] for k in ("app", "container", "container_port", "proto", "host_port")} == {
        "app": "plex", "container": "main", "container_port": 32400, "proto": "tcp", "host_port": 64209}  # fmt: skip
    assert row["families"] and set(row["families"]) <= {"v4", "v6"}
    assert shell.run("app", "legacy-ports") == 0
    out = capsys.readouterr().out
    assert "plex" in out and "32400/tcp -> 64209" in out and "qbittorrent" not in out
    assert queued(shell.rt) == []  # a listing queues nothing


def test_a_missing_state_dir_still_lists_nothing(shell, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("stackhull.core.paths.state_dir", lambda *a, **k: tmp_path / "absent")
    assert shell.run("app", "legacy-ports") == 0
    assert capsys.readouterr().out.strip() == "no internal app publishes legacy host ports"


def test_a_database_from_before_the_flag_lists_nothing(shell, tmp_path, monkeypatch, capsys):
    """A pre-2140 database has no column to read; that is still a read, so it is not an error."""
    old = tmp_path / "old-state"
    old.mkdir()
    conn = sqlite3.connect(old / "cs.db")
    conn.executescript(
        "CREATE TABLE apps (id TEXT, installed INTEGER, exposure TEXT);"
        "CREATE TABLE ports (app_id TEXT, container TEXT, container_port INTEGER, proto TEXT,"
        " host_port INTEGER, family TEXT);")
    conn.close()
    monkeypatch.setattr("stackhull.core.paths.state_dir", lambda *a, **k: old)
    assert shell.run("app", "legacy-ports") == 0
    assert capsys.readouterr().out.strip() == "no internal app publishes legacy host ports"


def test_a_database_it_cannot_read_is_not_an_all_clear(shell, tmp_path, monkeypatch, capsys):
    """Only "read it, none found" is an all-clear; a database it could not read says so and exits non-zero."""
    broken = tmp_path / "broken-state"
    broken.mkdir()
    (broken / "cs.db").write_bytes(b"this is not a SQLite database")
    monkeypatch.setattr("stackhull.core.paths.state_dir", lambda *a, **k: broken)
    assert shell.run("app", "legacy-ports") == 1
    err = capsys.readouterr().err
    assert "could not read the state database" in err and "no internal app publishes" not in err
