"""An install takes over an external route's host, rolls back on any failure, and can be undone."""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from _lifecycle_helpers import StubCtx, serve
from test_app_import import make_tar

from stackhull.core.checks import CheckResult
from stackhull.core.jobs import JobCancelled
from stackhull.lifecycle import app_import, edge, external_routes, install, records, route_takeover
from stackhull.lifecycle.redeploy import LifecycleError

URL = "https://192.0.2.10:8443"
CONFIG = [{"kind": "config", "target": "/config"}]


class JobCtx(StubCtx):
    """``StubCtx`` plus the lock context a job has."""

    @contextmanager
    def locked(self, *names):
        """Hold nothing."""
        yield

    @contextmanager
    def shielded(self):
        """Shield nothing."""
        yield


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def applies(monkeypatch):
    calls = []
    monkeypatch.setattr(edge, "trigger_apply", lambda rt, **kw: calls.append(1))
    return calls


def build(life, server, tmp_path, **kw):
    rt = life.build(web={"port": server.port, **kw})
    paths = rt.settings.paths.model_copy(update={"config_root": str(tmp_path / "cfg")})
    rt.settings = rt.settings.model_copy(update={"paths": paths})
    external_routes.create_route(rt, "web", URL, tls_verify=False, auth="none", enabled=False, trigger=False)
    return rt


def row(rt):
    return external_routes.get_route(rt.db, "web")


def takeovers(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM external_route_takeovers")]


def actions(rt):
    return [r["action"] for r in rt.db.connection().execute("SELECT action FROM activity ORDER BY id")]


def run(rt, **p):
    install._install_job(JobCtx(rt), {"app": "web", **p})


def test_without_the_option_the_refusal_stays_and_hints_at_it(life, server, tmp_path):
    rt = build(life, server, tmp_path)
    with pytest.raises(LifecycleError, match="take_over_route web"):
        run(rt)
    assert row(rt) is not None


def test_takeover_success_serves_the_host_and_keeps_the_saved_row(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    before = row(rt)
    run(rt, take_over_route="web")
    assert row(rt) is None and "web" in records.installed_apps(rt.db)
    [t] = takeovers(rt)
    assert external_routes.ExternalRoute(**json.loads(t["row_json"])) == before
    assert t["restored_at"] is None and applies
    assert "app.route_takeover" in actions(rt)
    detail = rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action = 'app.route_takeover'").fetchone()[0]
    assert URL not in detail and "web" in detail


@pytest.mark.parametrize("stage", ["preflight", "deploy"])
def test_a_failure_at_a_stage_restores_the_identical_row(life, server, tmp_path, applies, monkeypatch, stage):
    rt = build(life, server, tmp_path)
    before = row(rt)
    if stage == "preflight":
        life.checks = [CheckResult("net.dns", "fail", "no dns")]
    else:
        def boom(*a, **k):
            raise LifecycleError("compose exploded")

        monkeypatch.setattr(rt.docker, "compose_up", boom)
    with pytest.raises(LifecycleError, match="external route web restored"):
        run(rt, take_over_route="web")
    assert row(rt) == before and "web" not in records.installed_apps(rt.db)
    assert not (rt.paths.stacks / "web").exists()
    [t] = takeovers(rt)
    assert t["restored_at"] is not None and applies
    assert actions(rt).count("app.route_takeover_restored") == 1


def test_a_health_failure_restores_the_identical_row(life, server, tmp_path, applies):
    server.status = 500
    rt = build(life, server, tmp_path)
    before = row(rt)
    with pytest.raises(LifecycleError, match="external route web restored"):
        run(rt, take_over_route="web")
    assert row(rt) == before and "web" not in records.installed_apps(rt.db)


def test_a_failed_install_still_tells_the_watchers_what_it_started_from(life, server, tmp_path, applies, monkeypatch):
    """A failed install may have left the set changed (the watcher then refreshes), and never hides the error."""
    from stackhull.lifecycle import watchers

    rt = build(life, server, tmp_path)
    life.checks = [CheckResult("net.dns", "fail", "no dns")]
    seen = []
    monkeypatch.setattr(watchers, "after_change", lambda ctx, before=None: seen.append(before))
    with pytest.raises(LifecycleError, match="preflight failed"):
        run(rt, take_over_route="web")
    assert seen == [set()]  # nothing was installed when it began; the refresh itself skips an unchanged set


def test_an_import_failure_restores_the_route_and_keeps_the_file(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    before = row(rt)
    tar = make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("a", "file", b"x", 0o644)])

    def boom(p, uid, gid, **kw):
        raise OSError("disk says no")

    monkeypatch.setattr(app_import, "CHOWN", boom)
    with pytest.raises(LifecycleError, match=r"import file is kept at .*external route web restored"):
        run(rt, take_over_route="web", **{"import": "d.tar"})
    assert row(rt) == before and tar.exists()


def test_install_with_import_seeds_the_config_dir_and_deletes_the_tar(life, server, tmp_path, monkeypatch):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    owners = []
    monkeypatch.setattr(app_import, "CHOWN", lambda p, uid, gid, **kw: owners.append((uid, gid)))
    tar = make_tar(app_import.imports_dir(rt.paths.root) / "d.tar.gz", [("conf/a.ini", "file", b"k", 0o644)], "w:gz")
    external_routes.delete_route(rt, "web", trigger=False)
    run(rt, **{"import": "d.tar.gz"})
    assert (tmp_path / "cfg" / "Web" / "conf" / "a.ini").read_bytes() == b"k"
    assert not tar.exists() and set(owners) == {(0, 0)}  # runs_as image


def test_a_bad_archive_fails_before_the_route_is_touched(life, server, tmp_path):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("a", "sym", "/etc", 0o777)])
    with pytest.raises(LifecycleError, match="symlink"):
        run(rt, take_over_route="web", **{"import": "d.tar"})
    assert row(rt) is not None and takeovers(rt) == []


def test_refusals_not_a_route_not_the_apps_host_installed(life, server, tmp_path):
    rt = build(life, server, tmp_path)
    external_routes.create_route(rt, "other", URL, trigger=False)
    assert "not an external route" in route_takeover.check_request(rt, "web", "nope")
    assert "does not serve" in route_takeover.check_request(rt, "web", "other")
    assert route_takeover.check_request(rt, "web", "web") is None
    with pytest.raises(LifecycleError, match="not an external route"):
        run(rt, take_over_route="nope")
    run(rt, take_over_route="web")
    with pytest.raises(LifecycleError, match="installed"):
        run(rt, take_over_route="web")


def test_undo_removes_the_app_keeps_data_and_restores_the_route(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    before = row(rt)
    run(rt, take_over_route="web")
    data = tmp_path / "cfg" / "Web"
    data.mkdir(parents=True)
    (data / "keep").write_text("x")
    route_takeover._undo_job(JobCtx(rt), {"app": "web"})
    assert row(rt) == before and "web" not in records.installed_apps(rt.db)
    assert (data / "keep").is_file()
    assert takeovers(rt)[0]["restored_at"] is not None
    assert "app.route_takeover_restored" in actions(rt)
    with pytest.raises(LifecycleError, match="no route takeover"):
        route_takeover.check_undo(rt, "web")


def test_undo_refreshes_the_watchers_tiles_once_the_app_is_gone(life, server, tmp_path, applies, monkeypatch):
    """The undone app leaves the installed set, so Homepage drops its tile; a refused undo refreshes nothing."""
    from stackhull.lifecycle import watchers

    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")
    seen = []
    monkeypatch.setattr(watchers, "after_change", lambda ctx, before=None: seen.append((before, records.installed_apps(rt.db))))
    route_takeover._undo_job(JobCtx(rt), {"app": "web"})
    assert seen == [({"web"}, [])]  # run after the removal, told what the set was when the job began


def test_undo_refuses_when_the_host_is_held_by_something_else_or_expired(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")
    conn = rt.db.connection()
    conn.execute("INSERT INTO external_routes (host, backend_url, tls_verify, auth, enabled, source, created_at,"
                 " updated_at) VALUES ('web', 'http://192.0.2.99', 1, 'sso', 1, 'operator', 'x', 'x')")
    conn.commit()
    with pytest.raises(LifecycleError, match="now held"):
        route_takeover.check_undo(rt, "web")
    conn.execute("DELETE FROM external_routes")
    old = (datetime.now(UTC) - timedelta(days=8)).isoformat(timespec="seconds").replace("+00:00", "Z")
    conn.execute("UPDATE external_route_takeovers SET taken_at = ?", (old,))
    conn.commit()
    with pytest.raises(LifecycleError, match="no route takeover"):
        route_takeover.check_undo(rt, "web")
    assert takeovers(rt) == []  # pruned


# -- the fix round: cancel, a refused remove or restore, crash recovery, closing on removal ----------------------


def test_a_cancel_still_removes_the_app_then_restores_the_route(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path)
    before = row(rt)
    shield = []

    class Ctx(JobCtx):
        @contextmanager
        def shielded(self):
            shield.append(1)
            yield

    def cancelled(*a, **k):
        raise JobCancelled("cancelled")

    monkeypatch.setattr(rt.docker, "compose_up", cancelled)
    with pytest.raises(JobCancelled):
        install._install_job(Ctx(rt), {"app": "web", "take_over_route": "web"})
    assert shield and row(rt) == before and "web" not in records.installed_apps(rt.db)
    assert takeovers(rt)[0]["restored_at"] is not None


def test_a_removal_that_fails_leaves_the_route_out_and_says_so(life, server, tmp_path, applies, monkeypatch):
    from stackhull.lifecycle import remove

    rt = build(life, server, tmp_path)
    life.checks = [CheckResult("net.dns", "fail", "no dns")]
    monkeypatch.setattr(remove, "remove_app", lambda ctx, app: (_ for _ in ()).throw(LifecycleError("stuck")))
    with pytest.raises(LifecycleError) as err:
        run(rt, take_over_route="web")
    msg = str(err.value)
    assert "preflight failed" in msg and "app web could not be removed" in msg
    assert "NOT restored" in msg and "cs app takeover-undo web" in msg and " restored" not in msg.replace("NOT restored", "")
    assert row(rt) is None and takeovers(rt)[0]["restored_at"] is None


def test_a_refused_restore_keeps_the_row_open_and_changes_nothing(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path)
    life.checks = [CheckResult("net.dns", "fail", "no dns")]
    monkeypatch.setattr(external_routes, "_held_by_group", lambda rt, host: "the group media")
    with pytest.raises(LifecycleError, match=r"external route web NOT restored: .*held by the group media"):
        run(rt, take_over_route="web")
    assert row(rt) is None and takeovers(rt)[0]["restored_at"] is None
    assert "app.route_takeover_restored" not in actions(rt)


def test_a_restore_that_raises_keeps_the_original_error_and_the_row_open(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path)
    life.checks = [CheckResult("net.dns", "fail", "no dns")]

    def boom(*a, **k):
        raise RuntimeError("db is locked")

    monkeypatch.setattr(external_routes, "restore_route", boom)
    with pytest.raises(LifecycleError, match=r"preflight failed.*restoring external route web failed: db is locked"):
        run(rt, take_over_route="web")
    assert takeovers(rt)[0]["restored_at"] is None


@pytest.mark.parametrize("bad", [{"backend_url": "not a url"}, {"auth": "bogus"}])
def test_restore_applies_the_create_gates_to_the_saved_row(life, server, tmp_path, bad):
    rt = build(life, server, tmp_path)
    saved = external_routes.delete_route(rt, "web", trigger=False)
    from dataclasses import replace

    broken = replace(saved, **bad)
    assert external_routes.restore_route(rt, broken, trigger=False) is not None and row(rt) is None
    assert external_routes.restore_route(rt, saved, trigger=False) is None and row(rt) == saved


def test_restore_refuses_a_host_an_installed_app_serves(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")  # web is installed and serves "web"
    saved = route_takeover._saved(takeovers_row(rt))
    why = external_routes.restore_route(rt, saved, trigger=False)
    assert why is not None and "used by web" in why and row(rt) is None


def takeovers_row(rt):
    return rt.db.connection().execute("SELECT * FROM external_route_takeovers").fetchone()


def test_startup_recovery_restores_a_takeover_whose_install_died(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    before = row(rt)
    route_takeover.begin(JobCtx(rt), "web", "web")  # the daemon died right here: row saved, route gone
    assert row(rt) is None
    route_takeover.recover(rt)
    assert row(rt) == before and takeovers(rt)[0]["restored_at"] is not None
    assert actions(rt).count("app.route_takeover_restored") == 1
    route_takeover.recover(rt)  # a second start changes nothing
    assert actions(rt).count("app.route_takeover_restored") == 1


def test_startup_recovery_leaves_an_installed_app_alone(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")
    route_takeover.recover(rt)
    assert row(rt) is None and takeovers(rt)[0]["restored_at"] is None


def test_startup_recovery_skips_an_install_that_is_still_running(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    route_takeover.begin(JobCtx(rt), "web", "web")
    conn = rt.db.connection()
    conn.execute("INSERT INTO jobs (kind, app_id, params_json, status, created_at, actor, log_path) "
                 "VALUES ('app.install', 'web', '{}', 'running', 'x', 'operator', 'x')")
    conn.commit()
    route_takeover.recover(rt)
    assert row(rt) is None


def test_prune_never_deletes_an_open_row_of_an_app_that_is_not_installed(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    route_takeover.begin(JobCtx(rt), "web", "web")
    old = (datetime.now(UTC) - timedelta(days=30)).isoformat(timespec="seconds").replace("+00:00", "Z")
    conn = rt.db.connection()
    conn.execute("UPDATE external_route_takeovers SET taken_at = ?", (old,))
    conn.commit()
    assert route_takeover.prune(rt) == 0 and len(takeovers(rt)) == 1
    conn.execute("UPDATE external_route_takeovers SET restored_at = 'x'")
    conn.commit()
    assert route_takeover.prune(rt) == 1


def test_begin_saves_the_row_and_deletes_the_route_in_one_transaction(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path)
    before = row(rt)

    def boom(*a, **k):
        raise RuntimeError("delete failed")

    monkeypatch.setattr(external_routes, "delete_route", boom)
    with pytest.raises(RuntimeError):
        route_takeover.begin(JobCtx(rt), "web", "web")
    assert takeovers(rt) == [] and row(rt) == before  # neither half stayed


def test_a_normal_removal_closes_the_open_takeover(life, server, tmp_path, applies):
    from stackhull.lifecycle import remove

    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")
    remove._remove_job(JobCtx(rt), {"app": "web"})
    assert takeovers(rt)[0]["restored_at"] is not None
    with pytest.raises(LifecycleError, match="no route takeover"):
        route_takeover.check_undo(rt, "web")


def test_a_remove_that_dies_after_the_app_is_gone_never_gets_its_route_restored(life, server, tmp_path, applies,
                                                                                  monkeypatch):
    from stackhull.lifecycle import remove, watchers

    rt = build(life, server, tmp_path)
    run(rt, take_over_route="web")
    before = row(rt)

    def died(ctx):  # the manager stops once the app is removed, before the job finishes
        raise KeyboardInterrupt

    monkeypatch.setattr(watchers, "after_change", died)
    with pytest.raises(KeyboardInterrupt):
        remove._remove_job(JobCtx(rt), {"app": "web"})
    assert takeovers(rt)[0]["restored_at"] is not None  # the undo window ended with the removal
    route_takeover.recover(rt)  # the next start
    assert row(rt) == before  # the external route the app took over stays deleted


def test_a_new_takeover_keeps_an_older_open_row_for_recovery(life, server, tmp_path, applies):
    rt = build(life, server, tmp_path)
    route_takeover.begin(JobCtx(rt), "web", "web")
    external_routes.create_route(rt, "web", URL, trigger=False)
    route_takeover.begin(JobCtx(rt), "web", "web")
    rows = takeovers(rt)
    assert [r["restored_at"] is None for r in rows] == [True, True]  # never closed before the install succeeds
    assert route_takeover.open_takeover(rt, "web")["id"] == rows[1]["id"]


def test_the_failed_install_removes_the_imported_files_and_names_the_tar(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    before = row(rt)
    tar = make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("conf/a.ini", "file", b"k", 0o644)])
    monkeypatch.setattr(app_import, "CHOWN", lambda *a, **k: None)

    def boom(*a, **k):
        raise LifecycleError("compose exploded")

    monkeypatch.setattr(rt.docker, "compose_up", boom)
    with pytest.raises(LifecycleError, match=r"imported files were removed.*kept at .*d\.tar.*route web restored"):
        run(rt, take_over_route="web", **{"import": "d.tar"})
    assert tar.exists() and row(rt) == before
    assert list((tmp_path / "cfg" / "Web").iterdir()) == []  # a retry finds the dir empty


def test_the_tar_is_deleted_only_after_the_install_is_healthy(life, server, tmp_path, monkeypatch):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    external_routes.delete_route(rt, "web", trigger=False)
    monkeypatch.setattr(app_import, "CHOWN", lambda *a, **k: None)
    tar = make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("a", "file", b"k", 0o644)])
    seen = []
    real = install.redeploy_app
    monkeypatch.setattr(install, "redeploy_app", lambda *a, **k: (seen.append(tar.exists()), real(*a, **k))[1])
    run(rt, **{"import": "d.tar"})
    assert seen == [True] and not tar.exists()


def test_an_import_into_an_operator_mount_source_is_refused(life, server, tmp_path, applies, monkeypatch):
    rt = build(life, server, tmp_path, mounts=CONFIG)
    external_routes.delete_route(rt, "web", trigger=False)
    tar = make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("a", "file", b"k", 0o644)])
    records.upsert_app(rt.db, "web", options={"mount_sources": {"main:/config": str(tmp_path / "mine")}},
                       exposure="lan", auth_mode="sso")  # fmt: skip
    monkeypatch.setattr(app_import, "CHOWN", lambda *a, **k: None)
    with pytest.raises(LifecycleError, match="mount_sources"):
        app_import.import_into(JobCtx(rt), "web", tar)
    assert tar.exists()


def test_a_failed_import_stops_the_app_before_its_files_go(life, server, tmp_path, applies, monkeypatch):
    """A crash-looping container wrote a fresh config into the emptied dir and blocked the retry."""
    rt = build(life, server, tmp_path, mounts=CONFIG)
    make_tar(app_import.imports_dir(rt.paths.root) / "d.tar", [("conf/a.ini", "file", b"k", 0o644)])
    monkeypatch.setattr(app_import, "CHOWN", lambda *a, **k: None)
    seen = []
    real_stop = rt.docker.compose_stop

    def stop(project, stack_dir, **kw):
        seen.append(sorted(p.name for p in (tmp_path / "cfg" / "Web").iterdir()))
        return real_stop(project, stack_dir, **kw)

    def boom(*a, **k):
        raise LifecycleError("compose exploded")

    monkeypatch.setattr(rt.docker, "compose_stop", stop)
    monkeypatch.setattr(rt.docker, "compose_up", boom)
    with pytest.raises(LifecycleError, match="imported files were removed"):
        run(rt, take_over_route="web", **{"import": "d.tar"})
    assert seen and seen[0] == ["conf"]  # stopped while the imported files were still there
    assert list((tmp_path / "cfg" / "Web").iterdir()) == []
