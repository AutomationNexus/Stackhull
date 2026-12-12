"""Manager-owned startup — ``apps.desired_state`` and the scheduled reconcile.

Every fixture is a synthetic mount record and a fake daemon: no real host, no ``/dev/sdX``, no
network. The ``linux`` tag is not used here: nothing here reads the real
``/proc/self/mountinfo`` (the mount-gate suite covers the production reader).
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app

from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.core.jobs import JobRunner
from stackhull.core.mountinfo import MountIdentity, MountRequirement
from stackhull.docker.controller import ComposeResult, DockerError
from stackhull.lifecycle import records, redeploy, startup
from stackhull.lifecycle.health import HealthGateFailed
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import (
    HOLDS_FILE,
    LifecycleError,
    redeploy_app,
    require_app_mounts,
    start_app,
    stop_app,
)
from stackhull.lifecycle.remove import remove_app
from stackhull.lifecycle.startup import reconcile

ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
DATA, CONFIG = "/srv/cs/data", "/srv/cs/config"
NFS = "36 35 0:32 / {path} rw shared:3 - nfs4 srv.example.com:/export rw\n"
DATA_MOUNTED, CONFIG_MOUNTED = ROOT + NFS.format(path=DATA), ROOT + NFS.format(path=CONFIG)
DATA_MOUNT = [{"kind": "data", "target": "/data"}]
CONFIG_MOUNT = [{"kind": "config", "target": "/config"}]


class Host:
    """The runtime's host seam serving one synthetic mount table and counting the reads."""

    def __init__(self, text):
        self.text, self.reads = text, 0

    def run(self, argv):
        return None  # `ss` is missing: port allocation sees no listeners

    def read_text(self, path):
        self.reads += 1
        return self.text if path == "/proc/self/mountinfo" else None


def nfs():
    """A ``required_external`` nfs4 declaration with no source pin."""
    return MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4"))


def Ctx(rt):
    """A ``StubCtx`` plus the job-lock seam the sweep uses; ``locks`` records what it took."""

    class _Ctx(StubCtx):
        def __init__(self):
            super().__init__(rt)
            self.locks: list[str] = []

        def locked(self, *names):
            self.locks.extend(names)
            return contextlib.nullcontext()

    return _Ctx()


def compose(rt):
    """Only the compose calls: the mutating operations Docker would otherwise own."""
    return [c for c in rt.docker.calls if c.method.startswith("compose_")]


def status(rt, name):
    """The container's state on the fake daemon."""
    return rt.docker.inspect_container(name)["State"]["Status"]


def holds(rt):
    """The durable hold set as written on disk."""
    path = rt.paths.root / HOLDS_FILE
    return json.loads(path.read_text(encoding="utf-8"))["held"] if path.exists() else {}


def intent(rt, app_id="web"):
    """The app's recorded startup intent, straight from the column."""
    db = getattr(rt, "db", rt)  # a runtime or a bare Database
    row = db.connection().execute(
        "SELECT desired_state FROM apps WHERE id = ?", (app_id,)
    ).fetchone()  # fmt: skip
    return row["desired_state"]


@pytest.fixture
def server():
    """One HTTP server on 127.0.0.1: every fixture app's health probe answers from it."""
    srv, port = serve()
    yield SimpleNamespace(srv=srv, port=port)
    srv.shutdown()


@pytest.fixture
def box(life, server):
    """An installed ``web`` app bound to ``data_root``, with ``data_root`` declared required."""
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    rt.docker.calls.clear()
    life.calls.clear()
    return SimpleNamespace(
        rt=rt,
        life=life,
        absent=lambda: setattr(rt, "host", Host(ROOT)),
        mounted=lambda: setattr(rt, "host", Host(DATA_MOUNTED)),
    )


# -- the column: the running default, the check constraint, and a read that fails closed


def test_the_migration_adds_the_intent_with_the_running_default(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    columns = {r["name"]: r for r in db.connection().execute("PRAGMA table_info(apps)")}
    assert columns["desired_state"]["type"] == "TEXT"
    assert columns["desired_state"]["notnull"] == 1
    assert columns["desired_state"]["dflt_value"] == "'running'"
    with db.transaction() as conn:
        conn.execute("INSERT INTO apps(id, created_at, updated_at) VALUES ('web','t','t')")
    assert intent(db, "web") == "running"  # an app that predates the column keeps running
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as conn:
            conn.execute("UPDATE apps SET desired_state = 'paused' WHERE id = 'web'")
    db.close()


def test_set_desired_state_refuses_anything_but_the_two_values(box):
    with pytest.raises(ValueError, match="invalid desired_state"):
        records.set_desired_state(box.rt.db, "web", "paused")
    assert intent(box.rt) == "running"


def test_a_database_without_the_column_reads_as_stopped(tmp_path):
    """A database that predates migration 0670 never yields a start, whatever it holds."""
    db = Database(tmp_path / "old.db")
    with db.transaction() as conn:
        conn.execute(
            "CREATE TABLE apps (id TEXT PRIMARY KEY, installed INTEGER NOT NULL DEFAULT 0)"
        )
        conn.execute("INSERT INTO apps VALUES ('web', 1)")
    assert records.running_apps(db) == []
    assert records.wants_running(db, "web") is False
    db.close()


def test_an_unknown_app_wants_nothing(box):
    assert records.wants_running(box.rt.db, "nosuchapp") is False


# -- the writers: start / stop / redeploy / remove


def test_stop_writes_stopped_and_start_writes_running(box):
    stop_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "stopped"
    start_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "running"


def test_a_refused_start_still_records_that_the_operator_wanted_it_running(box):
    stop_app(StubCtx(box.rt), "web")
    box.absent()
    with pytest.raises(LifecycleError, match="required_external"):
        start_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "running"  # intent first: the next sweep retries once the mount is back


def test_redeploy_records_running(box, tmp_path):
    """A redeploy that actually changes something brings the app up, so the intent follows it."""
    stop_app(StubCtx(box.rt), "web")
    write_app(
        tmp_path / "apps", "web", port=box.rt.registry.get("web").health.http.port,
        mounts=[*DATA_MOUNT, *CONFIG_MOUNT],
    )  # fmt: skip
    box.rt.registry = Registry.load(tmp_path / "apps")
    redeploy_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "running"


def test_a_redeploy_with_no_changes_leaves_the_intent_alone(box):
    """``no changes`` starts nothing, so it must not claim the app wants to run (else the sweep would)."""
    stop_app(StubCtx(box.rt), "web")
    redeploy_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "stopped"


def test_remove_records_stopped(box):
    remove_app(StubCtx(box.rt), "web")
    assert intent(box.rt) == "stopped"


# -- the crash window between the intent and the hold release


def test_a_hold_is_released_without_a_start_when_the_intent_is_stopped(box):
    """``stop`` writes the intent before it drops the hold; a crash between the two stays stopped."""
    box.absent()
    with pytest.raises(LifecycleError):
        require_app_mounts(StubCtx(box.rt), "web")  # holds cs-web
    assert set(holds(box.rt)) == {"cs-web"}
    records.set_desired_state(box.rt.db, "web", "stopped")  # the crash window
    box.mounted()
    box.rt.docker.calls.clear()

    require_app_mounts(StubCtx(box.rt), "web")
    assert holds(box.rt) == {}  # the hold is consumed…
    assert "start_container" not in [c.method for c in box.rt.docker.calls]  # …and nothing starts
    assert status(box.rt, "cs-web") == "exited" and intent(box.rt) == "stopped"


# -- the scheduled reconcile


def test_nothing_declared_means_docker_owns_startup_and_the_sweep_reads_nothing(box):
    object.__setattr__(box.rt.settings.paths, "mounts", {})
    box.rt.host = Host(DATA_MOUNTED)
    box.rt.docker.stop_container("cs-web")  # a boot with the container still exited
    box.rt.docker.calls.clear()
    ctx = Ctx(box.rt)

    assert reconcile(ctx) == []
    assert compose(box.rt) == [] and ctx.locks == []
    assert box.rt.host.reads == 0  # the mount table is never touched


def test_a_hand_stopped_app_is_never_started(box):
    stop_app(StubCtx(box.rt), "web")
    box.rt.docker.calls.clear()

    assert reconcile(Ctx(box.rt)) == []
    assert compose(box.rt) == []
    assert status(box.rt, "cs-web") == "exited"


def test_a_crash_is_recovered_and_an_unbound_app_is_left_to_docker(life, server):
    rt = life.build(
        web={"port": server.port, "mounts": DATA_MOUNT},
        dns={"port": server.port, "mounts": CONFIG_MOUNT},
    )
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "dns")
    rt.docker.stop_container("cs-web")  # a crash, or a boot dockerd did not restore them on
    rt.docker.stop_container("cs-dns")
    rt.docker.calls.clear()

    assert reconcile(Ctx(rt)) == []
    assert status(rt, "cs-web") == "running"
    # dns binds only a managed config_root: `restart: unless-stopped` is still its owner
    assert status(rt, "cs-dns") == "exited"
    assert [c.args["project"] for c in compose(rt)] == ["cs-web"]


def test_an_absent_mount_holds_one_app_and_never_the_unrelated_one(life, server):
    """Fail alone: one app's lost mount holds that app and does not keep another one down."""
    rt = life.build(
        web={"port": server.port, "mounts": DATA_MOUNT},
        dns={"port": server.port, "mounts": CONFIG_MOUNT},
    )
    object.__setattr__(rt.settings.paths, "mounts", {"config_root": nfs(), "data_root": nfs()})
    rt.host = Host(DATA_MOUNTED + CONFIG_MOUNTED)
    install_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "dns")
    rt.docker.stop_container("cs-dns")  # crashed; its own root is still mounted
    rt.host = Host(CONFIG_MOUNTED)  # the declared data mount is gone, config_root is fine
    rt.docker.calls.clear()

    refusals = reconcile(Ctx(rt))
    assert len(refusals) == 1 and refusals[0].startswith(f"web: data_root {DATA} ")
    assert status(rt, "cs-web") == "exited" and status(rt, "cs-dns") == "running"
    assert set(holds(rt)) == {"cs-web"}


def test_an_interrupted_update_is_not_started_under_the_reconcile(life, server):
    """The ``pending`` row is the update transaction's; the journal settles it first."""
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    with rt.db.transaction() as conn:
        conn.execute(
            "INSERT INTO deployments(app_id, rev, render_hash, status, created_at) "
            "VALUES ('web', 9, 'h', 'pending', 't')"
        )
    rt.docker.stop_container("cs-web")
    rt.docker.calls.clear()
    ctx = Ctx(rt)

    assert reconcile(ctx) == []
    assert compose(rt) == [] and status(rt, "cs-web") == "exited"
    assert "interrupted update owns it" in ctx.text


def test_providers_start_before_the_apps_that_require_them(life, server):
    rt = life.build(
        provider={"port": server.port, "mounts": CONFIG_MOUNT},
        consumer={"port": server.port, "mounts": DATA_MOUNT, "requires": ["provider"]},
    )
    object.__setattr__(rt.settings.paths, "mounts", {"config_root": nfs(), "data_root": nfs()})
    rt.host = Host(DATA_MOUNTED + CONFIG_MOUNTED)
    install_app(StubCtx(rt), "provider")
    install_app(StubCtx(rt), "consumer")
    rt.docker.stop_container("cs-provider")
    rt.docker.stop_container("cs-consumer")
    rt.docker.calls.clear()

    assert reconcile(Ctx(rt)) == []
    assert [c.args["project"] for c in compose(rt)] == ["cs-provider", "cs-consumer"]


def test_one_apps_failure_does_not_stop_the_next(life, server):
    rt = life.build(
        web={"port": server.port, "mounts": DATA_MOUNT},
        dns={"port": server.port, "mounts": DATA_MOUNT},
    )
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "dns")
    rt.docker.stop_container("cs-web")
    rt.docker.stop_container("cs-dns")
    rt.docker.fail_next("compose_start", ComposeResult(False, 1, ("compose start failed",), 0.0))

    refusals = reconcile(Ctx(rt))
    assert len(refusals) == 1 and "compose start failed for cs-" in refusals[0]
    # the one whose compose start failed stays down; the other one still started
    assert sorted([status(rt, "cs-web"), status(rt, "cs-dns")]) == ["exited", "running"]


def _provider_and_consumer(life, server):
    """Two stopped apps the sweep owns, ``provider`` first in ``start_order``."""
    rt = life.build(
        provider={"port": server.port, "mounts": DATA_MOUNT},
        consumer={"port": server.port, "mounts": DATA_MOUNT, "requires": ["provider"]},
    )
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "provider")
    install_app(StubCtx(rt), "consumer")
    rt.docker.stop_container("cs-provider")
    rt.docker.stop_container("cs-consumer")
    rt.docker.calls.clear()
    return rt


def _gate_raising(monkeypatch, exc):
    """Make ``provider``'s health gate raise ``exc``; every other app's gate runs for real."""
    real = redeploy.health_gate

    def gate(ctx, m, **kw):
        if m.id == "provider":
            raise exc
        return real(ctx, m, **kw)

    monkeypatch.setattr(redeploy, "health_gate", gate)


@pytest.mark.parametrize("exc", [
    HealthGateFailed("172.18.0.5:2468 ConnectionRefusedError"),
    DockerError(500, "server error"),
], ids=["health-gate", "docker-api"])  # fmt: skip
def test_an_early_app_that_fails_its_start_does_not_abort_the_sweep(life, server, monkeypatch, exc):
    """Crossseed's timed-out gate failed the whole job and skipped every app after it."""
    rt = _provider_and_consumer(life, server)
    _gate_raising(monkeypatch, exc)
    ctx = Ctx(rt)

    refusals = reconcile(ctx)  # nothing raised
    assert refusals == [f"provider: {exc}"]
    assert status(rt, "cs-consumer") == "running"  # the later app still started on this tick
    assert [c.args["project"] for c in compose(rt)] == ["cs-provider", "cs-consumer"]
    assert f"provider: {exc}" in ctx.text and "1 started, 1 refused" in ctx.text


def test_a_programming_error_still_fails_the_sweep(life, server, monkeypatch):
    rt = _provider_and_consumer(life, server)
    _gate_raising(monkeypatch, KeyError("boom"))
    with pytest.raises(KeyError):
        reconcile(Ctx(rt))
    assert status(rt, "cs-consumer") == "exited"


def test_a_mount_refused_app_is_never_reported_as_verifying(box):
    """The sweep's own refusal is the answer; ``start_app`` is not tried, nor logged as verified."""
    box.rt.docker.stop_container("cs-web")  # stopped, so nothing is held: only the refusal names it
    box.absent()
    box.rt.docker.calls.clear()
    ctx = Ctx(box.rt)

    refusals = reconcile(ctx)
    assert len(refusals) == 1 and refusals[0].startswith(f"web: data_root {DATA} ")
    assert "declared mounts verify" not in ctx.text
    assert compose(box.rt) == [] and ctx.locks == []
    assert "0 started, 1 refused" in ctx.text


def test_an_app_with_no_container_left_is_reported_not_retried_forever(box):
    box.rt.docker.containers.pop("cs-web")
    box.rt.docker.calls.clear()
    ctx = Ctx(box.rt)

    assert reconcile(ctx) == []
    assert compose(box.rt) == []
    assert "no container to start" in ctx.text


def test_the_sweep_holds_the_app_lock_per_app(box):
    box.rt.docker.stop_container("cs-web")
    ctx = Ctx(box.rt)
    reconcile(ctx)
    assert ctx.locks == ["app:web"]


def test_one_sweep_at_a_time(box):
    """The startup hook and the interval cannot double-submit: the second sees the queued job."""
    box.rt.runner = JobRunner(box.rt, workers=1, reserved=0)  # one job at a time: no reserved worker
    first = startup.submit(box.rt)
    assert isinstance(first, int)
    assert startup.submit(box.rt, actor="system") is None


def test_the_sweep_is_wired_after_the_update_journal_is_settled():
    """Boot order: the daemon's startup hooks run in list order, so the journal settles first."""
    from stackhull.api import lifespan

    hooks = [getattr(hook, "__name__", "") for hook in lifespan.STARTUP_HOOKS]
    assert hooks[-1] == "start_reconcile"
    assert hooks.index("recover_interrupted") < hooks.index("start_reconcile")
    assert "stackhull.lifecycle.startup" in sorted(r.__module__ for r in lifespan.SCHEDULES)
    assert 60.0 <= startup.INTERVAL_S <= 600.0  # "every few minutes", not a busy loop


# -- the panel and the CLI never see the column


def test_no_api_model_route_or_cli_verb_exposes_the_intent():
    src = Path(startup.__file__).parents[1]
    offenders = [
        p.relative_to(src).as_posix()
        for base in ("api", "cli")
        for p in (src / base).rglob("*.py")
        if "desired_state" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []
