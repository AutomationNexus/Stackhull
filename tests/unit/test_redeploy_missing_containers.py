"""An operator redeploy or start brings back a declared container that was removed."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.core.mountinfo import MountIdentity, MountRequirement
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle import records, redeploy
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app, start_app, stop_app

ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
DATA = "/srv/cs/data"
DATA_MOUNTED = ROOT + f"36 35 0:32 / {DATA} rw shared:3 - nfs4 srv.example.com:/export rw\n"


class Host:
    """The runtime's host seam serving one synthetic mount table; never touches the real host."""

    def __init__(self, text):
        self.text = text

    def run(self, argv):
        return None

    def read_text(self, path):
        return self.text if path == "/proc/self/mountinfo" else None


@pytest.fixture
def server():
    srv, port = serve()
    yield SimpleNamespace(srv=srv, port=port)
    srv.shutdown()


@pytest.fixture
def rt(life, server):
    runtime = life.build(web={"port": server.port})
    install_app(StubCtx(runtime), "web")
    runtime.docker.calls.clear()
    return runtime


@pytest.fixture
def box(life, server):
    """An installed ``web`` bound to a ``required_external`` data root, with a switchable table."""
    runtime = life.build(web={"port": server.port, "mounts": [{"kind": "data", "target": "/data"}]})
    req = MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4"))
    object.__setattr__(runtime.settings.paths, "mounts", {"data_root": req})
    runtime.host = Host(DATA_MOUNTED)
    install_app(StubCtx(runtime), "web")
    runtime.docker.calls.clear()
    return SimpleNamespace(rt=runtime, absent=lambda: setattr(runtime, "host", Host(ROOT)))


def compose(rt):
    return [c.method for c in rt.docker.calls if c.method.startswith("compose_")]


def status(rt, name="cs-web"):
    info = rt.docker.inspect_container(name)
    return None if info is None else info["State"]["Status"]


def revs(rt):
    cur = rt.db.connection().execute("SELECT rev, status FROM deployments WHERE app_id = 'web' ORDER BY rev")
    return [(r["rev"], r["status"]) for r in cur]


# -- redeploy, unchanged render


def test_redeploy_recreates_a_removed_container(rt):
    del rt.docker.containers["cs-web"]
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert "no file changes; 1 declared container(s) missing (cs-web): up" in ctx.lines
    assert "no changes" not in ctx.lines
    assert compose(rt) == ["compose_pull", "compose_up"]
    assert status(rt) == "running"
    assert ctx.text.count("health gate passed") == 1
    assert revs(rt) == [(1, "active")]  # the render is the active one: no new deployment row
    assert records.wants_running(rt.db, "web")


def test_redeploy_brings_up_an_exited_container_the_operator_wants_running(rt):
    rt.docker.containers["cs-web"].status = "exited"
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert "no file changes; 1 declared container(s) not running (cs-web): up" in ctx.lines
    assert "compose_up" in compose(rt) and status(rt) == "running"


def test_redeploy_with_everything_running_still_does_nothing(rt):
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert ctx.lines[-1] == "no changes"
    assert compose(rt) == []
    assert "health gate passed" not in ctx.text


def test_redeploy_of_a_stopped_app_with_a_removed_container_stays_a_no_op(rt):
    stop_app(StubCtx(rt), "web")
    del rt.docker.containers["cs-web"]
    rt.docker.calls.clear()
    ctx = StubCtx(rt)
    redeploy_app(ctx, "web")
    assert ctx.lines[-1] == "no changes"
    assert compose(rt) == []
    assert status(rt) is None
    assert not records.wants_running(rt.db, "web")  # the operator's stop is kept


# -- start


def test_start_of_a_removed_container_runs_up_then_the_gate(rt):
    stop_app(StubCtx(rt), "web")
    del rt.docker.containers["cs-web"]
    rt.docker.calls.clear()
    ctx = StubCtx(rt)
    start_app(ctx, "web")
    assert compose(rt) == ["compose_up"]
    assert "1 declared container(s) missing (cs-web): up" in ctx.lines
    assert status(rt) == "running"
    assert ctx.steps == ["start", "health gate"]
    assert ctx.text.count("health gate passed") == 1
    assert records.wants_running(rt.db, "web")


def test_start_of_an_existing_stopped_container_still_runs_compose_start(rt):
    stop_app(StubCtx(rt), "web")
    rt.docker.calls.clear()
    start_app(StubCtx(rt), "web")
    assert compose(rt) == ["compose_start"]
    assert status(rt) == "running"


def test_the_fake_compose_start_fails_like_compose_for_a_service_with_no_container(rt):
    del rt.docker.containers["cs-web"]
    res = rt.docker.compose_start(ProjectName.for_app("web"), rt.paths.stacks / "web")
    assert not res.ok
    assert 'service "web" has no container to start' in "\n".join(res.output_tail)


# -- the mount gate precedes the compose call on both new paths


def test_a_redeploy_that_would_recreate_refuses_on_an_absent_mount(box, monkeypatch):
    """The mount goes away after the first gate: the one immediately before `up` still refuses."""
    del box.rt.docker.containers["cs-web"]
    real = redeploy._prepare

    def vanish(*a, **k):
        out = real(*a, **k)
        box.absent()
        return out

    monkeypatch.setattr(redeploy, "_prepare", vanish)
    ctx = StubCtx(box.rt)
    with pytest.raises(LifecycleError, match="required_external"):
        redeploy_app(ctx, "web")
    assert compose(box.rt) == []
    assert status(box.rt) is None
    assert "no file changes; 1 declared container(s) missing (cs-web): up" in ctx.lines


def test_a_start_that_would_recreate_refuses_on_an_absent_mount(box):
    stop_app(StubCtx(box.rt), "web")
    del box.rt.docker.containers["cs-web"]
    box.rt.docker.calls.clear()
    box.absent()
    ctx = StubCtx(box.rt)
    with pytest.raises(LifecycleError, match="required_external"):
        start_app(ctx, "web")
    assert compose(box.rt) == []
    assert ctx.steps == []
    assert status(box.rt) is None
