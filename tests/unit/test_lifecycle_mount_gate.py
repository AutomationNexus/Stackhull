"""The lifecycle mount gate and the hold/release ledger.

Every fixture is a synthetic mount record: no real host, no ``/dev/sdX``, no network. The one
``linux``-marked test reads the real ``/proc/self/mountinfo`` through the production seam.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app

from stackhull.apps.registry import Registry
from stackhull.core.checks import CheckContext
from stackhull.core.mountinfo import MountIdentity, MountRequirement
from stackhull.lifecycle import records, redeploy
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import (
    HOLDS_FILE,
    LifecycleError,
    mount_consumers,
    reconcile_mounts,
    redeploy_app,
    require_app_mounts,
    restart_app,
    start_app,
    stop_app,
)
from stackhull.storage import preflight as pf
from stackhull.storage.layout import MountUnavailableError

ROOT = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"
DATA, CONFIG = "/srv/cs/data", "/srv/cs/config"
NFS = "36 35 0:32 / {path} rw shared:3 - nfs4 srv.example.com:/export rw\n"
DATA_MOUNTED = ROOT + NFS.format(path=DATA)
CONFIG_MOUNTED = ROOT + NFS.format(path=CONFIG)
DATA_MOUNT = [{"kind": "data", "target": "/data"}]
CONFIG_MOUNT = [{"kind": "config", "target": "/config"}]
linux = pytest.mark.linux


class Host:
    """The runtime's host seam serving one synthetic mount table; never touches the real host."""

    def __init__(self, text):
        self.text = text

    def run(self, argv):
        return None  # `ss` is missing: port allocation sees no listeners

    def read_text(self, path):
        return self.text if path == "/proc/self/mountinfo" else None


class RealTableHost:
    """A host probe with no mount-table method, so the gate falls back to the real reader."""

    def run(self, argv):
        return None


def nfs():
    """A ``required_external`` nfs4 declaration with no source pin."""
    return MountRequirement(policy="required_external", identity=MountIdentity(fstype="nfs4"))


def methods(rt):
    """Every docker call the fake daemon recorded, in order."""
    return [c.method for c in rt.docker.calls]


def compose(rt):
    """Only the compose calls: the mutating operations the gate must precede."""
    return [m for m in methods(rt) if m.startswith("compose_")]


def holds(rt):
    """The durable hold set as written on disk."""
    path = rt.paths.root / HOLDS_FILE
    return json.loads(path.read_text(encoding="utf-8"))["held"] if path.exists() else {}


def deployments(rt, app_id="web"):
    """Every deployment row for ``app_id``, oldest first (the journal the update path uses)."""
    cur = rt.db.connection().execute(
        "SELECT * FROM deployments WHERE app_id = ? ORDER BY rev", (app_id,)
    )
    return [dict(r) for r in cur]


def revs(rt, app_id="web"):
    """The deployment history as ``(rev, status)`` pairs, oldest first."""
    return [(d["rev"], d["status"]) for d in deployments(rt, app_id)]


def dirs_calls(life):
    """Every recorded ``ensure_app_config_dirs`` call (the layout gate's arguments)."""
    return [c for c in life.calls if c[0] == "dirs"]


@pytest.fixture
def server():
    """One HTTP server on 127.0.0.1: every fixture app's health probe answers from it."""
    srv, port = serve()
    yield SimpleNamespace(srv=srv, port=port)
    srv.shutdown()


@pytest.fixture
def box(life, server):
    """An installed ``web`` app bound to ``data_root``, with a switchable mount table."""
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    rt.docker.calls.clear()
    life.calls.clear()
    return SimpleNamespace(
        rt=rt,
        ctx=StubCtx(rt),
        life=life,
        absent=lambda: setattr(rt, "host", Host(ROOT)),
        mounted=lambda: setattr(rt, "host", Host(DATA_MOUNTED)),
    )


# -- the gate runs immediately before the mutating compose call, with the mount gate's wording


def test_a_blocked_start_says_exactly_what_the_doctor_says(box):
    """The refusal is the ``mount_problem`` text, prefixed by the app the operator asked for."""
    stop_app(box.ctx, "web")
    box.absent()
    ctx = StubCtx(box.rt)
    with pytest.raises(LifecycleError) as exc:
        start_app(ctx, "web")
    doctor = pf.check_mountpoint(CheckContext(box.rt.settings, None, box.rt.paths, 8080, box.rt.host))
    text = str(exc.value)
    assert doctor.status == "fail"
    assert text == f"web: {doctor.summary}"
    assert f"data_root {DATA} is declared required_external" in text
    assert "mount the declared filesystem there" in text
    assert "compose_start" not in methods(box.rt)  # the gate precedes the mutating call
    assert ctx.steps == []
    assert box.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"


def test_a_blocked_restart_refuses_before_compose_restart(box):
    before = box.rt.docker.inspect_container("cs-web")["State"]["StartedAt"]
    box.absent()
    ctx = StubCtx(box.rt)
    with pytest.raises(LifecycleError, match="required_external"):
        restart_app(ctx, "web")
    assert "compose_restart" not in methods(box.rt) and ctx.steps == []
    assert box.rt.docker.inspect_container("cs-web")["State"]["StartedAt"] == before


def test_a_blocked_redeploy_refuses_before_step_3_renders_or_creates_anything(box, tmp_path):
    """A real change is pending; the gate — not the ``no changes`` early return — stops it."""
    write_app(
        tmp_path / "apps", "web", port=box.rt.registry.get("web").health.http.port,
        mounts=[*DATA_MOUNT, *CONFIG_MOUNT],
    )  # fmt: skip
    box.rt.registry = Registry.load(tmp_path / "apps")
    box.absent()
    ctx = StubCtx(box.rt)
    with pytest.raises(LifecycleError, match="required_external"):
        redeploy_app(ctx, "web")
    assert ctx.steps == []  # refused before "assign ports and IPs"
    assert compose(box.rt) == []
    assert dirs_calls(box.life) == []  # no config dir, no app dir: nothing was created
    assert revs(box.rt) == [(1, "active")]  # no render, no deployment row


def test_a_blocked_install_leaves_no_stack_dir_and_no_deployment_row(life, server):
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(ROOT)
    with pytest.raises(LifecycleError) as exc:
        install_app(StubCtx(rt), "web")
    assert f"web: data_root {DATA}" in str(exc.value)
    assert compose(rt) == [] and dirs_calls(life) == []
    assert not (rt.paths.stacks / "web").exists()
    assert deployments(rt) == [] and records.installed_apps(rt.db) == []
    assert holds(rt) == {}  # nothing was running, so nothing was held


def test_the_layout_gate_receives_the_declared_mounts(life, server):
    """The fail-closed ``ensure_app_config_dirs`` was dormant here; it is now wired."""
    rt = life.build(web={"port": server.port, "mounts": CONFIG_MOUNT})
    object.__setattr__(rt.settings.paths, "mounts", {"config_root": nfs()})
    rt.host = Host(CONFIG_MOUNTED)
    install_app(StubCtx(rt), "web")
    calls = dirs_calls(life)
    assert calls
    assert all(c[2]["mounts"] == rt.settings.paths.mounts for c in calls)
    assert calls[0][2]["config_root"] == CONFIG


def test_a_layout_gate_refusal_becomes_a_lifecycle_error(box, monkeypatch):
    def refuse(*_args, **_kwargs):
        raise MountUnavailableError(f"config_root {CONFIG} is declared required_external but gone")

    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", refuse)
    with pytest.raises(LifecycleError) as exc:
        redeploy_app(StubCtx(box.rt), "web")
    assert str(exc.value) == f"web: config_root {CONFIG} is declared required_external but gone"
    assert compose(box.rt) == []


# -- the hold/release ledger: reconcile, never convert a stop into a start


def test_require_app_mounts_holds_the_running_container_and_records_it(box):
    box.absent()
    with pytest.raises(LifecycleError, match="required_external"):
        require_app_mounts(StubCtx(box.rt), "web")
    assert box.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"
    assert set(holds(box.rt)) == {"cs-web"}
    assert holds(box.rt)["cs-web"]["app"] == "web"
    assert holds(box.rt)["cs-web"]["mount"] == "data_root"
    assert holds(box.rt)["cs-web"]["held_at"]


def test_the_sweep_holds_only_the_app_bound_to_the_absent_mount(life, server):
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT},
                    dns={"port": server.port, "mounts": CONFIG_MOUNT})  # fmt: skip
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = Host(DATA_MOUNTED)
    install_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "dns")

    rt.docker.calls.clear()
    rt.host = Host(ROOT)
    refusals = reconcile_mounts(StubCtx(rt))
    assert len(refusals) == 1 and refusals[0].startswith(f"web: data_root {DATA} ")
    assert rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"
    assert rt.docker.inspect_container("cs-dns")["State"]["Status"] == "running"
    assert set(holds(rt)) == {"cs-web"}  # a config-only app never depends on data_root

    rt.host = Host(DATA_MOUNTED)
    rt.docker.calls.clear()
    assert reconcile_mounts(StubCtx(rt)) == []
    assert [c.args["name"] for c in rt.docker.calls if c.method == "start_container"] == ["cs-web"]
    assert rt.docker.inspect_container("cs-web")["State"]["Status"] == "running"
    assert holds(rt) == {}  # consumed exactly once


def test_an_operator_stop_of_a_held_app_stays_stopped_when_the_mount_returns(box):
    box.absent()
    with pytest.raises(LifecycleError):
        restart_app(StubCtx(box.rt), "web")  # holds cs-web
    assert set(holds(box.rt)) == {"cs-web"}
    stop_app(StubCtx(box.rt), "web")  # the operator's stop drops the hold, it never starts anything
    assert holds(box.rt) == {}
    box.mounted()
    box.rt.docker.calls.clear()
    assert reconcile_mounts(StubCtx(box.rt)) == []
    assert "start_container" not in methods(box.rt)
    assert box.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"


def test_a_mount_coming_back_never_starts_an_app_the_operator_stopped(box):
    stop_app(StubCtx(box.rt), "web")
    box.absent()
    missing = reconcile_mounts(StubCtx(box.rt))
    assert len(missing) == 1 and missing[0].startswith("web: ")  # still refused…
    assert holds(box.rt) == {}  # …but nothing was running, so nothing was held
    box.mounted()
    box.rt.docker.calls.clear()
    assert reconcile_mounts(StubCtx(box.rt)) == []
    assert "start_container" not in methods(box.rt)
    assert box.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"


def test_a_damaged_hold_file_holds_nothing_and_never_starts_anything(box):
    box.absent()
    with pytest.raises(LifecycleError):
        require_app_mounts(StubCtx(box.rt), "web")
    (box.rt.paths.root / HOLDS_FILE).write_text("{not json", encoding="utf-8")
    box.mounted()
    box.rt.docker.calls.clear()
    require_app_mounts(StubCtx(box.rt), "web")  # no crash, and the lost hold stays lost
    assert "start_container" not in methods(box.rt)
    assert box.rt.docker.inspect_container("cs-web")["State"]["Status"] == "exited"


def test_the_sweep_drops_a_hold_for_an_app_that_is_no_longer_installed(box):
    box.absent()
    with pytest.raises(LifecycleError):
        require_app_mounts(StubCtx(box.rt), "web")
    with box.rt.db.transaction() as conn:
        conn.execute("UPDATE apps SET installed = 0 WHERE id = 'web'")
    assert set(holds(box.rt)) == {"cs-web"}
    assert reconcile_mounts(StubCtx(box.rt)) == []
    assert holds(box.rt) == {}


# -- consumption, not duplication: the requirement set and the observation come from the mount checks


def test_mount_consumers_maps_each_declared_root_to_the_containers_that_bind_it(life):
    rt = life.build(web={"port": 1, "mounts": [*DATA_MOUNT, *CONFIG_MOUNT]},
                    dns={"port": 1, "mounts": CONFIG_MOUNT})  # fmt: skip
    assert mount_consumers(rt.registry.get("web")) == {
        "data_root": ("main",), "config_root": ("main",),
    }  # fmt: skip
    assert mount_consumers(rt.registry.get("dns")) == {"config_root": ("main",)}
    overridden = {"mount_sources": {"main:/config": "/mnt/operator-owned"}}
    assert mount_consumers(rt.registry.get("web"), overridden) == {"data_root": ("main",)}


def test_an_undeclared_root_is_never_gated_and_never_reads_the_table(life, server):
    """Every root ``managed`` (the default): the gate is a no-op, exactly as before the gate existed."""
    rt = life.build(web={"port": server.port, "mounts": [*DATA_MOUNT, *CONFIG_MOUNT]})
    # the default QuietHost answers no mount table at all, so a gate that read it would fail closed
    install_app(StubCtx(rt), "web")
    assert records.installed_apps(rt.db) == ["web"]
    assert reconcile_mounts(StubCtx(rt)) == []


@linux
def test_the_real_mount_table_answers_for_a_path_that_is_not_a_mount(life, server, tmp_path):
    """The production reader (no injected table): a plain directory is not the declared mount."""
    rt = life.build(web={"port": server.port, "mounts": DATA_MOUNT})
    object.__setattr__(rt.settings.paths, "data_root", (tmp_path / "data").as_posix())
    object.__setattr__(rt.settings.paths, "mounts", {"data_root": nfs()})
    rt.host = RealTableHost()  # no read_text seam: read_host_mount_table() reads /proc/self/mountinfo
    with pytest.raises(LifecycleError, match="required_external"):
        install_app(StubCtx(rt), "web")
    assert not (tmp_path / "data").exists()  # the gate never creates the declared path


def test_no_module_emits_a_systemd_unit_requirement():
    """Boot-time Docker restore is handled elsewhere: the gate adds no unit and no mount ordering."""
    src = Path(redeploy.__file__).parents[1]
    offenders = [
        p.relative_to(src).as_posix()
        for p in src.rglob("*.py")
        if "RequiresMountsFor" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []
