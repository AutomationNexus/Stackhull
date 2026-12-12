"""The v1 shared compose project is never touched wholesale.

Controller level: the guards and the exact argv. Migration level: apply, the fault paths and the
interrupted-cutover undo, then assertions over all recorded calls.
"""

from __future__ import annotations

import os
from contextlib import contextmanager

import pytest
from _cutover_helpers import V1_PROJECT, build_world
from _edge_helpers import DUMPER, EDGE, REDIS, RARR
from _edge_helpers import edge_world
from _lifecycle_helpers import StubCtx

from stackhull.docker.controller import Docker, DockerError, UnmanagedRefused, check_v1_service
from stackhull.docker.fake import FakeDocker
from stackhull.migrate import cutover
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s05_cutover, s06_edge, s08_links, s10_removals

LABEL = "com.docker.compose.project"

# ------------------------------------------------------------------ the real controller (stubbed SDK)


class Box:
    def __init__(self, labels):
        self.labels, self.calls = labels, []

    def stop(self, timeout):
        self.calls.append(("stop", timeout))

    def start(self):
        self.calls.append(("start",))

    def remove(self, **kw):
        self.calls.append(("remove", kw))


def real(boxes):
    import docker.errors

    class Containers:
        @staticmethod
        def get(name):
            if name not in boxes:
                raise docker.errors.NotFound("gone")
            return boxes[name]

    return Docker(client=type("C", (), {"containers": Containers}), docker_bin=os.path.abspath("docker"))


def test_v1_verbs_act_only_on_the_v1_project():
    boxes = {"Old": Box({LABEL: V1_PROJECT}), "cs-x": Box({LABEL: "cs-x"}), "bare": Box({})}
    d = real(boxes)
    d.v1_stop("Old")
    d.v1_start("Old")
    d.v1_remove("Old")
    assert boxes["Old"].calls == [("stop", 30), ("start",), ("remove", {"v": False, "force": False})]
    for name in ("cs-x", "bare"):
        for verb in (d.v1_stop, d.v1_start, d.v1_remove):
            with pytest.raises(UnmanagedRefused):
                verb(name)
        assert boxes[name].calls == []
    with pytest.raises(DockerError):
        d.v1_stop("missing")


def test_v1_scoped_up_argv_is_exactly_up_d_no_deps_pull_never_one_service(tmp_path, monkeypatch):
    g = Docker.run_oneshot.__globals__
    seen = []

    def spawn(argv, env, timeout, on_line=None, collect=None):
        seen.append(argv)
        return g["ComposeResult"](True, 0, (), 0.0)

    monkeypatch.setitem(g, "_spawn", spawn)
    f = tmp_path / "compose.yml"
    f.write_text("services:\n  web: {image: example.com/web}\n  db: {image: example.com/db}\n", encoding="utf-8")
    d = Docker(client=object(), docker_bin=os.path.abspath("docker"))
    assert d.v1_scoped_up_no_deps("web", compose_file=f, project_dir=tmp_path).ok
    (argv,) = seen
    assert argv[1:] == [
        "compose", "--ansi", "never", "--project-name", V1_PROJECT, "--project-directory", str(tmp_path),
        "--file", str(f), "up", "-d", "--no-deps", "--pull", "never", "web",
    ]  # fmt: skip
    assert not {"down", "stop", "rm", "restart", "pull", "--remove-orphans", "-v", "--volumes"} & set(argv)


@pytest.mark.parametrize("service", ["", "web db", "--all", "../x", "nope", "web;ls"])
def test_v1_scoped_up_refuses_other_services(tmp_path, service):
    f = tmp_path / "compose.yml"
    f.write_text("services:\n  web: {image: example.com/web}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        check_v1_service(service, f)


def test_v1_scoped_up_refuses_an_unreadable_compose_file(tmp_path):
    with pytest.raises(ValueError):
        check_v1_service("web", tmp_path / "missing.yml")


# ------------------------------------------------------------------ the fake daemon and the migration


def net_facts(docker):
    n = docker.networks[V1_PROJECT]
    return {"id": n.get("Id"), "labels": dict(n["Labels"]), "ipam": repr(n.get("IPAM")), "v6": n.get("EnableIPv6")}


def project_names(docker):
    return sorted(n for n, c in docker.containers.items() if c.labels.get(LABEL) == V1_PROJECT)


def tree(path):
    return sorted((str(p), p.stat().st_mtime_ns) for p in path.rglob("*"))


def snap(x):
    return net_facts(x.docker), project_names(x.docker), tree(x.state_root)


def assert_v1_project_untouched(x, before_net, before_names, state_tree, extra=()):
    plan_names = {e["v1_container"] for e in [x.app, *x.app["sidecars"]]} | set(extra)
    for c in x.docker.calls[x.mark :]:
        if c.method.startswith("compose_"):
            assert str(c.args["project"]).startswith("cs-"), c  # never the v1 project
        assert not c.method.startswith(("network_create", "network_remove", "network_connect", "network_disconnect")), c
        assert "volume" not in c.method, c
        if c.method in ("v1_remove", "v1_stop", "v1_start"):
            assert c.args["name"] in plan_names, c
    assert net_facts(x.docker) == before_net  # the adopted network is untouched
    assert "keep-other" in project_names(x.docker)  # a v1 container outside the plan is never touched
    assert "keep-other" in before_names
    assert tree(x.state_root) == state_tree  # nothing written under the v1 state root


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    return with_state(build_world(life, tmp_path, monkeypatch, sidecar=True), tmp_path)


def with_state(x, tmp_path):
    x.state_root = tmp_path / "v1state"
    x.state_root.mkdir()
    (x.state_root / "state.json").write_text("{}", encoding="utf-8")
    return x


def fail_gate(monkeypatch):
    def gate(ctx, m):
        raise StepError("health")

    monkeypatch.setattr(cutover, "health_gate", gate)


def test_network_never_removed_or_recreated(world):
    before = snap(world)
    s05_cutover.do(world.env)
    assert not [c for c in world.docker.calls[world.mark :] if c.method.startswith(("network_create", "network_remove", "network_connect", "network_disconnect"))]
    assert_v1_project_untouched(world, *before)
    assert project_names(world.docker) == ["keep-other"]  # the plan's containers moved to cs-<id>


def test_v1_project_untouched_after_a_health_gate_failure_and_the_scoped_restore(world, monkeypatch):
    before = snap(world)
    fail_gate(monkeypatch)
    with pytest.raises(StepError):
        s05_cutover.do(world.env)
    assert_v1_project_untouched(world, *before)
    assert project_names(world.docker) == before[1]  # listed before == listed after
    ups = [c for c in world.docker.calls if c.method == "v1_scoped_up_no_deps"]
    assert [c.args["service"] for c in ups] == ["alpha", "alphaside"]


def test_v1_project_untouched_after_an_adopt_failure(life, tmp_path, monkeypatch):
    x = with_state(build_world(life, tmp_path, monkeypatch, hooks=True, fail=("adopt",)), tmp_path)
    before = snap(x)
    with pytest.raises(StepError):
        s05_cutover.do(x.env)
    assert_v1_project_untouched(x, *before)
    assert not [c for c in x.docker.calls[x.mark :] if c.method.startswith(("v1_", "compose_"))]


def test_v1_project_untouched_after_an_interrupted_cutover_undo(world):
    before = snap(world)
    for n in ("Alpha", "AlphaSide"):
        world.docker.v1_stop(n)
        world.docker.v1_remove(n)
    world.led.set_app("alpha", "v1_removed")
    s05_cutover.undo(world.env)
    assert_v1_project_untouched(world, *before)
    assert project_names(world.docker) == before[1]


def test_v1_project_untouched_after_a_configure_failure_and_resume(life, tmp_path, monkeypatch):
    x = with_state(build_world(life, tmp_path, monkeypatch, hooks=True, fail=("configure",)), tmp_path)
    before = snap(x)
    with pytest.raises(StepError):
        s05_cutover.do(x.env)
    (tmp_path / "fail-configure").unlink()
    s05_cutover.do(x.env)
    assert_v1_project_untouched(x, *before)


def test_restore_composes_down_only_the_new_project(world, monkeypatch):
    fail_gate(monkeypatch)
    with pytest.raises(StepError):
        s05_cutover.do(world.env)
    downs = [c for c in world.docker.calls if c.method == "compose_down"]
    assert [str(c.args["project"]) for c in downs] == ["cs-alpha"]


def test_a_foreign_project_container_is_refused_by_the_v1_verbs(world):
    world.docker.add_container("stranger", image="example.com/x:1", project="other-project")
    for verb in (world.docker.v1_stop, world.docker.v1_start, world.docker.v1_remove):
        with pytest.raises(UnmanagedRefused):
            verb("stranger")
    assert world.docker.containers["stranger"].status == "running"


def test_the_fake_rejects_an_unknown_service(tmp_path):
    f = tmp_path / "compose.yml"
    f.write_text("services:\n  web: {image: example.com/web}\n", encoding="utf-8")
    with pytest.raises(ValueError):
        FakeDocker().v1_scoped_up_no_deps("db", compose_file=f, project_dir=tmp_path)


# ------------------------------------------------------------------ part c: the edge, links and removals

EDGE_NAMES = (EDGE, DUMPER, REDIS, RARR)


@pytest.fixture
def edge_x(life, tmp_path, monkeypatch):
    from stackhull.migrate import edge as medge

    x = with_state(edge_world(life, tmp_path, monkeypatch), tmp_path)
    monkeypatch.setattr(medge.lifecycle_edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(medge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(medge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(medge, "http_status", lambda a, p, h: 200)
    medge.records.upsert_app(x.rt.db, "alpha", options={}, exposure="domain", auth_mode="sso")  # step 5 left it routed
    x.medge = medge
    return x


def test_edge_cutover_and_its_restore_leave_the_network_alone(edge_x, monkeypatch):
    before = snap(edge_x)
    s06_edge.do(edge_x.env)
    s06_edge.undo(edge_x.env)
    assert_v1_project_untouched(edge_x, *before, extra=EDGE_NAMES)
    assert project_names(edge_x.docker) == before[1]  # listed before == listed after


def test_edge_restore_after_a_failed_route_recreates_only_the_edge(edge_x, monkeypatch):
    before = snap(edge_x)
    monkeypatch.setattr(edge_x.medge, "http_status", lambda a, p, h: 502)
    with pytest.raises(StepError):
        s06_edge.do(edge_x.env)
    edge_x.docker.v1_remove(DUMPER)
    s06_edge.undo(edge_x.env)
    assert_v1_project_untouched(edge_x, *before, extra=EDGE_NAMES)
    assert [c.args["service"] for c in edge_x.docker.calls if c.method == "v1_scoped_up_no_deps"] == ["traefik_cert_dumper"]
    assert [str(c.args["project"]) for c in edge_x.docker.calls if c.method == "compose_down"] == []  # no cs-traefik stack yet


def test_removals_and_their_undo_touch_only_the_listed_containers(edge_x):
    before = snap(edge_x)
    s10_removals.do(edge_x.env)
    s10_removals.undo(edge_x.env)
    assert_v1_project_untouched(edge_x, *before, extra=EDGE_NAMES)
    assert not [c for c in edge_x.docker.calls[edge_x.mark:] if c.method.startswith("compose_")]
    assert "keep-other" in project_names(edge_x.docker)


def test_the_links_step_makes_no_docker_call_at_all(edge_x, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(s08_links.reconcile, "sync", lambda ctx, **kw: SimpleNamespace(results=[]))
    monkeypatch.setattr(s08_links.reconcile, "rows", lambda rt, app=None: [])
    before = snap(edge_x)
    s08_links.do(edge_x.env)
    s08_links.undo(edge_x.env)
    assert_v1_project_untouched(edge_x, *before)
    assert len(edge_x.docker.calls) == edge_x.mark


# ------------------------------------------------------------------ part d: rollback, verify and finalize


class _LockCtx(StubCtx):
    @contextmanager
    def locked(self, *names):
        yield

    def progress(self, *a, **k):
        pass


def _roll(x, *, fail10=False):
    from types import SimpleNamespace

    from stackhull.core.systemd import Systemd
    from stackhull.migrate import rollback

    x.ctx = x.env.ctx = _LockCtx(x.rt)
    x.led.set_state("stopped")
    for step, mod in (("s5", s05_cutover), ("s6", s06_edge), ("s10", s10_removals)):
        x.led.set_step(step, "running")
        mod.do(x.env)
        x.led.set_step(step, "failed" if fail10 and step == "s10" else "done")  # removed, then the step failed
    sd = Systemd(run=lambda argv: SimpleNamespace(returncode=0, stdout="", stderr=""))
    return rollback.run_rollback(x.rt, x.ctx, systemd=sd, report=x.env.report)


def test_a_full_rollback_leaves_the_network_and_the_state_root_alone(edge_x):
    before = snap(edge_x)
    assert _roll(edge_x).state == "rolled_back"
    assert_v1_project_untouched(edge_x, *before, extra=EDGE_NAMES)
    assert project_names(edge_x.docker) == before[1]
    assert not [c for c in edge_x.docker.calls[edge_x.mark:] if c.method == "compose_down" and "-v" in str(c.args)]


def test_a_rollback_after_a_late_step_failure_recreates_the_edge_without_touching_the_network(edge_x):
    before = snap(edge_x)
    assert _roll(edge_x, fail10=True).state == "rolled_back"
    assert_v1_project_untouched(edge_x, *before, extra=EDGE_NAMES)
    assert EDGE in edge_x.docker.containers
    assert ("v1_scoped_up_no_deps", "traefik") in [(c.method, c.args.get("service")) for c in edge_x.docker.calls]


def test_verify_and_finalize_make_no_network_or_compose_call(edge_x, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from stackhull.core.systemd import Systemd
    from stackhull.migrate import finalize
    from stackhull.migrate.steps import s11_verify

    monkeypatch.setattr(s11_verify, "run_checks", lambda ctx, phase, ids: [])
    monkeypatch.setattr(s11_verify.reconcile, "rows", lambda rt: [])
    monkeypatch.setattr(s11_verify.edge, "_check_routes", lambda env, leaf: None)
    monkeypatch.setattr(s11_verify.health, "probe_once", lambda app, rt, opts: SimpleNamespace(ok=True))
    edge_x.rt.check_context = object()
    before = snap(edge_x)
    s11_verify.do(edge_x.env)
    edge_x.ctx = edge_x.env.ctx = _LockCtx(edge_x.rt)
    edge_x.led.set_state("applied")
    seams = SimpleNamespace(backup=lambda e: None, probes=None, free_bytes=None, qbit_login=None)
    host = SimpleNamespace(which=lambda n: "/usr/bin/" + n, manager_dirs=())
    finalize.run_finalize(edge_x.rt, edge_x.ctx, systemd=Systemd(run=lambda argv: SimpleNamespace(returncode=0, stdout="", stderr="")), host=host, seams=seams,
                          report=edge_x.env.report, run=lambda argv: 0, unit_dir=tmp_path, link_dir=tmp_path, cs_toml=tmp_path / "t")
    assert_v1_project_untouched(edge_x, *before)
    assert len(edge_x.docker.calls) == edge_x.mark
