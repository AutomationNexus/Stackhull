"""Install (render, config dirs, up, gate, record), idempotence and failure cleanup."""

from __future__ import annotations

import os
import re

import pytest
from _lifecycle_helpers import ProbeDocker, StubCtx, serve

from stackhull.core.checks import CheckResult
from stackhull.core.jobs import JobCancelled, JobRunner
from stackhull.core.secrets import api_key_conforms
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle import health, records, redeploy
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle.health import HealthGateFailed
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

CONFIG = [{"kind": "config", "target": "/config"}]
OVERRIDE = "/srv/old/web-config"  # POSIX on every host: the validator needs an absolute "/" path


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def deployments(rt, app_id="web"):
    rows = rt.db.connection().execute(
        "SELECT rev, status FROM deployments WHERE app_id = ? ORDER BY rev", (app_id,)
    )
    return [(r["rev"], r["status"]) for r in rows]


def test_install_records_the_app_only_after_the_gate_passes(life, server):
    rt = life.build(web={"port": server.port})
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert records.get_app(rt.db, "web").installed
    assert deployments(rt) == [(1, "active")]
    assert ctx.text.count("health gate passed") == 1
    methods = [c.method for c in rt.docker.calls]
    assert methods.index("compose_pull") < methods.index("compose_up")
    assert [c[0] for c in life.calls] == ["dockercfg", "dirs"]  # docker config, then the dirs
    assert (rt.paths.stacks / "web" / "compose.yml").is_file()


def test_install_passes_the_render_config_dirs_to_ensure(life, server, monkeypatch):
    rt = life.build(web={"port": server.port, "mounts": CONFIG})
    seen = []
    real = redeploy.render_app
    monkeypatch.setattr(redeploy, "render_app", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1])
    install_app(StubCtx(rt), "web")
    (_, args, kwargs) = next(c for c in life.calls if c[0] == "dirs")
    assert args[0] == seen[-1].config_dirs != []
    assert args[1:] == (0, 0)  # runs_as image
    assert kwargs["config_root"] == rt.settings.paths.config_root


def test_an_override_outside_config_root_installs_and_redeploys(life, server, monkeypatch):
    """Only the manager-owned source is passed on; the operator's override never is."""
    mounts = [{"kind": "config", "target": "/config"}, {"kind": "config", "subpath": "extra", "target": "/extra"}]
    rt = life.build(web={"port": server.port, "mounts": mounts})
    monkeypatch.setattr(redeploy, "_stat", lambda _p: os.stat(rt.paths.root))  # it exists on the host
    install_app(StubCtx(rt), "web", choices={"options": {"mount_sources": {"main:/config": OVERRIDE}}})
    install_app(StubCtx(rt), "web")  # the redeploy path, same override from the stored options
    dirs = [c for c in life.calls if c[0] == "dirs"]
    assert len(dirs) == 2
    assert dirs[0][1][0] == dirs[1][1][0] == (f"{rt.settings.paths.config_root}/Web/extra",)
    assert not [c for c in life.calls if c[0] == "dirs" and OVERRIDE in c[1][0]]


def test_a_missing_override_fails_cleanly_and_creates_nothing(life, server, monkeypatch):
    rt = life.build(web={"port": server.port, "mounts": CONFIG})

    def missing(path):
        raise FileNotFoundError(path)

    monkeypatch.setattr(redeploy, "_stat", missing)
    with pytest.raises(LifecycleError, match="does not exist"):
        install_app(StubCtx(rt), "web", choices={"options": {"mount_sources": {"main:/config": OVERRIDE}}})
    assert not [c for c in life.calls if c[0] == "dirs"]  # nothing was created or chowned
    assert not (rt.paths.stacks / "web").exists()
    assert rt.docker.inspect_container("cs-web") is None
    assert records.get_app(rt.db, "web").installed is False


def test_a_failed_gate_leaves_the_app_not_installed_and_keeps_the_containers(life):
    rt = life.build(web={"port": 1})  # nothing listens on port 1
    ctx = StubCtx(rt)
    with pytest.raises(HealthGateFailed):
        install_app(ctx, "web")
    assert records.get_app(rt.db, "web").installed is False
    assert deployments(rt) == [(1, "failed")]
    assert rt.docker.inspect_container("cs-web") is not None  # left for inspection
    assert "health gate passed" not in ctx.text
    assert "--- last 200 log lines of cs-web ---" in ctx.text


def test_a_failed_pull_removes_the_new_stack_dir(life):
    rt = life.build(web={})
    rt.docker.fail_next("compose_pull", ComposeResult(False, 1, ("no matching manifest",), 0.0))
    with pytest.raises(LifecycleError, match="web has no image for"):
        install_app(StubCtx(rt), "web")
    assert not (rt.paths.stacks / "web").exists()
    assert records.get_app(rt.db, "web").installed is False
    assert deployments(rt) == [(1, "failed")]


def pull_fail(text, timed_out=False):
    return ComposeResult(False, 1, (text,), 0.0, timed_out)


def test_a_transient_pull_error_is_retried_with_backoff_and_logged(life, server, fake_pull_sleep):
    rt = life.build(web={"port": server.port})
    rt.docker.fail_next("compose_pull", pull_fail("Get https://lscr.io: net/http: TLS handshake timeout"))
    rt.docker.fail_next("compose_pull", pull_fail("toomanyrequests: slow down"))
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert records.get_app(rt.db, "web").installed
    assert fake_pull_sleep == [5.0, 15.0]
    assert [c.method for c in rt.docker.calls].count("compose_pull") == 3
    assert ctx.text.count("transient registry error; retry") == 2


def test_pull_retry_honours_retry_after_up_to_sixty_seconds(life, server, fake_pull_sleep):
    rt = life.build(web={"port": server.port})
    rt.docker.fail_next("compose_pull", pull_fail("429 Too Many Requests, retry-after: 30"))
    rt.docker.fail_next("compose_pull", pull_fail("429 Too Many Requests, retry-after: 900"))
    install_app(StubCtx(rt), "web")
    assert fake_pull_sleep == [30.0, 60.0]


def test_a_transient_pull_error_gives_up_after_three_attempts(life, fake_pull_sleep):
    rt = life.build(web={})
    for _ in range(3):
        rt.docker.fail_next("compose_pull", pull_fail("i/o timeout"))
    with pytest.raises(LifecycleError, match="compose pull failed"):
        install_app(StubCtx(rt), "web")
    assert [c.method for c in rt.docker.calls].count("compose_pull") == 3
    assert fake_pull_sleep == [5.0, 15.0]


@pytest.mark.parametrize("text", [
    "unauthorized: authentication required", "manifest unknown", "denied: requested access is denied",
    "image digest mismatch: sha256:abc",
])  # fmt: skip
def test_a_permanent_pull_error_fails_at_once(life, fake_pull_sleep, text):
    rt = life.build(web={})
    rt.docker.fail_next("compose_pull", pull_fail(text))
    with pytest.raises(LifecycleError, match="compose pull failed"):
        install_app(StubCtx(rt), "web")
    assert [c.method for c in rt.docker.calls].count("compose_pull") == 1 and fake_pull_sleep == []


def test_reinstall_is_idempotent(life, server):
    rt = life.build(web={"port": server.port})
    install_app(StubCtx(rt), "web")
    before = rt.docker.inspect_container("cs-web")["State"]["StartedAt"]
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert deployments(rt) == [(1, "active")]
    assert rt.docker.inspect_container("cs-web")["State"]["StartedAt"] == before
    assert "web already installed; redeployed" in ctx.text
    assert records.installed_apps(rt.db) == ["web"]


def test_choices_create_the_row_and_reinstall_keeps_it(life, server):
    rt = life.build(web={"port": server.port})
    install_app(StubCtx(rt), "web", choices={"options": {"a": 1}})
    install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web").options == {"a": 1}


def test_missing_requires_need_with_requires(life, server):
    rt = life.build(web={"port": server.port, "requires": ["dep"]}, dep={"port": server.port})
    with pytest.raises(LifecycleError, match="web requires: dep"):
        install_app(StubCtx(rt), "web")
    assert records.installed_apps(rt.db) == []
    ctx = StubCtx(rt)
    install_app(ctx, "web", with_requires=True)
    assert records.installed_apps(rt.db) == ["dep", "web"]
    assert ctx.text.index("installing required app dep") < ctx.text.index("health probe")


def test_preflight_failure_stops_before_anything_is_written(life, server):
    rt = life.build(web={"port": server.port})
    life.checks = [CheckResult("net.dns", "fail", "no dns")]
    with pytest.raises(LifecycleError, match="cs doctor"):
        install_app(StubCtx(rt), "web")
    assert not (rt.paths.stacks / "web").exists()
    assert records.get_app(rt.db, "web") is None
    assert rt.docker.calls == [c for c in rt.docker.calls if c.method == "network_create"]


def test_preseed_secrets_are_generated_once(life, server):
    spec = [{"name": "api_key", "kind": "api_key", "harvest": "preseed"}]
    rt = life.build(web={"port": server.port, "secrets": spec})
    install_app(StubCtx(rt), "web")
    first = rt.secrets.get("web.api_key").reveal()
    install_app(StubCtx(rt), "web")
    assert rt.secrets.get("web.api_key").reveal() == first


def test_a_seeded_api_key_is_one_exportarr_accepts_and_an_existing_one_is_kept(life, server):
    spec = [{"name": "api_key", "kind": "api_key", "harvest": "preseed"}]
    rt = life.build(web={"port": server.port, "secrets": spec})
    rt.secrets.set("web.api_key", "an-existing-operator-key-0123", kind="api_key", owner_app="web")
    install_app(StubCtx(rt), "web")
    assert rt.secrets.get("web.api_key").reveal() == "an-existing-operator-key-0123"  # never re-generated
    rt.secrets.delete("web.api_key")
    install_app(StubCtx(rt), "web")
    seeded = rt.secrets.get("web.api_key").reveal()
    assert api_key_conforms(seeded) and re.fullmatch(r"[0-9a-f]{32}", seeded)


def test_a_reinstall_replaces_a_kept_strict_key_its_exporter_refuses(life, server):
    # a removed app keeps its secrets; its reinstall would gate on an exporter refusing the old key,
    # and rotation needs an installed app, so the reinstall replaces it. An installed app's key is never replaced.
    from stackhull.lifecycle.remove import remove_app

    old = "a" * 21 + "-" + "b" * 21  # the 43-character URL-safe form an older StackHull generated
    spec = [{"name": "api_key", "kind": "api_key", "harvest": "preseed", "format": "api_key_alnum"},
            {"name": "loose", "kind": "api_key", "harvest": "preseed"}]  # fmt: skip
    rt = life.build(web={"port": server.port, "secrets": spec})
    install_app(StubCtx(rt), "web")
    rt.secrets.set("web.api_key", old, kind="api_key", owner_app="web")
    rt.secrets.set("web.loose", old, kind="api_key", owner_app="web")
    install_app(StubCtx(rt), "web")  # installed: a re-install leaves it to the metrics checklist step
    assert rt.secrets.get("web.api_key").reveal() == old
    remove_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web")
    fresh = rt.secrets.get("web.api_key").reveal()
    assert fresh != old and api_key_conforms(fresh)
    assert rt.secrets.get("web.loose").reveal() == old  # no format: never judged
    assert rt.secrets.meta("web.api_key").in_use is True  # it went into the new deployment


def test_pinned_digest_is_reused_on_reinstall(life, server):
    rt = life.build(web={"port": server.port})
    install_app(StubCtx(rt), "web")
    rt.images.resolve = lambda *a: pytest.fail("a pinned digest must not be re-resolved")
    install_app(StubCtx(rt), "web")


def test_the_job_kind_locks_every_app_of_the_plan_and_runs(life, server):
    from stackhull.core import jobs

    rt = life.build(web={"port": server.port, "requires": ["dep"]}, dep={"port": server.port})
    assert jobs._KINDS["app.install"].locks({"app": "web"}, rt) == []  # the job locks
    locks = install_module._locks
    assert locks({"app": "web"}, rt) == ["network", "app:web"]
    assert locks({"app": "web", "with_requires": True}, rt) == ["network", "app:dep", "app:web"]
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline(
            "app.install", {"app": "web", "with_requires": True}, app_id="web", actor="operator"
        )
        assert rec.status == "succeeded", rec.error
        assert records.installed_apps(rt.db) == ["dep", "web"]
    finally:
        runner.stop(timeout=5)


def test_health_gate_failure_in_a_job_is_a_failed_job(life):
    rt = life.build(docker=ProbeDocker(), web={"port": 1})
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("app.install", {"app": "web"}, app_id="web", actor="operator")
        assert rec.status == "failed"
    finally:
        runner.stop(timeout=5)
    assert health.PASS_LINE not in (rec.error or "")


def test_steps_run_in_order_and_write_stack_gets_the_media_gid(life, server, monkeypatch):
    rt = life.build(web={"port": server.port})
    resolve = rt.images.resolve
    rt.images.resolve = lambda *a: life.calls.append(("resolve",)) or resolve(*a)
    real = redeploy.write_stack

    def spy(*a, **k):
        life.calls.append(("write_stack", k["files_gid"]))
        return real(*a, **k)

    monkeypatch.setattr(redeploy, "write_stack", spy)
    install_app(StubCtx(rt), "web")
    assert [c[0] for c in life.calls] == ["dockercfg", "resolve", "dirs", "write_stack"]
    assert life.calls[-1] == ("write_stack", rt.settings.media.pgid)
    active = records.active_deployment(rt.db, "web")
    assert active.image_refs["main"]["digest"].startswith("sha256:")
    assert {c.method for c in rt.docker.calls} >= {"compose_pull", "compose_up"}


def test_a_cancel_before_up_on_a_first_install_leaves_nothing(life, server):
    rt = life.build(web={"port": server.port})
    ctx = StubCtx(rt)
    ctx.cancel_on = "render"
    with pytest.raises(JobCancelled):
        install_app(ctx, "web")
    assert not (rt.paths.stacks / "web").exists()
    assert rt.docker.list_containers({}) == []
    assert records.get_app(rt.db, "web").installed is False


def test_reinstall_after_remove_reuses_the_secrets(life, server):
    from stackhull.lifecycle.remove import remove_app

    spec = [{"name": "api_key", "kind": "api_key", "harvest": "preseed"}]
    rt = life.build(web={"port": server.port, "secrets": spec})
    install_app(StubCtx(rt), "web")
    first = rt.secrets.get("web.api_key").reveal()
    remove_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web")
    assert rt.secrets.get("web.api_key").reveal() == first


def test_the_failed_gate_log_tail_is_redacted_in_the_job_log(life):
    rt = life.build(web={"port": 1})
    rt.docker.add_container("cs-web", project="cs-web", networks=["stackhull"])
    rt.docker.add_log_lines("cs-web", ["token=hunter2-registered-value"])
    rt.secrets.set("web.token", "hunter2-registered-value", kind="token", owner_app="web")
    runner = JobRunner(rt)
    try:
        rec = runner.run_inline("app.install", {"app": "web"}, app_id="web", actor="operator")
        log = (rt.paths.root / rec.log_path).read_text(encoding="utf-8")
    finally:
        runner.stop(timeout=5)
    assert rec.status == "failed"
    assert "health gate failed:" in log and "last 200 log lines of cs-web" in log
    assert "hunter2-registered-value" not in log
