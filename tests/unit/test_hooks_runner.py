"""The runner (deadline, revocation, redaction) and ``run_phase``."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from _hook_helpers import fake_store, make_app, make_ctx
from _lifecycle_helpers import StubCtx

from stackhull.core import activity
from stackhull.lifecycle import hookctx, hooks
from stackhull.lifecycle.hookctx import Secrets, run_phase
from stackhull.lifecycle.hooks import HookRevoked, run_hook

LC = "def login_check(ctx):\n    return 1\n\n"


def test_ok_result_carries_the_value():
    ctx, _ = make_ctx()
    res = run_hook(ctx, lambda c, x: x * 2, 21, timeout=5)
    assert (res.ok, res.status, res.value) == (True, "ok", 42)


def test_sleeping_hook_times_out_and_is_revoked(monkeypatch):
    monkeypatch.setattr(hooks, "GRACE", 0.2)
    ctx, _ = make_ctx()
    seen = []

    def slow(c):
        time.sleep(0.8)
        try:
            c.remaining()
        except HookRevoked as exc:
            seen.append(exc)

    start = time.monotonic()
    res = run_hook(ctx, slow, timeout=0.2)
    assert time.monotonic() - start < 0.7
    assert (res.ok, res.status) == (False, "timeout")
    time.sleep(0.8)
    assert seen, "accessor calls after the timeout raise HookRevoked"


def test_exception_with_a_secret_is_redacted_everywhere():
    ctx, spy = make_ctx()
    store = fake_store(**{"hookdemo.api_key": "s3cr3t-value"})
    ctx.secrets = Secrets(ctx, store, {}, lambda c, p: False, None, None)

    def boom(c):
        raise RuntimeError(f"bad {c.secrets.get('api_key').reveal()}")

    res = run_hook(ctx, boom, timeout=5, log=spy.lines.append)
    assert res.status == "failed" and "<redacted>" in res.message
    assert "s3cr3t-value" not in res.message
    assert spy.lines and not any("s3cr3t-value" in line for line in spy.lines)


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    rt = life.build(base={})
    root = tmp_path / "hookapps"
    root.mkdir()
    box = SimpleNamespace(rt=rt, root=root, ctx=StubCtx(rt))

    def install(app_id, hooks_src, **manifest):
        loader = make_app(root, app_id, hooks_src, **manifest)
        rt.registry = loader._registry
        monkeypatch.setitem(hookctx._LOADERS, rt.registry, loader)
        return loader

    box.install = install
    return box


def test_run_phase_skips_a_missing_function(world):
    world.install("skipper", LC)
    res = run_phase(world.ctx, "skipper", "pre_install")
    assert (res.ok, res.status) == (True, "skipped")


def test_run_phase_runs_and_logs(world):
    world.install("runner", LC + "def pre_install(ctx):\n    ctx.progress('hi')\n    return 7\n")
    res = run_phase(world.ctx, "runner", "pre_install")
    assert (res.status, res.value) == ("ok", 7)
    assert "hi" in world.ctx.lines and any("pre_install hook: ok" in x for x in world.ctx.lines)


def test_run_phase_failure_is_recorded_not_raised(world):
    world.install("failing", LC + "def health(ctx):\n    raise ValueError('nope')\n")
    res = run_phase(world.ctx, "failing", "health")
    assert (res.ok, res.status) == (False, "failed")
    assert "ValueError: nope" in res.message
    row = activity.list_recent(world.rt.db)[0]
    assert row.action == "hook.failed" and row.actor == "system" and row.target == "failing"


def test_run_phase_reports_a_load_error(world):
    world.install("badload", "def nonsense(ctx):\n    pass\n")
    res = run_phase(world.ctx, "badload", "pre_install")
    assert (res.ok, res.status) == (False, "failed") and "nonsense" in res.message


def test_login_check_runs_in_check_mode(world):
    world.install("lc", "def login_check(ctx):\n    return ctx.mode\n")
    res = run_phase(world.ctx, "lc", "login_check", mode="install")
    assert res.value == "check"


def test_run_phase_hands_the_context_secrets_and_docker_only(world):
    world.install("scoped", LC + "def pre_install(ctx):\n"
                  "    return (ctx.secrets is not None, ctx.docker.containers(), ctx.files is not None, ctx.http is not None, ctx.provider)\n")
    res = run_phase(world.ctx, "scoped", "pre_install")
    assert res.value == (True, [], True, True, None)


# -- the install pipeline half

from _lifecycle_helpers import serve  # noqa: E402

from stackhull.lifecycle import alloc, records, redeploy  # noqa: E402
from stackhull.lifecycle.health import HealthGateFailed  # noqa: E402
from stackhull.lifecycle.hooks import HookResult  # noqa: E402
from stackhull.lifecycle.install import install_app  # noqa: E402
from stackhull.lifecycle.redeploy import LifecycleError, redeploy_app  # noqa: E402


@pytest.fixture
def pipe(life, monkeypatch):
    """A running ``web`` app whose hook runs are scripted: ``pipe.fail[(phase, stage)] = result``."""
    srv, port = serve()
    spec = [{"name": "key", "kind": "api_key", "harvest": "readback"}]
    rt = life.build(web={"port": port, "secrets": spec})
    box = SimpleNamespace(rt=rt, calls=[], fail={}, seen={})

    def fake(ctx, app_id, phase, **opts):
        methods = [c.method for c in rt.docker.calls]
        box.calls.append((phase, opts.get("stage"), opts.get("mode"), "compose_up" in methods))
        box.seen[phase] = ctx.runtime is rt
        return box.fail.get((phase, opts.get("stage")), HookResult(True, "ok"))

    monkeypatch.setattr(redeploy, "run_phase", fake)
    yield box
    srv.shutdown()


def phases(box):
    return [(p, s) for p, s, _, _ in box.calls]


def test_install_runs_the_hooks_in_pipeline_order(pipe):
    pipe.rt.secrets.set("web.key", "key-value-1", kind="api_key", owner_app="web")
    ctx = StubCtx(pipe.rt)
    install_app(ctx, "web")
    assert phases(pipe) == [("harvest", "preseed"), ("pre_install", None), ("health", None),
                            ("harvest", "readback"), ("post_install", None), ("configure", None)]  # fmt: skip
    up_before = {(p, s): up for p, s, _, up in pipe.calls}
    assert up_before[("harvest", "preseed")] is False and up_before[("pre_install", None)] is False
    assert up_before[("harvest", "readback")] is True  # readback runs after up and the gate
    assert {m for _, _, m, _ in pipe.calls} == {"install"}


def test_a_redeploy_runs_health_and_configure_only(pipe):
    pipe.rt.secrets.set("web.key", "key-value-1", kind="api_key", owner_app="web")
    install_app(StubCtx(pipe.rt), "web")
    pipe.calls.clear()
    rt = pipe.rt
    (rt.paths.stacks / "web" / "compose.yml").unlink()  # the next render has something to write
    redeploy_app(StubCtx(rt), "web")
    assert set(phases(pipe)) <= {("health", None), ("configure", None)}
    assert {m for _, _, m, _ in pipe.calls} <= {"redeploy"}


def test_a_pre_install_failure_releases_allocations_and_removes_the_new_stack_dir(pipe):
    pipe.fail[("pre_install", None)] = HookResult(False, "failed", "boom")
    with pytest.raises(LifecycleError, match="pre_install hook failed: boom"):
        install_app(StubCtx(pipe.rt), "web")
    assert not (pipe.rt.paths.stacks / "web").exists()
    assert alloc.save_rows(pipe.rt.db, "web") == {"ports": [], "addresses": []}
    assert not any(c.method in ("compose_pull", "compose_up") for c in pipe.rt.docker.calls)
    assert records.get_app(pipe.rt.db, "web").installed is False


def test_a_preseed_failure_aborts_before_anything_starts(pipe):
    pipe.fail[("harvest", "preseed")] = HookResult(False, "timeout", "late")
    with pytest.raises(LifecycleError, match="harvest hook timeout"):
        install_app(StubCtx(pipe.rt), "web")
    assert phases(pipe) == [("harvest", "preseed")]
    assert not (pipe.rt.paths.stacks / "web").exists()


def test_a_post_install_failure_leaves_the_container_running_and_the_job_failed(pipe):
    pipe.rt.secrets.set("web.key", "key-value-1", kind="api_key", owner_app="web")
    pipe.fail[("post_install", None)] = HookResult(False, "failed", "nope")
    with pytest.raises(LifecycleError, match="post_install hook failed: nope"):
        install_app(StubCtx(pipe.rt), "web")
    assert pipe.rt.docker.inspect_container("cs-web")["State"]["Running"] is True
    assert records.get_app(pipe.rt.db, "web").installed is False
    assert ("configure", None) not in phases(pipe)


def test_a_missing_secret_after_readback_fails_the_job_and_names_it(pipe):
    ctx = StubCtx(pipe.rt)
    with pytest.raises(LifecycleError, match="secret key was not harvested"):
        install_app(ctx, "web")
    assert ("post_install", None) not in phases(pipe)
    assert pipe.rt.docker.inspect_container("cs-web") is not None


def test_a_failing_health_hook_fails_the_gate_with_the_log_tail(pipe):
    pipe.fail[("health", None)] = HookResult(False, "failed", "not ready")
    ctx = StubCtx(pipe.rt)
    with pytest.raises(HealthGateFailed, match="health hook failed: not ready"):
        install_app(ctx, "web")
    assert "--- last 200 log lines of cs-web ---" in ctx.text
    assert ("harvest", "readback") not in phases(pipe)


def test_a_skipped_hook_is_not_a_failure(pipe):
    pipe.rt.secrets.set("web.key", "key-value-1", kind="api_key", owner_app="web")
    for key in [("pre_install", None), ("health", None), ("configure", None)]:
        pipe.fail[key] = HookResult(True, "skipped")
    install_app(StubCtx(pipe.rt), "web")
    assert records.get_app(pipe.rt.db, "web").installed is True
