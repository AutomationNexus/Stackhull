"""WP-34a2: ``secret.rotate`` / ``secret.reharvest`` (pending value, restore on a failed gate, derived, cancel).

#31: the optional ``rotate`` hook (after the gate, before the store, run again on a restore).
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.core import activity
from stackhull.core.jobs import JobCancelled
from stackhull.core.secrets import api_key_conforms
from stackhull.lifecycle import records, rotate, stackfiles
from stackhull.lifecycle.hookctx import HookResult
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

SECRETS = [
    {"name": "pw", "kind": "password", "harvest": "preseed", "env": "APP_PW"},
    {"name": "pw_hash", "kind": "derived", "from": "pw", "algo": "bcrypt"},
    {"name": "fixed", "kind": "password", "harvest": "preseed", "rotatable": False},
    {"name": "made", "kind": "api_key", "harvest": "readback"},
]

# WP-274: an app whose API key feeds an exporter sidecar (the exportarr shape) and whose WebUI password does too.
EXPORTED = """
id: exported
name: Exported
group: manage
manifest_version: 1
containers:
  main: { image: example.com/exported, tag: "1", runs_as: image, web_port: 28011 }
sidecars:
  exporter: { image: example.com/exported-exporter, tag: "1", runs_as: image }
own_login: true
auth: { default: sso, allowed: [sso] }
exposure: { default: lan, allowed: [lan] }
health: { http: { container: main, port: __HEALTH_PORT__, path: / }, timeout: 3 }
secrets:
  - { name: key, kind: api_key, harvest: preseed, container_env: { exporter: APIKEY }, format: api_key_alnum }
  - { name: loose, kind: api_key, harvest: preseed, container_env: { exporter: LOOSEKEY } }
  - { name: pw, kind: password, harvest: preseed, container_env: { exporter: PASSWORD } }
"""


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def rt(life, server):
    runtime = life.build(web={"port": server.port, "secrets": SECRETS})
    runtime.secrets.set("web.made", "made-by-the-app", kind="api_key", owner_app="web")  # a readback secret
    install_app(StubCtx(runtime), "web")
    runtime.docker.calls.clear()
    return runtime


@pytest.fixture
def exported(life, tmp_path, server):
    """A runtime whose ``exported`` app reads its API key and password through an exporter sidecar (WP-274)."""
    root = tmp_path / "apps"
    (root / "exported").mkdir(parents=True)
    (root / "exported" / "app.yml").write_text(
        EXPORTED.replace("__HEALTH_PORT__", str(server.port)), encoding="utf-8"
    )
    runtime = life.build()
    install_app(StubCtx(runtime), "exported")
    runtime.docker.calls.clear()
    return runtime


@pytest.fixture
def hooks(monkeypatch):
    """Record each harvest-hook call as ``(stage, pending name, pending value)``."""
    seen = []

    def fake(jctx, app_id, phase, *a, mode="install", stage=None, pending=None, **k):
        seen.append((stage, *(pending or (None, None))))
        return HookResult(True, "ok")

    monkeypatch.setattr(rotate, "run_phase", fake)
    return seen


@pytest.fixture
def synced(monkeypatch):
    from stackhull.links import reconcile

    calls = []
    monkeypatch.setattr(reconcile, "on_secret_rotated", lambda rt, app, name: calls.append((app, name)))
    return calls


def value(rt, name="web.pw"):
    return rt.secrets.get(name).reveal()


def methods(rt):
    return [c.method for c in rt.docker.calls]


class StickyCtx(StubCtx):
    """A context like ``JobContext``: every step is a cancellation point and a set token stays set."""

    def step(self, name):
        super().step(name)
        self.check_cancel()


def env_text(rt):
    return (rt.paths.stacks / "web" / ".env").read_text()


def test_a_rotation_stops_runs_the_hook_with_the_pending_value_then_stores(rt, hooks, synced):
    old, old_hash = value(rt), value(rt, "web.pw_hash")
    before = {s.name: s for s in rt.secrets.list()}["web.pw"].rotated_at
    rotate.rotate_secret(StubCtx(rt), "web", "pw")
    new = value(rt)
    assert new != old and value(rt, "web.pw_hash") != old_hash  # the derived hash follows its source
    assert hooks == [("rotate", "pw", new)]
    assert methods(rt).index("compose_stop") < methods(rt).index("compose_up")
    assert synced == [("web", "pw")]
    assert before is None and {s.name: s for s in rt.secrets.list()}["web.pw"].rotated_at


def test_a_rotation_refreshes_the_active_baseline_without_a_new_deployment(rt, hooks, synced):
    """WP-353: the render is reused (a secret is not in the hash), so the active deployment's .env is re-harvested."""
    dep = records.active_deployment(rt.db, "web")
    count = rt.db.connection().execute("SELECT count(*) FROM deployments").fetchone()[0]
    rotate.rotate_secret(StubCtx(rt), "web", "pw")
    after = records.active_deployment(rt.db, "web")
    assert after.id == dep.id
    assert rt.db.connection().execute("SELECT count(*) FROM deployments").fetchone()[0] == count
    new_value = value(rt)
    env_on_disk = env_text(rt).encode()
    assert new_value in env_text(rt)
    rows = {r.path: r for r in records.deployment_files(rt.db, dep.id)}
    assert rows[".env"].sha256 == hashlib.sha256(env_on_disk).hexdigest()
    assert stackfiles.file_drift(rt, "web", after) == []


def test_a_failed_gate_puts_the_old_value_back_and_fails_the_job(rt, hooks, synced, monkeypatch):
    old, old_hash = value(rt), value(rt, "web.pw_hash")
    gates = []

    def gate(ctx, m):
        gates.append(1)
        if len(gates) == 1:
            raise LifecycleError("not healthy")

    monkeypatch.setattr(rotate, "health_gate", gate)
    with pytest.raises(LifecycleError, match="not healthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and value(rt, "web.pw_hash") == old_hash
    assert [h[0] for h in hooks] == ["rotate", "rotate"] and hooks[1][2] == old
    assert hooks[0][2] != old and len(gates) == 2 and synced == []


def test_a_reset_uses_the_operators_value_once_and_never_the_job_params(rt, hooks, synced):
    token = rotate.hold("operator-chosen-value")
    assert "operator-chosen" not in token
    rotate.rotate_secret(StubCtx(rt), "web", "pw", token)
    assert value(rt) == "operator-chosen-value" and hooks[0][2] == "operator-chosen-value"
    with pytest.raises(LifecycleError, match="lost"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw", token)


def test_cancel_before_the_stop_leaves_the_app_untouched(rt, hooks):
    old = value(rt)
    ctx = StubCtx(rt)
    ctx.steps.append("go")
    ctx.cancel_on = "go"
    with pytest.raises(JobCancelled):
        rotate.rotate_secret(ctx, "web", "pw")
    assert value(rt) == old and hooks == [] and "compose_stop" not in methods(rt)


@pytest.mark.parametrize("name", ["fixed", "made", "pw_hash", "nope"])
def test_what_cannot_be_rotated_is_refused(rt, hooks, name):
    with pytest.raises(LifecycleError):
        rotate.rotate_secret(StubCtx(rt), "web", name)
    assert hooks == []


def test_a_failed_hook_with_no_old_value_just_fails(rt, monkeypatch):
    rt.secrets.delete("web.pw")
    monkeypatch.setattr(rotate, "run_phase", lambda *a, **k: HookResult(False, "failed", "boom"))
    with pytest.raises(LifecycleError, match="boom"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert not rt.secrets.exists("web.pw")


def test_reharvest_resyncs_only_when_the_value_changed(rt, synced, monkeypatch):
    rt.secrets.set("web.made", "first", kind="api_key", owner_app="web")
    nxt = ["first", "second"]

    def fake(jctx, app_id, phase, **k):
        jctx.runtime.secrets.set("web.made", nxt.pop(0), kind="api_key", owner_app="web")
        return HookResult(True, "ok")

    monkeypatch.setattr(rotate, "run_phase", fake)
    rotate.reharvest(StubCtx(rt), "web", "made")
    assert synced == []
    rotate.reharvest(StubCtx(rt), "web", "made")
    assert synced == [("web", "made")]
    with pytest.raises(LifecycleError, match="not read back"):
        rotate.reharvest(StubCtx(rt), "web", "pw")


def test_store_current_stores_and_resyncs(rt, synced):
    rotate.store_current(rt, rt.registry.get("web"), "made", "the-apps-value")
    assert value(rt, "web.made") == "the-apps-value" and synced == [("web", "made")]
    assert records.get_app(rt.db, "web").installed


@pytest.mark.parametrize(("at", "ups"), [("render", 1), ("up", 1), ("health gate", 2)])
def test_a_cancel_mid_rotation_restores_the_old_value_and_restarts_the_app(rt, hooks, synced, at, ups):
    old = value(rt)
    assert old in env_text(rt)
    ctx = StickyCtx(rt)
    ctx.cancel_on = at  # the token stays set, so the restore would be cancelled too
    with pytest.raises(JobCancelled):
        rotate.rotate_secret(ctx, "web", "pw")
    assert value(rt) == old and old in env_text(rt)  # the stack on disk reads the OLD value again
    assert methods(rt).count("compose_up") == ups and synced == []  # and the app is running again


def test_a_failed_compose_up_restores_the_old_value_and_restarts(rt, hooks, monkeypatch):
    old = value(rt)
    real, n = rt.docker.compose_up, []

    def up(*a, **k):
        n.append(1)
        if len(n) == 1:
            raise RuntimeError("port in use")
        return real(*a, **k)

    monkeypatch.setattr(rt.docker, "compose_up", up)
    with pytest.raises(Exception, match="port in use"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert len(n) == 2 and value(rt) == old and old in env_text(rt)


def test_a_restore_that_fails_says_the_app_is_left_down(rt, hooks, monkeypatch):
    def gate(ctx, m):
        raise LifecycleError("not healthy")

    monkeypatch.setattr(rotate, "health_gate", gate)
    with pytest.raises(LifecycleError, match="the app is left down or unhealthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")


def test_a_cancel_with_no_old_value_says_the_app_is_left_down(rt, hooks):
    rt.secrets.delete("web.pw")
    ctx = StickyCtx(rt)
    ctx.cancel_on = "up"
    with pytest.raises(LifecycleError, match="the app is left down or unhealthy"):
        rotate.rotate_secret(ctx, "web", "pw")


def test_a_cancel_at_the_rotate_hook_step_restores_before_the_hook_starts(rt, rot, synced):
    old = value(rt)
    ctx = StickyCtx(rt)
    ctx.cancel_on = "rotate hook"
    with pytest.raises(JobCancelled):
        rotate.rotate_secret(ctx, "web", "pw")
    assert value(rt) == old and old in env_text(rt) and synced == []
    assert not [o for o in rot.order if o[0] == "rotate"]  # it never started, so there is nothing to put back


def test_a_second_gate_failing_after_the_hook_restarted_a_container_restores_the_old_value(rt, rot, synced):
    old = value(rt)
    rot.plan["rotate"] = [HookResult(True, "ok", value=True, cycled=True)]
    rot.plan["gate"] = [False, True]  # the first gate passes; the second, after the hook restarted a container, fails
    with pytest.raises(LifecycleError, match="not healthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and synced == []
    hooked = [o for o in rot.order if o[0] == "rotate"]
    assert len(hooked) == 2 and hooked[0][2] != old and hooked[1][2] == old  # the restore re-ran it with the old value


def test_the_follow_up_check_waits_for_the_link_sync_the_rotation_queues(rt, rot, monkeypatch):
    # on_secret_rotated queues ``links.sync`` just before the follow-up check, so the check used to skip as busy.
    from types import SimpleNamespace

    from stackhull.core.jobs import JobRunner
    from stackhull.lifecycle import credentials_verify as cv
    from stackhull.lifecycle.hooks import Verdict

    rt.runner = JobRunner(rt)  # this fixture's runtime has none; a link sync still needs a queue to land in
    rt.db.connection().execute(
        "INSERT INTO links(consumer, provider, capability, mode, status) "
        "VALUES ('other', 'web', 'api', 'auto', 'ok')")  # fmt: skip
    rt.db.connection().commit()
    rotate.rotate_secret(StubCtx(rt), "web", "pw")  # no ``on_secret_rotated`` stub: a real link row queues the sync
    sync = rt.db.connection().execute(
        "SELECT id FROM jobs WHERE kind = 'links.sync' AND status = 'queued'").fetchone()  # fmt: skip
    assert sync is not None
    monkeypatch.setattr(cv, "has_verifier", lambda r, app_id: app_id == "web")
    monkeypatch.setattr(cv, "run_phase", lambda ctx, a, ph: SimpleNamespace(
        ok=True, status="succeeded", value={"pw": Verdict("accepted", "ok", 200)}))
    ticked = []

    def tick(_seconds):
        if not ticked:
            ticked.append(1)
            rt.db.connection().execute("UPDATE jobs SET status = 'succeeded' WHERE id = ?", (sync[0],))
            rt.db.connection().commit()

    monkeypatch.setattr(cv.time, "sleep", tick)
    job = rt.runner.run_inline(cv.KIND, {"app": "web", "manual": True}, actor="operator")
    assert ticked and "waiting for its links.sync" in rt.runner.log_path(job.id).read_text(encoding="utf-8")
    rows = [r.detail for r in activity.list_recent(rt.db, 50, action=cv.ACTION, target="web")]
    assert rows and rows[-1]["name"] == "pw" and rows[-1]["verdict"] == "accepted"


def test_a_held_value_is_dropped_when_the_job_refuses_the_secret(rt, hooks):
    token = rotate.hold("operator-chosen-value")
    with pytest.raises(LifecycleError):
        rotate.rotate_secret(StubCtx(rt), "web", "fixed", token)
    assert token not in rotate._PENDING


def test_a_rotated_api_key_is_one_the_exporter_accepts(exported, hooks, synced):
    rotate.rotate_secret(StubCtx(exported), "exported", "key")
    new = value(exported, "exported.key")
    assert api_key_conforms(new) and hooks == [("rotate", "key", new)]
    assert synced == [("exported", "key")]


def test_a_held_api_key_the_exporter_refuses_is_refused_before_anything_stops(exported, hooks, synced):
    old = value(exported, "exported.key")
    token = rotate.hold("a" * 21 + "-" + "b" * 21)  # 43 URL-safe characters: what an older Stackhull generated
    with pytest.raises(LifecycleError, match="20-32 letters or digits"):
        rotate.rotate_secret(StubCtx(exported), "exported", "key", token)
    assert value(exported, "exported.key") == old
    assert hooks == [] and synced == []
    assert not {"compose_stop", "compose_up", "stop_container"} & set(methods(exported))


def test_a_held_password_for_an_exporter_bound_spec_is_still_accepted(exported, hooks, synced):
    # only a spec whose manifest sets ``format: api_key_alnum`` is judged (qBittorrent's WebUI password shares the
    # same binding but no format)
    token = rotate.hold("hunter2!")
    rotate.rotate_secret(StubCtx(exported), "exported", "pw", token)
    assert value(exported, "exported.pw") == "hunter2!" and synced == [("exported", "pw")]


def test_a_held_api_key_for_a_loosely_parsed_spec_is_accepted(exported, hooks, synced):
    # SABnzbd's exporter takes any key: its ``api_key`` has a ``container_env`` but no format, so no rule applies
    loose = "a" * 21 + "-" + "b" * 21
    rotate.rotate_secret(StubCtx(exported), "exported", "loose", rotate.hold(loose))
    assert value(exported, "exported.loose") == loose and synced == [("exported", "loose")]


def test_drop_and_the_age_limit_forget_held_values(monkeypatch):
    t = rotate.hold("x")
    rotate.drop(t)
    rotate.drop(t)  # twice is fine
    assert t not in rotate._PENDING
    stale = rotate.hold("y")
    monkeypatch.setattr(rotate.time, "monotonic", lambda: 10**9)
    rotate.hold("z")
    assert stale not in rotate._PENDING


def test_store_current_runs_the_activity_record_before_the_resync(rt, monkeypatch):
    from stackhull.links import reconcile

    def boom(rt, app, name):
        raise RuntimeError("sync broke")

    monkeypatch.setattr(reconcile, "on_secret_rotated", boom)
    seen = []
    with pytest.raises(RuntimeError):
        rotate.store_current(rt, rt.registry.get("web"), "made", "v", audit=lambda: seen.append(1))
    assert seen == [1]


def test_has_pending_compares_the_dry_render_with_the_running_deployment(rt, monkeypatch):
    from stackhull.lifecycle import options

    m = rt.registry.get("web")
    assert options.has_pending(rt, m) is False  # an untouched install renders what it runs
    monkeypatch.setattr(options, "_hash", lambda *a, **k: "different")
    assert options.has_pending(rt, m) is True
    monkeypatch.setattr(options, "_hash", lambda *a, **k: None)
    assert options.has_pending(rt, m) is False


def test_a_pending_joiner_is_refused_before_anything_stops(rt, hooks, synced, monkeypatch):  # REV-614 #4
    from stackhull.lifecycle import redeploy

    old = value(rt)
    monkeypatch.setattr(redeploy, "pending_join", lambda r, a: a == "web")
    with pytest.raises(LifecycleError, match="join the shared VPN first"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and hooks == [] and synced == []
    assert not {"compose_stop", "compose_up", "stop_container"} & set(methods(rt))


def test_a_rotated_password_keeps_its_earlier_length(exported, hooks, synced):
    # WP-274 review: only an api_key changed shape; every other kind rotates to token_urlsafe(24) as before
    rotate.rotate_secret(StubCtx(exported), "exported", "pw")
    assert len(value(exported, "exported.pw")) == 32


# -- #31: the optional ``rotate(ctx, name)`` hook ------------------------------------------------------------------


@pytest.fixture
def rot(rt, monkeypatch):
    """``web`` with a ``rotate`` hook: ``order`` has (phase, *args, pending value, stored value) and gates; ``plan`` queues answers."""
    w = SimpleNamespace(order=[], plan={})

    def fake(jctx, app_id, phase, *a, mode="install", stage=None, pending=None, **k):
        try:
            stored = jctx.runtime.secrets.get("web.pw").reveal()
        except KeyError:  # a test that starts with no stored value
            stored = None
        w.order.append((phase, *a, pending[1] if pending else None, stored))
        queue = w.plan.get(phase)
        return queue.pop(0) if queue else HookResult(True, "ok", value=True if phase == "rotate" else None)

    def gate(ctx, m):
        w.order.append(("gate",))
        if (queue := w.plan.get("gate")) and queue.pop(0):
            raise LifecycleError("not healthy")

    monkeypatch.setattr(rotate, "run_phase", fake)
    monkeypatch.setattr(rotate, "health_gate", gate)
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: app_id == "web")
    return w


@pytest.mark.parametrize("intent", ["running", "stopped"])
@pytest.mark.parametrize(
    ("gate", "fails"), [([], False), ([True], True), ([True, True], True)], ids=["rotated", "restored", "restore-fails"]
)
def test_a_rotation_leaves_the_operator_s_start_intent_as_it_was(rt, rot, synced, intent, gate, fails):
    # The job starts the app again itself. Recording its stop as the operator's would leave a rotated app down at
    # the next restart that honours the intent (a restore's, a backup's).
    records.set_desired_state(rt.db, "web", intent)
    rot.plan["gate"] = list(gate)
    if fails:
        with pytest.raises(LifecycleError):
            rotate.rotate_secret(StubCtx(rt), "web", "pw")
    else:
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert records.wants_running(rt.db, "web") is (intent == "running")


def test_the_rotate_hook_runs_after_the_gate_with_the_pending_value_before_the_store(rt, rot, synced):
    old = value(rt)
    rotate.rotate_secret(StubCtx(rt), "web", "pw")
    new = value(rt)
    assert new != old
    assert rot.order == [("harvest", new, old), ("gate",), ("rotate", "pw", new, old)]  # stored: still the old one
    assert synced == [("web", "pw")]


def test_a_rotate_hook_that_handled_the_name_runs_again_with_the_old_value_when_the_gate_then_fails(rt, rot, synced):
    old = value(rt)
    rot.plan["rotate"] = [HookResult(True, "ok", value=True, cycled=True)]  # it wrote the new value, then cycled
    rot.plan["gate"] = [None, True]  # the first gate passes; the one after the hook does not
    with pytest.raises(LifecycleError, match="not healthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and synced == []  # nothing stored, nothing re-synced
    hooked = [o for o in rot.order if o[0] == "rotate"]
    assert len(hooked) == 2 and hooked[0][2] != old and hooked[1][2] == old  # the pending value: new, then old


def test_a_raise_from_the_rotate_hook_is_a_decline_the_store_is_left_alone(rt, rot, synced, monkeypatch):
    # "Raise for a name you do not handle" -- a raise declines on both runs, so the hook is not run again
    # and the old value is never overwritten. It may have written the value before failing, so a check is queued.
    from stackhull.lifecycle import credentials_verify

    asked = []
    monkeypatch.setattr(credentials_verify, "request", lambda rt, app_id, **k: asked.append(app_id))
    old = value(rt)
    rot.plan["rotate"] = [HookResult(False, "failed", "seed write refused")]
    with pytest.raises(LifecycleError, match="rotate hook failed: seed write refused"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and synced == [] and asked == ["web"]
    assert len([o for o in rot.order if o[0] == "rotate"]) == 1


def test_a_gate_failing_before_the_rotate_hook_does_not_run_it_on_the_restore(rt, rot, synced):
    old = value(rt)
    rot.plan["gate"] = [True]
    with pytest.raises(LifecycleError, match="not healthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and not [o for o in rot.order if o[0] == "rotate"]


def test_a_rotate_hook_failing_on_the_restore_too_keeps_the_new_value_for_the_operator(rt, rot, synced):
    old = value(rt)
    rot.plan["rotate"] = [HookResult(True, "ok", value=True, cycled=True), HookResult(False, "timeout", "second")]
    rot.plan["gate"] = [None, True]  # handled, then the app came back unhealthy: the restore's hook fails too
    with pytest.raises(LifecycleError, match="the old value is back except in the app's own copy") as err:
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert "left down" not in str(err.value) and "the app is up" in str(err.value) and synced == []
    # the app's copy may hold the new value, so it is kept (marked unconfirmed) and the message says how to get it
    new = rt.secrets.get("web.pw").reveal()
    assert new not in (old, "") and "reveal" in str(err.value) and "--current" in str(err.value)
    meta = {s.name: s for s in rt.secrets.list()}["web.pw"]
    assert meta.source == "generated" and meta.in_use is None


def test_the_keep_path_logs_nothing_about_the_value_it_failed_to_store(caplog):
    # The exception was raised while storing this very value and can quote it; the caller's error says the rest.
    class Refusing:
        def set(self, _key, value, **_k):
            raise ValueError(f"refused {value} s3cr3t-value")

    m = SimpleNamespace(id="web", secrets=[SimpleNamespace(name="pw", kind="password")])
    with caplog.at_level("WARNING"):
        kept = rotate._keep_unconfirmed(SimpleNamespace(secrets=Refusing()), m, "pw", "s3cr3t-value", "generated")
    assert kept is False
    assert not [r for r in caplog.records if "s3cr3t-value" in r.getMessage()] and not caplog.records


OK = HookResult(True, "ok")  # a harvest hook that succeeded, or a rotate hook that returned None ("not handled")
FAILED = HookResult(False, "failed", "boom")
CYCLED = HookResult(True, "ok", value=True, cycled=True)  # handled, after restarting a container itself
SKIPPED = HookResult(True, "skipped")  # the app ships no harvest hook, or a v1 cut-over skips it


@pytest.mark.parametrize(
    ("old", "hooked", "harvest", "gate", "hook", "store", "check", "app", "says"),
    [
        # the restore finishes: the old value is back everywhere, and the job reports the rotation's own failure
        pytest.param(True, True, [FAILED], [], [], "old", False, None, "harvest hook failed: boom", id="harvest"),
        pytest.param(True, False, [], [True], [], "old", False, None, "not healthy", id="gate"),
        pytest.param(True, True, [], [], [OK], "old", False, None, "did not handle pw", id="hook-declines"),
        pytest.param(True, True, [], [], [FAILED], "old", True, None, "rotate hook failed: boom", id="hook-fails"),
        pytest.param(True, True, [], [None, True], [CYCLED], "old", False, None, "not healthy", id="hook-regate"),
        # the restore stops short: whatever the rotation placed and the restore did not put back decides
        pytest.param(True, True, [OK, FAILED], [], [OK], "new", True, "down",
                     "the old value could not be put back, so the app most likely holds the new one",
                     id="hook-declines/restore-harvest"),
        pytest.param(True, False, [OK, FAILED], [True], [], "new", True, "down",
                     "the old value could not be put back", id="gate/restore-harvest"),
        pytest.param(True, False, [FAILED, FAILED], [], [], "old", False, "down",
                     "the new value never reached the app and is discarded", id="harvest/restore-harvest"),
        pytest.param(True, False, [], [True, True], [], "old", False, "down",
                     "the old value is back in place and stays stored", id="gate/restore-gate"),
        pytest.param(True, True, [], [None, True, True], [CYCLED], "new", True, "down",
                     "the old value is back except in the app's own copy", id="hook-regate/restore-gate"),
        pytest.param(True, True, [], [None, True], [CYCLED, FAILED], "new", True, "up",
                     "the old value is back except in the app's own copy", id="hook-regate/restore-hook"),
        pytest.param(True, True, [], [None, True, None, True], [CYCLED, CYCLED], "old", False, "down",
                     "the old value is back in place and stays stored", id="hook-regate/restore-regate"),
        # no earlier value: nothing to restore, so the new value is kept wherever it got
        pytest.param(False, True, [FAILED], [], [], "none", False, "down",
                     "the new value never reached the app", id="no-old/harvest"),
        pytest.param(False, False, [], [True], [], "new", True, "down",
                     "the app most likely holds the new value", id="no-old/gate"),
        pytest.param(False, True, [], [], [OK], "new", True, "up",
                     "the app most likely holds the new value", id="no-old/hook-declines"),
        pytest.param(False, True, [], [], [FAILED], "new", True, "up",
                     "the app most likely holds the new value", id="no-old/hook-fails"),
        pytest.param(False, True, [], [None, True], [CYCLED], "new", True, "down",
                     "the app most likely holds the new value", id="no-old/hook-regate"),
    ],
)  # fmt: skip
def test_a_failed_rotation_keeps_the_value_the_app_most_likely_holds(
    rt, rot, synced, monkeypatch, old, hooked, harvest, gate, hook, store, check, app, says
):
    from stackhull.lifecycle import credentials_verify

    asked = []
    monkeypatch.setattr(credentials_verify, "request", lambda rt_, app_id, **k: asked.append(app_id))
    if not hooked:
        monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: False)
    before = value(rt)
    if not old:
        rt.secrets.delete("web.pw")
    rot.plan.update(harvest=list(harvest), gate=list(gate), rotate=list(hook))
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(ctx, "web", "pw")
    text = str(err.value)
    assert says in text and synced == []
    # the outcome has a log line of its own, and leads the job's error whenever the job raises it
    said = [ln for ln in ctx.lines if ln.endswith(("; the app is up", "; the app is left down or unhealthy"))]
    assert len(said) == 1 and (said[0].endswith("the app is up") if app is None else said[0] in text)
    if app is not None:
        assert text.index(says) < text.index("Rotation:")
    assert asked == (["web"] if check else [])  # a check only when the app may hold a value the store does not
    meta = {s.name: s for s in rt.secrets.list()}.get("web.pw")
    if store == "none":
        assert meta is None and "reveal" not in text
    elif store == "old":
        assert value(rt) == before and meta.in_use is not None and "reveal" not in text
    else:
        assert value(rt) not in (before, "") and meta.source == "generated" and meta.in_use is None
        assert "reveal" in text and "--current" in text
    assert ("the app is up" in text) is (app == "up")
    assert ("the app is left down or unhealthy" in text) is (app == "down")


def test_a_skipped_harvest_hook_places_nothing_so_a_restore_that_stops_short_keeps_the_old_value(
    rt, rot, synced, monkeypatch
):
    from stackhull.lifecycle import credentials_verify

    asked, stops, real = [], [], rt.docker.compose_stop
    monkeypatch.setattr(credentials_verify, "request", lambda rt_, app_id, **k: asked.append(app_id))
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: False)
    rot.plan.update(harvest=[SKIPPED])
    before = value(rt)

    def render(*a, **k):
        raise LifecycleError("disk full")

    def stop(*a, **k):
        stops.append(1)
        if len(stops) == 2:
            raise RuntimeError("docker unreachable")
        return real(*a, **k)

    monkeypatch.setattr(rotate, "_prepare", render)
    monkeypatch.setattr(rt.docker, "compose_stop", stop)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert "the new value never reached the app and is discarded" in str(err.value) and len(stops) == 2
    assert value(rt) == before and asked == [] and synced == []
    assert "the app's state is unknown" in str(err.value) and "left down" not in str(err.value)  # it was never stopped


def test_a_restore_whose_start_failed_keeps_the_new_value_its_old_containers_may_hold(rt, rot, synced, monkeypatch):
    # The rotation's start recreated the containers with the new value. The restore rendered the old one, but its own
    # start failed, so a container it did not replace still holds the new value and a plain start brings it back.
    from stackhull.lifecycle import credentials_verify

    asked, ups, real = [], [], rt.docker.compose_up
    monkeypatch.setattr(credentials_verify, "request", lambda rt_, app_id, **k: asked.append(app_id))
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: False)
    rot.plan["gate"] = [True]
    before = value(rt)

    def up(*a, **k):
        ups.append(1)
        if len(ups) == 2:
            raise RuntimeError("port in use")
        return real(*a, **k)

    monkeypatch.setattr(rt.docker, "compose_up", up)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    text = str(err.value)
    assert "the old value is back except in the app's containers, which may still hold the new one" in text
    assert before in env_text(rt) and value(rt) not in (before, "") and asked == ["web"] and "reveal" in text


@pytest.mark.parametrize(
    ("hook", "gate", "store", "says"),
    [
        ([], [True], "old", "the new value never reached the app and is discarded"),
        ([CYCLED], [None, True], "new", "the old value could not be put back, so the app most likely holds the new one"),
    ],
    ids=["gate-before-the-hook", "after-the-hook"],
)  # fmt: skip
def test_a_harvest_none_value_reaches_the_app_only_through_its_rotate_hook(
    life, server, monkeypatch, hook, gate, store, says
):
    # The app reads neither its config nor its environment for that value after its first start, so only the hook's
    # write counts. Here the restore cannot even stop the app, so nothing is put back.
    from stackhull.lifecycle import credentials_verify

    runtime = life.build(web={"port": server.port, "secrets": SECRETS + [
        {"name": "bare", "kind": "password", "harvest": "none", "rotatable": True}]})  # fmt: skip
    runtime.secrets.set("web.made", "made-by-the-app", kind="api_key", owner_app="web")
    install_app(StubCtx(runtime), "web")
    runtime.secrets.set("web.bare", "the-app-s-own", kind="password", owner_app="web")
    asked, stops, plan, real = [], [], {"rotate": list(hook), "gate": list(gate)}, runtime.docker.compose_stop

    def phase(jctx, app_id, name, *a, **k):
        queue = plan.get(name)
        return queue.pop(0) if queue else HookResult(True, "ok", value=True if name == "rotate" else None)

    def gate_(ctx, m):
        if plan["gate"] and plan["gate"].pop(0):
            raise LifecycleError("not healthy")

    def stop(*a, **k):
        stops.append(1)
        if len(stops) == 2:
            raise RuntimeError("docker unreachable")
        return real(*a, **k)

    monkeypatch.setattr(credentials_verify, "request", lambda rt_, app_id, **k: asked.append(app_id))
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: True)
    monkeypatch.setattr(rotate, "run_phase", phase)
    monkeypatch.setattr(rotate, "health_gate", gate_)
    monkeypatch.setattr(runtime.docker, "compose_stop", stop)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(StubCtx(runtime), "web", "bare")
    text = str(err.value)
    assert says in text and "the app's state is unknown" in text and len(stops) == 2
    kept = runtime.secrets.get("web.bare").reveal()
    assert (kept == "the-app-s-own") is (store == "old") and asked == ([] if store == "old" else ["web"])


@pytest.mark.parametrize(
    ("carried", "fails", "says"),
    [
        ("config", "render", "the old value is back in place and stays stored"),
        ("config", "up", "the old value is back in place and stays stored"),
        # an older render left another variable in .env: the rotation's render rewrites the file, the restore's finds it done
        ("stale-env", "up", "the old value is back in place and stays stored"),
        ("file", "render", "the old value is back except in the stack's rendered files, which may still hold the new one"),
        ("file", "up", "the old value is back in place and stays stored"),
        # a hash made from it is re-derived by the render: its own env: mapping or template carries the new value
        ("hash-env", "render", "the old value is back except in the stack's environment file and the app's containers, "
                               "which may still hold the new one"),
        ("hash-env", "up", "the old value is back except in the app's containers, which may still hold the new one"),
        ("hash-file", "render", "the old value is back except in the stack's rendered files, which may still hold the "
                                "new one"),
        # no harvest hook (an app that reads only the hash): the restore puts nothing back before its render fails
        ("hash-env/no-harvest", "render", "the old value could not be put back, so the app most likely holds the new "
                                          "one"),
    ],
)  # fmt: skip
def test_a_secret_with_no_env_mapping_reaches_the_stack_only_through_a_template_or_a_hash_of_it(
    life, server, tmp_path, monkeypatch, carried, fails, says
):
    # Without an ``env:`` mapping the value never reaches .env or a container's environment: the harvest hook's write
    # into the app's config is the only place the stack does not render, unless a template calls secret() for it or
    # a derived hash of it is rendered. The rotation fails at its gate; the restore's harvest hook, if there is one,
    # puts the old value back, then its render or start fails.
    from stackhull.core.auth import bcrypt_verify
    from stackhull.lifecycle import credentials_verify

    carried, _, harvest = carried.partition("/")
    made = {"name": "cfg_hash", "kind": "derived", "from": "cfg", "algo": "bcrypt"}
    runtime = life.build(web={"port": server.port, "secrets": SECRETS + [
        {"name": "cfg", "kind": "password", "harvest": "preseed"},
        *([{**made, "env": "CFG_HASH"}] if carried == "hash-env" else [made] if carried == "hash-file" else [])]})  # fmt: skip
    if carried in ("file", "hash-file"):
        (tmp_path / "apps" / "web" / "files").mkdir()
        (tmp_path / "apps" / "web" / "files" / "app.conf.j2").write_text(
            'password={{ secret("cfg") }}\n' if carried == "file" else 'hash={{ secret("cfg_hash") }}\n')
        monkeypatch.setattr(runtime.registry, "app_root", lambda app_id: tmp_path / "apps")  # a fixture app's files/
    runtime.secrets.set("web.made", "made-by-the-app", kind="api_key", owner_app="web")
    install_app(StubCtx(runtime), "web")
    if carried == "stale-env":
        (runtime.paths.stacks / "web" / ".env").write_text(env_text(runtime) + "OLDER_RENDER='1'\n")
    before, asked, calls, gates = value(runtime, "web.cfg"), [], [], []
    real = {"up": runtime.docker.compose_up, "render": rotate._prepare}

    def second_fails(*a, **k):
        calls.append(1)
        if len(calls) == 2:
            raise LifecycleError("disk full")
        return real[fails](*a, **k)

    def gate(ctx, m):
        gates.append(1)
        if len(gates) == 1:
            raise LifecycleError("not healthy")

    monkeypatch.setattr(credentials_verify, "request", lambda rt_, app_id, **k: asked.append(app_id))
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: False)
    hooked = HookResult(True, "skipped" if harvest == "no-harvest" else "ok")
    monkeypatch.setattr(rotate, "run_phase", lambda *a, **k: hooked)
    monkeypatch.setattr(rotate, "health_gate", gate)
    if fails == "up":
        monkeypatch.setattr(runtime.docker, "compose_up", second_fails)
    else:
        monkeypatch.setattr(rotate, "_prepare", second_fails)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(StubCtx(runtime), "web", "cfg")
    text = str(err.value)
    assert says in text and len(calls) == 2
    if carried != "hash-env":
        assert "environment file" not in text and "containers" not in text
    kept, rendered = value(runtime, "web.cfg"), runtime.paths.stacks / "web" / "files" / "app.conf"
    if "back in place" in says:
        assert kept == before and asked == [] and "reveal" not in text
    else:
        assert kept not in (before, "") and asked == ["web"] and "reveal" in text
    if carried == "file":  # the store holds what the stack's file holds: the old value, or the new one left there
        assert rendered.read_text().strip() == f"password={kept}"
    if carried == "hash-file":  # the new value's hash, left in the file by the failed restore render
        assert bcrypt_verify(rendered.read_text().strip().removeprefix("hash="), kept)
    if carried == "hash-env" and fails == "render":  # the restore never rewrote .env: it holds the new value's hash
        line = next(ln for ln in env_text(runtime).splitlines() if ln.startswith("CS_SECRET__CFG_HASH="))
        assert bcrypt_verify(line.removeprefix("CS_SECRET__CFG_HASH=").strip("'").replace("$$", "$"), kept)


def test_the_recovery_command_survives_the_cut_a_job_makes_to_its_error(rt, rot, synced, monkeypatch):
    # The runner keeps the first 500 characters of "<type>: <message>"; long causes must not push the command out.
    long, gates = "health check failed: " + "the probe got no answer in time; " * 10, []

    def gate(ctx, m):
        gates.append(1)
        if len(gates) > 1:
            raise LifecycleError(long)

    monkeypatch.setattr(rotate, "health_gate", gate)
    rot.plan["rotate"] = [CYCLED]  # it wrote the new value; the gate after it and the restore's gate then fail
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError) as err:
        rotate.rotate_secret(ctx, "web", "pw")
    error = f"{type(err.value).__name__}: {err.value}"
    assert len(error) > 500 and "`cs credentials set web pw --current`" in error[:500]
    assert [ln for ln in ctx.lines if ln.startswith("the new value is kept, unconfirmed")
            and "the old value is back except in the app's own copy" in ln]  # fmt: skip


@pytest.mark.parametrize("kept", [True, False])
def test_the_recovery_command_comes_before_the_places_that_may_still_hold_the_new_value(monkeypatch, kept):
    # The longest app id and every place but the one the restore reached: the list must not push the command out.
    monkeypatch.setattr(rotate, "_recheck", lambda rt_, app_id: None)
    monkeypatch.setattr(rotate, "_keep_unconfirmed", lambda *a: kept)
    app, every = "a" * 32, {key for key, _text in rotate._WHERE}
    said = rotate._outcome(None, None, app, "pw", "new", "generated", {"placed": every, "raised": False},
                           {"placed": {"config"}})  # fmt: skip
    assert said.index(f"`cs credentials set {app} pw --current`") < said.index("the old value is back except in")


def test_a_kept_reset_value_is_recorded_as_the_operator_s(rt, rot, synced):
    token = rotate.hold("operator-chosen-value")
    rot.plan["rotate"] = [CYCLED]
    rot.plan["gate"] = [None, True, True]  # the hook wrote it, then the app and the restore both came back unhealthy
    with pytest.raises(LifecycleError, match="the new value is kept"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw", token)
    meta = {s.name: s for s in rt.secrets.list()}["web.pw"]
    assert value(rt) == "operator-chosen-value" and meta.source == "operator" and meta.in_use is None


def test_the_restore_stops_the_app_again_before_its_harvest_hook_runs(rt, synced, monkeypatch):
    # A harvest hook writes into the app's own config, which a running app can save over when it stops.
    seen, gates = [], []

    def fake(jctx, app_id, phase, *a, **k):
        seen.append([c for c in methods(rt) if c.startswith("compose_")][-1:])
        return HookResult(True, "ok")

    def gate(ctx, m):
        gates.append(1)
        if len(gates) == 1:
            raise LifecycleError("not healthy")

    monkeypatch.setattr(rotate, "run_phase", fake)
    monkeypatch.setattr(rotate, "health_gate", gate)
    with pytest.raises(LifecycleError, match="not healthy"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert seen == [["compose_stop"], ["compose_stop"]]  # the rotation's harvest and the restore's: both on a stopped app
    assert methods(rt).count("compose_stop") == 2


def test_a_restore_whose_hook_put_the_old_value_back_runs_it_with_the_old_value(rt, rot, synced):
    # A slow start fails both re-gates: the hook wrote the new value, the restore's hook wrote the old one back,
    # then the app was still unhealthy. The store and the app's own copy both hold the old value again.
    old = value(rt)
    rot.plan["rotate"] = [CYCLED, CYCLED]
    rot.plan["gate"] = [None, True, None, True]  # ok, the hook's re-gate fails; the restore: ok, its re-gate fails
    with pytest.raises(LifecycleError, match="the old value is back in place"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old  # never overwritten with a value the app no longer accepts
    hooked = [o for o in rot.order if o[0] == "rotate"]
    assert len(hooked) == 2 and hooked[0][2] != old and hooked[1][2] == old


def test_a_rotate_hook_failing_on_the_restore_too_queues_a_fresh_check(rt, rot, synced, monkeypatch):
    from stackhull.lifecycle import credentials_verify

    asked = []
    monkeypatch.setattr(credentials_verify, "request", lambda rt, app_id, **k: asked.append(app_id))
    rot.plan["rotate"] = [HookResult(True, "ok", value=True, cycled=True), HookResult(False, "timeout", "second")]
    rot.plan["gate"] = [None, True]
    with pytest.raises(LifecycleError):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert asked == ["web"]


def test_a_rotate_hook_that_does_not_claim_the_secret_fails_and_the_old_value_stays(rt, rot, synced, monkeypatch):
    # returning anything but True means "not handled" -- never store a value the app never accepted.
    from stackhull.lifecycle import credentials_verify

    asked = []
    monkeypatch.setattr(credentials_verify, "request", lambda rt, app_id, **k: asked.append(app_id))
    old = value(rt)
    rot.plan["rotate"] = [HookResult(True, "ok"), HookResult(True, "ok")]  # the hook returned None, on both runs
    with pytest.raises(LifecycleError, match="did not handle pw"):
        rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert value(rt) == old and synced == [] and asked == []  # it wrote nothing: no check to queue
    assert len([o for o in rot.order if o[0] == "rotate"]) == 1  # a declined name is not asked again


def test_a_hooked_harvest_none_secret_with_no_stored_value_is_refused_before_the_stop(life, server, monkeypatch):
    # there is nothing to put back if the hook fails; today's message claimed the app was stopped.
    runtime = life.build(web={"port": server.port, "secrets": SECRETS + [
        {"name": "bare", "kind": "password", "harvest": "none", "rotatable": True}]})  # fmt: skip
    runtime.secrets.set("web.made", "made-by-the-app", kind="api_key", owner_app="web")
    install_app(StubCtx(runtime), "web")
    runtime.docker.calls.clear()
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: app_id == "web")
    with pytest.raises(LifecycleError, match="has no stored value to rotate") as err:
        rotate.rotate_secret(StubCtx(runtime), "web", "bare")
    assert "--current" in str(err.value) and methods(runtime) == []  # nothing stopped, no hook ran


def test_a_rotate_hook_that_restarted_a_container_is_gated_again(rt, rot, synced):
    rot.plan["rotate"] = [HookResult(True, "ok", value=True, cycled=True)]
    rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert [o[0] for o in rot.order] == ["harvest", "gate", "rotate", "gate"]


def test_without_a_rotate_hook_nothing_extra_runs(rt, hooks, synced, monkeypatch):
    monkeypatch.setattr(rotate, "has_rotate_hook", lambda r, app_id: False)
    rotate.rotate_secret(StubCtx(rt), "web", "pw")
    assert hooks == [("rotate", "pw", value(rt))]  # the harvest hook only


@pytest.mark.parametrize(
    ("spec", "plain", "with_hook"),
    [
        ({"harvest": "preseed"}, True, True),
        # a value the app's copy holds is opt-in on both sides -- explicit ``rotatable: true`` AND a hook
        ({"harvest": "none"}, False, False),
        ({"harvest": "none", "rotatable": True}, False, True),
        ({"harvest": "none", "rotatable": False}, False, False),
        ({"harvest": "readback", "rotatable": True}, False, False),  # the app makes it: rotate inside, re-harvest
        ({"harvest": "preseed", "one_shot": True}, False, False),
        ({"harvest": "none", "kind": "derived", "rotatable": True}, False, False),
    ],
)
def test_rotatable_admits_harvest_none_only_with_a_rotate_hook(spec, plain, with_hook):
    s = SimpleNamespace(**{"kind": "password", "rotatable": None, "one_shot": False, **spec})
    assert (rotate.rotatable(s), rotate.rotatable(s, True)) == (plain, with_hook)


def test_no_bundled_app_secret_changes_its_rotatable_answer():
    # S1 keeps the preseed default: every bundled secret answers exactly as before, with or without a hook --
    # none of them ships a ``rotate`` hook, and none pairs ``harvest: none`` with an explicit ``rotatable: true``.
    from stackhull.apps.registry import Registry

    before = lambda s: s.rotatable is not False and s.harvest == "preseed" and s.kind != "derived" and not s.one_shot  # noqa: E731
    changed = [(m.id, s.name) for m in Registry.load().all() for s in m.secrets
               if rotate.rotatable(s) != before(s) or rotate.rotatable(s, True) != before(s)]  # fmt: skip
    assert changed == []


def test_has_rotate_hook_reads_the_loader_and_a_broken_hook_file_has_none(monkeypatch):
    from stackhull.lifecycle.hooks import HookLoadError

    class Loader:
        def __init__(self, fn):
            self.fn = fn

        def function(self, app_id, phase):
            if isinstance(self.fn, Exception):
                raise self.fn
            return self.fn if phase == "rotate" else None

    r = SimpleNamespace(registry=None)
    for fn, want in ((lambda ctx, name: None, True), (None, False), (HookLoadError("bad"), False)):
        monkeypatch.setattr(rotate, "loader_for", lambda reg, fn=fn: Loader(fn))
        assert rotate.has_rotate_hook(r, "web") is want
