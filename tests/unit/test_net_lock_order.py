"""WP-321 (NET-6): live joins run under the app's lock, ``network`` before ``app:*``; nothing yields silently."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from test_net_grants import clock, grt  # noqa: F401 - the fixtures are reused

from stackhull.core import locks
from stackhull.core.jobs import JobConflict
from stackhull.lifecycle import link_net, net_grants, redeploy, stack_net


pytestmark = pytest.mark.no_auto_live_join_locks  # this module pins the lock contract: no helper takes locks for it
# ---- core/locks.require -------------------------------------------------------------------------------------------


def test_require_raises_lock_not_held_when_missing_and_passes_when_held(state_dir):
    with pytest.raises(locks.LockNotHeld) as err:
        locks.require("app:x")
    assert not isinstance(err.value, locks.LockOrderError) and err.value.names == ("app:x",)
    with locks.acquire("network", "app:x", timeout=1, paths=state_dir):
        locks.require("network", "app:x")
        with pytest.raises(locks.LockNotHeld):
            locks.require("app:y")
    with pytest.raises(locks.LockNotHeld):
        locks.require("network")  # released again


# ---- link_net._network_lock ---------------------------------------------------------------------------------------


def test_network_lock_never_yields_for_an_app_only_scope(state_dir, monkeypatch):
    rt = SimpleNamespace(paths=state_dir)
    monkeypatch.setattr(link_net, "_held", lambda: ("app:x",))
    with pytest.raises(locks.LockOrderError, match="app:x"), link_net._network_lock(rt):
        pytest.fail("an app-only scope must not go on without network")
    with link_net._network_lock(rt, create=False):  # ensure_app's escape hatch: nothing is acquired
        pass
    monkeypatch.setattr(link_net, "_held", lambda: ("network", "app:x"))
    with link_net._network_lock(rt):
        pass


def test_network_lock_acquires_and_releases_when_nothing_is_held(state_dir):
    rt = SimpleNamespace(paths=state_dir)
    with link_net._network_lock(rt):
        locks.require("network")
    assert locks.held() == ()


# ---- stack_net.reapply / reapply_all ------------------------------------------------------------------------------


def test_reapply_outside_the_app_lock_raises_through_every_wrapper(grt):  # noqa: F811
    tool = grt.registry.get("firefox")
    with pytest.raises(locks.LockNotHeld):
        stack_net.reapply(grt, tool)
    with pytest.raises(locks.LockNotHeld):  # the wrapper never swallows it (WP-321 fix round)
        stack_net.reapply_app(grt, "firefox")
    with locks.acquire("app:firefox", timeout=1, paths=grt.paths):
        assert stack_net.reapply(grt, tool) == []


def test_reapply_all_holds_network_and_one_app_at_a_time_and_skips_a_busy_app(grt, monkeypatch):  # noqa: F811
    seen, taken = [], []
    real = locks.acquire

    @contextmanager
    def fake(*names, timeout, owner="", paths=None):
        if "app:notes" in names:
            raise locks.LockBusy("app:notes")
        taken.append(names)
        with real(*names, timeout=timeout, owner=owner, paths=paths):
            yield

    monkeypatch.setattr(locks, "acquire", fake)
    monkeypatch.setattr(stack_net, "reapply_app", lambda rt, a: seen.append((a, locks.held())) or [])
    assert stack_net.reapply_all(grt) == []
    apps = [a for a, _ in seen]
    assert "notes" not in apps and "firefox" in apps and apps == sorted(apps)
    assert all(h == ("network", f"app:{a}") for a, h in seen)  # never every app lock at once
    assert all(len(n) == 2 and n[0] == "network" for n in taken)


# ---- net_grants ---------------------------------------------------------------------------------------------------


def _record(monkeypatch):
    seen = []
    monkeypatch.setattr(stack_net, "reapply_app", lambda rt, a: seen.append((a, locks.held())) or [])
    return seen


def test_create_and_revoke_hold_the_tool_lock(grt, clock, monkeypatch):  # noqa: F811
    seen = _record(monkeypatch)
    g = net_grants.create(grt, "firefox", "plex", 15)
    net_grants.revoke(grt, g["id"])
    assert seen == [("firefox", ("app:firefox",))] * 2


def test_a_busy_lock_commits_the_grant_and_queues_one_reconcile(grt, clock, monkeypatch):  # noqa: F811
    @contextmanager
    def busy(*names, **kw):
        raise locks.LockBusy(names[0])
        yield  # pragma: no cover

    submits = []
    grt.runner = SimpleNamespace(submit=lambda kind, params, actor: submits.append((kind, actor)) or 1)
    monkeypatch.setattr(locks, "acquire", busy)
    g = net_grants.create(grt, "firefox", "plex", 15)
    assert net_grants.row(grt.db, g["id"]) is not None and len(net_grants.active(grt.db)) == 1
    assert submits == [("net.stack_reconcile", "system")]
    grt.runner.submit = lambda *a, **k: (_ for _ in ()).throw(JobConflict("one is queued"))
    net_grants.revoke(grt, g["id"])  # a conflict (one already queued) is not an error
    assert net_grants.active(grt.db) == []


def test_expire_holds_network_and_the_app_lock_one_scope_per_app(grt, clock, monkeypatch):  # noqa: F811
    seen = _record(monkeypatch)
    net_grants.create(grt, "firefox", "plex", 1)
    net_grants.create(grt, "notes", "sonarr", 1)
    seen.clear()

    class Ctx:
        def log(self, line):
            pass

        @contextmanager
        def locked(self, *names):
            with locks.acquire(*names, timeout=1, paths=grt.paths):
                yield

    clock.tick(minutes=2)
    assert len(net_grants.expire(grt, Ctx())) == 2
    assert seen == [("firefox", ("network", "app:firefox")), ("notes", ("network", "app:notes"))]


# ---- redeploy._start_lock -----------------------------------------------------------------------------------------


def test_start_lock_takes_network_first_only_when_a_network_would_be_created(grt, monkeypatch):  # noqa: F811
    assert stack_net.creates_network(grt, "firefox") is False  # its stack network exists
    assert redeploy._start_lock({"app": "firefox"}, grt) == ["app:firefox"]
    real = grt.docker.network_inspect
    monkeypatch.setattr(grt.docker, "network_inspect", lambda n: None if n == "cs-remote" else real(n))
    assert stack_net.creates_network(grt, "firefox") is True
    assert redeploy._start_lock({"app": "firefox"}, grt)[:2] == ["network", "app:firefox"]


# ---- declaration pin: where each compose-reaching kind takes `app:<id>` (WP-321 B4) ------------------------------
#
# `reapply` asserts `app:<id>`, so a kind that composes without it fails loudly rather than skipping the join. The
# conftest shim (tests/unit/conftest.py) takes the scope around a bare `reapply_app` call, which would hide a MISSING
# declaration; this table pins where each kind takes it: the kind's own `locks=` callable, or the scope its body opens
# before the first compose.
#
# Categories (do not read a row as proof the body calls its helper — the last test pins the call sites):
# - DECLARED at kind level: app.redeploy/start/restart/stop, secret.rotate, edge.apply/reconcile/set_app,
#   net.segment, vpn.redeploy/boot_check - rows below.
# - taken INSIDE the body (kind declares none), and what is actually pinned for each:
#   * app.install (install._locks in _install_job), app.switch (switch._locks in _switch), update.apply
#     (_update_locks in _job), backup.restore (_restore_locks in _restore_app): the helper's shape is a row below
#     and test_the_body_locking_kinds_actually_call_their_scope_helper pins the call site by source. No end-to-end
#     scope assertion.
#   * links.sync: scope asserted (test_links_reconcile.test_each_link_locks_its_own_pair...).
#   * mounts.reconcile: scope asserted (test_lifecycle_startup asserts ctx.locks == ["app:web"]).
#   * app.switch.rollback / app.switch.finalize (switch.py:985, :1077) and update.rollback (updates/apply.py:931):
#     NOT pinned - their module tests supply the scope (test_switch_rollback's fake calls ctx.locked) or assert the
#     declaration is empty (test_updates_rollback.test_a_rollback_holds_only_the_app_lock); no test asserts the
#     scope itself. app.generation_upgrade's _finalize lock is likewise not scope-asserted.
# - composes nothing: backup.run (snapshots files only). migrate.apply holds network+edge and each app's bring-up
#   takes app:<id> inside (pinned by test_migrate_cutover.py / test_migrate_edge.py).

_ROWS = [
    ("app.install", {"app": "alpha"}, "install", {"network", "app:alpha"}),
    ("app.redeploy", {"app": "alpha"}, None, {"network", "app:alpha"}),
    ("app.start", {"app": "alpha"}, None, {"app:alpha"}),
    ("app.restart", {"app": "alpha"}, None, {"app:alpha"}),
    ("app.stop", {"app": "alpha"}, None, {"app:alpha"}),
    ("secret.rotate", {"app": "alpha", "secret": "db_password"}, None, {"network", "app:alpha"}),
    ("app.switch", {"from": "alpha", "to": "beta"}, "switch", {"network", "app:alpha", "app:beta"}),
    # WP-321b: the relink runs inside this scope; `from`'s link consumers and their peers (reconcile.peers_of) join it
    # (pinned in test_switch_job.test_locks_add_the_link_peers_in_canonical_order, which needs the switch fixture).
    ("update.apply", {"app": "alpha"}, "update", {"network", "app:alpha"}),
    ("backup.restore", {"app": "alpha"}, "restore", {"app:alpha"}),
    ("edge.apply", {"links": False}, "edge", {"network", "edge", "app:traefik"}),
    ("edge.reconcile", {}, "edge", {"network", "edge", "app:traefik"}),
    ("edge.set_app", {"app": "alpha"}, "edge_set", {"network", "edge", "app:alpha", "app:traefik"}),
    ("net.segment", {}, "segment", {"network", "app:plex", "app:traefik"}),  # body-locked (WP-321c): every installed app
    ("vpn.redeploy", {}, "vpn", {"app:vpn"}),  # shared_vpn.ID's own app lock; no `network` (it joins no stack net)
    ("vpn.boot_check", {}, "vpn", {"app:vpn"}),
    ("network.extra_delete", {"network": "x", "apps": ["alpha"]}, None, {"network", "app:alpha"}),
]


@pytest.mark.parametrize(("kind", "params", "provider", "must"), _ROWS)
def test_kind_declarations_take_the_app_lock_where_the_kind_declares_one(grt, kind, params, provider, must):  # noqa: F811
    from stackhull import backups  # noqa: F401 - registers the kinds
    from stackhull.core import jobs
    from stackhull.lifecycle import install as install_mod
    from stackhull.lifecycle import switch as switch_mod
    from stackhull.updates import apply as updates_apply
    from stackhull.migrate import apply as migrate_apply

    assert set(migrate_apply.LOCKS) == {"network", "edge"}  # the per-app scope is cutover.cutover's (test_migrate_*)
    if provider is None:
        scopes = set(jobs._KINDS[kind].locks(params, grt))  # the registry is the contract
    elif provider == "install":
        scopes = set(install_mod._locks(params, grt))
    elif provider == "switch":
        scopes = set(switch_mod._locks(params, grt))
    elif provider == "update":
        scopes = set(updates_apply._update_locks(params["app"]))
    elif provider in ("edge", "edge_set", "vpn"):  # WP-350: the kind registers none; its wrapper takes and verifies them
        from stackhull.lifecycle import edge as edge_mod
        from stackhull.lifecycle import shared_vpn as vpn_mod

        assert jobs._KINDS[kind].locks(params, grt) == []
        scopes = set({"edge": edge_mod._edge_locks, "edge_set": edge_mod._set_locks, "vpn": vpn_mod._locks}[provider](params, grt))
    elif provider == "segment":  # WP-321c: the kind registers none; ``_job`` takes ``_lock_names`` and verifies them
        from stackhull.lifecycle import segment as segment_mod

        assert jobs._KINDS[kind].locks(params, grt) == []
        scopes = set(segment_mod._lock_names(grt))
    else:
        scopes = set(backups.restore._restore_locks(params["app"], []))
    assert must <= scopes, f"{kind}: {sorted(scopes)} misses {sorted(must - scopes)}"


def test_the_body_locking_kinds_actually_call_their_scope_helper():
    """The rows above read the helpers directly, so they would stay green if a body stopped calling one (WP-321 B4)."""
    import inspect

    from stackhull import backups
    from stackhull.lifecycle import install as install_mod
    from stackhull.lifecycle import segment as segment_mod
    from stackhull.lifecycle import switch as switch_mod
    from stackhull.updates import apply as updates_apply

    assert "ctx.locked(*names)" in inspect.getsource(segment_mod._job)
    assert "ctx.run_locked(lambda: _locks(p, rt)" in inspect.getsource(install_mod._install_job)
    assert "ctx.locked(*_locks(p, rt))" in inspect.getsource(switch_mod._switch)
    assert "ctx.locked(*_update_locks(app_id))" in inspect.getsource(updates_apply._job)
    assert "ctx.locked(*_restore_locks(app_id, deps))" in inspect.getsource(backups.restore._restore_app)
