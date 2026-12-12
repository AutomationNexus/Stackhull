"""Rollback after cutover, edge and removals (fake daemon, recording systemd)."""

from __future__ import annotations

from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from _edge_helpers import calls, edge_world
from _lifecycle_helpers import StubCtx

from stackhull.core.jobs import JobCancelled
from stackhull.core.settings import SettingsStore
from stackhull.core.systemd import Systemd
from stackhull.lifecycle import records
from stackhull.migrate import edge as medge
from stackhull.migrate import rollback
from stackhull.migrate.apply import STEPS, StepError
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.steps import s05_cutover, s06_edge, s10_removals


class Ctx(StubCtx):
    def __init__(self, rt):
        super().__init__(rt)
        self.locks = []

    @contextmanager
    def locked(self, *names):
        self.locks.append(names)
        yield

    def progress(self, *a, **k):
        pass


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(medge.lifecycle_edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(medge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(medge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(medge, "http_status", lambda a, p, h: 200)
    w.ctx = w.env.ctx = Ctx(w.rt)
    w.sd_calls = []
    w.env.systemd = Systemd(run=lambda argv: w.sd_calls.append(argv) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    return w


def cut_over(x, *, through="s10"):
    """Run the real steps up to ``through``, marking each done in the ledger."""
    x.led.set_app("alpha", "pending")
    x.led.set_state("stopped")
    for step, mod in (("s5", s05_cutover), ("s6", s06_edge), ("s10", s10_removals)):
        x.led.set_step(step, "running")
        mod.do(x.env)
        x.led.set_step(step, "done")
        if step == "s" + through.lstrip("s"):
            break


def run(x, **kw):
    return rollback.run_rollback(x.rt, x.ctx, systemd=x.env.systemd, report=x.env.report, **kw)


def v1_names(x):
    return sorted(n for n, c in x.docker.containers.items() if c.labels.get("com.docker.compose.project") == "cognitivesystems")


def test_rollback_after_cutover_edge_and_removals_restores_v1(x):
    before = v1_names(x)
    cut_over(x)
    led = run(x)
    assert led.state == "rolled_back"
    assert v1_names(x) == before
    assert records.get_app(x.rt.db, "alpha") is None or not records.get_app(x.rt.db, "alpha").installed
    assert led.step("s5")["state"] == "reverted"
    assert led.data["apps"]["alpha"]["state"] == "reverted"
    assert not [c for c in x.docker.calls[x.mark:] if c.method.startswith(("network_create", "network_remove", "network_connect", "network_disconnect", "volume"))]


@pytest.mark.parametrize("through", ["s5", "s6", "s10"])
def test_rollback_after_each_cutover_step(x, through):
    before = v1_names(x)
    cut_over(x, through=through)
    assert run(x).state == "rolled_back"
    assert v1_names(x) == before


def test_only_started_steps_are_undone(x):
    cut_over(x, through="s5")
    run(x)
    assert x.led.step("s6")["state"] == "pending"
    assert x.led.step("s10")["state"] == "pending"
    assert not [c for c in calls(x, "v1_scoped_up_no_deps") if c[1] in ("traefik",)]


def test_rollback_after_a_step10_failure_recreates_the_v1_edge(x):
    cut_over(x)
    assert "traefik" not in x.docker.containers  # step 6 stopped it and step 10 removed the edge set
    assert run(x).state == "rolled_back"
    assert "traefik" in x.docker.containers
    assert ("v1_scoped_up_no_deps", "traefik") in calls(x, "v1_scoped_up_no_deps")  # recreated from the snapshot


def test_rollback_locks_network_and_edge_then_each_app(x):
    cut_over(x, through="s5")
    before = len(x.ctx.locks)  # the cutover's own scopes (app:alpha around its bring-up) precede the rollback's
    run(x)
    rollback_scopes = x.ctx.locks[before:]
    assert rollback_scopes[0] == ("network", "edge")  # network/edge before the restore, never after an app lock
    assert ("app:alpha",) in rollback_scopes[1:]


def test_a_failed_restore_keeps_the_run_retryable(x, monkeypatch):
    cut_over(x, through="s5")
    monkeypatch.setattr(rollback.cutover, "restore", lambda env, app, t: False)
    with pytest.raises(StepError) as ei:
        run(x)
    assert ei.value.code == "rollback_incomplete"
    assert Ledger.newest(x.rt.paths.root).state == "stopped"
    assert any("rollback incomplete" in c for c in Ledger.newest(x.rt.paths.root).data["checklist"])
    monkeypatch.undo()
    assert run(x).state == "rolled_back"


def test_step2_settings_are_reset(x):
    x.rt.store = SettingsStore(x.rt.db)
    x.rt.settings = x.rt.store.load()
    x.led.note("prior_settings", {
        "network": x.rt.store.get("network").model_dump(mode="json", exclude={"trusted_proxy_cidrs"}),
        "paths": x.rt.store.get("paths").model_dump(mode="json"),
        "edge": {"domain": None, "domain_skipped": False},
    })
    x.rt.store.update("edge", {"domain": "example.com"}, actor="system")
    x.rt.store.update("network", {"adopted": True}, actor="system")
    x.led.set_step("s2", "done")
    x.led.set_state("applied")
    run(x)
    assert x.rt.store.get("edge").domain is None
    assert x.rt.store.get("network").adopted is False


def test_ownership_is_not_reverted_and_is_listed(x):
    x.led.data["ownership"] = {"data": {"changed": 3}}
    x.led.set_state("applied")
    led = run(x)
    assert "ownership data: 3 entries stay 911:911" in x.ctx.text
    assert "ownership change list" in x.ctx.text
    assert led.data["facts"]["rollback"]["ownership"] == {"data": {"changed": 3}}


def test_the_ledger_digests_stay_protected_until_rollback_ends(x):
    from stackhull.updates.apply import protected_image_refs

    x.led.set_state("applied")
    x.led.note("images", {})
    assert protected_image_refs(x.rt) is not None
    run(x)
    assert not rollback.busy(x.rt)


def test_rollback_is_refused_when_finalized_or_there_is_no_run(x):
    x.led.set_state("finalized")
    with pytest.raises(rollback.RollbackRefused) as ei:
        run(x)
    assert ei.value.code == "not_allowed"


def test_rollback_without_a_run_is_refused(x, monkeypatch):
    monkeypatch.setattr(Ledger, "newest", classmethod(lambda cls, root: None))
    with pytest.raises(rollback.RollbackRefused) as ei:
        rollback.run_rollback(x.rt, x.ctx)
    assert ei.value.code == "no_run"


def test_cancel_between_steps_leaves_the_run_retryable(x):
    cut_over(x)
    x.ctx.cancel_on = "undo s10 remove leftovers and write the kept-data list"
    with pytest.raises(JobCancelled):
        run(x)
    assert Ledger.newest(x.rt.paths.root).state == "stopped"
    x.ctx.cancel_on = None
    assert run(x).state == "rolled_back"


def test_forget_releases_ports(x):
    cut_over(x, through="s5")
    run(x)
    assert STEPS[-1].id == "s11"
    assert records.get_app(x.rt.db, "alpha") is None or not records.get_app(x.rt.db, "alpha").installed


def test_a_leftover_that_cannot_be_recreated_leaves_the_rollback_incomplete(x):
    """No silent ``rolled_back`` without v1's Redis; recreating it by hand lets the rerun finish."""
    from _cutover_helpers import DIGEST, V1_PROJECT
    from _edge_helpers import REDIS

    cut_over(x)
    image = f"example.com/redis@{DIGEST}"
    saved = x.docker.images.pop(image)  # --pull never: the image is gone
    with pytest.raises(StepError) as ei:
        run(x)
    assert ei.value.code == "rollback_incomplete" and "s10" in str(ei.value)
    led = Ledger.newest(x.rt.paths.root)
    assert led.state == "stopped" and led.step("s10")["state"] == "done"
    assert any(REDIS in c and "could not be recreated" in c for c in led.data["checklist"])
    x.docker.images[image] = saved
    x.docker.add_container(REDIS, image=image, project=V1_PROJECT, service="redis", networks=["stackhull"])
    assert run(x).state == "rolled_back"
