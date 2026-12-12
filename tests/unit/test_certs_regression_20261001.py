"""The 2026-10-01 incident - an unchanged compose file left consumers on the old certificate."""

from __future__ import annotations

import pytest
from _swap_helpers import NAMES, Ctx, build, first_version, renewal

from stackhull.certs import swap
from stackhull.docker.controller import RestartNotObserved


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch)
    yield rt
    for stub in rt.all_stubs:
        stub.close()


def test_a_redeploy_with_an_unchanged_file_does_not_count_as_a_renewal(rt, monkeypatch):
    """The old code ran ``compose up`` (a no-op) and called it done; the handshake now catches it."""
    first_version(rt)
    monkeypatch.setattr(rt.docker, "restart_container", lambda name, timeout=30: None)  # nothing restarts
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match="stalwartlike"):
        swap.run(ctx, "default", *renewal(rt), NAMES)
    assert "cert_verify_failed" in ctx.emitted


def test_a_restart_that_the_daemon_did_not_perform_is_refused(rt, monkeypatch):
    first_version(rt)

    def same_started_at(name, timeout=30):
        raise RestartNotObserved(name)

    monkeypatch.setattr(rt.docker, "restart_container", same_started_at)
    with pytest.raises(swap.SwapError, match="restart not observed"):
        swap.run(Ctx(rt), "default", *renewal(rt), NAMES)


def test_a_real_restart_reaches_every_consumer_with_the_new_leaf(rt):
    cs = first_version(rt)
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert all(r["state"] == "ok" for r in swap.verify_all(rt, "default"))
    assert swap.current_version(cs, "default") == 2


def test_the_rendered_compose_file_is_byte_identical_across_a_renewal(rt):
    """The incident's cause: nothing in the file changes, so ``compose up`` is a no-op."""
    from stackhull.lifecycle.alloc import desired_binds
    from stackhull.render.compose import RenderContext, render_app

    m = rt.registry.get("stalwartlike")

    def render() -> bytes:
        ctx = RenderContext(settings=rt.settings, state=rt.paths, digests={"main": "sha256:" + "a" * 64}, rev=1,
                            options={}, binds=desired_binds(m, {}, "domain", rt.settings), addresses={},
                            attachments=(), cert=swap.cert_for(rt, m))  # fmt: skip
        return render_app(m, ctx, {}).compose_yaml

    first_version(rt)
    before = render()
    swap.run(Ctx(rt), "default", *renewal(rt), NAMES)
    assert render() == before


def test_a_frozen_restart_is_reported_and_the_swap_does_not_succeed(rt):
    first_version(rt)
    rt.docker.freeze_restart("cs-stalwartlike")
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match="restart not observed"):
        swap.run(ctx, "default", *renewal(rt), NAMES)
    assert "cert_verify_failed" in ctx.emitted and "cert_renewed" not in ctx.emitted
