"""The doctor check ``apps.stalwart_exchange`` (stale roles on a 1.2 host)."""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from test_stalwart_exchange import existing
from test_stalwart_hooks import seed_marker

from stackhull.apps import stalwart_exchange_check as chk


def ctx(env):
    rt = env.rt
    chk.config_dir = lambda *a, **k: str(env.dir("stalwart") / "g1" / "etc")  # the pilot's config root is a temp dir
    return SimpleNamespace(db=rt.db, settings=rt.settings, registry=rt.registry, docker=rt.docker)


@pytest.fixture(autouse=True)
def _restore():
    real = chk.config_dir
    yield
    chk.config_dir = real


def test_a_1_2_host_without_the_marker_warns_with_the_retry_and_never_says_enable(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.3")
    res = chk.check_stalwart_exchange(ctx(env))
    assert res.status == "warn" and "cs redeploy stalwart" in res.hint and "exchange enable" not in res.hint


def test_a_current_marker_is_ok(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.3", marker="1.2")
    assert chk.check_stalwart_exchange(ctx(env)).status == "ok"


def test_a_1_2_marker_on_a_1_2_4_host_warns_until_the_1_2_4_step_ran(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.4", marker="1.2")
    res = chk.check_stalwart_exchange(ctx(env))
    assert res.status == "warn" and res.data == {"marker": "1.2", "needs": "1.2.4"}
    assert "1.2.4" in res.summary and "cs redeploy stalwart" in res.hint and "exchange enable" not in res.hint
    assert "may be missing" in res.summary and "reconcile does not rerun" in res.summary
    seed_marker(env, "1.2.4")
    assert chk.check_stalwart_exchange(ctx(env)).status == "ok"


@pytest.mark.parametrize("tag", ["v1.2.4", "v1.2.5", "v1.3.0"])
def test_a_1_2_4_marker_is_current_on_that_release_and_later_ones(pilot, monkeypatch, tag):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag=tag, marker="1.2.4")
    assert chk.check_stalwart_exchange(ctx(env)).status == "ok"


def test_a_host_whose_tag_cannot_be_read_says_the_needed_step_is_unknown(pilot, monkeypatch):
    """The step never runs on an unreadable tag, so the doctor does not claim a step is due: it says unknown."""
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="not-a-release", marker="1.2")
    res = chk.check_stalwart_exchange(ctx(env))
    assert res.status == "warn" and res.data == {"marker": "1.2", "needs": "unknown"}
    assert "unknown" in res.summary and "1.2.4" not in res.summary and "cs redeploy stalwart" in res.hint
    seed_marker(env, "1.2.4")  # the newest known step: current whatever release runs
    assert chk.check_stalwart_exchange(ctx(env)).status == "ok"


def test_an_unreadable_marker_reads_as_a_step_that_never_ran(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.3", marker="garbage")
    res = chk.check_stalwart_exchange(ctx(env))
    assert res.status == "warn" and res.data == {"marker": False}


def test_a_1_1_host_is_not_stale(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.1.1")
    assert chk.check_stalwart_exchange(ctx(env)).status == "ok"


def test_a_recent_failure_warns_even_with_a_marker(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.3", marker="1.2")
    seed_marker(env, "1.2")
    path = env.dir("stalwart") / "g1" / "etc" / "cs-role-permissions-failed"
    path.write_text(f"{int(time.time())} 3\n", encoding="utf-8")
    res = chk.check_stalwart_exchange(ctx(env))
    assert res.status == "warn" and res.data == {"attempts": "3"}


def test_an_uninstalled_or_generation_0_stalwart_is_skipped(pilot):
    env = pilot("stalwart")
    assert chk.check_stalwart_exchange(ctx(env)) is None
