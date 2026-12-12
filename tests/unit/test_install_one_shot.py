"""A one-shot secret (the Plex claim) is required up front, used once and never kept."""

from __future__ import annotations

import hashlib

import pytest
from _lifecycle_helpers import StubCtx, serve

from stackhull.lifecycle import records, stackfiles
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError

SPEC = [{"name": "claim", "kind": "token", "harvest": "none", "env": "CLAIM_TOKEN", "one_shot": True}]
VALUE = "claim-0123456789-synthetic"


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def put(rt):
    rt.secrets.set("web.claim", VALUE, kind="token", owner_app="web")


def env_text(rt):
    return (rt.paths.stacks / "web" / ".env").read_text(encoding="utf-8")


def ups(rt):
    return [c for c in rt.docker.calls if c.method == "compose_up"]


def test_install_without_the_input_stops_before_anything_is_written(life, server):
    rt = life.build(web={"port": server.port, "secrets": SPEC})
    with pytest.raises(LifecycleError, match="needs a claim token; get a fresh one and retry"):
        install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web") is None and not (rt.paths.stacks / "web").exists()
    assert not [c for c in rt.docker.calls if c.method in ("compose_pull", "compose_up")]


def test_the_value_is_used_for_the_first_up_then_cleared_and_up_again(life, server, monkeypatch):
    rt = life.build(web={"port": server.port, "secrets": SPEC})
    put(rt)
    seen = []
    real = rt.docker.compose_up
    monkeypatch.setattr(rt.docker, "compose_up", lambda *a, **k: seen.append(env_text(rt)) or real(*a, **k))
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert len(seen) == 2 and VALUE in seen[0] and VALUE not in seen[1]  # the second up carries no claim
    assert VALUE not in env_text(rt) and "CS_SECRET__CLAIM=" in env_text(rt)
    assert not rt.secrets.exists("web.claim") and "clear one-shot secrets" in ctx.steps
    after = ctx.steps[ctx.steps.index("clear one-shot secrets"):]
    assert "health gate" in after and after.index("health gate") < after.index("post_install hook")
    assert VALUE not in ctx.text and records.get_app(rt.db, "web").installed


def test_a_dated_plex_db_backup_is_excluded_not_an_undeclared_sqlite():
    from stackhull.apps.registry import Registry
    from stackhull.backups.archive import glob_re

    snap = Registry.load().get("plex").snapshot
    rel = "library/Library/Application Support/Plex Media Server/Plug-in Support/Databases/"
    dated = rel + "com.plexapp.plugins.library.db-2026-10-14"
    assert any(glob_re(g).match(dated) for g in snap.exclude)
    assert not any(glob_re(g).match(rel + "com.plexapp.plugins.library.db") for g in snap.exclude)
    assert not any(glob_re(g).match(rel + "com.plexapp.plugins.library.db-wal") for g in snap.exclude)
    assert any(glob_re(g).match(rel + "com.plexapp.plugins.library.db") for g in snap.sqlite)


def test_a_failed_install_spends_the_value_too(life, monkeypatch):
    rt = life.build(web={"port": 1, "secrets": SPEC})  # nothing listens: the gate fails
    put(rt)
    ctx = StubCtx(rt)
    with pytest.raises(Exception):  # noqa: B017 - the gate error type is not the point
        install_app(ctx, "web")
    assert not rt.secrets.exists("web.claim") and VALUE not in ctx.text
    if (rt.paths.stacks / "web" / ".env").exists():
        assert VALUE not in env_text(rt)


def test_the_baseline_records_the_env_after_the_one_shot_is_spent(life, server):
    """The harvest runs after the spent value is cleared, so the baseline matches what is on disk."""
    rt = life.build(web={"port": server.port, "secrets": SPEC})
    put(rt)
    install_app(StubCtx(rt), "web")
    dep = records.active_deployment(rt.db, "web")
    rows = {r.path: r for r in records.deployment_files(rt.db, dep.id)}
    on_disk = (rt.paths.stacks / "web" / ".env").read_bytes()
    assert rows[".env"].sha256 == hashlib.sha256(on_disk).hexdigest()
    assert "compose.yml" in rows
    assert VALUE.encode() not in on_disk and b"CS_SECRET__CLAIM=" in on_disk
    assert stackfiles.file_drift(rt, "web", dep) == []
