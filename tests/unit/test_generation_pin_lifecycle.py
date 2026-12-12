"""The generation a fresh install pinned is given back by a failed install and by a remove."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app

from stackhull.apps import generations
from stackhull.docker.controller import ComposeResult
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.lifecycle.remove import remove_app


@pytest.fixture
def two_generations(life, tmp_path):
    """An app ``web`` with a generation 1 that a fresh install takes (a fresh install takes the newest)."""
    root = tmp_path / "apps"
    build = life.build

    def build_two(port=1):
        write_app(root, "web", port=port)
        text = (root / "web" / "app.yml").read_text(encoding="utf-8")
        (root / "web" / "app.g1.yml").write_text(
            text.replace("manifest_version: 1", "manifest_version: 1\ngeneration: 1"), encoding="utf-8")
        return build(web={"port": port})

    life.build_two = build_two
    return life


def test_a_failed_fresh_install_gives_the_pin_back(two_generations):
    rt = two_generations.build_two()
    assert rt.registry.generations_of("web") == (0, 1)
    rt.docker.fail_next("compose_pull", ComposeResult(False, 1, ("no matching manifest",), 0.0))
    with pytest.raises(LifecycleError):
        install_app(StubCtx(rt), "web")
    assert generations.installed_generation(rt.db, "web") == 0  # no row: a retry picks again
    assert generations.manifest_for(rt, "web").generation == 1  # (a retry picks the newest again)


def test_a_successful_install_keeps_the_pin_and_a_remove_clears_it(two_generations):
    srv, port = serve()
    try:
        rt = two_generations.build_two(port)
        install_app(StubCtx(rt), "web")
    finally:
        srv.shutdown()
    assert generations.installed_generation(rt.db, "web") == 1
    remove_app(StubCtx(rt), "web")
    row = rt.db.connection().execute("SELECT 1 FROM app_generations WHERE app_id = 'web'").fetchone()
    assert row is None  # a reinstall is fresh and takes the setting's pick again


def test_a_failure_does_not_clear_a_pin_that_was_there_before(two_generations):
    rt = two_generations.build_two()
    generations.set_generation(rt.db, "web", 1)  # written by something else (an upgrade job, say)
    rt.docker.fail_next("compose_pull", ComposeResult(False, 1, ("no matching manifest",), 0.0))
    with pytest.raises(LifecycleError):
        install_app(StubCtx(rt), "web")
    assert generations.installed_generation(rt.db, "web") == 1
