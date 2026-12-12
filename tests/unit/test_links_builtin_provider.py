"""The built-in Traefik takes part in links as a provider (it is recorded as installed like any app)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from _lifecycle_helpers import make_runtime
from _links_helpers import FIXTURES, LinkCtx, healthy, install, reload, rows

from stackhull.links import reconcile
from stackhull.links.capabilities import providers_of
from stackhull.links.reconcile import sync

BUNDLED_TRAEFIK = Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps" / "traefik"


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    root = tmp_path / "linkapps"
    shutil.copytree(BUNDLED_TRAEFIK, root / "traefik")  # the real manifest, not a fixture copy
    shutil.copytree(FIXTURES / "linkmetrics", root / "linkmetrics")
    runtime = make_runtime(state_dir, root)
    reload(runtime, root)
    install(runtime, "traefik")  # what ``edge._bring_up`` -> ``install_app`` records once the edge comes up
    install(runtime, "linkmetrics")
    healthy(monkeypatch, reconcile)
    yield runtime
    runtime.db.close()


def test_the_installed_builtin_is_a_provider_of_metrics(rt):
    (found,) = providers_of("metrics", reconcile._manifests(rt))
    assert (found.id, found.alias, found.port, found.url, found.auth) == (
        "traefik", "traefik", 8082, "http://traefik:8082", None)


def test_a_metrics_consumer_links_to_traefik_and_sees_its_path(rt):
    assert reconcile.desired_links(rt) == [("linkmetrics", "metrics", "traefik")]
    result = sync(LinkCtx(rt))
    assert [r.status for r in result.results] == ["ok"]
    (row,) = rows(rt)
    assert (row["consumer"], row["capability"], row["provider"], row["status"]) == (
        "linkmetrics", "metrics", "traefik", "ok")
    assert json.loads(row["managed_refs_json"]) == [
        {"kind": "scrape", "id": "traefik", "name": "http://traefik:8082/metrics"}]


def test_a_builtin_that_is_not_installed_is_no_provider(state_dir, tmp_path):
    root = tmp_path / "linkapps"
    shutil.copytree(BUNDLED_TRAEFIK, root / "traefik")
    shutil.copytree(FIXTURES / "linkmetrics", root / "linkmetrics")
    runtime = make_runtime(state_dir, root)
    reload(runtime, root)
    install(runtime, "linkmetrics")  # no domain yet: the edge never installed Traefik
    try:
        assert reconcile.desired_links(runtime) == []
    finally:
        runtime.db.close()
