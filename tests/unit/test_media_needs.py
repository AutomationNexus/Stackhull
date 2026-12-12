"""An app's ``media`` block adds its categories/libraries to the stored settings, then runs the settings follow-up.

``media.categories`` and ``media.libraries`` defaults only reach a fresh install, so a host that installed before Lidarr
joined them has stored lists without ``lidarr`` and ``music``. Installing Lidarr there appends both (never removing or
reordering anything), creates the folders and queues the same torrent-client sync as ``PUT /api/settings/media``.
"""

from __future__ import annotations

import json

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app
from pydantic import ValidationError

from stackhull.apps.manifest import AppManifest, MediaNeeds
from stackhull.apps.registry import Registry
from stackhull.lifecycle import media_needs, records
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.storage.layout import LayoutReport, MountUnavailableError

OLD = {"categories": ["tv-sonarr", "radarr", "whisparr"], "libraries": ["tvshows", "movies"]}  # a v1.6 host's lists


def sync_jobs(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM jobs WHERE kind = 'links.sync'")]


def stored(rt):
    media = rt.store.get("media")
    return {"categories": list(media.categories), "libraries": list(media.libraries)}


class Create:
    """A ``create_layout`` that records the lists it was asked to build (nothing touches the disk)."""

    def __init__(self, error=None):
        self.error, self.seen = error, []

    def __call__(self, settings, chown=None):
        if self.error:
            raise self.error
        self.seen.append((list(settings.media.categories), list(settings.media.libraries)))
        return LayoutReport(created=["/data/torrents/lidarr", "/data/media/music"])


@pytest.fixture
def host(bundled):
    """The bundled catalog on a runtime whose stored media lists lack ``lidarr`` and ``music``."""
    bundled.store.update("media", OLD, actor="operator")
    assert stored(bundled) == OLD
    return bundled


def test_the_lidarr_manifest_asks_for_its_category_and_library(bundled):
    m = bundled.registry.get("lidarr")
    assert m.media.categories == ("lidarr",) and m.media.libraries == ("music",)
    assert not any(bundled.registry.get(a).media.categories for a in ("sonarr", "radarr", "whisparr"))


def test_a_fresh_install_already_has_both_names_by_default(bundled):
    assert "lidarr" in bundled.settings.media.categories and "music" in bundled.settings.media.libraries
    assert media_needs.missing(bundled, bundled.registry.get("lidarr")) == ([], [])


def test_a_host_without_either_name_gets_both_appended_and_the_follow_up_runs(host):
    create = Create()
    done = media_needs.ensure(host, host.registry.get("lidarr"), create=create)
    assert stored(host) == {"categories": [*OLD["categories"], "lidarr"], "libraries": [*OLD["libraries"], "music"]}
    assert done == {"created": ["/data/torrents/lidarr", "/data/media/music"], "left_in_place": []}
    assert create.seen == [(["tv-sonarr", "radarr", "whisparr", "lidarr"], ["tvshows", "movies", "music"])]
    (job,) = sync_jobs(host)
    assert json.loads(job["params_json"]) == {"capability": "torrent-client"}


def test_only_the_missing_name_is_added(host):
    host.store.update("media", {"libraries": [*OLD["libraries"], "music"]}, actor="operator")
    media_needs.ensure(host, host.registry.get("lidarr"), create=Create())
    assert stored(host) == {"categories": [*OLD["categories"], "lidarr"], "libraries": [*OLD["libraries"], "music"]}


def test_a_second_run_changes_nothing_and_queues_nothing(host):
    create = Create()
    media_needs.ensure(host, host.registry.get("lidarr"), create=create)
    assert media_needs.ensure(host, host.registry.get("lidarr"), create=create) is None
    assert len(create.seen) == 1 and len(sync_jobs(host)) == 1


def test_an_operators_own_names_are_kept_in_place_and_never_removed(host):
    host.store.update("media", {"categories": ["tv-sonarr", "anime"], "libraries": ["movies", "anime"]}, actor="operator")
    media_needs.ensure(host, host.registry.get("lidarr"), create=Create())
    assert stored(host) == {"categories": ["tv-sonarr", "anime", "lidarr"], "libraries": ["movies", "anime", "music"]}


@pytest.mark.parametrize("error", [OSError("read-only file system"), MountUnavailableError("data is not mounted")])
def test_a_folder_that_cannot_be_made_puts_the_lists_back_and_queues_nothing(host, error):
    with pytest.raises(media_needs.MediaApplyError, match="settings unchanged"):
        media_needs.ensure(host, host.registry.get("lidarr"), create=Create(error))
    assert stored(host) == OLD and sync_jobs(host) == []


def test_the_put_route_and_the_install_share_one_follow_up(host):
    old = host.store.get("media")
    host.store.update("media", {"categories": [*old.categories, "anime"]}, actor="operator")
    out = media_needs.apply_change(host, old, create=Create())
    assert out["created"] and out["left_in_place"] == [] and len(sync_jobs(host)) == 1


# -- the manifest field --------------------------------------------------------------------------


def test_media_needs_takes_only_safe_path_segments():
    assert MediaNeeds(categories=("lidarr",), libraries=("music", "my-lib.2")).libraries == ("music", "my-lib.2")
    for bad in ("../etc", "a/b", "", ".hidden", "a b", "x" * 65):
        with pytest.raises(ValidationError):
            MediaNeeds(categories=(bad,))
        with pytest.raises(ValidationError):
            MediaNeeds(libraries=(bad,))
    with pytest.raises(ValidationError):
        MediaNeeds(categories=("a",), other=1)


def test_an_app_without_the_block_asks_for_nothing_and_a_bad_block_is_refused(tmp_path):
    root = tmp_path / "apps"
    write_app(root, "plain")
    assert Registry.load(root).get("plain").media == MediaNeeds()
    write_app(root, "plain")
    with (root / "plain" / "app.yml").open("a", encoding="utf-8") as f:
        f.write("media: { categories: ['../x'] }\n")
    with pytest.raises(Exception, match="media"):
        Registry.load(root)
    assert AppManifest.model_fields["media"].default_factory is MediaNeeds


# -- the install step ----------------------------------------------------------------------------


class Store:
    """The ``media`` group of the settings, for a lifecycle runtime that has no settings store."""

    def __init__(self, rt):
        self.rt = rt

    def get(self, group):
        return getattr(self.rt.settings, group)

    def update(self, group, values, *, actor):
        new = getattr(self.rt.settings, group).model_copy(update=values)
        self.rt.settings = self.rt.settings.model_copy(update={group: new})


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


def needy(life, server, monkeypatch, tmp_path, create):
    """A lifecycle runtime with an app ``web`` whose manifest has a ``media`` block, on a host that lacks both names."""
    rt = life.build(web={"port": server.port})
    with (tmp_path / "apps" / "web" / "app.yml").open("a", encoding="utf-8") as f:
        f.write("media: { categories: [lidarr], libraries: [music] }\n")
    rt.registry = Registry.load(tmp_path / "apps")
    rt.store, rt.jobs = Store(rt), []
    rt.runner = type("Runner", (), {"submit": lambda self, kind, params, **kw: rt.jobs.append((kind, params)) or 1})()
    media = rt.settings.media.model_copy(update=OLD)
    rt.settings = rt.settings.model_copy(update={"media": media})
    real = media_needs.ensure
    monkeypatch.setattr(media_needs, "ensure", lambda r, m, **kw: real(r, m, create=create, **kw))
    return rt


def test_installing_the_app_adds_the_names_before_it_is_written(life, server, monkeypatch, tmp_path):
    create = Create()
    rt = needy(life, server, monkeypatch, tmp_path, create)
    ctx = StubCtx(rt)
    install_app(ctx, "web")
    assert rt.settings.media.categories == [*OLD["categories"], "lidarr"]
    assert rt.settings.media.libraries == [*OLD["libraries"], "music"]
    assert rt.jobs == [("links.sync", {"capability": "torrent-client"})] and len(create.seen) == 1
    assert records.get_app(rt.db, "web").installed and "added to the media settings" in ctx.text


def test_a_redeploy_with_the_names_present_touches_nothing(life, server, monkeypatch, tmp_path):
    create = Create()
    rt = needy(life, server, monkeypatch, tmp_path, create)
    install_app(StubCtx(rt), "web")
    install_app(StubCtx(rt), "web")  # already installed: redeployed
    assert len(create.seen) == 1 and len(rt.jobs) == 1


def test_a_refused_folder_stops_the_install_before_anything_is_written(life, server, monkeypatch, tmp_path):
    rt = needy(life, server, monkeypatch, tmp_path, Create(OSError("read-only file system")))
    with pytest.raises(LifecycleError, match="web: could not create the folders"):
        install_app(StubCtx(rt), "web")
    assert records.get_app(rt.db, "web") is None and rt.jobs == []
    assert rt.settings.media.categories == OLD["categories"] and rt.settings.media.libraries == OLD["libraries"]
