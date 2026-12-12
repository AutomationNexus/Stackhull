"""The category/library editor (``PUT /api/settings/media`` creates folders, syncs the torrent client, never deletes)."""

from __future__ import annotations

import json
import sys

import pytest
from _panel_helpers import install  # noqa: F401

from stackhull.api.routers import settings as settings_router
from stackhull.storage.layout import LayoutReport

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd")


@pytest.fixture
def media(papi, monkeypatch):
    calls = []

    def fake(settings, chown=None):
        calls.append(chown)
        return LayoutReport(created=["/data/torrents/anime", "/data/media/anime"])

    monkeypatch.setattr(settings_router, "create_layout", fake)
    monkeypatch.setattr(settings_router, "_chown", None)
    papi.layout_calls = calls
    return papi


def sync_jobs(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM jobs WHERE kind = 'links.sync'")]


def test_new_categories_and_libraries_are_created_and_synced_never_deleted(media):
    r = media.client().put("/api/settings/media", json={
        "categories": ["tv-sonarr", "anime"], "libraries": ["tvshows", "movies", "anime"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == ["/data/torrents/anime", "/data/media/anime"]
    assert body["left_in_place"] == ["torrents/radarr", "torrents/whisparr", "torrents/lidarr", "media/music"]
    assert media.layout_calls and len(sync_jobs(media.rt)) == 1
    assert json.loads(sync_jobs(media.rt)[0]["params_json"]) == {"capability": "torrent-client"}


def test_a_group_change_that_leaves_names_alone_makes_no_folders(media):
    r = media.client().put("/api/settings/media", json={"puid": 1000})
    assert r.status_code == 200 and r.json().get("created") in (None, []) and media.layout_calls == []
    assert sync_jobs(media.rt) == []


def test_a_bad_name_is_422_and_changes_nothing(media):
    before = media.client().get("/api/settings/media").json()["values"]
    r = media.client().put("/api/settings/media", json={"categories": ["ok", "../etc"]})
    assert r.status_code == 422 and media.layout_calls == []
    assert media.client().get("/api/settings/media").json()["values"] == before


def test_a_failed_folder_creation_rolls_the_settings_back(media, monkeypatch):
    def boom(settings, chown=None):
        raise OSError("read-only file system")

    monkeypatch.setattr(settings_router, "create_layout", boom)
    before = media.client().get("/api/settings/media").json()["values"]
    r = media.client().put("/api/settings/media", json={"categories": ["tv-sonarr", "anime"]})
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert media.client().get("/api/settings/media").json()["values"] == before and sync_jobs(media.rt) == []


@linux
def test_real_folders_appear_under_the_data_root_and_nothing_is_removed(papi, tmp_path, monkeypatch):
    from pathlib import Path

    monkeypatch.setattr(settings_router, "_chown", lambda path, uid, gid, **kw: None)
    papi.rt.store.update("paths", {"data_root": str(tmp_path / "data"), "config_root": str(tmp_path / "config")}, actor="operator")
    root = Path(tmp_path / "data")
    c = papi.client()
    assert c.put("/api/settings/media", json={"categories": ["tv-sonarr", "radarr", "whisparr", "anime"]}).status_code == 200
    assert (root / "torrents" / "anime").is_dir()
    assert c.put("/api/settings/media", json={"categories": ["tv-sonarr", "radarr"]}).status_code == 200
    assert (root / "torrents" / "anime").is_dir() and (root / "torrents" / "whisparr").is_dir()  # left on disk


@pytest.mark.parametrize("key", ["categories", "libraries"])
def test_emptying_a_list_still_syncs_the_client_and_reports_what_stays(media, key):
    r = media.client().put("/api/settings/media", json={key: []})
    assert r.status_code == 200, r.text
    left = r.json()["left_in_place"]
    assert left and all(p.startswith(("torrents/", "media/")) for p in left)
    assert len(sync_jobs(media.rt)) == 1
