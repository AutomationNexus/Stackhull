"""A fresh Radarr/Sonarr gets its ``media/<library>`` root folder; an arr with one is left alone."""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync

ARRS = (("radarr", "/homeserver/data/media/movies"), ("sonarr", "/homeserver/data/media/tvshows"))


def configure(env, app):
    return hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="reconcile")


def fake(env, app):
    return getattr(env, app)


def libraries(env, *names):
    media = env.rt.settings.media.model_copy(update={"libraries": list(names)})
    env.rt.settings = env.rt.settings.model_copy(update={"media": media})


@pytest.mark.parametrize("app, path", ARRS)
def test_an_arr_with_no_root_folder_gets_one_per_library_and_a_second_run_writes_nothing(pilot, app, path):
    env = pilot(app)
    arr = fake(env, app)
    arr.roots = []
    assert configure(env, app).ok
    assert arr.root_posts == [{"path": path}] and [r["path"] for r in arr.roots] == [path]
    before = arr.writes
    assert configure(env, app).ok and arr.writes == before and len(arr.root_posts) == 1


@pytest.mark.parametrize("app, path", ARRS)
def test_an_arr_with_any_root_folder_is_never_given_another(pilot, app, path):
    env = pilot(app)
    arr = fake(env, app)
    arr.roots = [{"id": 7, "path": "/elsewhere/operator"}]  # an adopted or migrated host keeps its own
    assert configure(env, app).ok
    assert arr.root_posts == [] and ("POST", "/api/v3/rootfolder") not in arr.requests


@pytest.mark.parametrize("app, path", ARRS)
def test_a_library_not_in_media_libraries_adds_no_root_folder(pilot, app, path):
    env = pilot(app)
    libraries(env, "anime")
    arr = fake(env, app)
    arr.roots = []
    assert configure(env, app).ok and arr.root_posts == [] and arr.roots == []


def test_a_refused_root_folder_post_fails_neither_configure_nor_the_install(pilot):
    env = pilot("radarr")
    env.radarr.roots, env.radarr.root_error = [], "Folder '/homeserver/data/media/movies/' does not exist"
    res = configure(env, "radarr")
    assert res.ok and env.radarr.roots == []


def test_a_fresh_host_links_seerr_to_both_arrs_with_no_manual_root_folder(pilot):
    # the VM evidence: 6 quality profiles, 0 root folders -> "radarr has no quality profile or root folder yet"
    env = pilot("seerr", "plex", "sonarr", "radarr")
    env.radarr.roots, env.sonarr.roots, env.seerr.initialized = [], [], True
    report = {(r.consumer, r.provider): r for r in sync(LinkCtx(env.rt)).results if r.consumer == "seerr"}
    assert report[("seerr", "radarr")].status == "ok" and report[("seerr", "sonarr")].status == "ok"
    movies = next(iter(env.seerr.servers["radarr"].values()))
    tv = next(iter(env.seerr.servers["sonarr"].values()))
    assert (movies["activeDirectory"], tv["activeDirectory"]) == (ARRS[0][1], ARRS[1][1])


def test_without_the_library_seerr_still_names_the_missing_root_folder(pilot):
    env = pilot("seerr", "plex", "radarr")
    libraries(env, "tvshows")
    env.radarr.roots, env.seerr.initialized = [], True
    (row,) = [r for r in sync(LinkCtx(env.rt)).results if r.provider == "radarr" and r.consumer == "seerr"]
    assert row.status == "error" and row.error == "Radarr has no quality profile or root folder yet"
