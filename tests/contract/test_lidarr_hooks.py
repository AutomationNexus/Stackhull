"""WP-264: lidarr's hooks against the in-process fakes (the Servarr shape of sonarr, on ``/api/v1``, with ``music``).

The three places Lidarr differs from sonarr are each pinned here and were observed on the pinned image in the WSL smoke:
the download client's category field is ``musicCategory``, a root folder POST needs a name and the two profile ids, and
the Plex notification's import flag is ``onReleaseImport`` (it has no ``onDownload``).
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from fakes.servarr import FakeServarr, Net, field
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink
from stackhull.updates import versions

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
PLEX_SCHEMA = [{  # Lidarr's PlexServer notification: onReleaseImport, never onDownload (captured from the pinned image)
    "implementation": "PlexServer", "implementationName": "Plex Media Server", "configContract": "PlexServerSettings",
    "onGrab": False, "onReleaseImport": False, "onUpgrade": False, "onRename": False,
    "fields": [field("host"), field("port", 32400), field("useSsl", False), field("authToken", None, "password"),
               field("updateLibrary", True)],
}]


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "lidarr", name, **kw)


def test_manifest_preseed_env_ports_series_and_snapshot():
    m = load_manifest(BUNDLED / "lidarr" / "app.yml")
    secrets = {s.name: s for s in m.secrets}
    assert secrets["api_key"].env == "LIDARR__AUTH__APIKEY" and secrets["api_key"].harvest == "preseed"
    assert m.own_login and m.login_check is not None and "config/MediaCover" in m.snapshot.exclude
    assert m.snapshot.sqlite == ("config/lidarr.db",) and m.containers.main.web_port == 8686
    assert [(str(p.capability), p.port, p.path) for p in m.provides] == [("arr:music", 8686, "/api/v1/system/status"),
                                                                         ("metrics", 9707, "/metrics")]
    assert m.health.http.path == "/ping" and m.media.categories == ("lidarr",) and m.media.libraries == ("music",)
    main = m.containers.main
    assert main.image == "lscr.io/linuxserver/lidarr" and main.tag == "3.1.6.5079-ls51"


def test_lidarr_defaults_to_its_own_login_and_still_allows_sso_with_the_api_bypassed():
    m = load_manifest(BUNDLED / "lidarr" / "app.yml")
    assert (m.auth.default, m.auth_allowed, m.auth.bypass_paths) == ("app", ("app", "sso+bypass"), ("/api", "/ping"))
    assert m.own_login and m.has_login_toggle and m.sso_mode == "sso+bypass"
    assert m.login_check is not None and m.login_check.location == "/login"


def test_the_series_fullmatches_the_tag_and_never_offers_the_old_counter_as_a_newer_build():
    main = load_manifest(BUNDLED / "lidarr" / "app.yml").containers.main
    assert main.update.scheme == "semver"
    now = versions.parse(main.tag, main.update.scheme, main.update.series)
    assert now is not None and now.parts == (3, 1, 6, 5079)
    # lsio's -lsNN counter restarted below the old line's: ranking by it would offer 0.8.1.2135-ls55 as an "update"
    assert versions.newest(["0.8.1.2135-ls55", "3.1.6.5079-ls50", "3.1.7.5100-ls51", "3.1.6.5079", "nightly"],
                           now, main.update.scheme, main.update.series).tag == "3.1.7.5100-ls51"  # fmt: skip
    assert versions.newest(["0.8.1.2135-ls55"], now, main.update.scheme, main.update.series) is None


def test_qbit_client_uses_the_music_category_and_a_second_sync_writes_nothing(pilot):
    env = pilot("lidarr", "qbittorrent")
    assert [r.status for r in run(env).results] == ["ok"]
    (entry,) = env.lidarr.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert (fields["host"], fields["musicCategory"]) == ("qbittorrent", "lidarr")
    assert_literal_secret(fields["password"])
    assert env.qb.categories["lidarr"] == "/homeserver/data/torrents/lidarr"
    before = (env.lidarr.writes, env.qb.writes)
    assert run(env).writes_total == 0 and (env.lidarr.writes, env.qb.writes) == before
    golden("lidarr_downloadclient_post", {**entry, "fields": [
        {**f, "value": "<password>" if f["name"] == "password" else f["value"]} for f in entry["fields"]]})


def test_a_missing_music_category_in_qbittorrent_is_a_refused_link_not_a_crash(pilot):
    env = pilot("lidarr", "qbittorrent")
    env.rt.settings = env.rt.settings.model_copy(update={"media": env.rt.settings.media.model_copy(
        update={"categories": ["tv-sonarr"]})})  # a host whose stored list never got lidarr
    (row,) = run(env).results
    assert row.status == "error" and env.lidarr.items == {}


def test_configure_sets_forms_login_and_password_only_when_needed(pilot):
    env = pilot("lidarr")
    assert phase(env, "configure", mode="reconcile").ok
    assert env.lidarr.host["authenticationMethod"] == "forms"
    assert env.lidarr.host["authenticationRequired"] == "enabled"
    assert env.lidarr.host["authenticationRequired"] != "disabledForLocalAddresses"  # behind Traefik every call is local
    env.lidarr.host["username"] = "admin"
    assert phase(env, "configure", mode="reconcile").writes == 0 and len(env.lidarr.host_puts) == 1


def test_configure_gives_a_fresh_lidarr_its_music_root_folder_with_a_name_and_the_first_profiles(pilot):
    env = pilot("lidarr")
    assert phase(env, "configure", mode="reconcile").ok
    assert env.lidarr.root_posts == [{"path": "/homeserver/data/media/music", "name": "Music",
                                      "defaultQualityProfileId": 4, "defaultMetadataProfileId": 1}]  # fmt: skip
    before = env.lidarr.writes
    assert phase(env, "configure", mode="reconcile").ok and env.lidarr.writes == before and len(env.lidarr.root_posts) == 1


def test_a_lidarr_with_any_root_folder_or_without_the_library_or_profiles_gets_none(pilot):
    env = pilot("lidarr")
    env.lidarr.roots = [{"id": 7, "path": "/elsewhere/operator"}]
    assert phase(env, "configure", mode="reconcile").ok and env.lidarr.root_posts == []
    env = pilot("lidarr")
    libs = env.rt.settings.media.model_copy(update={"libraries": ["tvshows"]})
    env.rt.settings = env.rt.settings.model_copy(update={"media": libs})
    assert phase(env, "configure", mode="reconcile").ok and env.lidarr.root_posts == []
    env = pilot("lidarr")
    env.lidarr.metadata_profiles = []  # no profile to give the folder: nothing is posted, nothing fails
    assert phase(env, "configure", mode="reconcile").ok and env.lidarr.root_posts == []


def test_readback_uses_config_xml(pilot):
    env = pilot("lidarr")
    xml = env.dir("lidarr") / "config.xml"
    xml.write_text("<Config><ApiKey>disk-key-l</ApiKey></Config>", encoding="utf-8")
    env.lidarr.key = "disk-key-l"
    assert phase(env, "harvest", stage="readback", mode="install").ok
    assert env.key("lidarr", "api_key") == "disk-key-l"


# -- the Plex notification (the import flag differs from sonarr's) --------------------------------


@pytest.fixture
def plex_env(pilot, monkeypatch):
    e = pilot("lidarr", "plex")
    e.notif = FakeServarr("/api/v1", e.key("lidarr", "api_key"), "notification", PLEX_SCHEMA)
    monkeypatch.setattr(hookctx, "_transport", Net(lidarr=e.notif, plex=e.plex).transport)
    return e


def test_the_plex_notification_uses_onReleaseImport_and_matches_the_golden(plex_env):
    assert [r.status for r in run(plex_env).results] == ["ok"]
    (entry,) = plex_env.notif.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert entry["name"] == "Plex (CS)" and (fields["host"], fields["port"]) == ("plex", 32400)
    assert fields["updateLibrary"] is True and fields["authToken"] == plex_env.key("plex", "token")
    assert entry["onReleaseImport"] and entry["onUpgrade"] and entry["onRename"]
    assert "onDownload" not in entry  # Lidarr's schema has no such flag; sending it would tell Plex nothing
    golden("lidarr_plex_notification_post", {**entry, "fields": [
        {**f, "value": "<token>" if f["name"] == "authToken" else f["value"]} for f in entry["fields"]]})


def test_the_plex_notification_second_sync_writes_nothing_and_unlink_removes_only_it(plex_env):
    plex_env.notif.add("Other Plex", "PlexServer", host="192.0.2.9")
    run(plex_env)
    before = plex_env.notif.writes
    assert run(plex_env).writes_total == 0 and plex_env.notif.writes == before
    assert unlink(LinkCtx(plex_env.rt), rows(plex_env.rt)[0]) is None
    assert plex_env.notif.names() == ["Other Plex"]
