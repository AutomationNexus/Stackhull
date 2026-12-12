"""Homepage's tiles and widgets, the files it writes, and the operator-file guard, through the hook engine."""

from __future__ import annotations

import os
import stat

import pytest
import yaml
from _lifecycle_helpers import StubCtx

from stackhull.apps import dockerapi
from stackhull.lifecycle import records
from stackhull.lifecycle.hooks import LinkInfo, ManagedRef, SlotConflict
from stackhull.lifecycle.hookctx import run_phase

CONFIG = ("docker.yaml", "settings.yaml", "services.yaml")


def internal(env, *apps):
    """Make ``apps`` internal, as their manifests default: no address and so no tile without a widget."""
    for app in apps:
        records.upsert_app(env.rt.db, app, options={}, exposure="internal", auth_mode="sso")


def home(env, rel):
    """Return the path of one of homepage's config files."""
    return env.dir("homepage") / rel


def doc(env, rel="services.yaml"):
    """Parse one of homepage's config files."""
    return yaml.safe_load(home(env, rel).read_text(encoding="utf-8"))


def tile(env, group, name):
    """Return one tile's entry from services.yaml."""
    return next(g[group] for g in doc(env) if group in g)[0][name]


def run(env, phase, provider=None, capability=""):
    """Run one homepage hook against the pilot runtime.

    ``is_linked`` stands in for the link row the reconciler writes before it runs a link hook; the engine-level
    coverage of that row is the link tests' job.
    """
    link = LinkInfo(capability, "auto") if provider else None
    return run_phase(StubCtx(env.rt), "homepage", phase, provider=provider, link=link, mode="reconcile",
                     is_linked=lambda c, p: True)  # fmt: skip


def test_pre_install_writes_the_three_files_under_the_managed_header(pilot):
    env = pilot("homepage")
    assert run(env, "pre_install").ok
    for rel in CONFIG:
        assert home(env, rel).read_text(encoding="utf-8").startswith("# managed by Stackhull\n")
    assert doc(env, "docker.yaml") == {"cs": {"socket": dockerapi.SOCKET}}
    settings = doc(env, "settings.yaml")
    assert settings["title"] == "Stackhull"
    assert list(settings["layout"]) == ["Management"]  # the only installed app is homepage itself


def test_tiles_are_one_group_per_stack_in_stack_order(pilot):
    env = pilot("homepage", "sonarr", "plex", "prometheus")
    assert run(env, "configure").ok
    assert [next(iter(g)) for g in doc(env)] == ["Arr automation", "Media servers", "Management", "Observe"]
    entry = tile(env, "Arr automation", "Sonarr")
    assert entry["server"] == "cs"  # docker.yaml's one server: the read-only proxy
    assert entry["container"] == "cs-sonarr"
    assert entry["href"] == "http://cs.example.com:8989"  # a LAN install in the pilot fixture
    assert "widget" not in entry  # an installed app alone adds no widget


def test_an_internal_app_with_no_link_has_no_tile(pilot):
    env = pilot("homepage", "prometheus")
    internal(env, "prometheus")  # no address, and no link yet means no widget
    assert run(env, "configure").ok
    assert [next(iter(g)) for g in doc(env)] == ["Management"]


def test_a_sonarr_link_adds_its_widget_and_the_unlink_drops_it(pilot):
    env = pilot("homepage", "sonarr")
    res = run(env, "link_arr_tv", provider="sonarr", capability="arr:tv")
    assert res.ok and res.value == [ManagedRef("widget", "sonarr", "Sonarr")]
    assert tile(env, "Arr automation", "Sonarr")["widget"] == {
        "type": "sonarr", "url": "http://sonarr:8989", "key": env.key("sonarr", "api_key")}
    assert run(env, "unlink_arr_tv", provider="sonarr", capability="arr:tv").ok
    entry = tile(env, "Arr automation", "Sonarr")
    assert entry["href"] == "http://cs.example.com:8989" and "widget" not in entry


def test_a_jellyfin_link_carries_its_key_and_the_v2_api(pilot):
    env = pilot("homepage", "jellyfin")
    assert run(env, "link_media_server", provider="jellyfin", capability="media-server").ok
    assert tile(env, "Media servers", "Jellyfin")["widget"] == {
        "type": "jellyfin", "url": "http://jellyfin:8096", "key": env.key("jellyfin", "api_key"), "version": 2}


# every bundled provider Homepage has a widget for: (app, capability, group title, tile name, widget minus its secrets, secrets)
WIDGET_CASES = [
    ("plex", "media-server", "Media servers", "Plex", {"type": "plex", "url": "http://plex:32400"}, {"key": "token"}),
    ("radarr", "arr:movies", "Arr automation", "Radarr", {"type": "radarr", "url": "http://radarr:7878"},
     {"key": "api_key"}),
    ("lidarr", "arr:music", "Arr automation", "Lidarr", {"type": "lidarr", "url": "http://lidarr:8686"},
     {"key": "api_key"}),
    ("prowlarr", "indexer-manager", "Arr automation", "Prowlarr", {"type": "prowlarr", "url": "http://prowlarr:9696"},
     {"key": "api_key"}),
    ("sabnzbd", "usenet-client", "Downloads", "SABnzbd", {"type": "sabnzbd", "url": "http://sabnzbd:8080"},
     {"key": "api_key"}),
    ("qbittorrent", "torrent-client", "Downloads", "Qbittorrent", {"type": "qbittorrent", "url": "http://qbittorrent:8080"},
     {"username": "webui_username", "password": "webui_password"}),
]


@pytest.mark.parametrize(("app", "cap", "group", "name", "base", "secrets"), WIDGET_CASES, ids=[c[0] for c in WIDGET_CASES])
def test_each_bundled_widget_carries_its_url_and_the_secrets_homepage_names(pilot, app, cap, group, name, base, secrets):
    env = pilot("homepage", app)
    res = run(env, f"link_{cap.replace(':', '_').replace('-', '_')}", provider=app, capability=cap)
    assert res.ok and res.value == [ManagedRef("widget", app, name)]
    entry = tile(env, group, name)
    assert entry["widget"] == {**base, **{field: env.key(app, secret) for field, secret in secrets.items()}}
    assert entry["container"] == f"cs-{app}" and entry["server"] == "cs"
    assert run(env, f"unlink_{cap.replace(':', '_').replace('-', '_')}", provider=app, capability=cap).ok
    assert "widget" not in tile(env, group, name)  # the unlink drops the widget; the tile stays


def test_the_widget_keys_sit_only_in_the_services_file_written_with_the_secret_mode(pilot):
    env = pilot("homepage", "qbittorrent")
    assert run(env, "link_torrent_client", provider="qbittorrent", capability="torrent-client").ok
    password = env.key("qbittorrent", "webui_password")
    holders = [rel for rel in CONFIG if password in home(env, rel).read_text(encoding="utf-8")]
    assert holders == ["services.yaml"]  # docker.yaml and settings.yaml carry no key
    if os.name != "nt":  # POSIX modes
        assert stat.S_IMODE(home(env, "services.yaml").stat().st_mode) == 0o640  # root:<pgid>, never world-readable
        assert stat.S_IMODE(home(env, "settings.yaml").stat().st_mode) != 0o640


def test_a_provider_without_a_stored_key_keeps_a_plain_tile(pilot):
    env = pilot("homepage", "sonarr")
    env.rt.secrets.delete("sonarr.api_key")
    res = run(env, "link_arr_tv", provider="sonarr", capability="arr:tv")
    assert res.ok  # the link succeeds; the widget arrives at a later configure once the key exists
    entry = tile(env, "Arr automation", "Sonarr")
    assert entry["href"] == "http://cs.example.com:8989" and "widget" not in entry


def test_a_whisparr_movie_link_keeps_a_plain_tile(pilot):
    env = pilot("homepage", "whisparr")  # Homepage has no Whisparr widget
    assert run(env, "link_arr_movies", provider="whisparr", capability="arr:movies").ok
    entry = tile(env, "Arr automation", "Whisparr")
    assert entry["container"] == "cs-whisparr" and "widget" not in entry


def test_a_prometheus_link_puts_its_widget_on_a_plain_internal_tile(pilot):
    env = pilot("homepage", "prometheus")
    internal(env, "prometheus")
    assert run(env, "link_metrics_store", provider="prometheus", capability="metrics-store").ok
    entry = tile(env, "Observe", "Prometheus")
    assert "href" not in entry  # internal: no address
    assert entry["widget"] == {"type": "prometheus", "url": "http://prometheus:9090"}


def test_an_unmanaged_services_file_is_a_conflict_and_is_never_overwritten(pilot):
    env = pilot("homepage")
    mine = "views:\n  - title: mine\n"
    home(env, "services.yaml").write_text(mine, encoding="utf-8")
    res = run(env, "configure")
    assert not res.ok and isinstance(res.error, SlotConflict)
    assert home(env, "services.yaml").read_text(encoding="utf-8") == mine
    assert not home(env, "docker.yaml").exists() and not home(env, "settings.yaml").exists()  # nothing was written


@pytest.mark.parametrize("header", ["# managed by CognitiveSystems", "# managed by StackHull"])
def test_a_file_written_under_another_product_spelling_is_ours_and_is_rewritten(pilot, header):
    env = pilot("homepage")
    home(env, "services.yaml").write_bytes(f"{header}\nold: value\n".encode())  # bytes: no newline translation
    assert run(env, "configure").ok
    text = home(env, "services.yaml").read_text(encoding="utf-8")
    assert text.startswith("# managed by Stackhull\n")  # rewritten once, under the current spelling
    assert "old: value" not in text  # the old body is replaced, never appended to
