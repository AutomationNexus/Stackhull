"""Crossseed's managed config.js block and its four links."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from _links_helpers import LinkCtx
from asserts import assert_literal_secret

from stackhull.links import crossseed as cfg
from stackhull.links import reconcile
from stackhull.links.formats import quote_userinfo
from stackhull.links.reconcile import sync
from stackhull.lifecycle import hookctx

GOLDEN = Path(__file__).parents[1] / "golden" / "crossseed" / "config.js"
APPS = ("crossseed", "qbittorrent", "sonarr", "radarr", "prowlarr")


@pytest.fixture
def env(pilot, monkeypatch):
    """The five apps with their fakes; ``env.restarts`` lists the consumers the reconciler restarted."""
    e = pilot(*APPS)
    e.restarts = []
    monkeypatch.setattr(reconcile, "_restart", lambda st, consumer: e.restarts.append(consumer))
    e.file = e.dir("crossseed") / "config.js"
    e.text = lambda: e.file.read_text(encoding="utf-8")
    e.block = lambda: cfg.parse(e.text())
    e.pre = lambda: hookctx.run_phase(LinkCtx(e.rt), "crossseed", "pre_install", mode="install")
    return e


def run(env, provider):
    (res,) = [r for r in sync(LinkCtx(env.rt), {"provider": provider}).results if r.consumer == "crossseed"]
    return res


def test_a_fresh_install_writes_the_golden_file_with_the_stored_key(env):
    assert env.pre().ok
    text = env.text()
    key = env.key("crossseed", "api_key")
    assert key in text
    golden = text.replace(key, "<api_key>")
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        GOLDEN.write_text(golden, encoding="utf-8", newline="\n")
    assert golden == GOLDEN.read_text(encoding="utf-8")
    assert env.block()["action"] == "save" and env.block()["torrentClients"] == []


def test_pre_install_never_overwrites_an_existing_file(env):
    env.file.write_text("module.exports = {};\n", encoding="utf-8")
    assert env.pre().ok
    assert env.text() == "module.exports = {};\n"


def test_configure_keeps_the_api_key_equal_to_the_secret(env):
    env.pre()
    env.rt.secrets.set("crossseed.api_key", "rotated-key", kind="api_key", owner_app="crossseed")
    res = hookctx.run_phase(LinkCtx(env.rt), "crossseed", "configure", mode="install")
    assert res.ok, res.message
    assert env.block()["apiKey"] == "rotated-key"


def test_the_torrent_client_url_is_literal_and_percent_encoded(env):
    env.pre()
    env.rt.secrets.set("qbittorrent.webui_password", "p@ss:w/rd#1 ?", kind="password", owner_app="qbittorrent")
    env.qb.creds = (env.key("qbittorrent", "webui_username"), "p@ss:w/rd#1 ?")
    assert run(env, "qbittorrent").status == "ok"
    (url,) = env.block()["torrentClients"]
    user = env.key("qbittorrent", "webui_username")
    assert url == f"qbittorrent:http://{user}:p%40ss%3Aw%2Frd%231%20%3F@qbittorrent:8080"
    assert_literal_secret(url)
    assert env.block()["action"] == "inject"


def test_quote_userinfo_escapes_every_reserved_character():
    assert quote_userinfo("a@b:c/d?e#f g%h") == "a%40b%3Ac%2Fd%3Fe%23f%20g%25h"
    assert quote_userinfo("plain-._~") == "plain-._~"


def test_the_arr_links_upsert_by_alias_and_keep_the_operators_entries(env):
    env.pre()
    text = env.text().replace('"sonarr": []', '"sonarr": [\n    "http://other.example.com:8989/?apikey=theirs"\n  ]')
    env.file.write_text(text, encoding="utf-8")
    assert run(env, "sonarr").status == "ok" and run(env, "radarr").status == "ok"
    b = env.block()
    assert b["sonarr"] == ["http://other.example.com:8989/?apikey=theirs",
                           f"http://sonarr:8989/?apikey={env.key('sonarr', 'api_key')}"]  # fmt: skip
    assert b["radarr"] == [f"http://radarr:7878/?apikey={env.key('radarr', 'api_key')}"]


def test_the_torznab_list_is_the_enabled_torrent_indexers_sorted_by_id(env):
    env.pre()
    env.prowlarr.indexers[:] = [
        {"id": 7, "enable": True, "protocol": "torrent"},
        {"id": 3, "enable": True, "protocol": "torrent"},
        {"id": 5, "enable": False, "protocol": "torrent"},
        {"id": 9, "enable": True, "protocol": "usenet"},
    ]
    assert run(env, "prowlarr").status == "ok"
    key = env.key("prowlarr", "api_key")
    assert env.block()["torznab"] == [f"http://prowlarr:9696/{i}/api?apikey={key}" for i in (3, 7)]


def test_a_second_run_writes_nothing_and_a_change_restarts_the_consumer_once(env):
    env.pre()
    env.prowlarr.indexers[:] = [{"id": 1, "enable": True, "protocol": "torrent"}]
    for p in ("qbittorrent", "sonarr", "radarr", "prowlarr"):
        assert run(env, p).status == "ok"
    assert env.restarts == ["crossseed"] * 4
    before = env.text()
    mtime = env.file.stat().st_mtime_ns
    env.restarts.clear()
    for p in ("qbittorrent", "sonarr", "radarr", "prowlarr"):
        assert run(env, p).status == "ok"
    assert env.text() == before and env.file.stat().st_mtime_ns == mtime and not env.restarts


def test_a_new_indexer_shows_up_on_the_next_sync(env):
    env.pre()
    run(env, "prowlarr")
    assert env.block()["torznab"] == []
    env.prowlarr.indexers.append({"id": 2, "enable": True, "protocol": "torrent"})
    assert run(env, "prowlarr").status == "ok"
    assert len(env.block()["torznab"]) == 1


def test_unlink_empties_only_what_the_link_owned(env):
    env.pre()
    for p in ("qbittorrent", "sonarr"):
        run(env, p)
    rows = [r for r in reconcile.rows(env.rt) if r["consumer"] == "crossseed"]
    link = next(r for r in rows if r["capability"] == "torrent-client")
    assert reconcile.unlink(LinkCtx(env.rt), link) is None
    b = env.block()
    assert b["torrentClients"] == [] and b["action"] == "save"
    assert len(b["sonarr"]) == 1  # untouched
    link = next(r for r in rows if r["capability"] == "arr:tv")
    assert reconcile.unlink(LinkCtx(env.rt), link) is None
    assert env.block()["sonarr"] == []


def test_a_user_file_without_markers_waits_on_the_config_layout_item(env):
    env.file.write_text("module.exports = { action: 'save' };\n", encoding="utf-8")
    assert run(env, "qbittorrent").status == "checklist"
    assert env.text() == "module.exports = { action: 'save' };\n"


def test_link_dirs_follow_the_action(env):
    # cross-seed v6.13.7 logs an error for action "save" with linkDirs set, so linkDirs follow the qbit link
    env.pre()
    assert env.block()["action"] == "save" and env.block()["linkDirs"] == []
    assert run(env, "qbittorrent").status == "ok"
    assert env.block()["action"] == "inject" and env.block()["linkDirs"] == ["/homeserver/data/cross-seeds"]
    (link,) = [r for r in reconcile.rows(env.rt) if r["consumer"] == "crossseed" and r["capability"] == "torrent-client"]
    assert reconcile.unlink(LinkCtx(env.rt), link) is None
    assert env.block()["action"] == "save" and env.block()["linkDirs"] == []


def test_the_client_link_reads_client_torrents_and_unlink_restores_the_mount(env):
    # a fresh qBittorrent has no *.fastresume, so cross-seed refuses torrentDir beside a client
    env.pre()
    b = env.block()
    assert b["useClientTorrents"] is False and b["torrentDir"] == "/torrents"
    assert run(env, "qbittorrent").status == "ok"
    b = env.block()
    assert b["useClientTorrents"] is True and b["torrentDir"] is None
    assert "torrentDir\": null" in env.text()
    (link,) = [r for r in reconcile.rows(env.rt) if r["consumer"] == "crossseed" and r["capability"] == "torrent-client"]
    assert reconcile.unlink(LinkCtx(env.rt), link) is None
    b = env.block()
    assert b["useClientTorrents"] is False and b["torrentDir"] == "/torrents"


def test_a_v1_user_use_client_torrents_cannot_clash_with_the_managed_block(env):
    # the template spreads ``...cs`` over ``...user``, so the block's own value always wins
    v1 = 'module.exports = {\n  apiKey: "' + "k" * 32 + '",\n  useClientTorrents: true,\n  torrentDir: "/x",\n};\n'
    env.file.parent.mkdir(parents=True, exist_ok=True)
    env.file.write_text(v1, encoding="utf-8")
    assert hookctx.run_phase(LinkCtx(env.rt), "crossseed", "configure", mode="install").ok
    text = env.text()
    assert "useClientTorrents: true" in text  # the operator's line is kept in ``user``
    assert env.block()["useClientTorrents"] is False and env.block()["torrentDir"] == "/torrents"
    assert text.index("...user, ...cs") > text.index("useClientTorrents: true")
