"""Adopting a v1 crossseed config.js: the one-time text split into user/cs, or the checklist."""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App
from stackhull.links import crossseed as cfg
from stackhull.links import reconcile
from stackhull.links.reconcile import sync

V1_KEY = "k" * 32
V1 = f"""// my crossseed config
module.exports = {{
  delay: 30, // seconds
  apiKey: "{V1_KEY}",
  torznab: [
    "http://Prowlarr:9696/1/api?apikey=aaaa", // v1 alias
    'http://tracker.example.com/api?apikey=theirs',
  ],
  sonarr: ["http://Sonarr:8989/?apikey=bbbb"],
  radarr: [],
  torrentClients: ["qbittorrent:http://admin:hunter22xyz@Qbittorrent:8080", "qbittorrent:http://u:p@other.example.com:8080"],
  action: "inject",
}};
"""
UNSPLITTABLE = "module.exports = { torznab: makeList(), apiKey: 'x' };\nmodule.exports.extra = 1;\n"


@pytest.fixture
def env(pilot, monkeypatch):
    e = pilot("crossseed", "qbittorrent", "sonarr", "prowlarr")
    monkeypatch.setattr(reconcile, "_restart", lambda st, consumer: None)
    e.file = e.dir("crossseed") / "config.js"
    return e


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "crossseed", name, *args, **kw)


def test_split_user_keeps_comments_and_operator_entries_and_drops_the_linked_apps():
    user = cfg.split_user(V1)
    assert user.startswith("// my crossseed config\nconst user = {")
    assert user.endswith(";") and "module.exports" not in user
    assert "delay: 30, // seconds" in user
    assert "tracker.example.com" in user and "other.example.com" in user
    for gone in ("Prowlarr:9696", "Sonarr:8989", "Qbittorrent:8080", "hunter22xyz"):
        assert gone not in user


def test_configure_splits_a_v1_file_once_and_the_links_fill_the_block(env):
    env.file.write_text(V1, encoding="utf-8")
    assert phase(env, "configure", mode="install").ok
    text = env.file.read_text(encoding="utf-8")
    assert "delay: 30, // seconds" in text and "Qbittorrent:8080" not in text
    assert cfg.parse(text)["torrentClients"] == []
    before = text
    assert phase(env, "configure", mode="install").ok  # the second pass only syncs the key
    assert env.file.read_text(encoding="utf-8").count("const user") == before.count("const user") == 1
    (res,) = [r for r in sync(LinkCtx(env.rt), {"provider": "sonarr"}).results if r.consumer == "crossseed"]
    assert res.status == "ok"
    assert cfg.parse(env.file.read_text(encoding="utf-8"))["sonarr"][0].startswith("http://sonarr:8989/")


def test_an_unsupported_layout_is_left_byte_identical_and_every_link_waits(env):
    env.file.write_text(UNSPLITTABLE, encoding="utf-8")
    assert phase(env, "configure", mode="install").ok
    for provider in ("qbittorrent", "sonarr", "prowlarr"):
        (res,) = [r for r in sync(LinkCtx(env.rt), {"provider": provider}).results if r.consumer == "crossseed"]
        assert res.status == "checklist", (provider, res.status, res.error)
    assert env.file.read_text(encoding="utf-8") == UNSPLITTABLE


def test_adopt_takes_the_literal_key_and_describes_the_split(env):
    env.file.write_text(V1, encoding="utf-8")
    res = phase(env, "adopt", V1App("crossseed", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.value.secrets_adopted == ["api_key"] and res.value.notes and not res.value.checklist
    assert env.rt.secrets.get("crossseed.api_key").reveal() == V1_KEY
    assert env.file.read_text(encoding="utf-8") == V1  # adopt only reads


def test_adopt_of_an_unsplittable_file_raises_the_checklist_and_skips_a_short_key(env):
    env.file.write_text(UNSPLITTABLE, encoding="utf-8")
    res = phase(env, "adopt", V1App("crossseed", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.value.checklist and not res.value.secrets_adopted
    env.file.unlink()
    res = phase(env, "adopt", V1App("crossseed", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.value.checklist
