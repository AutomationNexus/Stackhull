"""The trio's read-only ``adopt`` hooks."""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import ScopeError, V1App
from stackhull.links.harvest import ConfEditor, qbit_pbkdf2

CONF = "qBittorrent/qBittorrent.conf"
USER_KEY = r"WebUI\Username"
HASH_KEY = r"WebUI\Password_PBKDF2"


def adopt(env, app, **kw):
    v1 = V1App(app, "/old", {}, "sha256:0", **kw)
    return hookctx.run_phase(LinkCtx(env.rt), app, "adopt", v1, mode="adopt")


def put_conf(env, password="right", user="vuser"):
    path = env.dir("qbittorrent") / CONF
    path.parent.mkdir(parents=True)
    conf = ConfEditor("[Preferences]\n")
    conf.set(USER_KEY, user)
    conf.set(HASH_KEY, '"' + qbit_pbkdf2(password) + '"')
    path.write_text(conf.text(), encoding="utf-8")
    return path


@pytest.mark.parametrize("app", ["sonarr", "prowlarr"])
def test_servarr_adopt_stores_the_config_xml_key(pilot, app):
    env = pilot(app)
    (env.dir(app) / "config.xml").write_text("<Config><ApiKey>v1-key-abc</ApiKey></Config>", encoding="utf-8")
    res = adopt(env, app)
    assert res.ok, res.message
    assert env.key(app, "api_key") == "v1-key-abc"
    assert res.value.secrets_adopted == ["api_key"] and not res.value.checklist


@pytest.mark.parametrize("app", ["sonarr", "prowlarr"])
def test_servarr_adopt_without_a_key_leaves_a_checklist_note(pilot, app):
    env = pilot(app)
    before = env.key(app, "api_key")
    res = adopt(env, app)
    assert res.ok and res.value.checklist and not res.value.secrets_adopted
    assert env.key(app, "api_key") == before


def test_qbittorrent_adopt_stores_a_verified_pick_and_the_conf_user(pilot):
    env = pilot("qbittorrent")
    put_conf(env)
    res = adopt(env, "qbittorrent", picked_password="right")
    assert res.ok, res.message
    assert (env.key("qbittorrent", "webui_username"), env.key("qbittorrent", "webui_password")) == ("vuser", "right")
    assert res.value.secrets_adopted == ["webui_username", "webui_password"]


@pytest.mark.parametrize("picked", [None, "wrong"])
def test_qbittorrent_adopt_without_a_verifying_password_returns_the_checklist_note(pilot, picked):
    env = pilot("qbittorrent")
    put_conf(env)
    before = env.key("qbittorrent", "webui_password")
    res = adopt(env, "qbittorrent", picked_password=picked)
    assert res.ok and "reset the qBittorrent password" in res.value.checklist[0]
    assert env.key("qbittorrent", "webui_password") == before and not res.value.secrets_adopted


def test_adopt_mode_refuses_writes(pilot):
    env = pilot("qbittorrent")
    ctx = hookctx.build_context(LinkCtx(env.rt), "qbittorrent", mode="adopt")
    ctx.arm(30)
    with pytest.raises(ScopeError):
        ctx.files.write("config", CONF, "x")
    with pytest.raises(ScopeError):
        ctx.secrets.put("webui_password", "x")
    other = hookctx.build_context(LinkCtx(env.rt), "qbittorrent", mode="install")
    other.arm(30)
    with pytest.raises(ScopeError):
        other.secrets.adopt("webui_password", "x")  # adopt() is for adopt mode only
