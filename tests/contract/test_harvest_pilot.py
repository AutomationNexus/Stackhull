"""The pilot's harvest hooks (preseed, readback, rotate) and the secret-hygiene checks."""

from __future__ import annotations

from _links_helpers import LinkCtx
from fakes.qbittorrent import FakeQbit

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App
from stackhull.links.harvest import ConfEditor, qbit_pbkdf2, qbit_verify
from stackhull.render.files import open_subnets

CONF = "qBittorrent/qBittorrent.conf"
OPEN_CORE = (*open_subnets("172.30.0.0/24", "172.30.0.1"), *open_subnets("2001:db8:30::/64", "2001:db8:30::1"))
DECLARED = {
    r"WebUI\Username", r"WebUI\Password_PBKDF2", r"WebUI\Port", r"WebUI\HostHeaderValidation",
    r"WebUI\ReverseProxySupportEnabled", r"Downloads\SavePath", r"WebUI\TrustedReverseProxiesList",
}  # fmt: skip
OPERATOR = {
    r"Session\GlobalMaxRatio": "2.5", r"Session\QueueingSystemEnabled": "true",
    r"BitTorrent\MaxConnecPerTorrent": "100",
}  # fmt: skip


def phase(env, app, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), app, name, *args, **kw)


def test_qbittorrent_preseed_writes_a_conf_the_fake_accepts_at_login(pilot):
    env = pilot("qbittorrent")
    conf_path = env.dir("qbittorrent") / CONF
    res = phase(env, "qbittorrent", "harvest", stage="preseed", mode="install")
    assert res.ok, res.message
    text = conf_path.read_text(encoding="utf-8")
    conf = ConfEditor(text)
    assert conf.get(r"WebUI\Port") == "8080" and conf.get(r"WebUI\Username")
    assert conf.get(r"WebUI\Password_PBKDF2").startswith('"@ByteArray(')
    qb = FakeQbit(conf=lambda: conf_path.read_text(encoding="utf-8"))
    user, pw = env.key("qbittorrent", "webui_username"), env.key("qbittorrent", "webui_password")
    assert qb.handle("POST", "/api/v2/auth/login", {}, f"username={user}&password={pw}".encode())[0] == 204
    assert qb.handle("POST", "/api/v2/auth/login", {}, f"username={user}&password=nope".encode())[0] == 401
    again = phase(env, "qbittorrent", "harvest", stage="preseed", mode="install")  # nothing to change
    assert again.ok and conf_path.read_text(encoding="utf-8") == text


def test_qbittorrent_preseed_trusts_the_bridge_subnets_as_reverse_proxies(pilot):
    env = pilot("qbittorrent")
    s = env.rt.settings
    # as `cs setup` leaves it: subnets recorded, gateways not (the network is created on each subnet's first address)
    net = s.network.model_copy(update={"v4_subnet": "198.51.100.0/24", "v4_gateway": None,
                                       "v6_subnet": "2001:db8:cafe::/64", "v6_gateway": None})  # fmt: skip
    env.rt.settings = s.model_copy(update={"network": net})
    assert phase(env, "qbittorrent", "harvest", stage="preseed", mode="install").ok
    conf = ConfEditor((env.dir("qbittorrent") / CONF).read_text(encoding="utf-8"))
    # neither gateway is trusted, recorded or not
    want = (*open_subnets("198.51.100.0/24", "198.51.100.1"), *open_subnets("2001:db8:cafe::/64", "2001:db8:cafe::1"))
    assert conf.get(r"WebUI\TrustedReverseProxiesList") == ";".join(want)
    assert "198.51.100.0/24" not in want and "2001:db8:cafe::/64" not in want
    assert conf.get(r"WebUI\ReverseProxySupportEnabled") == "true"


def test_qbittorrent_rotate_writes_the_new_hash_over_the_old_one(pilot):
    env = pilot("qbittorrent")
    conf_path = env.dir("qbittorrent") / CONF
    conf_path.parent.mkdir(parents=True)
    old = ConfEditor("[Preferences]\n")
    old.set(r"WebUI\Port", "9999")
    old.set(r"WebUI\Password_PBKDF2", '"' + qbit_pbkdf2("old-password") + '"')
    conf_path.write_text(old.text(), encoding="utf-8")
    res = phase(env, "qbittorrent", "harvest", stage="rotate", mode="install")
    assert res.ok, res.message
    conf = ConfEditor(conf_path.read_text(encoding="utf-8"))
    assert qbit_verify(env.key("qbittorrent", "webui_password"), conf.get(r"WebUI\Password_PBKDF2"))
    assert not qbit_verify("old-password", conf.get(r"WebUI\Password_PBKDF2"))
    assert conf.get(r"WebUI\Username") == env.key("qbittorrent", "webui_username")
    assert conf.get(r"WebUI\Port") == "9999"  # rotate touches only the credentials


def test_an_existing_hash_with_no_stored_password_fails_with_the_hint(pilot):
    env = pilot("qbittorrent")
    conf_path = env.dir("qbittorrent") / CONF
    conf_path.parent.mkdir(parents=True)
    other = ConfEditor("[Preferences]\n")
    other.set(r"WebUI\Password_PBKDF2", '"' + qbit_pbkdf2("operator-secret") + '"')
    conf_path.write_text(other.text(), encoding="utf-8")
    res = phase(env, "qbittorrent", "harvest", stage="preseed", mode="install")
    assert not res.ok and "reset it (Credentials)" in res.message
    assert conf_path.read_text(encoding="utf-8") == other.text()  # never overwritten


def test_hook_writes_stay_inside_the_declared_key_set(pilot):
    """Preseed writes only the declared ``WebUI``/``Downloads`` keys, ``configure`` only creates
    the missing categories, turns ``auto_tmm_enabled`` on and records Traefik's subnets as reverse proxies
    and ``adopt`` never touches the conf.
    The operator's unrelated performance keys are byte-identical throughout.

    The AutoRun slot is pinned the same way in ``test_qbittorrent_webhook_sink.py``: right after a
    sync the fake's whole ``prefs`` dict is ``{"autorun_enabled", "autorun_program"}``.
    """
    env = pilot("qbittorrent")
    path = env.dir("qbittorrent") / CONF
    path.parent.mkdir(parents=True)
    seed = ConfEditor("[Preferences]\n")
    for key, value in OPERATOR.items():
        seed.set(key, value)
    path.write_text(seed.text(), encoding="utf-8")

    assert phase(env, "qbittorrent", "harvest", stage="preseed", mode="install").ok
    text = path.read_text(encoding="utf-8")
    conf = ConfEditor(text)
    during = [ln.partition("=")[0] for ln in conf.lines if "=" in ln]
    assert set(during) == set(OPERATOR) | DECLARED  # nothing outside the declared set was added
    assert [f"{k}={v}" for k, v in OPERATOR.items()] == [f"{k}={conf.get(k)}" for k in OPERATOR]
    assert (conf.get(r"WebUI\Port"), conf.get(r"WebUI\HostHeaderValidation")) == ("8080", "false")
    assert (conf.get(r"WebUI\ReverseProxySupportEnabled"), conf.get(r"Downloads\SavePath")) == ("true", "/homeserver/data/torrents/")

    cats = env.rt.settings.media.categories
    assert phase(env, "qbittorrent", "configure", mode="reconcile").ok
    assert env.qb.categories == {c: f"/homeserver/data/torrents/{c}" for c in cats}  # categories only, never a save path edit
    # one createCategory per missing category, one setPreferences for TMM, one for the reverse-proxy pair
    assert env.qb.writes == len(cats) + 2
    assert env.qb.prefs == {"autorun_enabled": False, "autorun_program": "", "auto_tmm_enabled": True,
                            "web_ui_reverse_proxy_enabled": True,
                            "web_ui_reverse_proxies_list": ";".join(OPEN_CORE)}  # fmt: skip

    before = path.read_bytes()
    v1 = V1App("qBittorrent", "/old", {}, "sha256:0", picked_password=env.key("qbittorrent", "webui_password"))
    res = phase(env, "qbittorrent", "adopt", v1, mode="adopt")
    assert res.ok and res.value.secrets_adopted == ["webui_username", "webui_password"]
    assert path.read_bytes() == before  # adopt reads the conf and writes only secrets


def test_servarr_readback_adopts_the_config_xml_key_on_401(pilot):
    env = pilot("sonarr")
    (env.dir("sonarr") / "config.xml").write_text("<Config><ApiKey>disk-key-123</ApiKey></Config>", encoding="utf-8")
    env.sonarr.key = "disk-key-123"  # the app kept the key from its own file
    res = phase(env, "sonarr", "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    assert env.key("sonarr", "api_key") == "disk-key-123"


def test_servarr_readback_with_a_working_key_changes_nothing(pilot):
    env = pilot("sonarr")
    before = env.key("sonarr", "api_key")
    assert phase(env, "sonarr", "harvest", stage="readback", mode="install").ok
    assert env.key("sonarr", "api_key") == before


def test_servarr_readback_with_no_usable_key_fails(pilot):
    env = pilot("sonarr")
    env.sonarr.key = "something-else"
    res = phase(env, "sonarr", "harvest", stage="readback", mode="install")
    assert not res.ok and res.error.reason == "Re-harvest key"


def test_servarr_preseed_adopts_an_existing_config_xml_key(pilot):
    env = pilot("sonarr")
    for n in ("api_key", "ui_password"):
        env.rt.secrets.delete(f"sonarr.{n}")
    (env.dir("sonarr") / "config.xml").write_text("<Config><ApiKey>existing-key</ApiKey></Config>", encoding="utf-8")
    assert phase(env, "sonarr", "harvest", stage="preseed", mode="install").ok
    assert env.key("sonarr", "api_key") == "existing-key"
    assert len(env.key("sonarr", "ui_password")) >= 20


def test_servarr_rotate_writes_the_new_key_into_config_xml(pilot):
    env = pilot("sonarr")
    xml = env.dir("sonarr") / "config.xml"
    xml.write_text("<Config><Port>8989</Port><ApiKey>old</ApiKey></Config>", encoding="utf-8")
    assert phase(env, "sonarr", "harvest", stage="rotate", mode="install").ok
    text = xml.read_text(encoding="utf-8")
    assert f"<ApiKey>{env.key('sonarr', 'api_key')}</ApiKey>" in text and "<Port>8989</Port>" in text
