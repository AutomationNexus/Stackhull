"""SABnzbd's preseeded ``sabnzbd.ini``, host whitelist, seeded login, categories and verdicts, against ``FakeSab``.

Every answer the fake gives is one the pinned ``5.1.3-ls284`` image gave in a smoke run (see ``fakes/sabnzbd.py``). The
facts the hooks stand on: SABnzbd skips its hostname check while a login is set, so the whitelist protects a login-less
instance and every arr still reaches it as ``sabnzbd``; ``local_ranges`` does not skip the login (the smoke saw a range
that held the client still answer 303 to ``/login/``); a wrong key is a plain-text 403, not a JSON 200.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from _links_helpers import LinkCtx
from fakes.sabnzbd import STOCK

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import credentials_verify as cv
from stackhull.lifecycle import hookctx
from stackhull.links import formats
from stackhull.links.formats import ini_get
from stackhull.updates import versions

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
CATEGORIES = ["tv-sonarr", "radarr", "whisparr", "lidarr"]  # the stock ``media.categories``


def phase(env, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "sabnzbd", name, **kw)


def ini(env):
    return env.dir("sabnzbd") / "sabnzbd.ini"


def text(env):
    return ini(env).read_text(encoding="utf-8")


def put(env, body):
    ini(env).parent.mkdir(parents=True, exist_ok=True)
    ini(env).write_text(body, encoding="utf-8")


def misc(env, key):
    return ini_get(text(env), "misc", key)


def whitelist(env):
    return [x.strip() for x in (misc(env, "host_whitelist") or "").split(",") if x.strip()]


def preseed(env):
    res = phase(env, "harvest", stage="preseed", mode="install")
    assert res.ok, res.message
    return res


def configure(env):
    res = phase(env, "configure", mode="reconcile")
    assert res.ok, res.message
    return res


def stops(env):
    return len([c for c in env.rt.docker.calls if c.method == "stop_container"])


def usenet(env):
    return Path(env.rt.settings.paths.data_root) / "usenet"


def no_domain(env):
    edge = env.rt.settings.edge.model_copy(update={"domain": None})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge})


def with_domain(env, domain):
    edge = env.rt.settings.edge.model_copy(update={"domain": domain})
    env.rt.settings = env.rt.settings.model_copy(update={"edge": edge})


def _in_use(env):
    return env.rt.secrets.meta("sabnzbd.ui_password").in_use


# -- the manifest ----------------------------------------------------------------------------------------------------


def test_manifest_pins_the_image_has_no_vpn_and_provides_usenet_client_without_a_path():
    m = load_manifest(BUNDLED / "sabnzbd" / "app.yml")
    main = m.containers.main
    assert (main.image, main.tag, main.web_port, main.runs_as) == ("lscr.io/linuxserver/sabnzbd", "5.1.3-ls284", 8080, "lsio")
    assert m.group == "downloads" and "vpn" not in m.capabilities  # 8080 would clash with qBittorrent's on the shared VPN
    assert [(str(p.capability), p.port, p.path) for p in m.provides] == [("usenet-client", 8080, None),
                                                                         ("metrics", 9707, "/metrics")]
    assert (m.health.http.path, tuple(m.health.http.expect)) == ("/api?mode=version&output=json", (200,))


def test_manifest_login_is_its_own_by_default_and_the_api_stays_open_for_the_arrs():
    m = load_manifest(BUNDLED / "sabnzbd" / "app.yml")
    assert (m.auth.default, m.auth_allowed, m.auth.bypass_paths) == ("app", ("app", "sso+bypass"), ("/api",))
    assert m.own_login and m.login_check is not None and m.login_check.path == "/" and m.login_check.location == "/login/"
    assert tuple(m.login_check.expect) == ("3xx",)


def test_manifest_secrets_are_preseeded_and_only_the_password_rotates():
    m = load_manifest(BUNDLED / "sabnzbd" / "app.yml")
    by = {s.name: s for s in m.secrets}
    assert set(by) == {"api_key", "ui_password"} and all(s.harvest == "preseed" for s in by.values())
    assert by["api_key"].rotatable is False and by["api_key"].env is None and by["ui_password"].rotatable is not False
    assert m.snapshot.sqlite == ("config/admin/history1.db",) and "config/logs" in m.snapshot.exclude
    assert [c.id for c in m.checklist] == ["usenet-provider"]


def test_manifest_update_series_blocks_a_new_major_and_ignores_the_unstable_tags():
    main = load_manifest(BUNDLED / "sabnzbd" / "app.yml").containers.main
    assert main.update.scheme == "semver" and [b.from_below for b in main.update.blocks] == ["6.0.0"]
    now = versions.parse(main.tag, main.update.scheme, main.update.series)
    assert now is not None and now.parts[:3] == (5, 1, 3)
    assert re.fullmatch(main.update.series, "5.1.4-ls284") and not re.fullmatch(main.update.series, "unstable-5.2.0")
    assert versions.newest(["unstable-5.2.0", "5.1.3-ls284", "latest"], now, main.update.scheme, main.update.series) is None


# -- the preseed -----------------------------------------------------------------------------------------------------


def test_preseed_writes_key_login_folders_and_the_whitelist_before_the_first_start(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    assert misc(env, "api_key") == env.key("sabnzbd", "api_key")
    assert (misc(env, "username"), misc(env, "password")) == ("admin", env.key("sabnzbd", "ui_password"))
    assert misc(env, "download_dir") == "/homeserver/data/usenet/incomplete"
    assert misc(env, "complete_dir") == "/homeserver/data/usenet/complete"
    assert misc(env, "inet_exposure") == "4"  # external traffic is admitted, and every client still signs in
    assert whitelist(env) == ["sabnzbd", "sabnzbd:8080", "sabnzbd.example.com"]
    assert (usenet(env) / "complete").is_dir() and (usenet(env) / "incomplete").is_dir()
    assert "[misc]" in text(env) and "local_ranges" not in text(env)  # the account is the only thing that guards the UI
    if os.name == "posix":
        # the ini holds the UI password and the API key, so not 0664; the app (911:911) still
        # owns it and writes it itself
        assert (ini(env).stat().st_mode & 0o777) == 0o660


def test_domain_exposure_allows_external_access_and_still_asks_for_the_login(pilot):
    """Traefik sets ``X-Forwarded-For`` to the real client: SABnzbd's own default (0) answers 403 to a public one."""
    env = pilot("sabnzbd")
    external, local = {"X-Forwarded-For": "203.0.113.9"}, {"X-Forwarded-For": "10.0.0.5"}
    status, _headers, body = env.sab.handle("GET", "/", external, b"")
    assert status == 403 and b"External internet access denied" in body  # the stock setting, before the preseed
    preseed(env)
    env.sab.inet_exposure = int(misc(env, "inet_exposure") or 0)  # what the pinned app would read from the ini
    for headers in (external, local):  # 4 admits the external client and still demands the sign-in from both
        status, got, _body = env.sab.handle("GET", "/", headers, b"")
        assert (status, dict(got)["Location"]) == (303, "/login/")
    env.sab.inet_exposure = 5  # 5 skips the sign-in for a local client: the login probe would then see an open UI
    assert env.sab.handle("GET", "/", local, b"")[0] == 200
    assert env.sab.handle("GET", "/", external, b"")[0] == 303


def test_preseed_leaves_an_inet_exposure_the_operator_set_alone(pilot):
    env = pilot("sabnzbd")
    for mine in ("0", "3"):
        put(env, f"[misc]\napi_key = disk-key\nusername = me\npassword = theirs\ninet_exposure = {mine}\n")
        preseed(env)
        assert misc(env, "inet_exposure") == mine


def test_configure_repairs_a_broken_zero_exposure_and_leaves_any_other_value_alone(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, re.sub(r"(?m)^inet_exposure = .*$", "inet_exposure = 0", text(env)))
    configure(env)  # an install that predates the preseed kept the stock 0 and got a 403 after the upgrade
    assert misc(env, "inet_exposure") == "4"
    for mine in ("1", "3", "5", "7"):
        put(env, re.sub(r"(?m)^inet_exposure = .*$", f"inet_exposure = {mine}", text(env)))
        configure(env)
        assert misc(env, "inet_exposure") == mine  # the operator's or SABnzbd's own value is never overwritten


def test_preseed_without_a_domain_whitelists_only_the_cs_alias_and_its_port(pilot):
    env = pilot("sabnzbd")
    no_domain(env)
    preseed(env)
    assert whitelist(env) == ["sabnzbd", "sabnzbd:8080"]


def test_preseed_twice_changes_nothing_and_keeps_what_the_operator_set(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    first = text(env)
    again = preseed(env)
    assert text(env) == first and not again.files_changed
    mine = first.replace("download_dir = /homeserver/data/usenet/incomplete", "download_dir = /homeserver/data/elsewhere")
    mine = mine.replace("host_whitelist = ", "host_whitelist = nas.lan, ")
    put(env, mine)
    preseed(env)
    assert misc(env, "download_dir") == "/homeserver/data/elsewhere"
    assert whitelist(env) == ["nas.lan", "sabnzbd", "sabnzbd:8080", "sabnzbd.example.com"]  # added to, never reordered away


def test_preseed_keeps_an_api_key_and_an_account_that_are_already_on_disk(pilot):
    env = pilot("sabnzbd")
    put(env, "[misc]\napi_key = disk-key\nusername = me\npassword = theirs\n")
    preseed(env)
    assert (misc(env, "api_key"), misc(env, "username"), misc(env, "password")) == ("disk-key", "me", "theirs")
    assert env.key("sabnzbd", "api_key") == "disk-key"  # the store follows the key SABnzbd holds


def test_preseed_makes_only_the_missing_usenet_folders_and_never_the_data_root(pilot, tmp_path):
    env = pilot("sabnzbd")
    (usenet(env) / "complete").mkdir(parents=True)  # an older host with one of the two
    marker = usenet(env) / "complete" / "keep.txt"
    marker.write_text("x", encoding="utf-8")
    preseed(env)
    assert marker.is_file() and (usenet(env) / "incomplete").is_dir()
    gone = pilot("sabnzbd")
    paths = gone.rt.settings.paths.model_copy(update={"data_root": str(tmp_path / "no-such-mount")})
    gone.rt.settings = gone.rt.settings.model_copy(update={"paths": paths})
    res = phase(gone, "harvest", stage="preseed", mode="install")
    assert not res.ok and "usenet" in res.message and not (tmp_path / "no-such-mount").exists()


def test_preseed_with_a_file_where_usenet_belongs_fails_and_names_the_path(pilot):
    env = pilot("sabnzbd")
    usenet(env).write_text("not a directory", encoding="utf-8")
    res = phase(env, "harvest", stage="preseed", mode="install")
    assert not res.ok and "download folders" in res.message and "usenet" in res.message
    assert not ini(env).exists()  # nothing half-written


# -- configure: whitelist follows the domain, login, categories -------------------------------------------------------


def test_configure_on_a_preseeded_ini_changes_nothing_and_never_restarts_the_app(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    before = text(env)
    first = configure(env)
    assert text(env) == before and stops(env) == 0 and not first.files_changed and not first.cycled
    assert first.writes == 4  # the four categories; get_cats is a read and is not counted
    again = configure(env)
    assert again.writes == 0 and not again.files_changed and stops(env) == 0


def test_a_domain_change_adds_the_new_name_at_configure_keeps_the_old_one_and_restarts_once(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    configure(env)
    with_domain(env, "other.test")
    res = configure(env)
    assert whitelist(env) == ["sabnzbd", "sabnzbd:8080", "sabnzbd.example.com", "sabnzbd.other.test"]
    assert res.cycled and stops(env) == 1
    configure(env)
    assert stops(env) == 1 and len(whitelist(env)) == 4  # a second run adds nothing


def test_the_domain_arriving_after_a_domainless_install_reaches_the_whitelist_at_configure(pilot):
    env = pilot("sabnzbd")
    no_domain(env)
    preseed(env)
    assert whitelist(env) == ["sabnzbd", "sabnzbd:8080"]
    with_domain(env, "example.com")
    configure(env)
    assert whitelist(env) == ["sabnzbd", "sabnzbd:8080", "sabnzbd.example.com"]


def test_whitelist_names_are_matched_without_case_and_the_operators_own_stay(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, text(env).replace("sabnzbd.example.com", '"SABnzbd.Example.com", nas.lan'))
    configure(env)
    names = [n.strip('"').lower() for n in whitelist(env)]
    assert names.count("sabnzbd.example.com") == 1 and "nas.lan" in names


def test_configure_creates_one_category_per_media_category_and_a_second_run_writes_nothing(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    assert env.sab.categories == STOCK
    configure(env)
    assert env.sab.categories == STOCK + CATEGORIES and env.sab.writes == 4
    assert all(c["dir"] == c["name"] for c in env.sab.set_configs)  # one folder per category under complete/
    configure(env)
    assert env.sab.writes == 4 and len(env.sab.set_configs) == 4


def test_a_category_that_exists_is_left_alone_and_an_unsafe_name_is_never_sent(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    env.sab.categories.append("Radarr")  # the operator made it with another case
    media = env.rt.settings.media.model_copy(update={"categories": ["tv-sonarr", "radarr", "bad name", "x&mode=queue", "ok_1.2"]})
    env.rt.settings = env.rt.settings.model_copy(update={"media": media})
    configure(env)
    assert [c["name"] for c in env.sab.set_configs] == ["tv-sonarr", "ok_1.2"]


def test_configure_never_sends_the_api_key_in_a_url(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    configure(env)
    assert env.sab.requests and not any("apikey" in path for _m, path in env.sab.requests)  # the key stays in a POST body
    assert {m for m, path in env.sab.requests if path.startswith("/api") and "mode=version" not in path} == {"POST"}


def test_a_cleared_login_is_seeded_again_at_configure(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, re.sub(r"(?m)^password = .*$", "password = ", text(env)))
    res = configure(env)
    assert misc(env, "password") == env.key("sabnzbd", "ui_password") and misc(env, "username") == "admin"
    assert res.cycled and stops(env) == 1


def test_an_operators_own_password_is_kept_and_the_stored_value_is_not_in_use(pilot):
    env = pilot("sabnzbd")
    put(env, "[misc]\napi_key = sabnzbd-api_key-value\nusername = me\npassword = theirs\n")
    env.rt.secrets.generate("sabnzbd.ui_password", kind="password", owner_app="sabnzbd")  # an unconfirmed value
    configure(env)
    assert (misc(env, "username"), misc(env, "password")) == ("me", "theirs") and _in_use(env) is False


def test_the_stored_password_counts_as_in_use_once_it_is_the_login(pilot):
    env = pilot("sabnzbd")
    env.rt.secrets.generate("sabnzbd.ui_password", kind="password", owner_app="sabnzbd")
    preseed(env)
    configure(env)
    assert _in_use(env) is True and env.rt.secrets.meta("sabnzbd.api_key").in_use is True


def test_configure_follows_an_api_key_made_in_sabnzbd(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, text(env).replace(f"api_key = {env.key('sabnzbd', 'api_key')}", "api_key = made-in-sab"))
    env.sab.key = "made-in-sab"
    configure(env)
    assert env.key("sabnzbd", "api_key") == "made-in-sab" and env.sab.categories == STOCK + CATEGORIES
    assert misc(env, "api_key") == "made-in-sab"  # the file was not overwritten with the stored one


def test_configure_puts_a_missing_api_key_back_from_the_store(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, re.sub(r"(?m)^api_key = .*$", "api_key = ", text(env)))
    configure(env)
    assert misc(env, "api_key") == env.key("sabnzbd", "api_key")


def test_a_refused_key_is_a_failed_configure_not_a_silent_skip(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    env.sab.key = "another-key"  # the running app does not hold the key in its ini (a stale process)
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and env.sab.writes == 0


def test_configure_waits_for_the_ini_and_a_missing_one_fails(pilot, monkeypatch):
    env = pilot("sabnzbd")
    now = [0.0]
    monkeypatch.setattr(formats, "_clock", lambda: now.__setitem__(0, now[0] + 30.0) or now[0])  # the wait runs out at once
    monkeypatch.setattr(formats, "_sleep", lambda _s: None)
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "sabnzbd.ini is not there yet" in res.message and not ini(env).exists()


# -- readback and rotate ---------------------------------------------------------------------------------------------


def test_readback_stores_the_key_on_disk_and_leaves_the_account(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    put(env, text(env).replace(f"api_key = {env.key('sabnzbd', 'api_key')}", "api_key = disk-key"))
    assert phase(env, "harvest", stage="readback", mode="install").ok
    assert env.key("sabnzbd", "api_key") == "disk-key"
    assert misc(env, "password") == env.key("sabnzbd", "ui_password")


def test_rotate_writes_the_new_password_and_leaves_the_key_and_the_other_settings(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    before_key, before_dirs = misc(env, "api_key"), (misc(env, "download_dir"), whitelist(env))
    env.rt.secrets.set("sabnzbd.ui_password", "rotated-pw", kind="password", owner_app="sabnzbd")
    assert phase(env, "harvest", stage="rotate", mode="install").ok
    assert misc(env, "password") == "rotated-pw" and misc(env, "username") == "admin"
    assert misc(env, "api_key") == before_key and (misc(env, "download_dir"), whitelist(env)) == before_dirs


def test_rotate_names_the_account_when_the_ini_has_none(pilot):
    env = pilot("sabnzbd")
    put(env, "[misc]\napi_key = k\n")
    env.rt.secrets.set("sabnzbd.ui_password", "rotated-pw", kind="password", owner_app="sabnzbd")
    assert phase(env, "harvest", stage="rotate", mode="install").ok
    assert (misc(env, "username"), misc(env, "password")) == ("admin", "rotated-pw")


# -- verify_credentials ----------------------------------------------------------------------------------------------


def verdicts(env):
    out = phase(env, "verify_credentials").value
    return {k: (v.state, v.reason, v.status) for k, v in out.items()}


def test_verify_accepts_the_stored_key_and_the_stored_login(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    assert verdicts(env) == {"api_key": ("accepted", "api key accepted", 200), "ui_password": ("accepted", "login accepted", 303)}


def test_verify_rejects_a_key_the_app_calls_incorrect_by_its_plain_text_403(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    env.sab.key = "someone-else"
    assert verdicts(env)["api_key"] == ("rejected", "api key refused", 403)


def test_verify_rejects_a_password_when_the_login_page_comes_back(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    env.sab.creds = ("admin", "not-the-stored-one")
    assert verdicts(env)["ui_password"] == ("rejected", "login refused", 200)


def test_verify_says_unknown_when_the_ini_has_no_login_and_for_a_403_without_the_known_wording(pilot):
    env = pilot("sabnzbd")
    put(env, "[misc]\napi_key = sabnzbd-api_key-value\n")
    assert verdicts(env)["ui_password"] == ("unknown", "auth disabled", None)
    original = env.sab._api
    env.sab._api = lambda q: (403, [], b"Forbidden")  # a proxy or another SABnzbd wording: no verdict
    assert verdicts(env)["api_key"][0] == "unknown"
    env.sab._api = original


def test_verify_through_the_job_sets_in_use_and_leaks_no_value(pilot):
    env = pilot("sabnzbd")
    preseed(env)
    ctx = LinkCtx(env.rt)
    rows = cv.run_verify(ctx, "sabnzbd")
    assert {r["name"]: r["verdict"] for r in rows} == {"api_key": "accepted", "ui_password": "accepted"}
    assert env.rt.secrets.meta("sabnzbd.ui_password").in_use is True
    blob = ctx.text + repr(rows)
    for name in ("api_key", "ui_password"):
        assert env.key("sabnzbd", name) not in blob
