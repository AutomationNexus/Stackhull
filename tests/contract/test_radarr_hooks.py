"""Radarr's hooks against the in-process fakes (Forms login, the qBittorrent client, adopt)."""

from __future__ import annotations

from pathlib import Path

import json

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import ManagedRef, V1App
from stackhull.links.reconcile import sync, unlink



BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def phase(env, app, name, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), app, name, **kw)


def manifest(app):
    return load_manifest(BUNDLED / app / "app.yml")


def evaluate_login_check(check, status, location=None):
    """``on`` when the status is expected (and a 3xx Location matches), ``off`` for another 2xx."""
    if status is None:
        return "unknown"
    ok = any(str(e) == str(status) or (isinstance(e, str) and e.endswith("xx") and e[0] == str(status)[0])
             for e in check.expect)  # fmt: skip
    if ok and (check.location is None or (location and check.location in location)):
        return "on"
    return "off" if 200 <= status < 300 else "unknown"


def test_login_check_answers_on_off_unknown():
    check = manifest("radarr").login_check
    assert (check.path, check.location) == ("/", "/login") and check.expect == ("3xx",)
    assert evaluate_login_check(check, 302, "/login") == "on"
    assert evaluate_login_check(check, 200) == "off"  # login disabled for local addresses
    assert evaluate_login_check(check, 302, "/elsewhere") == "unknown"
    assert evaluate_login_check(check, None) == "unknown"


def test_preseed_env_name_and_snapshot_rules():
    m = manifest("radarr")
    secrets = {s.name: s for s in m.secrets}
    assert secrets["api_key"].env == "RADARR__AUTH__APIKEY" and secrets["api_key"].harvest == "preseed"
    assert secrets["ui_password"].harvest == "preseed" and m.own_login
    assert "config/logs.db*" in m.snapshot.exclude and m.snapshot.sqlite == ("config/radarr.db",)


def test_first_sync_creates_the_qbit_client_with_the_movie_category_and_matches_the_golden(pilot):
    env = pilot("radarr", "qbittorrent")
    assert [r.status for r in run(env).results] == ["ok"]
    (entry,) = env.radarr.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert entry["name"] == "Qbittorrent (CS)"
    assert (fields["host"], fields["port"], fields["movieCategory"]) == ("qbittorrent", 8080, "radarr")
    assert fields["username"] == env.key("qbittorrent", "webui_username")
    assert_literal_secret(fields["password"])
    assert fields["password"] == env.key("qbittorrent", "webui_password")
    assert env.qb.categories["radarr"] == "/homeserver/data/torrents/radarr"
    golden("radarr_downloadclient_post", {**entry, "fields": [
        {**f, "value": "<password>" if f["name"] == "password" else f["value"]} for f in entry["fields"]]})


def test_the_category_field_is_read_from_the_schema_not_guessed(pilot):
    env = pilot("radarr", "qbittorrent")
    for f in env.radarr.schema[0]["fields"]:  # a renamed field in a future release
        f["name"] = {"movieCategory": "videoCategory"}.get(f["name"], f["name"])
    run(env)
    assert env.radarr.value(1, "videoCategory") == "radarr"


def test_a_schema_with_two_category_fields_is_a_link_failure(pilot):
    env = pilot("radarr", "qbittorrent")
    env.radarr.schema[0]["fields"].append({"name": "otherCategory", "value": None})
    assert run(env).results[0].status == "error" and env.radarr.writes == 0


def test_second_sync_makes_zero_writes(pilot):
    env = pilot("radarr", "qbittorrent")
    run(env)
    before = (env.radarr.writes, env.qb.writes)
    assert run(env).writes_total == 0 and (env.radarr.writes, env.qb.writes) == before


def test_an_operator_client_is_exists_unmanaged(pilot):
    env = pilot("radarr", "qbittorrent")
    env.radarr.add("My qBit", "QBittorrent", host="192.168.1.5")
    assert run(env).results[0].status == "exists-unmanaged" and env.radarr.writes == 0


def test_unlink_deletes_only_the_managed_client(pilot):
    env = pilot("radarr", "qbittorrent")
    run(env)
    mine = env.radarr.add("Other", "QBittorrent")["id"]
    link = rows(env.rt)[0]
    assert ManagedRef(**json.loads(link["managed_refs_json"])[0]).name == "Qbittorrent (CS)"
    assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.radarr.items) == [mine]


def test_configure_forms_required_for_all_addresses_and_password_only_when_needed(pilot):
    env = pilot("radarr")
    assert phase(env, "radarr", "configure", mode="reconcile").ok
    assert env.radarr.host["authenticationMethod"] == "forms"
    assert env.radarr.host["authenticationRequired"] == "enabled"
    (put,) = env.radarr.host_puts
    assert put["username"] == "admin" and put["password"] == env.key("radarr", "ui_password")
    env.radarr.host["username"] = "admin"
    assert phase(env, "radarr", "configure", mode="reconcile").writes == 0 and len(env.radarr.host_puts) == 1
    assert phase(env, "radarr", "configure", mode="reconcile", stage="rotate").ok
    assert env.radarr.host_puts[-1]["password"] == env.key("radarr", "ui_password")


def test_readback_falls_back_to_config_xml_and_rotate_writes_the_key(pilot):
    env = pilot("radarr")
    (env.dir("radarr") / "config.xml").write_text("<Config><ApiKey>disk-key-9</ApiKey></Config>", encoding="utf-8")
    env.radarr.key = "disk-key-9"
    assert phase(env, "radarr", "harvest", stage="readback", mode="install").ok
    assert env.key("radarr", "api_key") == "disk-key-9"
    assert phase(env, "radarr", "harvest", stage="rotate", mode="install").ok
    assert f"<ApiKey>{env.key('radarr', 'api_key')}</ApiKey>" in (env.dir("radarr") / "config.xml").read_text("utf-8")


@pytest.mark.parametrize("xml, adopted", [("<Config><ApiKey>v1-key</ApiKey></Config>", ["api_key"]), (None, [])])
def test_adopt_reads_the_v1_key_or_leaves_a_checklist_note(pilot, xml, adopted):
    env = pilot("radarr")
    if xml:
        (env.dir("radarr") / "config.xml").write_text(xml, encoding="utf-8")
    res = hookctx.run_phase(LinkCtx(env.rt), "radarr", "adopt", V1App("radarr", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.value.secrets_adopted == adopted
    assert bool(res.value.checklist) is (not adopted)
