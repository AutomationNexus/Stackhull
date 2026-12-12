"""Sonarr, radarr, lidarr and whisparr <- sabnzbd (``usenet-client``) against the in-process fakes.

The consumer hooks differ only in the category each one asks for; the field that carries it (``tvCategory``,
``movieCategory``, ``musicCategory``) is read from the app's own ``downloadclient/schema``, never guessed. The Sonarr
field names were captured from the pinned image in a smoke run; the other three schemas are modelled on it.
"""

from __future__ import annotations

import json

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink

# consumer -> (category field in its Sabnzbd schema, the SAB category it asks for)
CONSUMERS = {
    "sonarr": ("tvCategory", "tv-sonarr"),
    "radarr": ("movieCategory", "radarr"),
    "lidarr": ("musicCategory", "lidarr"),
    "whisparr": ("movieCategory", "whisparr"),
}
APPS = sorted(CONSUMERS)


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def seeded(pilot, *apps):
    """A pilot with SABnzbd's ini written the way the install writes it (the provider's configure waits for it)."""
    env = pilot("sabnzbd", *apps)
    res = hookctx.run_phase(LinkCtx(env.rt), "sabnzbd", "harvest", stage="preseed", mode="install")
    assert res.ok, res.message
    return env


def fields(entry):
    return {f["name"]: f["value"] for f in entry["fields"]}


def sab_links(env):
    return [r for r in rows(env.rt) if r["capability"] == "usenet-client"]


@pytest.mark.parametrize("app", APPS)
def test_first_sync_creates_the_managed_client_with_the_right_category_field_and_the_literal_key(pilot, app):
    field, category = CONSUMERS[app]
    env = seeded(pilot, app)
    report = run(env)
    assert [r.status for r in report.results] == ["ok"], [r.error for r in report.results]
    fake = getattr(env, app)
    assert fake.names() == ["SABnzbd (CS)"]
    (entry,) = fake.items.values()
    got = fields(entry)
    assert (got["host"], got["port"], got["useSsl"], got[field]) == ("sabnzbd", 8080, False, category)
    assert_literal_secret(got["apiKey"])
    assert got["apiKey"] == env.key("sabnzbd", "api_key")
    assert entry["implementation"] == "Sabnzbd" and entry["enable"] is True
    assert category in env.sab.categories  # the provider's configure made it before the arr's own test could ask


@pytest.mark.parametrize("app", APPS)
def test_second_sync_makes_zero_writes_in_either_app(pilot, app):
    env = seeded(pilot, app)
    run(env)
    before = (getattr(env, app).writes, env.sab.writes)
    again = run(env)
    assert again.writes_total == 0 and (getattr(env, app).writes, env.sab.writes) == before


def test_the_sonarr_post_matches_its_golden_with_the_key_masked(pilot):
    env = seeded(pilot, "sonarr")
    run(env)
    (entry,) = env.sonarr.items.values()
    golden("sonarr_downloadclient_sab_post", {**entry, "fields": [
        {**f, "value": "<apiKey>" if f["name"] == "apiKey" else f["value"]} for f in entry["fields"]]})


@pytest.mark.parametrize("app", APPS)
def test_one_sync_lays_down_the_sab_categories_of_all_four_arrs(pilot, app):
    env = seeded(pilot, app)
    run(env)
    assert {"tv-sonarr", "radarr", "whisparr", "lidarr"} <= set(env.sab.categories)  # media.categories, not just this arr's


@pytest.mark.parametrize("app", APPS)
def test_a_category_missing_from_media_categories_is_a_refused_link_and_no_entry(pilot, app):
    env = seeded(pilot, app)
    media = env.rt.settings.media.model_copy(update={"categories": ["something-else"]})
    env.rt.settings = env.rt.settings.model_copy(update={"media": media})  # a host whose stored list never got the arr's
    (row,) = run(env).results
    assert row.status == "error" and getattr(env, app).items == {}


@pytest.mark.parametrize("app", APPS)
def test_sabnzbd_next_to_qbittorrent_gives_each_arr_two_clients_and_two_links(pilot, app):
    env = pilot("sabnzbd", "qbittorrent", app)
    assert hookctx.run_phase(LinkCtx(env.rt), "sabnzbd", "harvest", stage="preseed", mode="install").ok
    report = run(env)
    assert sorted(r.status for r in report.results) == ["ok", "ok"]
    assert getattr(env, app).names() == ["Qbittorrent (CS)", "SABnzbd (CS)"]
    assert sorted(r["capability"] for r in rows(env.rt)) == ["torrent-client", "usenet-client"]


@pytest.mark.parametrize("app", APPS)
def test_an_operators_sabnzbd_entry_on_the_same_host_is_exists_unmanaged_and_takeover_renames_it(pilot, app):
    env = seeded(pilot, app)
    fake = getattr(env, app)
    fake.add("My SAB", "Sabnzbd", host="sabnzbd", apiKey="operators-own-key")
    first = run(env)
    assert first.results[0].status == "exists-unmanaged" and fake.names() == ["My SAB"] and fake.writes == 0
    taken = run(env, takeover=True)
    assert taken.results[0].status == "ok" and fake.names() == ["SABnzbd (CS)"]
    assert fake.value(1, "apiKey") == env.key("sabnzbd", "api_key")


@pytest.mark.parametrize("app", APPS)
def test_a_wrong_key_in_the_arr_is_one_put_only_under_force_secrets(pilot, app):
    env = seeded(pilot, app)
    run(env)
    fake = getattr(env, app)
    fake.items[1]["fields"][next(i for i, f in enumerate(fake.items[1]["fields"]) if f["name"] == "apiKey")]["value"] = "stale"
    base = fake.writes
    run(env, force_secrets=True)
    assert fake.writes == base + 1 and fake.value(1, "apiKey") == env.key("sabnzbd", "api_key")


@pytest.mark.parametrize("app", APPS)
def test_the_arrs_own_test_refusing_the_client_is_a_400_error_and_no_entry(pilot, app):
    env = seeded(pilot, app)
    getattr(env, app).validate = lambda e: "Unable to connect to SABnzbd, Host not allowed"
    result = run(env).results[0]
    assert result.status == "error" and "returned 400" in result.error and "Unable to connect" in result.error
    assert getattr(env, app).items == {}


@pytest.mark.parametrize("app", APPS)
def test_a_key_that_sab_refuses_stops_at_the_providers_configure_and_writes_no_entry(pilot, app):
    env = seeded(pilot, app)
    env.sab.key = "made-in-sab"  # SABnzbd holds another key than its ini (a stale process): nothing is guessed
    result = run(env).results[0]
    assert result.status == "error" and "provider configure failed" in result.error and "403" in result.error
    assert getattr(env, app).items == {}


@pytest.mark.parametrize("app", APPS)
def test_a_key_made_in_sabnzbd_is_followed_and_the_next_sync_refreshes_the_arrs_masked_secret(pilot, app):
    env = seeded(pilot, app)
    run(env)
    fake, ini = getattr(env, app), env.dir("sabnzbd") / "sabnzbd.ini"
    old = env.key("sabnzbd", "api_key")
    ini.write_text(ini.read_text(encoding="utf-8").replace(old, "made-in-sab"), encoding="utf-8")  # Config > General
    env.sab.key = "made-in-sab"
    env.rt.db.connection().execute("UPDATE links SET last_sync = '2000-01-01T00:00:00Z'")  # the follow is a rotation
    plain = run(env)
    assert env.key("sabnzbd", "api_key") == "made-in-sab"  # the store follows the app
    # the arr reads a secret back masked, so nothing compares; the rotation the follow recorded forces the one PUT
    assert plain.writes_total == 1 and fake.value(1, "apiKey") == "made-in-sab"
    again = run(env)  # nothing rotated since the last sync: the masked value is not a difference
    assert again.writes_total == 0 and fake.value(1, "apiKey") == "made-in-sab"


@pytest.mark.parametrize("app", APPS)
def test_unlink_deletes_only_the_managed_client(pilot, app):
    env = seeded(pilot, app)
    run(env)
    fake = getattr(env, app)
    mine = fake.add("Other SAB", "Sabnzbd", host="elsewhere")["id"]
    (link,) = sab_links(env)
    assert [r["name"] for r in json.loads(link["managed_refs_json"])] == ["SABnzbd (CS)"]
    assert unlink(LinkCtx(env.rt), link) is None
    assert list(fake.items) == [mine]


@pytest.mark.parametrize("app", APPS)
def test_the_arr_is_one_consumer_of_usenet_client_with_cardinality_one(pilot, app):
    env = pilot("sabnzbd", app)
    (consume,) = [c for c in env.rt.registry.get(app).consumes if str(c.capability) == "usenet-client"]
    assert (consume.need, consume.cardinality) == ("optional", "one")
