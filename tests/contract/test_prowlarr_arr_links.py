"""Prowlarr <- radarr and whisparr (the ``Radarr (CS)`` and ``Whisparr (CS)`` applications)."""

from __future__ import annotations

import json

from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.links.reconcile import sync, unlink


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def fields(entry):
    return {f["name"]: f["value"] for f in entry["fields"]}


def test_radarr_and_whisparr_get_their_own_managed_applications(pilot):
    env = pilot("prowlarr", "sonarr", "radarr", "whisparr")
    assert sorted(r.status for r in run(env).results) == ["ok", "ok", "ok"]
    assert env.prowlarr.names() == ["Radarr (CS)", "Sonarr (CS)", "Whisparr (CS)"]
    by_name = {e["name"]: e for e in env.prowlarr.items.values()}
    radarr, whisparr = fields(by_name["Radarr (CS)"]), fields(by_name["Whisparr (CS)"])
    assert radarr["baseUrl"] == "http://radarr:7878" and whisparr["baseUrl"] == "http://whisparr:6969"
    assert by_name["Radarr (CS)"]["implementation"] == "Radarr"
    assert by_name["Whisparr (CS)"]["implementation"] == "Whisparr"
    assert_literal_secret(radarr["apiKey"])
    assert radarr["apiKey"] == env.key("radarr", "api_key") and whisparr["apiKey"] == env.key("whisparr", "api_key")
    mask = lambda e: {**e, "fields": [{**f, "value": "<apiKey>" if f["name"] == "apiKey" else f["value"]}  # noqa: E731
                                      for f in e["fields"]]}
    golden("prowlarr_application_radarr_post", mask(by_name["Radarr (CS)"]))
    golden("prowlarr_application_whisparr_post", mask(by_name["Whisparr (CS)"]))


def test_second_sync_makes_zero_writes(pilot):
    env = pilot("prowlarr", "radarr", "whisparr")
    run(env)
    before = env.prowlarr.writes
    assert run(env).writes_total == 0 and env.prowlarr.writes == before


def test_a_foreign_radarr_application_is_exists_unmanaged_and_takeover_adopts_it(pilot):
    env = pilot("prowlarr", "radarr")
    env.prowlarr.add("Radarr", "Radarr", baseUrl="http://192.168.1.9:7878")
    assert run(env).results[0].status == "exists-unmanaged" and env.prowlarr.writes == 0
    assert run(env, takeover=True).results[0].status == "ok"
    assert env.prowlarr.names() == ["Radarr (CS)"] and env.prowlarr.value(1, "baseUrl") == "http://radarr:7878"


def test_unlink_removes_only_the_managed_application(pilot):
    env = pilot("prowlarr", "radarr")
    run(env)
    mine = env.prowlarr.add("Radarr 4K", "Radarr")["id"]
    link = rows(env.rt)[0]
    assert json.loads(link["managed_refs_json"])[0]["name"] == "Radarr (CS)"
    assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.prowlarr.items) == [mine]


# -- prowlarr <- lidarr (the ``Lidarr (CS)`` application; ``arr:music``) -------------------


def test_lidarr_gets_its_own_managed_application_and_a_second_sync_writes_nothing(pilot):
    env = pilot("prowlarr", "sonarr", "lidarr")
    assert sorted(r.status for r in run(env).results) == ["ok", "ok"]
    assert env.prowlarr.names() == ["Lidarr (CS)", "Sonarr (CS)"]
    entry = next(e for e in env.prowlarr.items.values() if e["name"] == "Lidarr (CS)")
    lidarr = fields(entry)
    assert entry["implementation"] == "Lidarr" and lidarr["baseUrl"] == "http://lidarr:8686"
    assert_literal_secret(lidarr["apiKey"])
    assert lidarr["apiKey"] == env.key("lidarr", "api_key")
    golden("prowlarr_application_lidarr_post", {**entry, "fields": [
        {**f, "value": "<apiKey>" if f["name"] == "apiKey" else f["value"]} for f in entry["fields"]]})
    before = env.prowlarr.writes
    assert run(env).writes_total == 0 and env.prowlarr.writes == before


def test_unlinking_lidarr_removes_only_its_managed_application(pilot):
    env = pilot("prowlarr", "lidarr")
    run(env)
    mine = env.prowlarr.add("Lidarr Classical", "Lidarr")["id"]
    link = rows(env.rt)[0]
    assert json.loads(link["managed_refs_json"])[0]["name"] == "Lidarr (CS)"
    assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.prowlarr.items) == [mine]
