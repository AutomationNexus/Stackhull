"""Prowlarr <- sonarr (the ``Sonarr (CS)`` application) against the in-process fakes."""

from __future__ import annotations

from _links_helpers import LinkCtx
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.links.reconcile import sync


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def test_first_sync_creates_sonarr_cs_with_the_links_values_and_matches_the_golden(pilot):
    env = pilot("prowlarr", "sonarr")
    assert [r.status for r in run(env).results] == ["ok"]
    assert env.prowlarr.names() == ["Sonarr (CS)"]
    (entry,) = env.prowlarr.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert fields["prowlarrUrl"] == "http://prowlarr:9696" and fields["baseUrl"] == "http://sonarr:8989"
    assert_literal_secret(fields["apiKey"])
    assert fields["apiKey"] == env.key("sonarr", "api_key") and entry["syncLevel"] == "fullSync"
    golden("prowlarr_application_post", {**entry, "fields": [
        {**f, "value": "<apiKey>" if f["name"] == "apiKey" else f["value"]} for f in entry["fields"]]})


def test_second_sync_makes_zero_writes_even_though_the_key_reads_back_masked(pilot):
    env = pilot("prowlarr", "sonarr")
    run(env)
    before = env.prowlarr.writes
    assert run(env).writes_total == 0 and env.prowlarr.writes == before


def test_a_forced_sync_rewrites_the_masked_key_once(pilot):
    env = pilot("prowlarr", "sonarr")
    run(env)
    base = env.prowlarr.writes
    run(env, force_secrets=True)
    assert env.prowlarr.writes == base + 1


def test_a_foreign_sonarr_application_blocks_and_takeover_adopts_it(pilot):
    env = pilot("prowlarr", "sonarr")
    env.prowlarr.add("Sonarr", "Sonarr", baseUrl="http://192.168.1.9:8989")
    assert run(env).results[0].status == "exists-unmanaged" and env.prowlarr.writes == 0
    assert run(env, takeover=True).results[0].status == "ok"
    assert env.prowlarr.names() == ["Sonarr (CS)"] and env.prowlarr.value(1, "baseUrl") == "http://sonarr:8989"
