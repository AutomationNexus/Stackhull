"""WP-27c: seerr's key readback, the ``checklist`` wait before its first sign-in and the Sonarr/Radarr servers."""

from __future__ import annotations

import json
from pathlib import Path

from _links_helpers import LinkCtx
from asserts import assert_literal_secret
from goldens_util import golden

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
APPS = ("seerr", "plex", "sonarr", "radarr")


class _Mine:
    """Only seerr's own links: the arrs' links to plex are another app's concern."""

    def __init__(self, report):
        self.results = [r for r in report.results if r.consumer == "seerr"]
        self.writes_total = sum(r.writes for r in self.results)


def run(env):
    return _Mine(sync(LinkCtx(env.rt)))


def by_cap(report):
    return {r.capability: r for r in report.results}


def settings(env, key="disk-key"):
    path = env.dir("seerr") / "settings.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"main": {"apiKey": key}}), encoding="utf-8")


def test_manifest_shape():
    m = load_manifest(BUNDLED / "seerr" / "app.yml")
    assert m.own_login and m.auth.allowed == ("app",) and m.snapshot.sqlite == ("config/db/db.sqlite3",)
    assert [c.id for c in m.checklist] == ["plex-signin"]
    assert {str(c.capability) for c in m.consumes} == {"media-server", "arr:tv", "arr:movies"}
    # WP-269: Seerr reads its server from the Plex sign-in, so Plex is the provider it is given when both exist
    media = next(c for c in m.consumes if str(c.capability) == "media-server")
    assert media.prefer == ("plex",)
    assert "Jellyfin" in m.checklist[0].title  # the operator's manual path to Jellyfin is in the wording


def test_the_checklist_does_not_lock_a_jellyfin_or_emby_operator_to_plex():
    title = load_manifest(BUNDLED / "seerr" / "app.yml").checklist[0].title
    assert "sign in with Plex" not in title
    assert all(name in title for name in ("Plex", "Jellyfin", "Emby"))


def test_the_health_probe_avoids_the_status_path_that_waits_on_a_github_lookup():
    probe = load_manifest(BUNDLED / "seerr" / "app.yml").health.http
    assert probe.path == "/api/v1/settings/public" and probe.expect == (200,)


def test_readback_stores_the_api_key_and_a_missing_file_fails(pilot):
    env = pilot("seerr")
    res = hookctx.run_phase(LinkCtx(env.rt), "seerr", "harvest", stage="readback", mode="install")
    assert not res.ok
    settings(env)
    assert hookctx.run_phase(LinkCtx(env.rt), "seerr", "harvest", stage="readback", mode="install").ok
    assert env.key("seerr", "api_key") == "disk-key"


def test_every_link_waits_on_the_plex_signin_before_initialized(pilot):
    env = pilot(*APPS)
    report = run(env)
    assert {r.status for r in report.results} == {"checklist"} and len(report.results) == 3
    assert report.writes_total == 0 and env.seerr.writes == 0
    assert all(r.error is None or "plex-signin" in r.error for r in report.results)


def test_a_ticked_plex_signin_on_an_uninitialized_seerr_still_waits(pilot):
    # WP-83: seerr can verify the step (settings/public initialized), so the operator's tick never overrides it
    from stackhull.apps import checklist
    from stackhull.core import activity

    env = pilot(*APPS)
    activity.record(env.rt.db, actor="operator", action=checklist.DONE, target=checklist.target("seerr", "plex-signin"),
                    detail=None)  # fmt: skip
    assert checklist.is_done(env.rt, "seerr", "plex-signin")
    report = run(env)
    assert {r.status for r in report.results} == {"checklist"} and env.seerr.writes == 0


def test_after_initialized_the_arrs_are_created_and_media_server_writes_nothing(pilot):
    env = pilot(*APPS)
    env.seerr.initialized = True
    report = by_cap(run(env))
    assert {r.status for r in report.values()} == {"ok"}
    assert env.seerr.names("sonarr") == ["Sonarr (CS)"] and env.seerr.names("radarr") == ["Radarr (CS)"]
    tv = next(iter(env.seerr.servers["sonarr"].values()))
    assert (tv["hostname"], tv["port"], tv["activeProfileId"], tv["activeProfileName"]) == ("sonarr", 8989, 4, "HD-1080p")
    assert tv["activeDirectory"] == "/homeserver/data/media/tv" and tv["isDefault"] is True and tv["useSsl"] is False
    assert_literal_secret(tv["apiKey"])
    assert tv["apiKey"] == env.key("sonarr", "api_key")
    assert "Plex" not in str(env.seerr.requests) and report["media-server"].writes == 0
    golden("seerr_sonarr_post", {**tv, "apiKey": "<apiKey>", "id": "<id>"})


def test_second_sync_writes_nothing(pilot):
    env = pilot(*APPS)
    env.seerr.initialized = True
    run(env)
    before = env.seerr.writes
    assert run(env).writes_total == 0 and env.seerr.writes == before


def test_an_existing_default_is_never_stolen_and_operator_servers_are_untouched(pilot):
    env = pilot("seerr", "sonarr")
    env.seerr.initialized = True
    theirs = env.seerr.add("sonarr", "My Sonarr", isDefault=True)
    snapshot = json.dumps(theirs, sort_keys=True)
    assert run(env).results[0].status == "ok"
    ours = next(e for e in env.seerr.servers["sonarr"].values() if e["name"] == "Sonarr (CS)")
    assert ours["isDefault"] is False
    assert json.dumps(env.seerr.servers["sonarr"][theirs["id"]], sort_keys=True) == snapshot


def test_a_rotated_provider_key_updates_only_our_entry(pilot):
    env = pilot("seerr", "sonarr")
    env.seerr.initialized = True
    theirs = env.seerr.add("sonarr", "My Sonarr")
    run(env)
    env.rt.secrets.set("sonarr.api_key", "rotated-key", kind="api_key", owner_app="sonarr")
    env.sonarr.key = "rotated-key"
    assert run(env).results[0].status == "ok"
    ours = next(e for e in env.seerr.servers["sonarr"].values() if e["name"] == "Sonarr (CS)")
    assert ours["apiKey"] == "rotated-key" and env.seerr.servers["sonarr"][theirs["id"]]["apiKey"] == "theirs"


def test_an_adopted_entry_keeps_its_id_default_and_profile_when_its_connection_drifts(pilot):
    """WP-243: the PUT never sends ``id`` (Seerr refuses it) and keeps the operator's own fields."""
    env = pilot("seerr", "sonarr")
    env.seerr.initialized = True
    run(env)
    ours = next(e for e in env.seerr.servers["sonarr"].values() if e["name"] == "Sonarr (CS)")
    ours.update(hostname="stale", isDefault=True, activeProfileId=64, syncEnabled=True)
    assert run(env).results[0].status == "ok"
    after = env.seerr.servers["sonarr"][ours["id"]]
    assert after["hostname"] == "sonarr" and after["id"] == ours["id"] and len(env.seerr.servers["sonarr"]) == 1
    assert (after["isDefault"], after["activeProfileId"], after["syncEnabled"]) == (True, 64, True)


def test_unlink_deletes_only_the_managed_server(pilot):
    env = pilot("seerr", "sonarr")
    env.seerr.initialized = True
    env.seerr.add("sonarr", "My Sonarr")
    run(env)
    refs = [r for r in __import__("stackhull.links.reconcile", fromlist=["x"])._rows(env.rt)]
    assert len(refs) == 1
    from stackhull.lifecycle.hooks import LinkInfo, ManagedRef

    managed = ManagedRef("sonarr", str(next(i for i, e in env.seerr.servers["sonarr"].items() if e["name"].endswith("(CS)"))), "Sonarr (CS)")
    res = hookctx.run_phase(LinkCtx(env.rt), "seerr", "unlink_arr_tv", mode="reconcile", provider="sonarr",
                            link=LinkInfo("arr:tv", "auto", (managed,)))  # fmt: skip
    assert res.ok and env.seerr.names("sonarr") == ["My Sonarr"]


def test_readback_waits_for_a_settings_file_the_app_writes_a_little_late(pilot, monkeypatch, fake_config_wait):
    """WP-38a item 7: the file appears after the health probe passes; the wait is on the fake clock."""
    from stackhull.links import formats

    env = pilot("seerr")
    ticks = []

    def late_sleep(seconds):
        ticks.append(seconds)
        fake_config_wait[0] += seconds
        if len(ticks) == 3:
            settings(env, "late-key")

    monkeypatch.setattr(formats, "_sleep", late_sleep)
    assert hookctx.run_phase(LinkCtx(env.rt), "seerr", "harvest", stage="readback", mode="install").ok
    assert len(ticks) == 3 and env.key("seerr", "api_key") == "late-key"


def test_readback_still_fails_with_the_old_message_after_the_bounded_wait(pilot, fake_config_wait):
    env = pilot("seerr")
    res = hookctx.run_phase(LinkCtx(env.rt), "seerr", "harvest", stage="readback", mode="install")
    assert not res.ok and "settings.json is not there yet" in str(res.error) and fake_config_wait[0] >= 60
