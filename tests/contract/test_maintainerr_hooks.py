"""Maintainerr 3.x single slots (Plex, Sonarr, Radarr) through its settings API."""

from __future__ import annotations

from pathlib import Path

from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
APPS = ("maintainerr", "plex", "sonarr", "radarr")


def run(env):
    report = sync(LinkCtx(env.rt))
    mine = [r for r in report.results if r.consumer == "maintainerr"]
    return mine, sum(r.writes for r in mine)


def status(mine):
    return {r.capability: r.status for r in mine}


def test_manifest_shape():
    m = load_manifest(BUNDLED / "maintainerr" / "app.yml")
    assert m.containers.main.tag == "3.33.0" and not m.own_login and m.snapshot.sqlite == ("config/maintainerr.sqlite",)
    assert {str(c.capability) for c in m.consumes} == {"media-server", "media-stats", "arr:tv", "arr:movies"}


def test_first_sync_fills_all_three_slots(pilot):
    env = pilot(*APPS)
    mine, _ = run(env)
    assert status(mine) == {"media-server": "ok", "arr:tv": "ok", "arr:movies": "ok"}
    assert env.maintainerr.settings["plex_hostname"] == "plex" and env.maintainerr.settings["plex_port"] == 32400
    assert_literal_secret(env.maintainerr.settings["plex_auth_token"])
    (s,) = env.maintainerr.servers["sonarr"].values()
    assert (s["serverName"], s["url"], s["apiKey"]) == ("Sonarr (CS)", "http://sonarr:8989", env.key("sonarr", "api_key"))


def test_second_sync_writes_nothing(pilot):
    env = pilot(*APPS)
    run(env)
    before = env.maintainerr.writes
    mine, writes = run(env)
    assert writes == 0 and env.maintainerr.writes == before and set(status(mine).values()) == {"ok"}


def test_a_changed_plex_token_is_stored_again(pilot):
    # the GET masks the stored token: a masked match is no write, another token is one POST
    env = pilot(*APPS)
    run(env)
    env.maintainerr.settings["plex_auth_token"] = "someone-elses-token"
    env.maintainerr.requests.clear()
    mine, writes = run(env)
    assert status(mine)["media-server"] == "ok" and writes == 1
    assert [r for r in env.maintainerr.requests if r[0] != "GET"] == [("POST", "/api/settings/plex/token")]
    assert_literal_secret(env.maintainerr.settings["plex_auth_token"])


def test_a_foreign_arr_or_plex_host_is_a_slot_conflict_and_untouched(pilot):
    env = pilot(*APPS)
    env.maintainerr.settings["plex_hostname"] = "other-plex.example.com"
    env.maintainerr.add("sonarr", "Mine", "http://elsewhere.example.com:8989")
    mine, writes = run(env)
    st = status(mine)
    assert st["media-server"] == "conflict" and st["arr:tv"] == "conflict" and st["arr:movies"] == "ok"
    assert env.maintainerr.settings["plex_hostname"] == "other-plex.example.com"
    assert [s["serverName"] for s in env.maintainerr.servers["sonarr"].values()] == ["Mine"]


def test_a_changed_key_is_one_put_of_our_entry(pilot):
    env = pilot(*APPS)
    run(env)
    env.rt.secrets.set("sonarr.api_key", "rotated-key", kind="api_key", owner_app="sonarr")
    env.sonarr.key = "rotated-key"
    mine, _ = run(env)
    (s,) = env.maintainerr.servers["sonarr"].values()
    assert s["apiKey"] == "rotated-key" and status(mine)["arr:tv"] == "ok"


def test_a_nok_envelope_on_a_2xx_is_a_failure(pilot):
    env = pilot(*APPS)
    real = env.maintainerr.handle

    def nok(method, path, headers, body):
        s, h, b = real(method, path, headers, body)
        if method == "POST" and path.endswith("/sonarr"):
            return 200, h, b'{"status": "NOK", "code": 0, "message": "Failure"}'
        return s, h, b

    env.maintainerr.handle = nok
    mine, _ = run(env)
    assert status(mine)["arr:tv"] != "ok" and status(mine)["arr:movies"] == "ok"


def test_an_existing_entry_matches_case_and_trailing_slash_insensitively(pilot):
    env = pilot(*APPS)
    env.maintainerr.add("sonarr", "sonarr (cs)", "HTTP://Sonarr:8989/", key="old")
    mine, _ = run(env)
    assert status(mine)["arr:tv"] == "ok"
    (s,) = env.maintainerr.servers["sonarr"].values()
    assert s["apiKey"] == env.key("sonarr", "api_key")


def test_the_plex_slot_is_filled_token_first_with_only_the_four_keys(pilot):
    # the image's zod schema refuses null and a boolean plex_ssl, and updateSettings refuses Plex settings without a token
    env = pilot(*APPS)
    mine, _ = run(env)
    assert status(mine)["media-server"] == "ok"
    s = env.maintainerr.settings
    assert (s["media_server_type"], s["plex_ssl"], s["plex_port"]) == ("plex", 0, 32400) and s["plex_ssl"] is not False
    writes = [(m, p) for m, p in env.maintainerr.requests if m != "GET" and "/settings/sonarr" not in p
              and "/settings/radarr" not in p]  # fmt: skip
    assert writes == [("POST", "/api/settings/plex/token"), ("PATCH", "/api/settings")]


def test_a_refused_plex_write_is_a_failure_not_a_silent_success(pilot):
    env = pilot(*APPS)
    env.maintainerr.settings["plex_hostname"] = "plex"  # a server row that predates the token
    real = env.maintainerr.handle

    def no_token_store(method, path, headers, body):
        return real(method, path, headers, body) if not path.endswith("/plex/token") else (200, [], b'{"status": "NOK"}')

    env.maintainerr.handle = no_token_store
    assert status(run(env)[0])["media-server"] != "ok"


def test_unlink_clears_the_host_then_the_token(pilot):
    env = pilot(*APPS)
    run(env)
    (row,) = [r for r in rows(env.rt) if r["consumer"] == "maintainerr" and r["capability"] == "media-server"]
    assert unlink(LinkCtx(env.rt), row) is None
    s = env.maintainerr.settings
    assert s["plex_hostname"] == "" and s["plex_auth_token"] is None


# -- Jellyfin is a media server, but the Plex slot is Plex's ---------------------------------------


def test_with_a_jellyfin_provider_the_plex_slot_is_a_clear_note_and_nothing_is_written(pilot):
    env = pilot("maintainerr", "jellyfin")
    assert hookctx.run_phase(LinkCtx(env.rt), "jellyfin", "harvest", stage="readback").ok
    mine, writes = run(env)
    assert status(mine) == {"media-server": "checklist"} and writes == 0 and env.maintainerr.writes == 0
    assert "Maintainerr works with Plex only" in (mine[0].error or "")
    assert env.maintainerr.settings["plex_hostname"] == ""


def test_plex_is_preferred_when_both_media_servers_are_installed(pilot):
    env = pilot(*APPS, "jellyfin")
    run(env)
    got = {r["provider"] for r in rows(env.rt)
           if r["consumer"] == "maintainerr" and r["capability"] == "media-server"}  # fmt: skip
    assert got == {"plex"} and env.maintainerr.settings["plex_hostname"] == "plex"


# -- the media-stats (Tautulli) slot ---------------------------------------------------------------

STATS_APPS = ("maintainerr", "tautulli")


def stats_env(pilot):
    env = pilot(*STATS_APPS)
    # a deployed Tautulli has config.ini (its configure hook waits for one); the key is already seeded in the store
    (env.dir("tautulli") / "config.ini").write_text("[General]\napi_enabled = 0\n", encoding="utf-8")
    return env


def test_media_stats_fills_the_tautulli_slot_in_one_post(pilot):
    env = stats_env(pilot)
    mine, _ = run(env)
    assert status(mine)["media-stats"] == "ok", mine
    s = env.maintainerr.settings
    assert (s["tautulli_url"], s["tautulli_api_key"]) == ("http://tautulli:8181", env.key("tautulli", "api_key"))
    assert [r for r in env.maintainerr.requests if r[0] != "GET"] == [("POST", "/api/settings/tautulli")]


def test_media_stats_is_idempotent_when_the_operator_already_entered_the_same_pair(pilot):
    # the live host's case: Tautulli linked by hand with the key StackHull harvested
    env = stats_env(pilot)
    env.maintainerr.settings.update(tautulli_url="http://tautulli:8181/",  # the schema strips the trailing slash
                                    tautulli_api_key=env.key("tautulli", "api_key"))  # fmt: skip
    mine, writes = run(env)
    assert status(mine)["media-stats"] == "ok" and writes == 0 and env.maintainerr.writes == 0


def test_media_stats_leaves_an_operators_other_tautulli_alone(pilot):
    env = stats_env(pilot)
    env.maintainerr.settings.update(tautulli_url="http://elsewhere.example.com:8181", tautulli_api_key="theirs")
    mine, writes = run(env)
    assert status(mine)["media-stats"] == "conflict" and writes == 0 and env.maintainerr.writes == 0
    assert env.maintainerr.settings["tautulli_url"] == "http://elsewhere.example.com:8181"


def test_unlink_media_stats_clears_only_our_tautulli(pilot):
    env = stats_env(pilot)
    run(env)
    (row,) = [r for r in rows(env.rt) if r["consumer"] == "maintainerr" and r["capability"] == "media-stats"]
    assert unlink(LinkCtx(env.rt), row) is None
    s = env.maintainerr.settings
    assert (s["tautulli_url"], s["tautulli_api_key"]) == (None, None)
    assert env.maintainerr.requests[-1] == ("DELETE", "/api/settings/tautulli")


def test_unlink_media_stats_never_clobbers_a_settings_pair_that_moved(pilot):
    env = stats_env(pilot)
    run(env)
    env.maintainerr.settings.update(tautulli_url="http://elsewhere.example.com:8181", tautulli_api_key="theirs")
    env.maintainerr.requests.clear()
    (row,) = [r for r in rows(env.rt) if r["consumer"] == "maintainerr" and r["capability"] == "media-stats"]
    assert unlink(LinkCtx(env.rt), row) is None
    assert [r for r in env.maintainerr.requests if r[0] != "GET"] == []
    assert env.maintainerr.settings["tautulli_url"] == "http://elsewhere.example.com:8181"
