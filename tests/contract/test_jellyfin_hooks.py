"""Jellyfin's first-run wizard, its key readback and its libraries against the in-process fake."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "jellyfin", name, *args, **kw)


def posts(env, path):
    return [p for p in env.jellyfin.requests if p == ("POST", path)]


def test_harvest_closes_the_wizard_makes_the_key_and_logs_out(pilot):
    env = pilot("jellyfin")
    admin = env.key("jellyfin", "admin_password")
    res = phase(env, "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    assert env.jellyfin.claimed and env.jellyfin.users == ["admin"]
    assert env.jellyfin.password == admin  # the claim put StackHull's preseeded password on the wizard
    assert env.jellyfin.key() is not None and env.key("jellyfin", "api_key") == env.jellyfin.key()
    assert posts(env, "/Sessions/Logout")  # one login per readback, logged out again
    assert env.rt.secrets.meta("jellyfin.admin_password").in_use is True
    assert admin not in str(res) and env.key("jellyfin", "api_key") not in str(res)


def test_a_second_readback_finds_the_key_without_a_login(pilot):
    env = pilot("jellyfin")
    assert phase(env, "harvest", stage="readback").ok
    assert len(env.jellyfin.keys) == 1 and len(posts(env, "/Users/AuthenticateByName")) == 1
    assert phase(env, "harvest", stage="readback").ok
    assert len(env.jellyfin.keys) == 1 and len(posts(env, "/Users/AuthenticateByName")) == 1
    assert env.key("jellyfin", "api_key") == env.jellyfin.key()


def test_an_existing_cs_key_is_found_and_not_made_again(pilot):
    env = pilot("jellyfin")
    assert phase(env, "harvest", stage="readback").ok
    env.rt.secrets.set("jellyfin.api_key", "forgotten", kind="api_key", owner_app="jellyfin")
    assert phase(env, "harvest", stage="readback").ok  # the login works and the listed key is read back again
    assert env.jellyfin.key() is not None and env.key("jellyfin", "api_key") == env.jellyfin.key()
    assert len(posts(env, "/Auth/Keys")) == 1


def test_an_already_claimed_wizard_with_another_admin_keeps_the_password_and_asks_for_a_key(pilot):
    env = pilot("jellyfin")
    env.jellyfin.claimed, env.jellyfin.users, env.jellyfin.password = True, ["operator"], "operator-pw"
    env.rt.secrets.set("jellyfin.admin_password", "generated-pw", kind="password", owner_app="jellyfin",
                       source="generated", in_use=None)  # fmt: skip
    res = phase(env, "harvest", stage="readback")
    assert not res.ok and "make an API key named Stackhull" in res.message
    assert env.rt.secrets.meta("jellyfin.admin_password").in_use is False  # kept: not StackHull's login, never in use
    assert not env.jellyfin.keys
    # Jellyfin counts failed logins toward a lockout: one attempt, no retry, and the value never reaches the result
    assert len(posts(env, "/Users/AuthenticateByName")) == 1
    assert "generated-pw" not in str(res) and "operator-pw" not in str(res)


def test_configure_makes_the_two_libraries_once(pilot):
    env = pilot("jellyfin")
    assert phase(env, "harvest", stage="readback").ok
    res = phase(env, "configure", mode="reconcile")
    assert res.ok, res.message
    got = {lib["Name"]: (lib["CollectionType"], [x["Path"] for x in lib["Locations"]])
           for lib in env.jellyfin.libraries}  # fmt: skip
    assert got == {
        "Movies": ("movies", ["/homeserver/data/media/movies"]),
        "TV Shows": ("tvshows", ["/homeserver/data/media/tvshows"]),
    }
    assert phase(env, "configure", mode="reconcile").ok
    assert len(posts(env, "/Library/VirtualFolders")) == 2  # a second run changes nothing


def test_configure_leaves_existing_libraries_alone(pilot):
    env = pilot("jellyfin")
    assert phase(env, "harvest", stage="readback").ok
    env.jellyfin.libraries = [{"Name": "Films", "CollectionType": "movies", "Locations": [{"Path": "/media/films"}]}]
    assert phase(env, "configure", mode="reconcile").ok
    assert not posts(env, "/Library/VirtualFolders")
    assert [lib["Name"] for lib in env.jellyfin.libraries] == ["Films"]


def test_configure_reports_a_key_the_api_refuses(pilot):
    env = pilot("jellyfin")
    assert phase(env, "harvest", stage="readback").ok
    env.rt.secrets.set("jellyfin.api_key", "not-the-key", kind="api_key", owner_app="jellyfin")
    # the stored value does not open the API: configure says so and never writes a library
    res = phase(env, "configure", mode="reconcile")
    assert not res.ok and "re-harvest api_key" in res.message
    assert not posts(env, "/Library/VirtualFolders")


def test_the_hook_waits_for_the_main_app_not_the_setup_page(pilot, fake_config_wait, monkeypatch):
    from stackhull.links import formats

    env = pilot("jellyfin")
    env.jellyfin.ready = False
    ticks = []

    def late_ready(seconds):
        fake_config_wait[0] += seconds
        ticks.append(seconds)
        if len(ticks) == 3:
            env.jellyfin.ready = True  # the setup process hands over after a few polls

    monkeypatch.setattr(formats, "_sleep", late_ready)
    res = phase(env, "harvest", stage="readback")
    assert res.ok and env.jellyfin.claimed and len(ticks) >= 3


def test_a_server_that_never_takes_over_fails_with_a_clear_message(pilot):
    env = pilot("jellyfin")
    env.jellyfin.ready = False
    res = phase(env, "harvest", stage="readback")
    assert not res.ok and "did not take over" in res.message
    assert not env.jellyfin.claimed


@pytest.mark.parametrize("name", ["Stackhull", "StackHull", "CognitiveSystems"])
def test_a_key_under_any_product_spelling_is_found(name):
    from stackhull.apps.jellyfin import hooks as jf

    class Http:
        def get(self, path, **kw):
            return SimpleNamespace(status=200, json=lambda: {"Items": [{"AppName": name, "AccessToken": "tok"}]})

    assert jf._find_key(SimpleNamespace(http=Http()), "session") == "tok"
