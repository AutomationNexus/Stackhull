"""The ``Plex (CS)`` notification that sonarr and radarr get from a ``media-server`` provider."""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from fakes.servarr import FakeServarr, Net, field
from goldens_util import golden

from stackhull.lifecycle import hookctx
from stackhull.links.reconcile import sync, unlink

PLEX_SCHEMA = [{
    "implementation": "PlexServer", "implementationName": "Plex Media Server", "configContract": "PlexServerSettings",
    "onGrab": False, "onDownload": False, "onUpgrade": False, "onRename": False,
    "fields": [field("host"), field("port", 32400), field("useSsl", False), field("authToken", None, "password"),
               field("updateLibrary", True)],
}]


@pytest.fixture(params=["sonarr", "radarr"])
def env(request, pilot, monkeypatch):
    e = pilot(request.param, "plex")
    e.app = request.param
    e.notif = FakeServarr("/api/v3", e.key(request.param, "api_key"), "notification", PLEX_SCHEMA)
    monkeypatch.setattr(hookctx, "_transport", Net(**{request.param: e.notif, "plex": e.plex}).transport)
    return e


def run(env, **kw):
    return sync(LinkCtx(env.rt), **kw)


def test_first_sync_creates_the_managed_plex_notification_and_matches_the_golden(env):
    assert [r.status for r in run(env).results] == ["ok"]
    (entry,) = env.notif.items.values()
    fields = {f["name"]: f["value"] for f in entry["fields"]}
    assert entry["name"] == "Plex (CS)" and (fields["host"], fields["port"], fields["useSsl"]) == ("plex", 32400, False)
    assert fields["updateLibrary"] is True and fields["authToken"] == env.key("plex", "token")
    assert_literal_secret(fields["authToken"])
    assert entry["onDownload"] and entry["onUpgrade"] and entry["onRename"]
    golden("servarr_plex_notification_post", {**entry, "fields": [
        {**f, "value": "<token>" if f["name"] == "authToken" else f["value"]} for f in entry["fields"]]})


def test_second_sync_writes_nothing(env):
    run(env)
    before = env.notif.writes
    assert run(env).writes_total == 0 and env.notif.writes == before


def test_an_operators_plexserver_entry_on_the_alias_is_not_taken_over(env):
    env.notif.add("My Plex", "PlexServer", host="plex", port=32400)
    res = run(env).results[0]
    assert res.status != "ok" and env.notif.names() == ["My Plex"] and env.notif.writes == 0


def test_an_entry_for_another_server_does_not_block_the_link(env):
    env.notif.add("Other Plex", "PlexServer", host="192.0.2.9")
    assert run(env).results[0].status == "ok"
    assert env.notif.names() == ["Other Plex", "Plex (CS)"]


def test_unlink_deletes_only_the_managed_entry(env):
    env.notif.add("Other Plex", "PlexServer", host="192.0.2.9")
    run(env)
    assert unlink(LinkCtx(env.rt), rows(env.rt)[0]) is None
    assert env.notif.names() == ["Other Plex"]


def test_a_jellyfin_provider_writes_no_plex_notification(pilot, monkeypatch):
    """The notification is Plex's; a Jellyfin media-server link is ok with nothing to write."""
    env = pilot("sonarr", "jellyfin")
    assert hookctx.run_phase(LinkCtx(env.rt), "jellyfin", "harvest", stage="readback").ok
    notif = FakeServarr("/api/v3", env.key("sonarr", "api_key"), "notification", PLEX_SCHEMA)
    monkeypatch.setattr(hookctx, "_transport", Net(sonarr=notif, jellyfin=env.jellyfin).transport)
    report = run(env)
    assert [(r.capability, r.status, r.writes) for r in report.results] == [("media-server", "ok", 0)]
    assert notif.items == {}
