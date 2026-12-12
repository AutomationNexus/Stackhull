"""The ``/api/notifications`` routes."""

from __future__ import annotations

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull.notify import channels, dispatch
from stackhull.notify.events import EVENTS
from stackhull.notify.transport import SendResult

TOPIC = "topic-secret-0123456789"  # obviously fake  # noqa: S105
TOKEN = "ntfy-token-0123456789-abcdef"  # noqa: S105
SERVER = "https://ntfy.example.com"
ROUTES = [("GET", "/api/notifications/channels"), ("POST", "/api/notifications/channels"),
          ("GET", "/api/notifications/channels/a"), ("PUT", "/api/notifications/channels/a"),
          ("DELETE", "/api/notifications/channels/a"), ("POST", "/api/notifications/channels/a/test"),
          ("GET", "/api/notifications/events")]  # fmt: skip


@pytest.fixture
def api(cli, cheap_hash):
    return make_api(cli)


@pytest.fixture
def browser(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    return b


def body(**over):
    base = {"id": "phone", "kind": "ntfy", "config": {"server": SERVER}, "events": ["update_failed"],
            "secrets": {"topic": TOPIC, "token": TOKEN}}  # fmt: skip
    return {**base, **over}


def test_no_session_is_401(api):
    for method, path in ROUTES:
        r = api.client(token=False).request(method, path, json={})
        assert r.status_code == 401 and r.json()["code"] == "unauthorized", path


@pytest.mark.parametrize(("method", "path"), [r for r in ROUTES if r[0] != "GET"])
def test_a_mutation_without_csrf_is_403(browser, method, path):
    r = browser.request(method, path, csrf=False, json=body())
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_crud_round_trip(api):
    c = api.client()
    assert c.get("/api/notifications/channels").json() == []
    r = c.post("/api/notifications/channels", json=body())
    assert r.status_code == 201
    assert r.json() == {"id": "phone", "kind": "ntfy", "config": {"server": SERVER}, "events": ["update_failed"],
                        "enabled": True, "secrets": {"topic": {"set": True}, "token": {"set": True}},
                        "last_result": None}  # fmt: skip
    assert c.get("/api/notifications/channels").json() == [r.json()]
    assert c.get("/api/notifications/channels/phone").json() == r.json()
    r = c.put("/api/notifications/channels/phone", json=body(enabled=False, events=["job_failed"], secrets={}))
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["events"] == ["job_failed"]
    assert c.delete("/api/notifications/channels/phone").status_code == 204
    assert c.get("/api/notifications/channels/phone").status_code == 404


def test_create_conflict_and_unknown_ids(api):
    c = api.client()
    assert c.post("/api/notifications/channels", json=body()).status_code == 201
    assert c.post("/api/notifications/channels", json=body()).status_code == 409
    for r in (c.put("/api/notifications/channels/none", json=body()), c.delete("/api/notifications/channels/none"),
              c.post("/api/notifications/channels/none/test")):
        assert r.status_code == 404 and r.json()["code"] == "not_found"


def test_validation_errors_are_422_and_name_no_secret(api):
    c = api.client()
    for bad in (body(kind="irc"), body(events=["nope"]), body(id="Bad Id"), body(secrets={})):
        r = c.post("/api/notifications/channels", json=bad)
        assert r.status_code == 422 and TOPIC not in r.text
    r = c.post("/api/notifications/channels", json=body(secrets={"topic": TOPIC, "bogus": TOKEN}))
    assert r.status_code == 422 and TOKEN not in r.text and TOPIC not in r.text
    assert c.get("/api/notifications/channels").json() == []


def test_channel_token_stored_as_secret(api, caplog):
    c = api.client()
    c.post("/api/notifications/channels", json=body())
    assert api.rt.secrets.get("notify.phone.token").reveal() == TOKEN
    assert api.rt.secrets.get("notify.phone.topic").reveal() == TOPIC
    row = api.rt.db.connection().execute("SELECT config_json FROM notify_channels").fetchone()[0]
    assert TOKEN not in row and TOPIC not in row and "notify.phone.token" in row
    # an omitted secret field keeps its value, a provided one replaces it
    r = c.put("/api/notifications/channels/phone", json=body(secrets={"topic": "other-topic-0123456789"}))
    assert r.json()["secrets"] == {"topic": {"set": True}, "token": {"set": True}}
    assert api.rt.secrets.get("notify.phone.token").reveal() == TOKEN
    assert api.rt.secrets.get("notify.phone.topic").reveal() == "other-topic-0123456789"
    seen = [c.get(p).text for p in ("/api/notifications/channels", "/api/notifications/channels/phone",
                                    "/api/activity", "/api/settings")]  # fmt: skip
    assert all(v not in t for t in seen for v in (TOKEN, TOPIC, "other-topic-0123456789"))
    assert all(v not in caplog.text for v in (TOKEN, TOPIC))
    assert "notify.channel_create" in seen[2] and "notify.channel_update" in seen[2]


def test_delete_removes_the_channels_secrets(api):
    c = api.client()
    c.post("/api/notifications/channels", json=body())
    other = c.post("/api/notifications/channels", json=body(id="tg", kind="telegram", config={"chat_id": "42"},
                                                           secrets={"token": "123456:abcdefghijk"}))  # fmt: skip
    assert other.status_code == 201
    assert c.delete("/api/notifications/channels/phone").status_code == 204
    assert not api.rt.secrets.exists("notify.phone.token") and not api.rt.secrets.exists("notify.phone.topic")
    assert api.rt.secrets.exists("notify.tg.token")
    assert "notify.channel_delete" in c.get("/api/activity").text


def test_a_refused_kind_change_keeps_the_channel(api):
    c = api.client()
    c.post("/api/notifications/channels", json=body())
    r = c.put("/api/notifications/channels/phone", json=body(kind="telegram", config={"chat_id": "42"}, secrets={}))
    assert r.status_code == 422
    assert api.rt.secrets.exists("notify.phone.token")  # the refused change kept the channel as it was


def test_the_test_route_returns_the_sender_result(api, monkeypatch):
    c = api.client()
    c.post("/api/notifications/channels", json=body())
    calls = []

    class Fake:
        @staticmethod
        def send(ch, secrets, msg):
            calls.append(secrets)
            return SendResult(False, "http_4xx", 403)

    monkeypatch.setitem(dispatch.SENDERS, "ntfy", Fake)
    r = c.post("/api/notifications/channels/phone/test")
    assert r.status_code == 200 and r.json() == {"ok": False, "error_class": "http_4xx", "status": 403}
    assert calls == [{"topic": TOPIC, "token": TOKEN}]
    got = c.get("/api/notifications/channels/phone").json()["last_result"]
    assert got["ok"] is False and got["error_class"] == "http_4xx" and got["status"] == 403
    assert "notify.test" in c.get("/api/activity").text


def test_events_lists_the_catalogue(api):
    got = api.client().get("/api/notifications/events").json()
    assert [e["name"] for e in got] == list(EVENTS)
    assert {"name": "update_failed", "severity": "error", "default_on": True} in got
    assert channels.KINDS  # the kinds the UI offers are the module's


def _aged_browser(api, monkeypatch):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    return b


def test_a_channel_with_a_secret_needs_a_recent_reauth_to_create(api, monkeypatch):
    """A create that carries a secret is sensitive; one with none is free."""
    b = _aged_browser(api, monkeypatch)
    r = b.post("/api/notifications/channels", body())
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and channels.get(api.rt.db, "phone") is None
    mail = {"id": "mail", "kind": "smtp", "events": [], "config": {"host": "smtp.example.com", "from": "cs@example.com",
                                                                  "to": "me@example.com"}}  # fmt: skip
    assert b.post("/api/notifications/channels", mail).status_code == 201
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post("/api/notifications/channels", body()).status_code == 201


@pytest.mark.parametrize("change", [
    {"config": {"server": "https://ntfy.example.net"}},  # the destination: the kept topic and token would go there
    {"secrets": {"token": TOKEN + "-2"}},
    {"kind": "discord", "config": {}, "secrets": {}},
])  # fmt: skip
def test_a_channel_update_that_moves_or_sets_a_secret_needs_a_recent_reauth(api, monkeypatch, change):
    api.client().post("/api/notifications/channels", json=body())
    b = _aged_browser(api, monkeypatch)
    put = {k: v for k, v in body(**{"secrets": {}, **change}).items() if k != "id"}
    r = b.request("PUT", "/api/notifications/channels/phone", json=put)
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert channels.get(api.rt.db, "phone").config == {"server": SERVER}


def test_a_cosmetic_channel_update_delete_and_test_stay_free(api, monkeypatch):
    """Events, the enabled flag and an unchanged destination need no re-auth; nor do test and delete."""
    api.client().post("/api/notifications/channels", json=body())
    b = _aged_browser(api, monkeypatch)
    put = {"kind": "ntfy", "config": {"server": SERVER}, "events": ["update_failed", "backup_failed"], "enabled": False}
    assert b.request("PUT", "/api/notifications/channels/phone", json=put).status_code == 200
    monkeypatch.setattr(dispatch, "send_test", lambda rt, cid: {"ok": True, "error_class": None, "status": 200})
    assert b.post("/api/notifications/channels/phone/test").status_code == 200
    assert b.request("DELETE", "/api/notifications/channels/phone").status_code == 204


@pytest.mark.parametrize("server", ["http://[::1", "http://[bad]"])
def test_an_unparsable_ntfy_server_is_a_usable_422(api, server):
    c = api.client()
    r = c.post("/api/notifications/channels", json=body(config={"server": server}))
    assert r.status_code == 422 and r.json()["message"] == "server must be an http(s) URL"
    assert c.post("/api/notifications/channels", json=body()).status_code == 201
    r = c.put("/api/notifications/channels/phone", json=body(config={"server": server}, secrets={}))
    assert r.status_code == 422 and r.json()["message"] == "server must be an http(s) URL"
