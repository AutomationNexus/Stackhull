"""Autobrr's onboarding claim, key, download clients and login check."""

from __future__ import annotations

import json

import pytest
from _links_helpers import LinkCtx, rows
from asserts import assert_literal_secret
from fakes.autobrr import build_db

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App
from stackhull.links.reconcile import sync


def phase(env, name, *args, **kw):
    return hookctx.run_phase(LinkCtx(env.rt), "autobrr", name, *args, **kw)


def run(env, provider):
    return [r for r in sync(LinkCtx(env.rt), {"provider": provider}).results if r.consumer == "autobrr"]


def harvest(env):
    res = phase(env, "harvest", stage="readback", mode="install")
    assert res.ok, res.message
    return env.key("autobrr", "api_key")


def test_harvest_claims_onboarding_and_keeps_the_key_the_create_returned(pilot):
    # autobrr keeps only key_hash (migration 101): the clear key lives in the 201 of POST /api/keys and nowhere else
    env = pilot("autobrr")
    key = harvest(env)
    assert key.startswith("fake-autobrr-key-")
    assert env.ab.user == ("admin", env.key("autobrr", "admin_password"))
    paths = [(m, p) for m, p, _h, _b in env.ab.requests]
    assert ("POST", "/api/auth/onboard") in paths and ("POST", "/api/keys") in paths
    (posted,) = [b for m, p, _h, b in env.ab.requests if (m, p) == ("POST", "/api/keys")]
    assert json.loads(posted)["scopes"] == ["downloaders:write"]  # a key with no scope is refused (400)


def test_a_second_harvest_keeps_the_key_and_writes_nothing(pilot):
    env = pilot("autobrr")
    key = harvest(env)
    writes, seen = env.ab.writes, len(env.ab.requests)
    assert harvest(env) == key
    assert env.ab.writes == writes  # onboarding is closed now: the probe is the only call
    assert [m for m, _p, _h, _b in env.ab.requests[seen:]] == ["GET"]


def test_a_clear_key_in_a_pre_hashing_db_is_taken_without_a_request(pilot):
    env = pilot("autobrr")
    db = env.dir("autobrr") / "autobrr.db"
    db.unlink()
    build_db(db, {"Stackhull": "legacy-clear-key"}, legacy=True)
    assert harvest(env) == "legacy-clear-key"
    assert not env.ab.requests


def test_harvest_never_claims_an_onboarded_host(pilot):
    env = pilot("autobrr")
    env.ab.user = ("someone", "theirs")
    harvest(env)
    assert env.ab.writes == 0
    assert env.key("autobrr", "api_key") == "autobrr-api_key-value"  # left as seeded: the links ask for the item


def test_a_host_without_a_key_makes_every_link_wait_on_the_checklist(pilot):
    env = pilot("autobrr", "qbittorrent", "sonarr")
    env.ab.user = ("someone", "theirs")
    env.rt.secrets.delete("autobrr.api_key")  # the install does not seed a harvest: none secret
    for provider in ("qbittorrent", "sonarr"):
        (res,) = run(env, provider)
        assert res.status == "checklist", (res.status, res.error)
    assert not env.ab.clients and env.ab.writes == 0


def test_a_key_the_operator_saved_is_used_for_the_links(pilot):
    # the checklist path on a host StackHull cannot claim: the operator makes a key and saves it as this app's secret
    env = pilot("autobrr", "sonarr")
    env.ab.user = ("someone", "theirs")
    harvest(env)
    env.rt.secrets.set("autobrr.api_key", "operator-made-key", kind="api_key", owner_app="autobrr")
    env.ab.add_key("Stackhull", "operator-made-key")
    (res,) = run(env, "sonarr")
    assert res.status == "ok", res.error


def test_the_links_create_one_cs_client_per_provider_with_literal_credentials(pilot):
    env = pilot("autobrr", "qbittorrent", "sonarr", "radarr", "whisparr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr", "radarr", "whisparr"):
        (res,) = run(env, provider)
        assert res.status == "ok", (provider, res.error)
    by_type = {c["type"]: c for c in env.ab.clients.values()}
    assert set(by_type) == {"QBITTORRENT", "SONARR", "RADARR", "WHISPARR"}
    assert all(c["name"].endswith(" (CS)") and c["enabled"] for c in by_type.values())
    qb = by_type["QBITTORRENT"]
    assert qb["host"].startswith("http://qbittorrent")
    assert (qb["username"], qb["password"]) == (env.key("qbittorrent", "webui_username"), env.key("qbittorrent", "webui_password"))
    assert_literal_secret(qb["password"])
    assert by_type["SONARR"]["settings"]["apikey"] == env.key("sonarr", "api_key")
    assert by_type["RADARR"]["settings"]["apikey"] == env.key("radarr", "api_key")
    assert by_type["WHISPARR"]["settings"]["apikey"] == env.key("whisparr", "api_key")


def test_a_second_run_writes_nothing(pilot):
    env = pilot("autobrr", "qbittorrent", "sonarr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr"):
        run(env, provider)
    writes = env.ab.writes
    for provider in ("qbittorrent", "sonarr"):
        (res,) = run(env, provider)
        assert res.status == "ok"
    assert env.ab.writes == writes


def test_a_client_named_with_the_adopted_suffix_is_still_ours(pilot):
    env = pilot("autobrr", "sonarr")
    harvest(env)
    run(env, "sonarr")
    (cid,) = env.ab.clients
    env.ab.clients[cid]["name"] = env.ab.clients[cid]["name"].replace(" (CS)", " (StackHull)")
    (res,) = run(env, "sonarr")
    assert res.status == "ok", res.error
    assert len(env.ab.clients) == 1  # reused in place, not duplicated


def test_a_drifted_client_is_put_back_by_id(pilot):
    env = pilot("autobrr", "sonarr")
    harvest(env)
    run(env, "sonarr")
    (cid,) = env.ab.clients
    env.ab.clients[cid]["host"] = "http://elsewhere.example.com"
    before = env.ab.writes
    (res,) = run(env, "sonarr")
    assert res.status == "ok" and env.ab.writes == before + 1
    assert env.ab.clients[cid]["host"] == "http://sonarr:8989"
    assert env.ab.clients[cid]["settings"]["apikey"] == env.key("sonarr", "api_key")  # the redacted echo kept it
    assert len(env.ab.clients) == 1


def test_the_routes_are_downloaders_and_a_redacted_secret_is_not_a_difference(pilot):
    # autobrr v1.86.0 renamed /api/download_clients; a GET redacts the password and apikey
    env = pilot("autobrr", "qbittorrent", "sonarr")
    harvest(env)
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider)[0].status == "ok"
    env.ab.requests.clear()
    for provider in ("qbittorrent", "sonarr"):
        assert run(env, provider)[0].status == "ok"
    paths = {p for _m, p, _h, _b in env.ab.requests}
    assert "/api/downloaders" in paths and not any("download_clients" in p for p in paths)
    assert {m for m, p, _h, _b in env.ab.requests if p == "/api/downloaders"} == {"GET"}  # no churn
    assert env.ab.handle("GET", "/api/download_clients", {"X-API-Token": env.key("autobrr", "api_key")}, b"")[0] == 404
    (qb,) = [c for c in env.ab.clients.values() if c["type"] == "QBITTORRENT"]
    assert qb["password"] == env.key("qbittorrent", "webui_password")


def test_an_operator_client_for_the_same_host_is_not_taken_over(pilot):
    env = pilot("autobrr", "sonarr")
    harvest(env)
    env.ab.add_client("My Sonarr", "SONARR", "http://sonarr:8989")
    (res,) = run(env, "sonarr")
    assert res.status != "ok"
    assert [c["name"] for c in env.ab.clients.values()] == ["My Sonarr"]


def test_unlink_deletes_only_the_managed_client(pilot):
    env = pilot("autobrr", "sonarr")
    harvest(env)
    keep = env.ab.add_client("Operator", "RADARR", "http://elsewhere.example.com")
    run(env, "sonarr")
    assert len(env.ab.clients) == 2
    from stackhull.links.reconcile import unlink

    (link,) = [r for r in rows(env.rt) if r["consumer"] == "autobrr"]
    assert unlink(LinkCtx(env.rt), link) is None
    assert list(env.ab.clients) == [keep]


@pytest.mark.parametrize("name", ["Stackhull", "StackHull", "CognitiveSystems"])
def test_a_clear_key_under_any_product_spelling_is_taken_without_a_request(pilot, name):
    env = pilot("autobrr")
    db = env.dir("autobrr") / "autobrr.db"
    db.unlink()
    build_db(db, {name: "legacy-clear-key"}, legacy=True)
    assert harvest(env) == "legacy-clear-key"
    assert not env.ab.requests


def test_adopt_takes_a_clear_key_only_from_a_pre_hashing_db(pilot):
    env = pilot("autobrr")
    v1 = V1App("autobrr", "/old", {}, "sha256:0")
    res = phase(env, "adopt", v1, mode="adopt")
    assert res.ok and res.value.checklist and not res.value.secrets_adopted
    env.ab.add_key("Stackhull", "a-hashed-key-from-v1")  # migration 101 ran: the clear value is gone
    res = phase(env, "adopt", v1, mode="adopt")
    assert res.ok and res.value.checklist and not res.value.secrets_adopted

    db = env.dir("autobrr") / "autobrr.db"
    db.unlink()
    build_db(db, {"Stackhull": "a-clear-key-from-v1"}, legacy=True)
    res = phase(env, "adopt", v1, mode="adopt")
    assert res.ok and res.value.secrets_adopted == ["api_key"]
    assert env.key("autobrr", "api_key") == "a-clear-key-from-v1"


def test_login_check_expects_a_refusal_without_a_session(pilot):
    env = pilot("autobrr")
    login = env.rt.registry.get("autobrr").login_check
    assert (login.path, list(login.expect)) == ("/api/auth/validate", [401, 403])
    harvest(env)
    status = env.ab.handle("GET", "/api/auth/validate", {}, b"")[0]
    assert status in login.expect  # onboarding is closed by the harvest; the session-less probe is refused


def test_setup_check_reads_onboarding_open_until_the_first_account_exists(pilot):
    """Onboarding is open (204) until the first account exists, then 503 with the "already registered" marker."""
    env = pilot("autobrr")
    assert phase(env, "setup_check").value == "off"  # 204: onboarding is still open
    harvest(env)
    assert phase(env, "setup_check").value == "on"  # 503 + "user already registered": the account exists


def test_setup_check_reads_a_bare_authentication_refusal_as_the_account_existing(pilot):
    """An auth refusal (403) also proves an account exists, as on hosts that answer the older way."""
    env = pilot("autobrr")
    env.ab.onboard_refusal = True
    env.ab.user = ("someone", "theirs")
    assert phase(env, "setup_check").value == "on"


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (200, b'{"error": "onboarding unavailable"}'),
        (302, b'{"error": "onboarding unavailable"}'),
        (503, b'{"error": "onboarding unavailable"}'),
        # the marker only proves anything on the image's 503: the same text on any other status is unknown
        (200, b'{"error": "onboarding unavailable: user already registered"}'),
    ],
)
def test_setup_check_treats_any_other_anonymous_answer_as_unknown(pilot, monkeypatch, status, text):
    """A page, a redirect or a 503 without the registered marker proves nothing: fail closed (stay behind SSO)."""
    env = pilot("autobrr")
    real = env.ab.handle

    def answer(method, path, headers, body, *, code=status, reply=text):
        if method == "GET" and path.split("?")[0].endswith("/api/auth/onboard"):
            return code, [], reply
        return real(method, path, headers, body)

    monkeypatch.setattr(env.ab, "handle", answer)
    assert phase(env, "setup_check").value == "unknown"
