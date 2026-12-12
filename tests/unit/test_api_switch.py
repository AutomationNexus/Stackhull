"""The switch preview and confirm routes, the ``switches`` rows and the switch groups' aliases."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from _auth_helpers import Browser, freeze, setup_admin
from _switch_helpers import install_desk, running, switch_catalog, without_recipe

from stackhull.lifecycle import switch_preview, switch_state

pytestmark = pytest.mark.usefixtures("cheap_hash")
PREVIEW = "/api/apps/cortendesk/switch/preview?from=betterdesk"
SWITCH = "/api/apps/cortendesk/switch"
SECRET = "synthetic-option-secret"
SWITCH_FIELDS = {"id", "group", "from_app", "to_app", "job_id", "state", "phase", "snapshot_id", "retained_path",
                 "window_end", "window_expired", "keep_days", "carried", "not_carried", "aliases", "warnings",
                 "error", "failed_phase", "restored", "rollback_error", "rollback_warnings", "aliases_dropped",
                 "created_at", "updated_at", "degraded", "degraded_apps"}  # fmt: skip


@pytest.fixture
def api(bundled, tmp_path, monkeypatch):
    box = switch_catalog(bundled, tmp_path, monkeypatch)
    install_desk(bundled)
    running(box, "betterdesk")
    return Api(bundled)


def jobs(api):
    return [(j.kind, params(api, j.id)) for j in api.rt.runner.list()]


def params(api, job_id):
    row = api.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()
    return json.loads(row["params_json"])


def fresh_hash(api, keep_days=7):
    return switch_preview.build(api.rt, "betterdesk", "cortendesk", keep_days).preview_hash


def test_the_preview_route_answers_the_preview(api):
    r = api.client().get(PREVIEW)
    assert r.status_code == 200
    body = r.json()
    assert (body["from_app"], body["to_app"], body["keep_days"]) == ("betterdesk", "cortendesk", 7)
    assert body["preview_hash"] == fresh_hash(api)
    assert body["ports"]["released"] == ["21118/tcp", "21119/tcp", "21122/tcp"]
    assert api.client().get(PREVIEW + "&keep_days=3").json()["preview_hash"] == fresh_hash(api, 3)
    assert jobs(api) == []  # read-only


def test_the_preview_route_refusals(api, tmp_path):
    without_recipe(api.rt, tmp_path, "betterdesk", "cortendesk")
    c = api.client()
    assert c.get("/api/apps/nope/switch/preview?from=betterdesk").status_code == 404
    assert c.get("/api/apps/cortendesk/switch/preview?from=nope").status_code == 404
    r = c.get("/api/apps/betterdesk/switch/preview?from=cortendesk")  # no recipe (dropped above)
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    r = c.get("/api/apps/byparr/switch/preview?from=betterdesk")  # another group
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    r = c.get("/api/apps/byparr/switch/preview?from=flaresolverr")  # flaresolverr is not installed
    assert (r.status_code, r.json()["code"]) == (409, "conflict")
    assert c.get(PREVIEW + "&keep_days=0").status_code == 422


def test_a_fresh_confirm_queues_the_switch_job(api):
    r = api.client().post(SWITCH, json={"from": "betterdesk", "preview_hash": fresh_hash(api), "keep_days": 7})
    assert r.status_code == 202
    job = api.rt.runner.get(r.json()["job_id"])
    assert r.headers["location"] == f"/api/jobs/{job.id}"
    assert (job.kind, job.app_id, job.actor) == ("app.switch", "cortendesk", "operator")
    assert params(api, job.id) == {"app": "cortendesk", "from": "betterdesk", "to": "cortendesk", "keep_days": 7,
                          "preview_hash": fresh_hash(api), "acknowledge": []}  # fmt: skip


def test_a_stale_hash_is_409_preview_stale_and_queues_nothing(api):
    c = api.client()
    old = fresh_hash(api)
    r = c.post(SWITCH, json={"from": "betterdesk", "preview_hash": "0" * 64})
    assert (r.status_code, r.json()["code"]) == (409, "preview_stale")
    r = c.post(SWITCH, json={"from": "betterdesk", "preview_hash": old, "keep_days": 9})  # another window
    assert (r.status_code, r.json()["code"]) == (409, "preview_stale")
    from stackhull.lifecycle import records

    records.upsert_app(api.rt.db, "betterdesk", options={"note": "changed"}, exposure="domain", auth_mode="app")
    r = c.post(SWITCH, json={"from": "betterdesk", "preview_hash": old})  # the installed state moved
    assert (r.status_code, r.json()["code"]) == (409, "preview_stale")
    assert jobs(api) == []


def test_the_confirm_refusals(api, tmp_path):
    without_recipe(api.rt, tmp_path, "betterdesk", "cortendesk")
    c = api.client()
    r = c.post("/api/apps/betterdesk/switch", json={"from": "cortendesk", "preview_hash": "x"})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")  # no recipe
    r = c.post(SWITCH, json={"from": "betterdesk", "preview_hash": "x", "extra": 1})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    sid = switch_state.create(api.rt.db, group="remote-desktop", from_app="betterdesk", to_app="rustdesk")
    r = c.post(SWITCH, json={"from": "betterdesk", "preview_hash": fresh_hash(api)})
    assert (r.status_code, r.json()["code"]) == (409, "group_conflict")
    assert r.json()["detail"] == {"group": "remote-desktop", "installed": "betterdesk", "switch_id": sid}
    assert jobs(api) == []


def test_the_switch_and_the_alias_delete_need_a_recent_reauth(api, monkeypatch):
    setup_admin(api)
    switch_state.add_alias(api.rt.db, "remote-desktop", "betterdesk", "betterdesk")
    clock = freeze(monkeypatch)
    b = Browser(api)
    b.login()
    clock.advance(seconds=400)
    r = b.request("POST", SWITCH, json={"from": "betterdesk", "preview_hash": fresh_hash(api)})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    r = b.request("DELETE", "/api/switch-groups/remote-desktop/aliases/betterdesk")
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert b.get(PREVIEW).status_code == 200  # the preview is a read
    assert jobs(api) == [] and switch_state.aliases(api.rt.db, "remote-desktop")


def test_switch_groups_shape(api):
    switch_state.add_alias(api.rt.db, "remote-desktop", "betterdesk", "betterdesk")
    body = api.client().get("/api/switch-groups").json()
    groups = {g["group"]: g for g in body["groups"]}
    assert list(groups) == ["cf-solver", "remote-desktop"]
    desk = groups["remote-desktop"]
    assert set(desk) == {"group", "title", "exclusive", "name", "fqdn", "members", "installed", "installed_member",
                         "parked", "active_switch", "aliases"}  # fmt: skip
    assert (desk["title"], desk["exclusive"], desk["name"], desk["fqdn"]) == (
        "Remote desktop server", True, "desk", "desk.example.com")
    assert desk["members"] == ["betterdesk", "cortendesk", "rustdesk"]
    assert (desk["installed"], desk["installed_member"], desk["parked"], desk["active_switch"]) == (
        ["betterdesk"], "betterdesk", [], None)
    assert [(a["label"], a["name"], a["from_app"]) for a in desk["aliases"]] == [
        ("betterdesk", "betterdesk.example.com", "betterdesk")]
    solver = groups["cf-solver"]
    assert (solver["name"], solver["fqdn"], solver["exclusive"], solver["installed_member"]) == (
        None, None, False, None)
    assert solver["members"] == ["byparr", "flaresolverr"]


def test_the_alias_delete_queues_dns_and_deletes_no_record(api):
    rt = api.rt
    rt.store.update("dns", {"mode": "review"}, actor="operator")
    switch_state.add_alias(rt.db, "remote-desktop", "betterdesk", "betterdesk")
    c = api.client()
    assert c.delete("/api/switch-groups/remote-desktop/aliases/nope").status_code == 404
    assert c.delete("/api/switch-groups/cf-solver/aliases/betterdesk").status_code == 404  # not that group's
    assert c.delete("/api/switch-groups/nope/aliases/betterdesk").status_code == 404
    r = c.delete("/api/switch-groups/remote-desktop/aliases/betterdesk")
    assert r.status_code == 200
    body = r.json()
    assert (body["group"], body["label"]) == ("remote-desktop", "betterdesk")
    assert "DNS review" in body["dns_note"]
    assert switch_state.aliases(rt.db, "remote-desktop") == []
    dns = rt.runner.get(body["dns_job_id"])
    assert (dns.kind, dns.status, params(api, dns.id)) == ("dns.reconcile", "queued", {"source": "trigger"})  # only queued
    assert [k for k, _ in jobs(api) if k.startswith("dns.")] == ["dns.reconcile"]  # no record call of its own


def test_with_dns_off_the_alias_delete_queues_nothing_for_dns(api):
    switch_state.add_alias(api.rt.db, "remote-desktop", "betterdesk", "betterdesk")
    body = api.client().delete("/api/switch-groups/remote-desktop/aliases/betterdesk").json()
    assert body["dns_job_id"] is None and "DNS provider" in body["dns_note"]
    assert "dns.reconcile" not in [k for k, _ in jobs(api)]


def test_switch_rows_are_allowlisted_and_never_carry_the_options(api):
    rt = api.rt
    sid = switch_state.create(rt.db, group="remote-desktop", from_app="betterdesk", to_app="cortendesk", job_id=None)
    switch_state.set_report(rt.db, sid, {
        "options": {"admin_password": SECRET}, "images": {"main": "example.com/x@sha256:" + "a" * 64},
        "key_sha256": {"server/id_ed25519": "b" * 64}, "auth_mode": "app", "keep_days": 7,
        "carried": ["server/id_ed25519"], "not_carried": [], "aliases": ["betterdesk"], "warnings": ["w"],
    })  # fmt: skip
    switch_state.set_state(rt.db, sid, "parked", window_end="2026-01-01T00:00:00Z")
    c = api.client()
    listed = c.get("/api/switches")
    one = c.get(f"/api/switches/{sid}")
    for r in (listed, one):
        assert r.status_code == 200
        assert SECRET not in r.text and "admin_password" not in r.text and "key_sha256" not in r.text
        assert "b" * 64 not in r.text and "sha256:" not in r.text
    row = one.json()
    assert set(row) == SWITCH_FIELDS
    assert (row["state"], row["window_expired"], row["keep_days"], row["carried"], row["aliases"]) == (
        "parked", True, 7, ["server/id_ed25519"], ["betterdesk"])
    assert [s["id"] for s in listed.json()["switches"]] == [sid]
    assert c.get("/api/switches?state=parked&group=remote-desktop").json()["switches"][0]["id"] == sid
    assert c.get("/api/switches?state=running").json()["switches"] == []
    assert c.get("/api/switches?state=bogus").status_code == 422
    assert c.get("/api/switches/9999").status_code == 404
