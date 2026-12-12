"""The ``/api/dns`` router: admin session everywhere, re-auth on writes to the zone, no token out."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin
from _dns_helpers import PANEL, TOKEN, V4, Z, Zone, client, setup, tag, wire
from _forward_helpers import A6, widen

from stackhull.dns import reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET

P = "/api/dns"
ROUTES = [
    ("GET", "/status"), ("GET", "/verify"), ("GET", "/plan"), ("GET", "/pending"), ("POST", "/pending/apply"),
    ("POST", "/pending/restamp"),
    ("POST", "/pending/reject"), ("GET", "/manual"), ("POST", "/manual"), ("PUT", "/manual/1"),
    ("DELETE", "/manual/1"), ("POST", "/import"), ("POST", "/import/accept"), ("GET", "/backups"),
    ("POST", "/backups/1/restore"), ("POST", "/run"), ("GET", "/token/verify"),
]  # fmt: skip


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def zone():
    return Zone()


@pytest.fixture
def api(bundled, cheap_hash, monkeypatch, zone):
    setup(bundled, mode="review")
    wire(monkeypatch, bundled, zone)
    reconcile._LAST.clear()  # the last plan lives in memory (module state)
    return Api(bundled)


def aged(api, monkeypatch):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)  # past the re-auth window
    return b


def test_every_route_needs_an_admin_session(api):
    for method, path in ROUTES:
        r = api.client(token=False).request(method, P + path, json={})
        assert r.status_code == 401 and r.json()["code"] == "unauthorized", path


def test_a_browser_session_reads_and_the_csrf_guard_applies(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.get(f"{P}/status").status_code == 200
    assert b.post(f"{P}/pending/reject", {"ids": []}, csrf=False).status_code == 403


def test_verify_reports_the_live_dnssec_and_tlsa_state(api, monkeypatch):
    """The verification reads a public resolver, not Cloudflare: a missing DS and the served TLSA set show here."""
    from stackhull.api.routers import dns as router_dns

    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    monkeypatch.setattr(router_dns.live, "dnssec_status", lambda z, **kw: "ds-missing")
    monkeypatch.setattr(router_dns.live, "tlsa_records",
                        lambda n, **kw: ("ok", ((3, 1, 1, "aa" * 32), (3, 1, 1, "bb" * 32))))  # fmt: skip
    r = b.get(f"{P}/verify")
    assert r.status_code == 200
    body = r.json()
    assert (body["dnssec"], body["tlsa"], body["tlsa_records"]) == ("ds-missing", "ok", 2)
    assert body["current_pin_live"] is None and body["next_pin_live"] is None  # no served certificate here


def test_status_reports_presence_only(api, zone):
    s = api.client().get(f"{P}/status").json()
    assert (s["mode"], s["domain_set"], s["cloudflare_configured"], s["zone_known"], s["pending"]) == ("review", True, True,
                                                                                            False, 0)  # fmt: skip
    assert s["last_run"] is None and s["facts"]["host_v6"] == A6
    assert [(n["port"], n["proto"]) for n in s["facts"]["nat4"]] == [(443, "tcp")]
    reconcile.run(api.rt)
    s = api.client().get(f"{P}/status").json()
    assert s["zone_known"] is True and s["pending"] == 2 and s["last_run"]["status"] == "ok"
    assert s["facts"]["public_v4"] == {**s["facts"]["public_v4"], "value": V4, "fresh": True, "stale": False}
    assert s["facts"]["nat4"][0]["state"] == "ok"


def test_plan_last_and_fresh_write_nothing(api, zone):
    c = api.client()
    assert c.get(f"{P}/plan").json() == {"fresh": False, "at": None, "counts": {}, "items": [], "notes": []}
    fresh = c.get(f"{P}/plan", params={"fresh": "true"}).json()
    assert fresh["fresh"] is True and sorted(i["record"]["type"] for i in fresh["items"]) == ["A", "AAAA"]
    assert {i["class"] for i in fresh["items"]} == {"review"} and zone.writes() == []
    reconcile.run(api.rt)
    last = c.get(f"{P}/plan").json()
    assert last["fresh"] is False and last["at"] and len(last["items"]) == 2 and zone.writes() == []
    api.rt.store.update("dns", {"mode": "off"}, actor="operator")
    calls = len(zone.calls)
    r = c.get(f"{P}/plan", params={"fresh": "true"})  # off means no Cloudflare call, not even a GET
    assert (r.status_code, r.json()["code"]) == (409, "dns_off") and "review" in r.json()["message"]
    assert len(zone.calls) == calls
    assert c.get(f"{P}/plan").status_code == 200  # the last plan still reads (no Cloudflare call)


def test_off_mode_makes_no_cloudflare_call_from_verify_fresh_plan_or_import(api, zone):
    """Verify, a fresh plan and the import refuse 409 dns_off before any Cloudflare request."""
    api.rt.store.update("dns", {"mode": "off"}, actor="operator")
    c = api.client()
    for method, path, params in (("GET", "/token/verify", None), ("GET", "/plan", {"fresh": "true"}),
                                 ("POST", "/import", None)):  # fmt: skip
        r = c.request(method, P + path, params=params)
        assert (r.status_code, r.json()["code"]) == (409, "dns_off"), path
        assert "switch it to review first" in r.json()["message"], path
    assert zone.calls == []
    api.rt.store.update("dns", {"mode": "review"}, actor="operator")  # the operator flow: off -> review -> import
    assert c.get(f"{P}/token/verify").json() == {"valid": True, "zone_found": True}
    assert c.post(f"{P}/import").status_code == 200 and zone.writes() == []


def test_apply_needs_a_recent_reauth_and_approves_by_queue_id(api, zone, monkeypatch):
    reconcile.run(api.rt)
    first, second = (p.id for p in store.list_pending(api.rt.db))
    b = aged(api, monkeypatch)
    r = b.post(f"{P}/pending/apply", {"ids": [first]})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and zone.writes() == []
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    r = b.post(f"{P}/pending/apply", {"ids": [first]})
    assert r.status_code == 200 and (r.json()["status"], r.json()["applied"]) == ("ok", 1)
    assert [p.id for p in store.list_pending(api.rt.db)] == [second]
    r = api.client().post(f"{P}/pending/apply", json={"ids": [second]})  # the local token is the operator
    assert r.json()["applied"] == 1 and sorted(x["type"] for x in zone.records.values()) == ["A", "AAAA"]


def test_a_reject_is_remembered_across_a_run_and_bounded(api, zone):
    reconcile.run(api.rt)
    c = api.client()
    pend = c.get(f"{P}/pending").json()
    assert len(pend) == 2 and pend[0]["record"]["name"] == PANEL and pend[0]["item"]
    r = c.post(f"{P}/pending/reject", json={"ids": [pend[0]["id"]]})
    assert r.json() == {"rejected": 1}
    reconcile.run(api.rt)
    again = c.get(f"{P}/pending").json()
    assert [p["item"] for p in again] == [pend[1]["item"]]
    store.set_state(api.rt.db, reconcile.REJECTED, json.dumps([f"x{i}" for i in range(250)]))
    c.post(f"{P}/pending/reject", json={"ids": [again[0]["id"]]})
    kept = reconcile.rejected(api.rt)
    assert len(kept) == reconcile.REJECTED_KEEP and kept[-1] == pend[1]["item"]


def test_manual_crud_and_field_errors(api):
    c = api.client()
    r = c.post(f"{P}/manual", json={"name": "nas", "kind": "host", "v6_suffix": "::5", "v4_mode": "nat"})
    assert r.status_code == 201
    row = r.json()
    assert (row["name"], row["v6_suffix"], row["v4_mode"], row["enabled"]) == ("nas", "::5", "nat", True)
    r = c.put(f"{P}/manual/{row['id']}", json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert [m["name"] for m in c.get(f"{P}/manual").json()] == ["nas"]
    r = c.post(f"{P}/manual", json={"name": "nas2", "kind": "host", "v6_suffix": "not-an-iid"})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    assert r.json()["detail"]["errors"][0]["loc"] == ["body", "v6_suffix"]
    r = c.post(f"{P}/manual", json={"name": "_sip._tcp", "kind": "srv", "value": "5 5060 sip.example.com"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["body", "priority"]
    r = c.post(f"{P}/manual", json={"name": "nas", "kind": "host", "v4_mode": "nat"})
    assert r.status_code == 409 and r.json()["code"] == "conflict"  # the clash
    assert r.json()["detail"]["field"] == "name"
    assert c.post(f"{P}/manual", json={"name": "x", "kind": "txt", "value": "v", "extra": 1}).status_code == 422
    assert c.put(f"{P}/manual/999", json={"enabled": True}).status_code == 404
    assert c.delete(f"{P}/manual/{row['id']}").status_code == 204
    assert c.delete(f"{P}/manual/{row['id']}").status_code == 404


def test_import_and_accept_write_nothing_to_the_zone(api, zone):
    zone.add("a1", "AAAA", Z, "2001:db8::1")
    zone.add("a2", "A", Z, V4)
    c = api.client()
    r = c.post(f"{P}/import")
    assert r.status_code == 200
    [s] = r.json()["suggestions"]
    assert (s["name"], s["v6_suffix"], s["v4_mode"]) == ("@", "::1", "nat")
    made = c.post(f"{P}/import/accept", json={"ids": [s["id"]]}).json()
    assert [(m["name"], m["kind"]) for m in made] == [("@", "host")]
    assert zone.writes() == []


def test_backups_list_and_restore_needs_reauth_and_respects_the_cap(api, zone, monkeypatch):
    zone.add("c1", "A", PANEL, V4, tag("panel"))
    zone.add("c2", "AAAA", PANEL, A6, tag("panel"))
    bid = reconcile._backup(api.rt, client(zone).list_records("z1"))
    zone.records.clear()
    c = api.client()
    assert [(b["id"], b["reason"], b["record_count"]) for b in c.get(f"{P}/backups").json()] == [(bid, "pre-apply",
                                                                                                  2)]  # fmt: skip
    b = aged(api, monkeypatch)
    r = b.post(f"{P}/backups/{bid}/restore", {})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert c.post(f"{P}/backups/999/restore", json={}).status_code == 404
    api.rt.store.update("dns", {"write_cap": 1}, actor="operator")
    r = c.post(f"{P}/backups/{bid}/restore", json={})
    assert r.status_code == 409 and "force" in r.json()["message"] and zone.writes() == []
    r = c.post(f"{P}/backups/{bid}/restore", json={"force": True})
    assert r.status_code == 200 and (r.json()["status"], r.json()["applied"]) == ("ok", 2)
    assert r.json()["backup_id"] is not None


def test_run_enqueues_a_reconcile_and_refuses_when_off(api):
    c = api.client()
    r = c.post(f"{P}/run")
    assert r.status_code == 202
    assert api.rt.runner.get(r.json()["job_id"]).kind == reconcile.KIND
    api.rt.store.update("dns", {"mode": "off"}, actor="operator")
    r = c.post(f"{P}/run")
    assert r.status_code == 409 and "off" in r.json()["message"]


def test_token_verify_answers_booleans_only(api, zone):
    c = api.client()
    assert c.get(f"{P}/token/verify").json() == {"valid": True, "zone_found": True}
    zone.token_status = "disabled"
    assert c.get(f"{P}/token/verify").json() == {"valid": False, "zone_found": True}
    api.rt.secrets.delete(TOKEN_SECRET)
    assert c.get(f"{P}/token/verify").json() == {"valid": False, "zone_found": False}


def test_manual_rows_and_import_need_a_recent_reauth(api, zone, monkeypatch):
    # a manual row or an accepted suggestion becomes a public record on the next run
    row = store.add_manual(api.rt.db, name="nas", kind="host", v6_suffix="::10")
    b = aged(api, monkeypatch)
    calls = [
        ("POST", "/manual", {"name": "nas2", "kind": "host", "v6_suffix": "::11"}),
        ("PUT", f"/manual/{row.id}", {"enabled": False}),
        ("DELETE", f"/manual/{row.id}", None),
        ("POST", "/import", None),
        ("POST", "/import/accept", {"ids": []}),
    ]
    for method, path, body in calls:
        r = b.request(method, P + path, json=body)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), path
    assert [(m.name, m.enabled) for m in store.list_manual(api.rt.db)] == [("nas", True)] and zone.writes() == []
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", f"{P}/manual/{row.id}", json={"enabled": False}).status_code == 200
    assert b.request("DELETE", f"{P}/manual/{row.id}").status_code == 204
    assert b.post(f"{P}/pending/reject", {"ids": []}).status_code == 200  # reject stays without a re-auth


def test_a_dns_settings_change_needs_a_recent_reauth(api, monkeypatch):
    # mode, write cap, TLSA, MTA-STS and the report address all reach the public zone
    b = aged(api, monkeypatch)
    for patch in ({"mode": "auto"}, {"write_cap": 5}, {"report_address": "postmaster@example.com"}):
        r = b.request("PUT", "/api/settings/dns", json=patch)
        assert (r.status_code, r.json()["code"]) == (403, "reauth_required"), patch
    assert api.rt.store.get("dns").mode == "review"
    assert b.request("PUT", "/api/settings/dns", json={"mode": "review"}).status_code == 200  # no change: no re-auth
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", "/api/settings/dns", json={"mode": "auto"}).status_code == 200
    assert api.rt.store.get("dns").mode == "auto"



def test_an_edge_domain_change_needs_a_recent_reauth_and_nothing_else_in_edge_does(api, monkeypatch):
    # Scope: edge.domain names the zone every DNS run writes; the other edge fields keep their rules
    b = aged(api, monkeypatch)
    was = api.rt.store.get("edge").domain
    r = b.request("PUT", "/api/settings/edge", json={"domain": "other.example.com"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.rt.store.get("edge").domain == was
    assert b.request("PUT", "/api/settings/edge", json={"domain": was}).status_code == 200  # no change: no re-auth
    assert b.request("PUT", "/api/settings/edge", json={"http_port": 8080}).status_code == 200
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.request("PUT", "/api/settings/edge", json={"domain": "other.example.com"}).status_code == 200
    assert api.rt.store.get("edge").domain == "other.example.com"

@pytest.fixture
def first_run(state_dir, cheap_hash):
    """A host in the wizard's domain step: the shared test settings without the edge domain (no domain history)."""
    from _cli_helpers import CliHost, stub_images
    from _lifecycle_helpers import ProbeDocker
    from _render_helpers import SETTINGS

    from stackhull.apps.registry import Registry
    from stackhull.core.runtime import BootstrapConfig, open_runtime

    rt = open_runtime(bootstrap=BootstrapConfig(port=8800, state_dir=state_dir.root), docker=ProbeDocker(),
                      registry=Registry.load(), images=stub_images(), host=CliHost())  # fmt: skip
    for group, patch in SETTINGS.items():
        if group != "edge":
            rt.store.update(group, patch, actor="operator")
    yield Api(rt)
    rt.db.close()


def test_the_first_run_wizard_sets_the_domain_without_a_reauth_and_after_it_one_is_needed(first_run, monkeypatch):
    """While the setup's domain step is open (never chosen) the wizard sets it without re-auth."""
    api = first_run
    b = aged(api, monkeypatch)  # past the re-auth window
    assert b.get("/api/system/setup").json()["domain"] is False
    r = b.request("PUT", "/api/settings/edge", json={"domain": "example.com"})
    assert r.status_code == 200 and api.rt.store.get("edge").domain == "example.com"
    assert b.get("/api/system/setup").json()["domain"] is True
    r = b.request("PUT", "/api/settings/edge", json={"domain": "other.example.com"})  # setup done: re-auth again
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.rt.store.get("edge").domain == "example.com"


def test_a_skipped_domain_step_counts_as_done_so_setting_a_domain_later_needs_a_reauth(first_run, monkeypatch):
    api = first_run
    api.rt.store.update("edge", {"domain_skipped": True}, actor="operator")
    b = aged(api, monkeypatch)
    r = b.request("PUT", "/api/settings/edge", json={"domain": "example.com"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.rt.store.get("edge").domain is None


def test_a_stale_session_cannot_reopen_the_domain_step_to_set_a_domain_without_a_reauth(first_run, monkeypatch):
    """Un-skipping after setup needs a re-auth, and a reopened step is still not first run."""
    api = first_run
    api.rt.store.update("edge", {"domain_skipped": True}, actor="operator")  # the wizard skipped the domain
    b = aged(api, monkeypatch)  # a stale session
    r = b.request("PUT", "/api/settings/edge", json={"domain_skipped": False})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.rt.store.get("edge").domain_skipped
    api.rt.store.update("edge", {"domain_skipped": False}, actor="operator")  # reopened anyway (a fresh sign-in)
    assert b.get("/api/system/setup").json()["domain"] is False
    r = b.request("PUT", "/api/settings/edge", json={"domain": "other.example.com"})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required") and api.rt.store.get("edge").domain is None


def test_no_response_carries_the_token(api, zone):
    zone.add("a1", "AAAA", Z, "2001:db8::1")
    zone.add("t1", "TXT", Z, f"token={TOKEN[:4]}")  # a lookalike prefix is fine; the whole token never
    reconcile.run(api.rt)
    c = api.client()
    texts = [c.request(m, P + path, json={"ids": []} if m == "POST" else None).text
             for m, path in ROUTES if m == "GET" or path in ("/import", "/pending/reject")]  # fmt: skip
    texts.append(c.get(f"{P}/plan", params={"fresh": "true"}).text)
    assert texts and all(TOKEN not in t for t in texts)


def test_status_carries_the_cached_dnssec_fact_and_the_server_prefix(api, zone):
    f = api.client().get(f"{P}/status").json()["facts"]
    assert f["dnssec"] == "unknown" and f["host_v6_prefix"] == "2001:db8::/64"
    for raw, want in (("active", "active"), ("disabled", "inactive"), ("pending", "inactive"), ("unknown", "unknown")):
        store.set_state(api.rt.db, "dnssec", raw)
        assert api.client().get(f"{P}/status").json()["facts"]["dnssec"] == want
    assert zone.writes() == []


def test_plan_lists_the_in_sync_records_only_on_request(api, zone):
    zone.add("a1", "A", PANEL, V4, comment=tag("panel"))
    zone.add("a2", "AAAA", PANEL, A6, comment=tag("panel"))
    c = api.client()
    fresh = c.get(f"{P}/plan", params={"fresh": "true"}).json()
    assert fresh["items"] == [] and fresh["counts"]["kept"] == 0
    full = c.get(f"{P}/plan", params={"fresh": "true", "include_kept": "true"}).json()
    assert sorted((i["class"], i["action"], i["record"]["type"]) for i in full["items"]) == [
        ("kept", "keep", "A"), ("kept", "keep", "AAAA")]
    reconcile.run(api.rt)
    assert c.get(f"{P}/plan").json()["items"] == []
    last = c.get(f"{P}/plan", params={"include_kept": "true"}).json()
    assert sorted(i["live_id"] for i in last["items"]) == ["a1", "a2"] and zone.writes() == []
