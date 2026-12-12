"""WP-11 part b: the ``settings`` routes and the storage routes."""

from __future__ import annotations

import sys

import pytest
from _api_helpers import make_api
from _auth_helpers import PASSWORD, Browser, freeze, setup_admin

from stackhull.api.routers import settings as settings_router
from stackhull.core import activity
from stackhull.core.settings import GROUPS
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import records
from stackhull.storage import layout_job, ownership
from stackhull.storage.layout import LayoutReport

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd")


@pytest.fixture
def api(cli):
    return make_api(cli, apps={"base": {}})


def test_get_all_groups_has_values_and_read_only(api):
    body = api.client().get("/api/settings").json()
    assert set(body) == set(GROUPS)
    for group in body.values():
        assert set(group) == {"values", "read_only", "read_only_reasons"}
    assert body["media"]["values"]["puid"] == 911 and body["media"]["read_only"] == []
    assert body["network"]["values"]["trusted_proxy_cidrs"] == ["172.30.0.0/24",
                                                                "2001:db8:30::/64"]  # fmt: skip
    assert "trusted_proxy_cidrs" in body["network"]["read_only"]


def test_every_read_only_field_carries_a_reason_on_get_and_put(api):
    c = api.client()
    net = c.get("/api/settings/network").json()
    assert set(net["read_only_reasons"]) == set(net["read_only"])
    assert "Worked out" in net["read_only_reasons"]["trusted_proxy_cidrs"]
    assert "Docker network already exists" in net["read_only_reasons"]["v4_subnet"]
    put = c.put("/api/settings/network", json={"probe_target": "example.com"}).json()
    assert put["read_only_reasons"] == net["read_only_reasons"]
    records.upsert_app(api.rt.db, "base", options={}, exposure="lan", auth_mode="none")
    records.mark_installed(api.rt.db, "base", 1)
    paths = c.get("/api/settings/paths").json()
    assert set(paths["read_only_reasons"]) == set(GROUPS["paths"].model_fields)
    assert all("Apps are installed" in v for v in paths["read_only_reasons"].values())
    assert c.get("/api/settings/media").json()["read_only_reasons"] == {}


def test_get_one_group_matches_the_aggregate(api):
    c = api.client()
    everything = c.get("/api/settings").json()
    for group in GROUPS:
        assert c.get(f"/api/settings/{group}").json() == everything[group]


def test_put_changes_keys_and_writes_one_activity_row(api):
    r = api.client().put("/api/settings/media", json={"puid": 1000, "umask": "022"})
    assert r.status_code == 200 and r.json()["values"]["puid"] == 1000
    assert api.rt.settings.media.umask == "022"
    rows = [a for a in activity.list_recent(api.rt.db, 20) if a.action == "settings.update"]
    media = [a for a in rows if a.target == "media"]
    assert len(media) == 1 and media[0].detail == {"changed": ["puid", "umask"]}
    assert media[0].actor == "operator"


def test_put_null_clears_an_optional_field(api):
    c = api.client()
    c.put("/api/settings/certs", json={"email": "a@example.com"})
    assert c.get("/api/settings/certs").json()["values"]["email"] == "a@example.com"
    c.put("/api/settings/certs", json={"email": None})
    assert c.get("/api/settings/certs").json()["values"]["email"] is None


def test_unknown_and_derived_fields_are_422(api):
    c = api.client()
    for body in ({"nope": 1}, {"trusted_proxy_cidrs": ["10.0.0.0/8"]}):
        r = c.put("/api/settings/network", json=body)
        assert (r.status_code, r.json()["code"]) == (422, "validation_error"), body


def test_invalid_values_are_422_without_echoing_the_input(api):
    c = api.client()
    r = c.put("/api/settings/media", json={"puid": -5})
    assert r.status_code == 422 and "-5" not in r.text
    # a whole-group rule (checked after the merge) answers the same way, with no `input`
    r = c.put("/api/settings/edge", json={"http_port": 8443, "https_port": 8443})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "input" not in r.text and "8443" not in r.text.replace("must differ", "")


def test_the_traefik_dashboard_is_refused_without_a_domain(api):
    """WP-261h: the setting needs a domain; it is a 422 that names the field, and nothing is stored."""
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")
    c = api.client()
    r = c.put("/api/settings/edge", json={"traefik_dashboard": True})
    assert (r.status_code, r.json()["code"]) == (422, "validation_error")
    assert "needs a domain" in r.text
    assert c.get("/api/settings/edge").json()["values"]["traefik_dashboard"] is False
    api.rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    r = c.put("/api/settings/edge", json={"traefik_dashboard": True})
    assert r.status_code == 200 and r.json()["values"]["traefik_dashboard"] is True
    r = c.put("/api/settings/edge", json={"panel_host": "traefik"})
    assert r.status_code == 422 and "Traefik dashboard" in r.text


def test_mount_declarations_are_validated_through_the_paths_route(api):
    c = api.client()
    for body in (
        {"mounts": {"data_root": {"policy": "managed", "identity": {"fstype": "ext4"}}}},
        {"mounts": {"data_root": {"policy": "required_external"}}},
        {"mounts": {"media_root": {"policy": "managed"}}},
    ):
        r = c.put("/api/settings/paths", json=body)
        assert (r.status_code, r.json()["code"]) == (422, "validation_error"), body
        assert "nfs4" not in r.text
    ok = c.put("/api/settings/paths", json={"mounts": {"data_root": {
        "policy": "required_external",
        "identity": {"fstype": "nfs4", "source": "nas.example.com:/export"}}}})
    assert ok.status_code == 200
    got = c.get("/api/settings/paths").json()["values"]["mounts"]
    assert got["data_root"]["policy"] == "required_external"
    assert got["data_root"]["identity"] == {"fstype": "nfs4", "source": "nas.example.com:/export",
                                            "root": None, "major_minor": None}  # fmt: skip
    assert c.put("/api/settings/paths", json={"mounts": {}}).status_code == 200  # clearing is fine
    assert c.get("/api/settings/paths").json()["values"]["mounts"] == {}


def test_paths_are_read_only_once_an_app_is_installed(api):
    c = api.client()
    other = {"config_root": "/srv/other/config"}
    assert c.put("/api/settings/paths", json=other).status_code == 200
    records.upsert_app(api.rt.db, "base", options={}, exposure="lan", auth_mode="none")
    records.mark_installed(api.rt.db, "base", 1)
    assert set(c.get("/api/settings/paths").json()["read_only"]) == set(GROUPS["paths"].model_fields)
    r = c.put("/api/settings/paths", json={"config_root": "/srv/third/config"})
    assert r.status_code == 409 and r.json()["code"] == "read_only"
    assert r.json()["detail"] == {"fields": ["config_root"]}
    assert api.rt.settings.paths.config_root == "/srv/other/config"
    # sending the unchanged value is not a change
    assert c.put("/api/settings/paths", json=other).status_code == 200


def test_network_subnets_are_read_only_once_the_network_exists(api):
    c = api.client()
    assert set(c.get("/api/settings/network").json()["read_only"]) >= {
        "name", "v4_subnet", "v6_mode", "v6_subnet", "trusted_proxy_cidrs",
    }
    r = c.put("/api/settings/network", json={"v4_subnet": "10.99.0.0/24", "v4_gateway": "10.99.0.1"})
    assert r.status_code == 409 and r.json()["detail"] == {"fields": ["v4_subnet"]}
    assert c.put("/api/settings/network", json={"probe_target": "example.com"}).status_code == 200


def test_settings_stay_readable_without_docker_and_the_subnets_stay_fixed(api, monkeypatch):
    def down(name):
        raise DockerUnavailable("The Docker daemon is not reachable.")

    monkeypatch.setattr(api.rt.docker, "network_inspect", down)
    c = api.client()
    assert c.get("/api/settings").status_code == 200
    assert set(c.get("/api/settings/network").json()["read_only"]) >= set(
        settings_router.NETWORK_FIXED
    )
    r = c.put("/api/settings/network", json={"v4_subnet": "10.99.0.0/24"})
    assert r.status_code == 409 and r.json()["code"] == "read_only"


def test_network_is_editable_before_the_network_exists(cli):
    c = make_api(cli, network=False).client()
    assert c.get("/api/settings/network").json()["read_only"] == ["trusted_proxy_cidrs"]
    body = {"v4_subnet": "10.99.0.0/24", "v4_gateway": "10.99.0.1", "v6_mode": "off"}
    assert c.put("/api/settings/network", json=body).status_code == 200


def test_the_settings_hook_fires_once_after_commit_and_a_raising_listener_is_harmless(api):
    calls = []

    def boom(group, changed, actor):
        raise RuntimeError("listener broke")

    api.rt.store.add_listener(boom)
    api.rt.store.add_listener(lambda g, changed, actor: calls.append((g, changed, actor)))
    assert api.client().put("/api/settings/media", json={"pgid": 1001}).status_code == 200
    assert calls == [("media", ["pgid"], "operator")]
    assert api.rt.settings.media.pgid == 1001
    api.client().put("/api/settings/media", json={"pgid": 1001})  # no change: no call
    assert len(calls) == 1


# -- storage ----------------------------------------------------------------------------------


def test_storage_check_returns_the_storage_checks(api):
    body = api.client().post("/api/settings/storage/check").json()
    assert {c["id"] for c in body["checks"]} == set(settings_router.STORAGE_CHECKS)
    assert set(body) == {"version", "checks", "summary"}


def test_storage_layout_queues_a_job_that_logs_the_report(api, monkeypatch):
    r = api.client().post("/api/settings/storage/layout")
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    j = api.rt.runner.get(r.json()["job_id"])
    assert (j.kind, j.status, j.actor) == ("storage.layout", "queued", "operator")
    report = LayoutReport(created=["/data/media"], existing=["/data"],
                          mode_fixed=[{"path": "/data/cross-seeds", "mode": 0o755}],
                          mismatched=[{"path": "/data/torrents", "uid": 0, "gid": 0, "mode": 0o755}])
    monkeypatch.setattr(layout_job, "create_layout", lambda settings: report)
    api.rt.runner.run_inline("storage.layout", {}, actor="operator")
    lines, _ = api.rt.runner.read_log(2)
    text = "\n".join(lines)
    assert "created /data/media" in text and "/data/torrents" in text
    assert "set mode 0775 (was 0755): /data/cross-seeds" in text  # WP-167
    assert "1 created, 1 existing, 1 mode fixed, 1 mismatched" in text


def test_ownership_preview_is_bounded_and_shaped(api, monkeypatch):
    seen = {}

    def fake_scan(roots, uid, gid, **kw):
        seen.update(roots=roots, uid=uid, gid=gid, **kw)
        return ownership.ScanReport(
            roots=[ownership.RootScan("/data", entries=10_000, wrong=3, wrong_bytes=9,
                                      samples=["/data/a"])],
            skipped_mounts=1, truncated=True,
        )  # fmt: skip

    monkeypatch.setattr(ownership, "scan", fake_scan)
    body = api.client().post("/api/settings/storage/ownership/preview").json()
    assert body == {"roots": [{"root": "/data", "entries": 10_000, "wrong": 3, "wrong_bytes": 9,
                               "samples": ["/data/a"]}], "entries": 10_000, "wrong": 3,
                    "skipped_mounts": 1, "truncated": True}  # fmt: skip
    assert (seen["budget"].entries, seen["budget"].seconds) == (10_000, 5.0)
    assert (seen["uid"], seen["gid"], seen["cross_mounts"]) == (911, 911, False)


@linux
def test_ownership_preview_scans_the_real_tree(api, tmp_path):
    data = tmp_path / "data"
    (data / "sub").mkdir(parents=True)
    for name in ("a", "sub/b"):
        (data / name).write_text("x", encoding="utf-8")
    api.rt.store.update("paths", {"data_root": str(data), "config_root": str(tmp_path / "cfg")},
                        actor="operator")  # fmt: skip
    api.rt.store.update("media", {"puid": 4242, "pgid": 4242}, actor="operator")
    body = api.client().post("/api/settings/storage/ownership/preview").json()
    assert body["truncated"] is False and body["entries"] >= 3 and body["wrong"] >= 3
    assert len(body["roots"][0]["samples"]) <= 20


def test_a_second_ownership_job_is_409_job_conflict(api):
    c = api.client()
    first = c.post("/api/settings/storage/ownership", json={"cross_mounts": True})
    assert first.status_code == 202
    assert first.headers["location"] == f"/api/jobs/{first.json()['job_id']}"
    j = api.rt.runner.get(first.json()["job_id"])
    assert (j.kind, j.actor) == ("storage.ownership", "operator")
    again = c.post("/api/settings/storage/ownership")
    assert (again.status_code, again.json()["code"]) == (409, "job_conflict")


@pytest.mark.usefixtures("cheap_hash")
@pytest.mark.parametrize("route", ["/api/settings/storage/layout", "/api/settings/storage/ownership"])
def test_the_storage_jobs_need_a_fresh_reauth(api, monkeypatch, route):
    clock = freeze(monkeypatch)
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    stale = b.post(route)
    assert (stale.status_code, stale.json()["code"]) == (403, "reauth_required")
    assert api.rt.runner.list(status="queued") == []
    assert b.post("/api/auth/reauth", {"password": PASSWORD}).status_code == 200
    assert b.post(route).status_code == 202


def test_certs_consumers_must_be_known_apps(api):
    r = api.client().put("/api/settings/certs", json={"consumers": ["nope"]})
    assert r.status_code == 422 and "unknown app" in r.json()["message"]
    assert api.rt.settings.certs.consumers == []


def test_certs_consumers_need_an_active_certificate(api):
    r = api.client().put("/api/settings/certs", json={"consumers": ["base"]})
    assert r.status_code == 422


def test_a_consumers_change_queues_the_membership_redeploys(api, monkeypatch):
    seen = []
    monkeypatch.setattr(settings_router.swap, "validate_consumers", lambda rt, ids: None)
    monkeypatch.setattr(settings_router.swap, "queue_membership", lambda rt, before, after: seen.append((before, after)))
    r = api.client().put("/api/settings/certs", json={"consumers": ["base"]})
    assert r.status_code == 200 and seen == [([], ["base"])]
    api.client().put("/api/settings/certs", json={"email": "ops@example.com"})
    assert len(seen) == 1  # other keys queue nothing


def test_encrypt_and_registry_entries_have_their_own_routes(api):
    c = api.client()
    # WP-54a: encrypt now defaults on, and the generic PUT only refuses a *change*; pin it off so both
    # sides of that check are exercised as this test intends.
    api.rt.store.update("backups", {"encrypt": False}, actor="operator")
    body = c.get("/api/settings").json()
    assert "Change it with the encryption switch" in body["backups"]["read_only_reasons"]["encrypt"]
    assert "Settings" in body["registries"]["read_only_reasons"]["entries"]
    r = c.put("/api/settings/backups", json={"encrypt": True})
    assert (r.status_code, r.json()["code"], r.json()["detail"]) == (409, "read_only", {"fields": ["encrypt"]})
    assert c.put("/api/settings/backups", json={"encrypt": False, "include_manager_db": False}).status_code == 200
    entry = {"host": "reg.example.com", "username": "bob", "secret": "registry.reg.example.com"}
    r = c.put("/api/settings/registries", json={"entries": [entry]})
    assert (r.status_code, r.json()["detail"]) == (409, {"fields": ["entries"]})
    assert api.rt.settings.registries.entries == []
    assert c.put("/api/settings/registries", json={"entries": []}).status_code == 200


def test_stalwart_group_is_gone_and_a_stale_stored_row_is_harmless(api):
    c = api.client()
    assert c.get("/api/settings/stalwart").status_code == 404
    assert c.put("/api/settings/stalwart", json={"upgrade_enabled": True}).status_code in (404, 405)
    assert c.get("/api/settings/backups").status_code == 200


def _raw_app(monkeypatch):
    from _render_helpers import FIXTURES

    from stackhull.apps.registry import Registry
    from stackhull.render.traefik import AppEdge

    m = Registry.load(FIXTURES / "traefik").get("appraw")
    monkeypatch.setattr(settings_router, "edge_apps", lambda rt: [AppEdge(m, "domain", "app")])


def test_edge_put_refuses_a_raw_port_that_another_entrypoint_uses(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": "example.com", "raw_tcp": True}).status_code == 200
    r = c.put("/api/settings/edge", json={"tcp_entrypoints": {"testport": 32400}})
    assert r.status_code == 422 and r.json()["code"] == "validation_error"
    err = r.json()["detail"]["errors"][0]
    assert err["loc"] == ["tcp_entrypoints"] and "32400 is the testport entrypoint" in err["msg"]
    assert "testport" not in api.rt.store.get("edge").tcp_entrypoints  # nothing was saved
    assert c.put("/api/settings/edge", json={"tcp_entrypoints": {"testport": 32401}}).status_code == 200


def test_edge_put_refuses_turning_raw_tcp_on_over_a_taken_port(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": "example.com",
                                             "tcp_entrypoints": {"testport": 32400}}).status_code == 200
    r = c.put("/api/settings/edge", json={"raw_tcp": True})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["raw_tcp"]
    assert api.rt.store.get("edge").raw_tcp is False


def test_edge_put_422_message_carries_the_conflict_and_the_https_port_is_checked(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": "example.com", "raw_tcp": True}).status_code == 200
    r = c.put("/api/settings/edge", json={"https_port": 32400})
    assert r.status_code == 422 and "32400 is edge.https_port" in r.json()["message"]
    assert r.json()["detail"]["errors"][0]["loc"] == ["https_port"]
    assert api.rt.store.get("edge").https_port != 32400


def test_edge_put_choosing_a_domain_ends_domain_skipped_in_the_check_too(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": None, "domain_skipped": True}).status_code == 200
    r = c.put("/api/settings/edge", json={"domain": "example.com", "raw_tcp": True,
                                          "tcp_entrypoints": {"testport": 32400}})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["tcp_entrypoints"]
    assert api.rt.store.get("edge").raw_tcp is False


def test_edge_put_choosing_a_domain_checks_the_ports_already_stored(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": None, "domain_skipped": True, "raw_tcp": True,
                                             "tcp_entrypoints": {"testport": 32400}}).status_code == 200
    r = c.put("/api/settings/edge", json={"domain": "example.com"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["domain"]
    assert api.rt.store.get("edge").domain != "example.com"


def test_edge_put_without_a_domain_accepts_what_the_render_would_skip(api, monkeypatch):
    _raw_app(monkeypatch)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": None, "domain_skipped": True}).status_code == 200
    r = c.put("/api/settings/edge", json={"raw_tcp": True, "tcp_entrypoints": {"testport": 32400}})
    assert r.status_code == 200, r.text


def test_edge_put_checks_the_installed_apps_without_a_stub(api):
    from _render_helpers import FIXTURES

    from stackhull.apps.registry import Registry

    api.rt.registry = Registry.load(FIXTURES / "traefik")
    records.upsert_app(api.rt.db, "appraw", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(api.rt.db, "appraw", 1)
    c = api.client()
    assert c.put("/api/settings/edge", json={"domain": "example.com", "raw_tcp": True}).status_code == 200
    r = c.put("/api/settings/edge", json={"tcp_entrypoints": {"testport": 32400}})
    assert r.status_code == 422 and "32400 is the testport entrypoint" in r.json()["message"]
