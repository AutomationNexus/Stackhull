"""WP-19 part b: the ``/api/network/extra`` routes and the jobs behind them."""

from __future__ import annotations

from pathlib import Path

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, setup_admin

from stackhull.core import locks
from stackhull.lifecycle import records
from stackhull.net import extra, extra_jobs

SYSFS = Path(__file__).parents[1] / "fixtures" / "sysfs"
BR2 = {"name": "br2", "v4_subnet": "10.5.0.0/24"}
LAN = {"name": "lan", "driver": "macvlan", "parent": "eth0", "v4_subnet": "192.168.50.0/24",
       "v4_gateway": "192.168.50.1", "v4_ip_range": "192.168.50.192/26",
       "v6_subnet": "2001:db8:50::/64", "v6_ip_range": "2001:db8:50::/80"}  # fmt: skip
ATTACH = {"network": {"attach": [{"network": "br2"}]}}
ROUTES = [("GET", "/api/network/extra"), ("POST", "/api/network/extra"),
          ("PUT", "/api/network/extra/br2"), ("DELETE", "/api/network/extra/br2")]  # fmt: skip


@pytest.fixture(autouse=True)
def fixture_sysfs(monkeypatch):
    """Never read the real /sys/class/net."""
    real = extra.validate
    monkeypatch.setattr(extra, "validate", lambda e, s, d, sysfs=SYSFS, **kw: real(e, s, d, sysfs, **kw))


@pytest.fixture
def api(cli, cheap_hash):
    api = make_api(cli, apps={"web": {}, "zeta": {}, "alpha": {}})
    api.rt.host = type("H", (), {"ip_json": lambda self, *a: [], "read_text": lambda self, p: None})()
    return api


def put(api, *specs):
    api.rt.store.update("network", {"extra_networks": list(specs)}, actor="operator")
    for s in specs:
        extra.create(extra.ExtraNetwork(**s), api.rt.docker)


def attach(api, *apps, network="br2"):
    for app in apps:
        records.upsert_app(api.rt.db, app, options={"network": {"attach": [{"network": network}]}},
                           exposure="lan", auth_mode="none")  # fmt: skip
        records.mark_installed(api.rt.db, app, 1)


def queued(api, job_id):
    return api.rt.runner._pending[job_id]


def body(spec, apply=False):
    return {"network": spec, "apply": apply}


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json=body(BR2))
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), ROUTES[1:])
def test_a_mutation_without_csrf_is_403(api, method, path):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    r = b.request(method, path, csrf=False, json=body(BR2))
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_a_session_with_csrf_reaches_the_routes(api):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    assert b.get("/api/network/extra").status_code == 200
    assert b.post("/api/network/extra", json=body(BR2)).status_code == 200


def test_list_shows_apps_and_warnings(api):
    put(api, BR2, LAN)
    attach(api, "web")
    records.upsert_app(api.rt.db, "alpha", options={"network": {"attach": [{"network": "lan", "ipv6_address": "auto"}]}},
                       exposure="lan", auth_mode="none")  # fmt: skip
    with api.rt.db.transaction() as conn:
        conn.execute("INSERT INTO addresses (app_id, container, network, family, address, created_at) "
                     "VALUES ('alpha', 'main', 'lan', 'v6', '2001:db8:50::5', 'now')")  # fmt: skip
    got = {e["name"]: e for e in api.client().get("/api/network/extra").json()["extras"]}
    assert got["br2"]["attached_apps"] == ["web"] and got["br2"]["warnings"] == []
    assert got["lan"]["attached_apps"] == ["alpha"] and got["lan"]["driver"] == "macvlan"
    assert {w["code"] for w in got["lan"]["warnings"]} == {"host_isolation", "v6_prefix_may_rotate"}


def test_create_previews_without_applying_then_queues_the_job(api):
    c = api.client()
    r = c.post("/api/network/extra", json=body(BR2))
    assert r.status_code == 200 and r.json()["job_id"] is None
    assert r.json()["lines"] == ["+ bridge network br2 v4 10.5.0.0/24"] and r.json()["findings"] == []
    assert api.rt.runner.list() == [] and "br2" not in api.rt.docker.networks
    r = c.post("/api/network/extra", json=body(BR2, True))
    assert r.status_code == 202 and r.headers["location"] == f"/api/jobs/{r.json()['job_id']}"
    kind, params, _, _ = queued(api, r.json()["job_id"])
    assert kind == "network.extra_create"
    api.rt.runner.run_inline(kind, params, actor="operator")
    assert "br2" in api.rt.docker.networks
    assert [e["name"] for e in c.get("/api/network/extra").json()["extras"]] == ["br2"]


def test_a_failing_create_shows_the_problems_and_apply_is_a_422(api):
    put(api, BR2)
    clash = {"name": "br3", "v4_subnet": "10.5.0.0/25"}
    c = api.client()
    r = c.post("/api/network/extra", json=body(clash))
    assert r.status_code == 200
    assert [f["code"] for f in r.json()["findings"]] == ["subnet_overlap"]
    r = c.post("/api/network/extra", json=body(clash, True))
    assert r.status_code == 422 and "overlaps" in r.json()["message"]
    assert r.json()["detail"]["errors"][0]["loc"] == ["body", "network", "v4_subnet"]
    assert api.rt.runner.list() == []


def test_a_macvlan_on_a_wireless_parent_is_refused_with_the_hint(api):
    r = api.client().post("/api/network/extra", json=body({**LAN, "parent": "wlan0"}))
    (f,) = [f for f in r.json()["findings"] if f["status"] == "fail"]
    assert f["code"] == "parent_wireless" and "ipvlan" in f["message"]


def test_a_malformed_body_is_a_422(api):
    r = api.client().post("/api/network/extra", json=body({"name": "x", "driver": "macvlan"}))
    assert r.status_code == 422


def test_put_of_an_identical_spec_is_a_no_op(api):
    put(api, BR2)
    r = api.client().put("/api/network/extra/br2", json=body(BR2, True))
    assert r.status_code == 200 and r.json()["lines"] == ["no change"] and r.json()["job_id"] is None
    assert api.rt.runner.list() == []


def test_put_refuses_a_rename_and_an_unknown_network(api):
    put(api, BR2)
    c = api.client()
    r = c.put("/api/network/extra/br2", json=body({**BR2, "name": "other"}))
    assert r.status_code == 422 and "renames" in r.json()["detail"]["errors"][0]["msg"]
    assert c.put("/api/network/extra/nope", json=body({**BR2, "name": "nope"})).status_code == 404


def test_put_of_a_structural_field_is_refused_while_attached(api):
    put(api, BR2)
    attach(api, "web", "zeta")
    c = api.client()
    for change in ({"v4_subnet": "10.6.0.0/24"}, {"v4_subnet": "10.5.0.0/24", "v4_ip_range": "10.5.0.0/25"}):
        for apply in (False, True):
            r = c.put("/api/network/extra/br2", json=body({**BR2, **change}, apply))
            assert r.status_code == 409, r.text
            assert "detach 2 apps first (web, zeta)" in r.json()["message"]
    assert api.rt.runner.list() == []
    assert c.put("/api/network/extra/br2", json=body(BR2, True)).json()["lines"] == ["no change"]  # unchanged is fine


def test_put_re_creates_an_unattached_network(api):
    put(api, BR2)
    c = api.client()
    new = {**BR2, "v4_subnet": "10.6.0.0/24"}
    r = c.put("/api/network/extra/br2", json=body(new))
    assert r.status_code == 200 and r.json()["lines"][0].startswith("- bridge network br2 v4 10.5.0.0/24")
    assert api.rt.runner.list() == []
    r = c.put("/api/network/extra/br2", json=body(new, True))
    assert r.status_code == 202
    kind, params, _, _ = queued(api, r.json()["job_id"])
    assert kind == "network.extra_update"
    api.rt.runner.run_inline(kind, params, actor="operator")
    assert api.rt.settings.network.extra_networks[0].v4_subnet.with_prefixlen == "10.6.0.0/24"
    assert "10.6.0.0/24" in str(api.rt.docker.network_inspect("br2"))


def test_a_failed_update_puts_the_old_network_back(api, monkeypatch):
    put(api, BR2)
    new = {**BR2, "v4_subnet": "10.6.0.0/24"}
    real = extra.create
    calls = []

    def flaky(spec, docker):
        calls.append(str(spec.v4_subnet))
        if len(calls) == 1:
            raise RuntimeError("daemon said no")
        return real(spec, docker)

    monkeypatch.setattr(extra, "create", flaky)
    job = api.rt.runner.run_inline("network.extra_update", {"extra": extra.ExtraNetwork(**new).model_dump(mode="json")},
                                   actor="operator")  # fmt: skip
    assert job.status == "failed" and calls == ["10.6.0.0/24", "10.5.0.0/24"]
    assert "br2" in api.rt.docker.networks
    assert str(api.rt.settings.network.extra_networks[0].v4_subnet) == "10.5.0.0/24"


def test_a_failed_cleanup_still_puts_the_old_network_back(api, monkeypatch):
    put(api, BR2)
    new = {**BR2, "v4_subnet": "10.6.0.0/24"}
    real_create, real_delete = extra.create, extra.delete
    deletes = []

    def create(spec, docker):
        if str(spec.v4_subnet) == "10.6.0.0/24":
            raise RuntimeError("daemon said no")
        return real_create(spec, docker)

    def delete(name, docker):
        deletes.append(name)
        if len(deletes) == 2:
            raise RuntimeError("inspect timed out")
        return real_delete(name, docker)

    monkeypatch.setattr(extra, "create", create)
    monkeypatch.setattr(extra, "delete", delete)
    job = api.rt.runner.run_inline("network.extra_update", {"extra": extra.ExtraNetwork(**new).model_dump(mode="json")},
                                   actor="operator")  # fmt: skip
    assert job.status == "failed" and deletes == ["br2", "br2"]
    assert "10.5.0.0/24" in str(api.rt.docker.network_inspect("br2"))


def test_delete_previews_the_attached_apps_and_is_refused_without_detach(api):
    put(api, BR2)
    attach(api, "web")
    c = api.client()
    r = c.delete("/api/network/extra/br2?apply=true")
    assert r.status_code == 409 and "web" in r.json()["message"]
    r = c.delete("/api/network/extra/br2?detach=true")
    assert r.status_code == 200 and r.json()["lines"][0] == "redeploy web without br2"
    assert api.rt.runner.list() == []


def test_delete_with_detach_redeploys_the_apps_and_drops_the_rows(api, monkeypatch):
    put(api, BR2)
    attach(api, "zeta", "alpha")
    with api.rt.db.transaction() as conn:
        conn.execute("INSERT INTO addresses (app_id, container, network, family, address, created_at) "
                     "VALUES ('alpha', 'main', 'br2', 'v4', '10.5.0.7', 'now')")  # fmt: skip
    seen = []

    def fake_redeploy(ctx, app_id):
        seen.append((app_id, list(locks._held.names), records.get_app(ctx.runtime.db, app_id).options))

    monkeypatch.setattr(extra_jobs, "redeploy_app", fake_redeploy)
    r = api.client().delete("/api/network/extra/br2?detach=true&apply=true")
    assert r.status_code == 202
    kind, params, _, _ = queued(api, r.json()["job_id"])
    assert (kind, params) == ("network.extra_delete", {"network": "br2", "detach": True, "apps": ["alpha", "zeta"]})
    job = api.rt.runner.run_inline(kind, params, actor="operator")
    assert job.status == "succeeded", job.error
    # the lock manager held network, then both app locks in sorted order, while each app was redeployed
    assert [(a, held) for a, held, _ in seen] == [(a, ["network", "app:alpha", "app:zeta"]) for a in ("alpha", "zeta")]
    assert all("attach" not in (o.get("network") or {}) for _, _, o in seen)  # redeployed without the network
    assert "br2" not in api.rt.docker.networks and api.rt.settings.network.extra_networks == []
    assert api.rt.db.connection().execute("SELECT COUNT(*) FROM addresses WHERE network = 'br2'").fetchone()[0] == 0


def test_the_default_network_cannot_be_deleted_or_edited(api):
    name = api.rt.settings.network.name
    c = api.client()
    r = c.delete(f"/api/network/extra/{name}?apply=true")
    assert r.status_code == 409 and "default network" in r.json()["message"]
    assert c.put(f"/api/network/extra/{name}", json=body({"name": name, "v4_subnet": "10.9.0.0/24"})).status_code == 409
    r = c.post("/api/network/extra", json=body({"name": name, "v4_subnet": "10.9.0.0/24"}))
    assert "name_reserved" in [f["code"] for f in r.json()["findings"]]
    assert c.delete("/api/network/extra/nope").status_code == 404
