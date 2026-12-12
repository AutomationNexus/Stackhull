"""``/api/network/grants`` — admin auth, CSRF, shapes and the refusals."""

from __future__ import annotations

import pytest
from _api_helpers import Api
from _auth_helpers import Browser, setup_admin
from _cli_helpers import build_runtime, configure

from stackhull.lifecycle import records, stack_net

MANIFEST = """
id: {id}
name: {id}
group: {group}
manifest_version: 1
containers:
  main:
    image: example.com/{id}
    tag: "1"
    runs_as: image
    web_port: {web}
exposure: {{ default: internal, allowed: [internal, domain] }}
health: {{ http: {{ container: main, port: 1, path: / }}, timeout: 3 }}
"""
APPS = {"firefox": ("remote", 21002), "plex": ("media", 21003), "traefik": ("builtin", 21004)}
BODY = {"tool": "firefox", "app": "plex", "minutes": 60}


@pytest.fixture
def gapi(cli, state_dir, tmp_path, cheap_hash):
    root = tmp_path / "apps"
    for app_id, (group, web) in APPS.items():
        (root / app_id).mkdir(parents=True)
        (root / app_id / "app.yml").write_text(
            MANIFEST.format(id=app_id, group=group, web=web), encoding="utf-8")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt, None)
    for app_id, stack in (("firefox", "remote"), ("plex", "media")):
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)
        rt.docker.add_container(f"cs-{app_id}", project=f"cs-{app_id}", service="main",
                                networks=[f"cs-{stack}"])  # fmt: skip
        stack_net.set_app_state(rt.db, app_id, stack, f"cs-{stack}", "segmented")
    api = Api(rt)
    yield api
    rt.db.close()


def test_the_three_routes_exist_and_need_a_session(gapi):
    for method, path in (("GET", "/api/network/grants"), ("POST", "/api/network/grants"),
                         ("DELETE", "/api/network/grants/1")):  # fmt: skip
        assert gapi.client(token=False).request(method, path, json={}).status_code == 401


def test_a_mutation_without_csrf_is_403(gapi):
    setup_admin(gapi)
    b = Browser(gapi)
    assert b.login().status_code == 200
    r = b.request("POST", "/api/network/grants", csrf=False, json=BODY)
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")


def test_grant_list_and_revoke_shapes(gapi):
    c = gapi.client()
    r = c.post("/api/network/grants", json=BODY)
    assert r.status_code == 200, r.text
    g = r.json()
    assert (g["tool"], g["app"], g["network"]) == ("firefox", "plex", "cs-media")
    assert g["seconds_left"] > 3500 and g["reachable_apps"] == ["plex"]
    assert set(g) == {"id", "tool", "app", "network", "expires_at", "seconds_left", "reachable_apps"}

    listed = c.get("/api/network/grants").json()["grants"]
    assert [x["id"] for x in listed] == [g["id"]]
    assert c.delete(f"/api/network/grants/{g['id']}").status_code == 200
    assert c.get("/api/network/grants").json() == {"grants": []}


def test_unknown_and_inactive_grants_answer_404_and_409(gapi):
    c = gapi.client()
    assert c.delete("/api/network/grants/999").status_code == 404
    g = c.post("/api/network/grants", json=BODY).json()
    assert c.delete(f"/api/network/grants/{g['id']}").status_code == 200
    r = c.delete(f"/api/network/grants/{g['id']}")
    assert r.status_code == 409 and "not active" in r.json()["message"]


def test_a_refusal_is_a_409_with_its_reason(gapi):
    c = gapi.client()
    r = c.post("/api/network/grants", json={**BODY, "app": "firefox"})
    assert r.status_code == 409 and "same app" in r.json()["message"]
    r = c.post("/api/network/grants", json={**BODY, "tool": "traefik", "app": "plex"})
    assert r.status_code == 409 and "traefik" in r.json()["message"]
    r = c.post("/api/network/grants", json={**BODY, "minutes": 1441})
    assert r.status_code == 409 and "1m..24h" in r.json()["message"]
    assert c.get("/api/network/grants").json() == {"grants": []}  # nothing was written
