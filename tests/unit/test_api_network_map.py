"""``GET /api/network/map`` — admin auth, GET-only, shape, no Docker, locks held, read-only."""

from __future__ import annotations

import time

import pytest
from _api_helpers import Api
from _auth_helpers import setup_admin
from _cli_helpers import build_runtime, configure

from stackhull.core import locks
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
KEYS = {"generated_at", "core", "phase", "networks", "apps", "grants", "vpn", "segmentation", "host", "errors"}


def _write(root) -> None:
    for app_id, (group, web) in APPS.items():
        (root / app_id).mkdir(parents=True)
        (root / app_id / "app.yml").write_text(
            MANIFEST.format(id=app_id, group=group, web=web), encoding="utf-8")


@pytest.fixture
def gapi(cli, state_dir, tmp_path):
    _write(tmp_path / "apps")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    stack_net.allocate_all(rt)
    stack_net.ensure_all(rt, None)
    stack_net.set_phase(rt.db, "done")
    for app_id, stack in (("firefox", "remote"), ("plex", "media")):
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)
        stack_net.set_app_state(rt.db, app_id, stack, f"cs-{stack}", "segmented")
    api = Api(rt)
    yield api
    rt.db.close()


@pytest.fixture
def legacy(cli, state_dir, tmp_path):
    _write(tmp_path / "apps")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    for app_id in APPS:
        records.upsert_app(rt.db, app_id, options={}, exposure="internal", auth_mode="none")
        records.mark_installed(rt.db, app_id, 1)
    api = Api(rt)
    yield api
    rt.db.close()


def test_the_map_needs_a_session_and_is_get_only(gapi):
    denied = gapi.client(token=False).get("/api/network/map")
    assert denied.status_code == 401 and denied.json()["code"]  # the standard error envelope
    setup_admin(gapi)
    c = gapi.client()
    assert c.get("/api/network/map").status_code == 200
    assert c.post("/api/network/map", json={}).status_code == 405


def test_a_segmented_host_answers_the_configured_picture(gapi):
    setup_admin(gapi)
    body = gapi.client().get("/api/network/map").json()
    assert set(body) == KEYS and body["errors"] == [] and body["phase"] == "done"
    nets = {n["name"]: n for n in body["networks"]}
    assert (nets[body["core"]]["kind"], nets[body["core"]]["stack"]) == ("core", None)
    for name, stack in (("cs-remote", "remote"), ("cs-media", "media")):
        assert (nets[name]["kind"], nets[name]["stack"]) == ("stack", stack)
        assert nets[name]["v4_subnet"].endswith("/24") and nets[name]["v6_subnet"].startswith("2001:db8:")
    apps = {a["id"]: a for a in body["apps"]}
    assert (apps["firefox"]["home"], apps["firefox"]["segment"]) == ("cs-remote", "segmented")
    assert nets["cs-remote"]["home_apps"] == ["firefox"] and nets["cs-media"]["home_apps"] == ["plex"]
    assert body["vpn"] == {"deployed": False, "members": [], "deployed_members": [], "networks": [],
                           "port_forwarding": False}  # fmt: skip


def test_a_legacy_host_keeps_every_app_on_core(legacy):
    setup_admin(legacy)
    body = legacy.client().get("/api/network/map").json()
    assert [n for n in body["networks"] if n["kind"] == "core"] and len(body["networks"]) == 1
    assert (body["phase"], body["errors"]) == ("pending", [])
    assert all(app["home"] == body["core"] and app["segment"] is None for app in body["apps"])


def test_the_route_never_touches_docker(gapi):
    setup_admin(gapi)

    class NoDocker:
        def __getattr__(self, name):
            raise AssertionError(f"the map touched Docker (rt.docker.{name})")

    gapi.rt.docker = NoDocker()
    r = gapi.client().get("/api/network/map")
    assert r.status_code == 200 and len(r.json()["apps"]) == 2


def _dump(rt):
    conn = rt.db.connection()
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    return {t: sorted((tuple(r) for r in conn.execute(f'SELECT * FROM "{t}"')), key=repr) for t in tables}


def test_locks_held_the_route_answers_and_writes_nothing(gapi, monkeypatch):
    setup_admin(gapi)

    def boom(*args, **kwargs):
        raise AssertionError("the network map submitted a job")

    monkeypatch.setattr(gapi.rt.runner, "submit", boom)
    before = _dump(gapi.rt)
    with locks.acquire("network", "app:firefox", timeout=5, owner="test", paths=gapi.rt.paths):
        started = time.perf_counter()
        r = gapi.client().get("/api/network/map")
        elapsed = time.perf_counter() - started
    assert r.status_code == 200 and elapsed < 2.0
    assert _dump(gapi.rt) == before
