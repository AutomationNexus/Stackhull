"""The ``/api/network`` routes, the ``network`` options group and its validator."""

from __future__ import annotations

import json

import pytest
from _api_helpers import Api
from fastapi.testclient import TestClient
from _auth_helpers import Browser, setup_admin
from _cli_helpers import build_runtime, configure

from stackhull.api.app import create_app
from stackhull.core import jobs
from stackhull.lifecycle import alloc, records

APP = "io.stackhull.app"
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
    ports:
{ports}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ http: {{ container: main, port: 1, path: / }}, timeout: 3 }}
"""
WEB_PORTS = "      - { container: 6881, proto: tcp, default_host: 6881 }\n      - { container: 6882, proto: udp, default_host: null }"
EDGE_PORTS = "      - { container: 80, proto: tcp, default_host: 80 }\n      - { container: 443, proto: tcp, default_host: 443 }"
ROUTES = [("GET", "/api/network/addresses"), ("GET", "/api/network/ports"),
          ("POST", "/api/network/ports/check"), ("GET", "/api/apps/web/options/network"),
          ("POST", "/api/apps/web/options/network/preview"), ("PUT", "/api/apps/web/options/network")]  # fmt: skip


@pytest.fixture
def api(cli, state_dir, tmp_path, cheap_hash):
    root = tmp_path / "apps"
    for app_id, group, web, ports in (("web", "manage", 21000, WEB_PORTS), ("traefik", "builtin", 21001, EDGE_PORTS)):
        (root / app_id).mkdir(parents=True)
        (root / app_id / "app.yml").write_text(
            MANIFEST.format(id=app_id, group=group, web=web, ports=ports), encoding="utf-8")
    rt = configure(build_runtime(state_dir, tmp_path))
    cli.rt = rt
    api = Api(rt)
    yield api
    rt.db.close()


def occupy(api, port, proto="tcp"):
    """Another app's container publishes ``port`` on every address."""
    ports = {f"1/{proto}": [{"HostIp": "0.0.0.0", "HostPort": str(port)}]}
    spec = {"NetworkSettings": {"Ports": ports, "Networks": {}}}  # noqa: S104
    api.rt.docker.add_container("cs-other", labels={APP: "other"}, inspect_extra=spec)


def bind(**kw):
    return {"container": "main", "container_port": 6881, "proto": "tcp", "host_port": 7000, "family": "v4", **kw}


def stored(api):
    row = api.rt.db.connection().execute("SELECT options_json FROM apps WHERE id = 'web'").fetchone()
    return json.loads(row[0]) if row else None


def tables(api):
    conn = api.rt.db.connection()
    # the daemon start queues one of cert.safety_net/mounts.reconcile and the login policy sweep at
    # every start: none is under test here
    where = " WHERE kind NOT IN ('cert.safety_net','mounts.reconcile','auth.login_policy')"
    return [[dict(r) for r in conn.execute(f"SELECT * FROM {t}{where if t == 'jobs' else ''} ORDER BY 1,2,3")]  # noqa: S608
            for t in ("ports", "addresses", "apps", "jobs")]  # fmt: skip


def _path(loc):
    assert all(isinstance(x, str) for x in loc)  # as in every other 422
    return "".join(f"[{x}]" if x.isdigit() else f".{x}" for x in loc).lstrip(".")


def errors(r):
    assert r.status_code == 422, r.text
    return {_path(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}


def install_web(api, options=None):
    m = api.rt.registry.get("web")
    records.upsert_app(api.rt.db, "web", options=options or {}, exposure="lan", auth_mode=m.auth.default)
    records.mark_installed(api.rt.db, "web", 1)
    return m


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(api, method, path):
    r = api.client(token=False).request(method, path, json={})
    assert r.status_code == 401 and r.json()["code"] == "unauthorized"


@pytest.mark.parametrize(("method", "path"), [r for r in ROUTES if r[0] != "GET"])
def test_a_mutation_without_csrf_is_403(api, method, path):
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    r = b.request(method, path, csrf=False, json={})
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_the_tables_list_the_rows(api):
    install_web(api)
    alloc.allocate_app(api.rt, api.rt.registry.get("web"), {"network": {"static_v4": "auto"}}, "lan")
    c = api.client()
    ports = c.get("/api/network/ports").json()["ports"]
    assert {(p["app_id"], p["container_port"], p["host_port"]) for p in ports} >= {("web", 6881, 6881)}
    (addr,) = c.get("/api/network/addresses").json()["addresses"]
    assert addr["app_id"] == "web" and addr["family"] == "v4" and addr["network"]


def test_port_check_reports_a_clash_and_a_suggestion(api):
    occupy(api, 7000)
    r = api.client().post("/api/network/ports/check", json={"proto": "tcp", "port": 7000, "family": "v4"})
    body = r.json()
    assert r.status_code == 200 and body["conflicts"] and body["suggestion"] == 7001
    assert "other" in body["conflicts"][0]
    free = api.client().post("/api/network/ports/check", json={"proto": "tcp", "port": 7100}).json()
    assert free == {"conflicts": [], "suggestion": None}
    own = api.client().post("/api/network/ports/check", json={"proto": "tcp", "port": 7000, "app": "other"})
    assert own.json()["conflicts"] == []  # the app's own binds do not count


def test_port_check_refuses_a_bad_host_ip(api):
    c = api.client()
    r = c.post("/api/network/ports/check", json={"proto": "tcp", "port": 7000, "family": "v4", "host_ip": "2001:db8::1"})
    assert r.status_code == 422
    r = c.post("/api/network/ports/check", json={"proto": "tcp", "port": 7000, "host_ip": "192.0.2.1"})
    assert r.status_code == 422  # a host IP needs one family


@pytest.mark.parametrize(
    ("group", "path", "text"),
    [
        ({"binds": [bind(container="nope")]}, "network.binds[0].container", "no container"),
        ({"binds": [bind(container_port=9999)]}, "network.binds[0]", "does not declare"),
        ({"binds": [bind(), bind()]}, "network.binds[1]", "twice"),
        ({"binds": [bind(host_port=70000)]}, "network.binds[0].host_port", "1 to 65535"),
        ({"binds": [bind(host_ip_v4="2001:db8::1")]}, "network.binds[0].host_ip_v4", "host IP"),
        ({"static_v4": "198.51.100.9"}, "network.static_v4", "198.51.100.9"),
        ({"static_v4": {"nope": "auto"}}, "network.static_v4.nope", "no container"),
        ({"bogus": 1}, "network.bogus", "unknown field"),
    ],
)
def test_preview_returns_per_field_422s_and_stores_nothing(api, group, path, text):
    before = tables(api)
    got = errors(api.client().post("/api/apps/web/options/network/preview", json=group))
    assert text in " ".join(got.values()) or text in got.get(path, "")
    assert path in got
    assert tables(api) == before


def test_a_v6_bind_is_refused_when_v6_mode_is_off(api):
    api.rt.store.update("network", {"v6_mode": "off"}, actor="operator")
    got = errors(api.client().post("/api/apps/web/options/network/preview", json={"binds": [bind(family="v6")]}))
    assert "v6_mode" in got["network.binds[0].family"]


def test_a_traefik_bind_on_the_edge_ports_names_the_edge_settings(api):
    for port in (80, 443):
        entry = bind(container_port=port, host_port=8443)
        got = errors(api.client().post("/api/apps/traefik/options/network/preview", json={"binds": [entry]}))
        assert "edge.http_port / edge.https_port" in got["network.binds[0]"]


def test_a_clash_names_the_holder_and_the_next_free_port(api):
    occupy(api, 7000)
    got = errors(api.client().post("/api/apps/web/options/network/preview", json={"binds": [bind()]}))
    msg = got["network.binds[0].host_port"]
    assert "other" in msg and "7001" in msg


def test_an_unknown_app_is_404(api):
    assert api.client().post("/api/apps/nope/options/network/preview", json={}).status_code == 404


def test_a_valid_preview_shows_the_change_and_writes_nothing(api):
    install_web(api)
    alloc.allocate_app(api.rt, api.rt.registry.get("web"), {}, "lan")
    before = tables(api)
    r = api.client().post("/api/apps/web/options/network/preview", json={"binds": [bind(host_port=7000)]})
    assert r.status_code == 200
    lines = r.json()["lines"]
    assert any(line.startswith("- bind main 6881/tcp -> 0.0.0.0:6881") for line in lines)
    assert any(line.startswith("+ bind main 6881/tcp -> ") and ":7000 (v4)" in line for line in lines)
    assert tables(api) == before


def test_a_preview_with_no_change_says_so(api):
    install_web(api)
    alloc.allocate_app(api.rt, api.rt.registry.get("web"), {}, "lan")
    lines = api.client().post("/api/apps/web/options/network/preview", json={}).json()["lines"]
    assert lines == ["no change to the binds or static addresses"]


def test_put_on_an_app_that_is_not_installed_stores_and_returns_200(api):
    r = api.client().put("/api/apps/web/options/network", json={"binds": [bind()]})
    assert r.status_code == 200 and r.json() == {"app": "web", "job_id": None}
    assert stored(api)["network"]["binds"] == [bind()]
    assert api.client().get("/api/apps/web/options/network").json()["binds"] == [bind()]
    assert tables(api)[3] == []  # no job


def test_put_on_an_installed_app_queues_a_redeploy_and_keeps_other_groups(api):
    install_web(api, {"other": {"keep": 1}})
    r = api.client().put("/api/apps/web/options/network", json={"static_v4": "auto"})
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    row = api.rt.db.connection().execute("SELECT kind, app_id FROM jobs WHERE id = ?", (job_id,)).fetchone()
    assert (row["kind"], row["app_id"]) == ("app.redeploy", "web")
    assert stored(api) == {"other": {"keep": 1}, "network": {"static_v4": "auto"}}


def test_put_with_an_invalid_group_stores_nothing(api):
    install_web(api, {"other": {"keep": 1}})
    before = tables(api)
    errors(api.client().put("/api/apps/web/options/network", json={"binds": [bind(container_port=9999)]}))
    assert tables(api) == before


def test_a_queued_conflict_rolls_the_stored_options_back(api, monkeypatch):
    install_web(api, {"other": {"keep": 1}})

    def busy(*a, **k):
        raise jobs.JobConflict("busy")

    monkeypatch.setattr(api.rt.runner, "submit", busy)
    assert api.client().put("/api/apps/web/options/network", json={"static_v4": "auto"}).status_code == 409
    assert stored(api) == {"other": {"keep": 1}}


def test_the_validator_writes_no_rows_and_probes_outside_a_transaction(api, monkeypatch):
    install_web(api)
    before = tables(api)
    seen = []
    for name in ("list_containers", "inspect_container", "network_inspect"):
        real = getattr(api.rt.docker, name)

        def spy(*a, _real=real, _name=name, **k):
            seen.append((_name, api.rt.db.connection().in_transaction))
            return _real(*a, **k)

        monkeypatch.setattr(api.rt.docker, name, spy)
    group = {"static_v4": "auto", "binds": [bind()]}
    assert alloc.validate_network_options(api.rt, api.rt.registry.get("web"), group) == {}
    assert seen and not any(held for _, held in seen)
    assert tables(api) == before


# -- backfill at daemon start


SERVICE = "io.stackhull.service"


def installed_with_container(api, host_port=6881):
    install_web(api)
    ports = {"6881/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(host_port)}]}
    nets = {"cs_net": {"IPAMConfig": {"IPv4Address": "172.30.0.9"}}}
    api.rt.docker.add_container("cs-web", labels={APP: "web", SERVICE: "main"},
                                inspect_extra={"NetworkSettings": {"Ports": ports, "Networks": nets}})  # fmt: skip


def activity_rows(api):
    cur = api.rt.db.connection().execute("SELECT actor, target, detail_json FROM activity WHERE action = 'network.backfill'")
    return [dict(r) for r in cur]


def test_the_daemon_start_backfills_installed_apps_once(api, monkeypatch):
    monkeypatch.setattr("stackhull.lifecycle.segment._submit", lambda rt, source: None)  # not the migration
    installed_with_container(api)
    with TestClient(create_app(api.rt), base_url="http://127.0.0.1:8800") as client:
        assert client.get("/api/health").status_code == 200
    conn = api.rt.db.connection()
    assert {r["host_port"] for r in conn.execute("SELECT * FROM ports")} == {6881}
    assert [r["address"] for r in conn.execute("SELECT * FROM addresses")] == ["172.30.0.9"]
    (row,) = activity_rows(api)
    assert row["actor"] == "system" and row["target"] == "web" and json.loads(row["detail_json"])["rows"] >= 2
    before = tables(api)
    with TestClient(create_app(api.rt), base_url="http://127.0.0.1:8800"):
        pass
    assert tables(api) == before and len(activity_rows(api)) == 1  # a second start is a no-op


def test_backfill_skips_an_app_that_already_has_rows(api):
    installed_with_container(api)
    alloc.allocate_app(api.rt, api.rt.registry.get("web"), {}, "lan")
    alloc.backfill_startup(api.rt)
    assert activity_rows(api) == []


def test_a_failing_backfill_warns_and_does_not_raise(api, caplog, monkeypatch):
    installed_with_container(api)

    def boom(*a, **k):
        raise RuntimeError("daemon exploded")

    monkeypatch.setattr(api.rt.docker, "list_containers", boom)
    with caplog.at_level("WARNING"):
        alloc.backfill_startup(api.rt)
    assert "port backfill for web skipped" in caplog.text and activity_rows(api) == []


def test_backfill_reads_docker_outside_the_db_write_transaction(api, monkeypatch):
    installed_with_container(api)
    seen = []
    for name in ("list_containers", "inspect_container"):
        real = getattr(api.rt.docker, name)

        def spy(*a, _real=real, _name=name, **k):
            seen.append((_name, api.rt.db.connection().in_transaction))
            return _real(*a, **k)

        monkeypatch.setattr(api.rt.docker, name, spy)
    alloc.backfill_startup(api.rt)
    assert {n for n, _ in seen} == {"list_containers", "inspect_container"}
    assert not any(held for _, held in seen)
    assert len(activity_rows(api)) == 1


def test_segment_is_refused_while_a_rollback_is_still_reverting(api, monkeypatch):
    from stackhull.lifecycle import segment, stack_net

    submitted: list[str] = []
    monkeypatch.setattr(segment, "submit", lambda rt, payload, actor: submitted.append(actor) or 1)
    stack_net.set_phase(api.rt.db, "reverting")
    r = api.client().post("/api/network/segment")
    assert r.status_code == 409 and "rollback" in r.json()["message"].lower()
    assert stack_net.phase(api.rt.db) == "reverting" and submitted == []
    stack_net.set_phase(api.rt.db, "reverted")  # a finished revert: the operator may migrate again
    assert api.client().post("/api/network/segment").status_code == 202
    assert stack_net.phase(api.rt.db) == "pending" and submitted == ["operator"]
