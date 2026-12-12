"""The custom-apps API (acknowledgement protocol, secrets, delete, preview, auth)."""

from __future__ import annotations

import json
import sqlite3

import pytest
from _auth_helpers import Browser, freeze, setup_admin
from _custom_helpers import add_row, definition
from _panel_helpers import install

from stackhull.apps import custom
from stackhull.core.secrets import SecretStore

BASE = "/api/custom-apps"
VALUE = "test-value-1"
BODY = {"slug": "demo", "image": "example/demo", "web_port": 8080}
SOCK = {"kind": "host", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}


def body(**over):
    return {**BODY, **over}


def rows(rt):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM custom_apps")]


def activity(rt, action):
    return [dict(r) for r in rt.db.connection().execute("SELECT * FROM activity WHERE action = ?", (action,))]


def owned(rt, app_id="custom-demo"):
    return [m.name for m in rt.secrets.list() if m.owner_app == app_id]


def test_create_without_acknowledgement_is_409_and_stores_nothing(papi):
    c = papi.client()
    r = c.post(BASE, json=body(privileged=True, cap_add=["net_admin"], env=[{"name": "KEY", "secret": True, "value": VALUE}]))
    assert r.status_code == 409 and VALUE not in r.text
    assert r.json()["code"] == "guardrail_confirmation_required"
    assert [g["id"] for g in r.json()["detail"]["guardrails"]] == ["privileged", "cap_add"]
    assert set(r.json()["detail"]["guardrails"][0]) == {"id", "detail", "risk"}
    assert rows(papi.rt) == [] and owned(papi.rt) == []
    assert "custom-demo" not in {m.id for m in papi.rt.registry.all()}


def test_a_partial_acknowledgement_is_409_a_full_one_201_with_an_activity_row(papi):
    c = papi.client()
    sent = body(privileged=True, cap_add=["net_admin"])
    r = c.post(BASE, json={**sent, "acknowledge": ["privileged", "nonsense"]})
    assert r.status_code == 409 and [g["id"] for g in r.json()["detail"]["guardrails"]] == ["cap_add"]
    assert rows(papi.rt) == []
    r = c.post(BASE, json={**sent, "acknowledge": ["privileged", "cap_add", "docker_sock"]})
    assert r.status_code == 201, r.text
    assert [g["id"] for g in r.json()["guardrails"]] == ["privileged", "cap_add"]
    assert r.json()["acknowledged"] == ["cap_add", "privileged"]
    [row] = activity(papi.rt, "custom_app.create")
    assert row["target"] == "custom-demo" and json.loads(row["detail_json"]) == {"acknowledged": ["privileged", "cap_add"]}
    stored = json.loads(rows(papi.rt)[0]["acknowledged_json"])
    assert stored["ids"] == ["privileged", "cap_add"]


def test_an_update_that_adds_a_guardrail_needs_a_new_acknowledgement(papi):
    c = papi.client()
    assert c.post(BASE, json={**body(privileged=True), "acknowledge": ["privileged"]}).status_code == 201
    r = c.put(f"{BASE}/custom-demo", json={**body(privileged=True, mounts=[SOCK]), "acknowledge": ["privileged"]})
    assert r.status_code == 409
    assert [g["id"] for g in r.json()["detail"]["guardrails"]] == ["docker_sock", "host_path_outside_roots"]
    assert custom.load(rows(papi.rt)[0]).mounts == ()  # nothing changed
    r = c.put(f"{BASE}/custom-demo", json=body(privileged=True))  # nothing carried over from the stored one
    assert r.status_code == 409
    ids = ["privileged", "docker_sock", "host_path_outside_roots"]
    r = c.put(f"{BASE}/custom-demo", json={**body(privileged=True, mounts=[SOCK]), "acknowledge": ids})
    assert r.status_code == 200 and r.json()["acknowledged"] == sorted(ids)
    assert len(activity(papi.rt, "custom_app.update")) == 1


def test_a_bad_stored_acknowledgement_refuses_the_install_with_the_same_body(papi):
    add_row(papi.rt, definition(slug="demo", privileged=True), ack=[])
    r = papi.client().post("/api/apps/custom-demo/install")
    assert r.status_code == 409 and r.json()["code"] == "guardrail_confirmation_required"
    assert [g["id"] for g in r.json()["detail"]["guardrails"]] == ["privileged"]
    assert set(r.json()["detail"]["guardrails"][0]) == {"id", "detail", "risk"}


def test_create_refuses_an_existing_id_and_put_an_unknown_one(papi):
    c = papi.client()
    assert c.post(BASE, json=body()).status_code == 201
    assert c.post(BASE, json=body()).status_code == 409
    assert c.put(f"{BASE}/custom-other", json=body(slug="other")).status_code == 404
    assert c.put(f"{BASE}/plain", json=body()).status_code == 404  # a bundled id is never a custom app
    assert c.get(f"{BASE}/custom-other").status_code == 404
    r = c.put(f"{BASE}/custom-demo", json=body(slug="other"))
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["body", "slug"]


def test_validation_errors_are_field_errors_and_a_bad_secret_stores_nothing(papi):
    c = papi.client()
    for bad in ("it's", "a\nb", "a\rb"):
        r = c.post(BASE, json=body(env=[{"name": "KEY", "secret": True, "value": bad}]))
        assert r.status_code == 422 and r.json()["code"] == "validation_error"
        assert r.json()["detail"]["errors"][0]["loc"] == ["body", "env", "0", "value"]
        assert bad not in r.text
    r = c.post(BASE, json=body(hooks=[]))
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["body", "hooks"]
    r = c.post(BASE, json=body(env=[{"name": "KEY", "secret": True}]))
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["body", "env", "0", "value"]
    assert rows(papi.rt) == [] and owned(papi.rt) == []


def test_secrets_are_write_only_and_a_put_keeps_drops_or_renames_them(papi):
    c = papi.client()
    env = [{"name": "KEY", "secret": True, "value": VALUE}, {"name": "MODE", "value": "x"}]
    r = c.post(BASE, json=body(env=env))
    assert r.status_code == 201 and VALUE not in r.text
    assert r.json()["env"] == [{"name": "KEY", "secret": True, "value": None, "set": True},
                               {"name": "MODE", "secret": False, "value": "x", "set": True}]  # fmt: skip
    assert VALUE not in json.dumps(rows(papi.rt)) and VALUE not in c.get(BASE).text + c.get(f"{BASE}/custom-demo").text
    assert papi.rt.secrets.get("custom-demo.key").reveal() == VALUE
    assert owned(papi.rt) == ["custom-demo.key"]
    keep = [{"name": "KEY", "secret": True}]
    assert c.put(f"{BASE}/custom-demo", json=body(env=keep)).status_code == 200
    assert papi.rt.secrets.get("custom-demo.key").reveal() == VALUE  # no value: kept
    rotated = [{"name": "KEY", "secret": True, "value": "test-value-2"}]
    assert c.put(f"{BASE}/custom-demo", json=body(env=rotated)).status_code == 200
    assert papi.rt.secrets.get("custom-demo.key").reveal() == "test-value-2"
    r = c.put(f"{BASE}/custom-demo", json=body(env=[{"name": "OTHER", "secret": True}]))  # a rename: drop + add
    assert r.status_code == 422 and papi.rt.secrets.exists("custom-demo.key")
    r = c.put(f"{BASE}/custom-demo", json=body(env=[{"name": "OTHER", "secret": True, "value": VALUE}]))
    assert r.status_code == 200 and owned(papi.rt) == ["custom-demo.other"]
    assert not papi.rt.secrets.exists("custom-demo.key")
    assert c.put(f"{BASE}/custom-demo", json=body()).status_code == 200  # dropped entirely
    assert owned(papi.rt) == []


def test_the_registry_and_the_install_route_see_every_change_without_a_restart(papi):
    c = papi.client()
    assert c.post("/api/apps/custom-demo/install").status_code == 404
    assert c.post(BASE, json=body()).status_code == 201
    got = c.get("/api/apps/custom-demo")
    assert "custom-demo" in json.dumps(c.get("/api/apps").json())
    assert got.status_code == 200 and papi.rt.registry.get("custom-demo").containers.main.web_port == 8080
    assert c.put(f"{BASE}/custom-demo", json=body(web_port=9090)).status_code == 200
    assert papi.rt.registry.get("custom-demo").containers.main.web_port == 9090
    assert c.delete(f"{BASE}/custom-demo").status_code == 204
    assert c.get("/api/apps/custom-demo").status_code == 404
    listed = c.get("/api/apps").json()
    assert "custom-demo" not in json.dumps(listed)


def test_delete_while_installed_is_409_and_delete_removes_the_secrets(papi):
    c = papi.client()
    env = [{"name": "KEY", "secret": True, "value": VALUE}]
    assert c.post(BASE, json=body(env=env)).status_code == 201
    install(papi.rt, "custom-demo")
    r = c.delete(f"{BASE}/custom-demo")
    assert r.status_code == 409 and "remove it first" in r.json()["message"]
    assert len(rows(papi.rt)) == 1 and owned(papi.rt) == ["custom-demo.key"]
    assert c.get(f"{BASE}/custom-demo").json()["installed"] is True
    papi.rt.db.connection().execute("UPDATE apps SET installed = 0 WHERE id = 'custom-demo'")
    assert c.delete(f"{BASE}/custom-demo").status_code == 204
    assert rows(papi.rt) == [] and owned(papi.rt) == [] and not papi.rt.secrets.exists("custom-demo.key")
    assert len(activity(papi.rt, "custom_app.delete")) == 1 and c.delete(f"{BASE}/custom-demo").status_code == 404


def test_the_list_carries_the_guardrails_and_the_hardlink_warning(papi):
    c = papi.client()
    inside = {"kind": "host", "source": f"{papi.rt.settings.paths.data_root}/media", "target": "/m"}
    assert c.post(BASE, json=body(mounts=[inside])).status_code == 201
    [item] = c.get(BASE).json()
    assert item["guardrails"] == [] and "data root" in item["warnings"][0] and item["installed"] is False


def test_preview_renders_names_not_values_and_writes_nothing(papi):
    c = papi.client()
    r = c.post(f"{BASE}/preview", json=body(env=[{"name": "KEY", "secret": True, "value": VALUE}], privileged=True))
    assert r.status_code == 200, r.text
    out = r.json()
    assert VALUE not in r.text and "${CS_SECRET__KEY:?missing}" in out["compose"]
    assert out["env_vars"] == {"CS_SECRET__KEY": "custom-demo.key"} and "example/demo:latest" in out["compose"]
    assert "0000000000" not in out["compose"] and [g["id"] for g in out["guardrails"]] == ["privileged"]
    assert rows(papi.rt) == [] and owned(papi.rt) == [] and activity(papi.rt, "custom_app.create") == []
    assert not list(papi.rt.paths.stacks.glob("*"))
    assert c.post(f"{BASE}/preview", json=body(slug="Bad")).status_code == 422


def test_a_failing_write_leaves_nothing_behind(papi, monkeypatch):
    c = papi.client()
    env = [{"name": "KEY", "secret": True, "value": VALUE}]
    real = SecretStore.set

    def boom(self, name, value, **kw):
        real(self, name, value, **kw)
        raise OSError("disk")

    monkeypatch.setattr(SecretStore, "set", boom)
    r = c.post(BASE, json=body(env=env))
    assert r.status_code == 409 and VALUE not in r.text
    assert rows(papi.rt) == [] and owned(papi.rt) == []
    monkeypatch.setattr(SecretStore, "set", real)
    assert c.post(BASE, json=body(env=env)).status_code == 201
    monkeypatch.setattr(SecretStore, "set", boom)
    r = c.put(f"{BASE}/custom-demo", json=body(web_port=9090, env=[{"name": "KEY", "secret": True, "value": "test-value-2"}]))
    assert r.status_code == 409
    assert custom.load(rows(papi.rt)[0]).web_port == 8080 and papi.rt.secrets.get("custom-demo.key").reveal() == VALUE


def test_a_failing_row_write_puts_the_secret_back(papi, monkeypatch):
    c = papi.client()
    from stackhull.api.routers import custom_apps

    def boom(rt, app_id, values):
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(custom_apps, "_write_row", boom)
    r = c.post(BASE, json=body(env=[{"name": "KEY", "secret": True, "value": VALUE}]))
    assert r.status_code == 409 and owned(papi.rt) == [] and not papi.rt.secrets.exists("custom-demo.key")


@pytest.mark.parametrize(("method", "path"), [("POST", BASE), ("PUT", f"{BASE}/custom-demo"), ("DELETE", f"{BASE}/custom-demo"),
                                              ("POST", f"{BASE}/preview"), ("GET", BASE), ("GET", f"{BASE}/custom-demo")])
def test_every_route_needs_a_session(papi, method, path):
    r = papi.client(token=False).request(method, path, json=body() if method != "DELETE" else None)
    assert r.status_code == 401 and not rows(papi.rt)


@pytest.mark.usefixtures("cheap_hash")
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_a_change_needs_csrf_and_a_fresh_reauth(papi, monkeypatch, method):
    assert papi.client().post(BASE, json=body()).status_code == 201
    setup_admin(papi)
    clock = freeze(monkeypatch)
    b = Browser(papi)
    assert b.login().status_code == 200
    path = BASE if method == "POST" else f"{BASE}/custom-demo"
    payload = None if method == "DELETE" else body(slug="demo2" if method == "POST" else "demo")
    r = b.request(method, path, csrf=False, json=payload)
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")
    clock.advance(seconds=400)
    r = b.request(method, path, json=payload)
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert [r["id"] for r in rows(papi.rt)] == ["custom-demo"]
    assert b.request("POST", f"{BASE}/preview", json=body()).status_code == 200  # preview needs no re-auth


@pytest.mark.parametrize("status", ["queued", "running"])
def test_delete_is_409_while_a_job_for_the_app_is_queued_or_running(papi, status):
    c = papi.client()
    env = [{"name": "KEY", "secret": True, "value": VALUE}]
    assert c.post(BASE, json=body(env=env)).status_code == 201
    with papi.rt.db.transaction() as conn:  # an install queued before the delete would run with no definition
        conn.execute("INSERT INTO jobs(kind, app_id, status, created_at, actor, log_path) "
                     "VALUES ('app.install', 'custom-demo', ?, 'x', 'operator', '')", (status,))  # fmt: skip
    r = c.delete(f"{BASE}/custom-demo")
    assert r.status_code == 409 and "job" in r.json()["message"]
    assert len(rows(papi.rt)) == 1 and owned(papi.rt) == ["custom-demo.key"]
    with papi.rt.db.transaction() as conn:
        conn.execute("UPDATE jobs SET status = 'succeeded' WHERE app_id = 'custom-demo'")
    assert c.delete(f"{BASE}/custom-demo").status_code == 204


def _pack_app(papi, tmp_path, app_id):
    """Put a pack app with ``app_id`` into the live registry (a loaded pack named ``acme``)."""
    from _lifecycle_helpers import write_app

    from stackhull.apps.manifest import parse_manifest

    apps = tmp_path / "acme" / "apps"
    write_app(apps, app_id)
    m = parse_manifest((apps / app_id / "app.yml").read_text(encoding="utf-8"), f"acme/{app_id}/app.yml")
    papi.rt.registry.set_packs({app_id: m}, {app_id: apps / app_id})


def test_create_refused_when_a_pack_holds_the_id(papi, tmp_path):
    _pack_app(papi, tmp_path, "custom-demo")
    r = papi.client().post(BASE, json=body())
    assert r.status_code == 409 and "acme" in json.dumps(r.json())
    assert rows(papi.rt) == []
    assert papi.rt.registry.source_of("custom-demo") == "pack"


def test_refresh_keeps_other_custom_apps_on_a_collision(papi, tmp_path):
    add_row(papi.rt, definition(slug="demo"))
    add_row(papi.rt, definition(slug="other"))
    assert papi.rt.registry.source_of("custom-other") == "custom"
    papi.rt.registry.set_custom({})
    _pack_app(papi, tmp_path, "custom-demo")  # a pack installed before the prefix was reserved
    custom.refresh(papi.rt)
    assert papi.rt.registry.source_of("custom-other") == "custom"
    assert papi.rt.registry.source_of("custom-demo") == "pack"
    assert len(rows(papi.rt)) == 2  # the stored definition of the shadowed app is kept


def test_the_holder_message_names_who_holds_the_id(papi, tmp_path):
    add_row(papi.rt, definition(slug="demo"))
    assert papi.rt.registry.holder_of("custom-demo") == "a custom app"
    assert papi.rt.registry.holder_of("plain") == "a bundled app"
    assert papi.rt.registry.holder_of("nothing-here") is None
    papi.rt.registry.set_custom({})
    _pack_app(papi, tmp_path, "custom-x")
    assert papi.rt.registry.holder_of("custom-x") == "the app pack acme"


def test_update_refused_while_a_pack_holds_the_id_and_its_secrets_survive(papi, tmp_path):
    add_row(papi.rt, definition(slug="demo"))
    papi.rt.registry.set_custom({})
    _pack_app(papi, tmp_path, "custom-demo")
    papi.rt.secrets.set("custom-demo-token", VALUE, kind="token", owner_app="custom-demo")
    r = papi.client().put(f"{BASE}/custom-demo", json=body())
    assert r.status_code == 409 and "acme" in json.dumps(r.json())
    assert owned(papi.rt) == ["custom-demo-token"]


def test_removing_the_pack_brings_a_shadowed_custom_app_back(papi, tmp_path):
    add_row(papi.rt, definition(slug="demo"))
    papi.rt.registry.set_custom({})
    _pack_app(papi, tmp_path, "custom-demo")
    custom.refresh(papi.rt)
    assert papi.rt.registry.source_of("custom-demo") == "pack"
    papi.rt.registry.set_packs({}, {})
    custom.refresh(papi.rt)
    assert papi.rt.registry.source_of("custom-demo") == "custom"
