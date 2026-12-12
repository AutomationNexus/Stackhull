"""The ``/api/registries`` routes (write-only password, the Docker config kept in step)."""

from __future__ import annotations

import base64
import json
import logging

import pytest
from _api_helpers import make_api
from _auth_helpers import Browser, freeze, setup_admin

from stackhull.api.errors import ApiError
from stackhull.api.routers import registries

HOST = "reg.example.com"
PW = "test-value-1"
PW2 = "test-value-2"


@pytest.fixture
def api(cli):
    return make_api(cli, apps={"base": {}})


def auths(api):
    path = api.rt.paths.docker_config / "config.json"
    return json.loads(path.read_text(encoding="utf-8"))["auths"] if path.exists() else {}


def basic(user, pw):
    return base64.b64encode(f"{user}:{pw}".encode()).decode()


def test_add_edit_keep_the_password_replace_it_and_delete(api, caplog):
    c = api.client()
    with caplog.at_level(logging.DEBUG):
        assert c.get("/api/registries").json() == []
        r = c.put(f"/api/registries/{HOST}", json={"username": "bob", "password": PW})
        assert r.status_code == 200 and r.json() == {"host": HOST, "username": "bob", "password_set": True}
        assert auths(api) == {HOST: {"auth": basic("bob", PW)}}
        entry = api.rt.settings.registries.entries[0]
        assert entry.secret == f"registry.{HOST}" and api.rt.secrets.get(entry.secret).reveal() == PW
        r = c.put(f"/api/registries/{HOST}", json={"username": "alice"})  # password kept
        assert r.status_code == 200 and auths(api) == {HOST: {"auth": basic("alice", PW)}}
        assert len(api.rt.settings.registries.entries) == 1
        c.put(f"/api/registries/{HOST}", json={"username": "alice", "password": PW2})
        assert auths(api) == {HOST: {"auth": basic("alice", PW2)}}
        listed = c.get("/api/registries")
        assert listed.json() == [{"host": HOST, "username": "alice", "password_set": True}]
        assert PW not in listed.text and PW2 not in listed.text
        assert c.delete(f"/api/registries/{HOST}").status_code == 204
    assert auths(api) == {} and api.rt.settings.registries.entries == [] and not api.rt.secrets.exists(entry.secret)
    rows = api.rt.db.connection().execute("SELECT * FROM activity").fetchall()
    saved = [r for r in rows if r["action"] == "registry.saved"]
    assert len(saved) == 3 and {r["target"] for r in saved} == {HOST}
    assert [r["action"] for r in rows if r["action"] == "registry.deleted"] == ["registry.deleted"]
    assert not any(p in " ".join(str(tuple(r)) for r in rows) + caplog.text for p in (PW, PW2))


def test_bad_input_is_a_422_on_the_right_field_and_an_unknown_host_a_404(api):
    c = api.client()
    r = c.put(f"/api/registries/{HOST}", json={"username": "bob"})
    assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["password"]
    for bad in ("bob@reg.example.com", "reg.example.com:99999", "bad_host", "reg.example.com:x"):
        r = c.put(f"/api/registries/{bad}", json={"username": "bob", "password": PW})
        assert r.status_code == 422 and r.json()["detail"]["errors"][0]["loc"] == ["host"], bad
    for bad in ("https://reg.example.com", "reg.example.com/path", "bob@reg.example.com", "a b", "reg.example.com?x"):
        with pytest.raises(ApiError) as e:
            registries._host(bad)
        assert e.value.detail["errors"][0]["loc"] == ["host"], bad
    assert registries._host("[2001:db8::1]:5000") == "[2001:db8::1]:5000"
    assert registries._host("10.0.0.5:5000") == "10.0.0.5:5000"
    assert registries._host(" REG.example.com ") == HOST
    assert c.put(f"/api/registries/{HOST}", json={"username": "b:ob", "password": PW}).status_code == 422
    assert c.put(f"/api/registries/{HOST}", json={"username": "bob", "password": "a\nb"}).status_code == 422
    assert c.put(f"/api/registries/{HOST}", json={"username": "bob", "password": PW, "x": 1}).status_code == 422
    assert c.delete(f"/api/registries/{HOST}").status_code == 404
    assert api.rt.settings.registries.entries == [] and auths(api) == {}


@pytest.mark.usefixtures("cheap_hash")
@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_put_and_delete_need_a_fresh_reauth(api, monkeypatch, method):
    clock = freeze(monkeypatch)
    api.client().put(f"/api/registries/{HOST}", json={"username": "bob", "password": PW})
    setup_admin(api)
    b = Browser(api)
    assert b.login().status_code == 200
    clock.advance(seconds=400)
    body = {"username": "x", "password": PW2} if method == "PUT" else None
    r = b.request(method, f"/api/registries/{HOST}", json=body)
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert api.rt.settings.registries.entries[0].username == "bob" and b.get("/api/registries").status_code == 200


@pytest.mark.parametrize("op", ["add", "edit", "delete"])
def test_a_failing_config_write_puts_the_entry_and_the_secret_back(api, monkeypatch, op):
    c = api.client()
    if op != "add":
        c.put(f"/api/registries/{HOST}", json={"username": "bob", "password": PW})
    before = auths(api)
    real = registries.write_docker_config
    calls = []

    def boom(*a):
        calls.append(1)
        if len(calls) == 1:  # the change fails; the rollback's rewrite works
            raise OSError("disk full")
        return real(*a)

    monkeypatch.setattr(registries, "write_docker_config", boom)
    if op == "delete":
        r = c.delete(f"/api/registries/{HOST}")
    else:
        r = c.put(f"/api/registries/{HOST}", json={"username": "alice", "password": PW2})
    assert (r.status_code, r.json()["code"]) == (409, "conflict") and PW2 not in r.text
    names = [(e.username, api.rt.secrets.get(e.secret).reveal()) for e in api.rt.settings.registries.entries]
    assert names == ([] if op == "add" else [("bob", PW)])
    assert auths(api) == before
    if op == "add":
        assert not api.rt.secrets.exists(f"registry.{HOST}")


@pytest.mark.parametrize("op", ["add", "edit"])
def test_a_failing_entries_restore_still_puts_the_secret_and_the_config_back(api, monkeypatch, op):
    c = api.client()
    if op == "edit":
        c.put(f"/api/registries/{HOST}", json={"username": "bob", "password": PW})
    real_write, real_update = registries.write_docker_config, api.rt.store.update
    writes, updates = [], []

    def write(*a):
        writes.append(1)
        if len(writes) == 1:
            raise OSError("disk full")
        return real_write(*a)

    def update(*a, **k):
        updates.append(1)
        if len(updates) == 2:  # the rollback's entries restore fails
            raise OSError("disk full")
        return real_update(*a, **k)

    monkeypatch.setattr(registries, "write_docker_config", write)
    monkeypatch.setattr(api.rt.store, "update", update)
    r = c.put(f"/api/registries/{HOST}", json={"username": "alice", "password": PW2})
    assert r.status_code == 409
    if op == "add":
        assert not api.rt.secrets.exists(f"registry.{HOST}")
    else:
        assert api.rt.secrets.get(f"registry.{HOST}").reveal() == PW
    assert len(writes) == 2  # the rollback still rewrote the Docker config
