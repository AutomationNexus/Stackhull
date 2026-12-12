"""``GET``/``PUT /api/apps/{id}/options`` (per-field errors, credentials, pending_redeploy, forbidden keys)."""

from __future__ import annotations

import json

import pytest
from _auth_helpers import Browser, freeze, setup_admin
from _lifecycle_helpers import StubCtx
from _panel_helpers import install

from stackhull.core.gpu import GpuFacts
from stackhull.core.jobs import JobEvent
from stackhull.lifecycle import install as install_module
from stackhull.lifecycle import login_guard, options, records

ROUTES = [("GET", "/api/apps/plain/options"), ("PUT", "/api/apps/plain/options")]
BIND = {"container": "main", "container_port": 6881, "proto": "tcp", "family": "v4"}


def errors(r):
    assert r.status_code == 422, r.text
    out = {}
    for e in r.json()["detail"]["errors"]:
        assert all(isinstance(x, str) for x in e["loc"])
        out[".".join(e["loc"])] = e["msg"]
    return out


def activate(rt, app_id):
    refs = {"main": {"repo": "example.com/x", "digest": "sha256:" + "a" * 64}}
    records.activate(rt.db, records.insert_deployment(rt.db, app_id, image_refs=refs, render_hash="old"))


def stored(rt, app_id):
    row = rt.db.connection().execute("SELECT options_json FROM apps WHERE id = ?", (app_id,)).fetchone()
    return json.loads(row[0])


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_no_session_is_401(papi, method, path):
    assert papi.client(token=False).request(method, path, json={}).status_code == 401


def test_a_put_without_csrf_is_403(papi):
    setup_admin(papi)
    b = Browser(papi)
    assert b.login().status_code == 200
    r = b.request("PUT", "/api/apps/plain/options", csrf=False, json={})
    assert (r.status_code, r.json()["code"]) == (403, "csrf_failed")


def test_get_returns_the_stored_options_and_an_unknown_app_is_404(papi):
    install(papi.rt, "plain", options={"network": {"static_v4": "auto"}})
    c = papi.client()
    assert c.get("/api/apps/plain/options").json() == {
        "app": "plain", "options": {"network": {"static_v4": "auto"}}, "gpu_modes": None,
        "settings_schema": [], "extra_env_enabled": False}
    assert c.get("/api/apps/nope/options").status_code == 404
    assert c.put("/api/apps/nope/options", json={}).status_code == 404


_VPN_VIEW = {f: {"set": False} for f in ("wireguard_private_key", "wireguard_preshared_key", "openvpn_user", "openvpn_password")}
TUNNEL = {"provider": "example", "type": "openvpn", "server_countries": ["Sweden"]}


def tunnel(rt):
    """Set the one shared tunnel up: an app's VPN is only its switch."""
    records.upsert_app(rt.db, "vpn", options={"vpn": TUNNEL}, exposure="internal", auth_mode="none")
    for f, v in (("openvpn_user", "u-synthetic"), ("openvpn_password", "p-synthetic")):
        rt.secrets.set(f"vpn.{f}", v, kind="password", owner_app="vpn")


def test_a_gpu_option_on_an_app_without_the_capability_is_an_error(papi):
    install(papi.rt, "plain")
    got = errors(papi.client().put("/api/apps/plain/options", json={"gpu": "dri"}))
    assert "does not support a GPU" in got["gpu"]
    install(papi.rt, "gpuvpn")
    papi.rt.gpu_facts = lambda: GpuFacts()  # a host with no GPU
    assert "no render device" in errors(papi.client().put("/api/apps/gpuvpn/options", json={"gpu": "dri"}))["gpu"]
    assert "must be none" in errors(papi.client().put("/api/apps/gpuvpn/options", json={"gpu": True}))["gpu"]


def test_a_stored_vpn_group_renders_and_a_gpu_save_keeps_it(papi):
    """The renderer takes the vpn group: a valid one is stored and its dry render succeeds."""
    install(papi.rt, "gpuvpn")
    activate(papi.rt, "gpuvpn")
    tunnel(papi.rt)
    c = papi.client()
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"enabled": True, "mode": "shared"}})  # the panel's body
    assert r.status_code == 200, r.text
    assert r.json()["pending_redeploy"] is True
    m = papi.rt.registry.get("gpuvpn")
    assert options._hash(papi.rt, m, stored(papi.rt, "gpuvpn"), "internal")  # renders onto the shared tunnel
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}  # no mode is stored
    assert c.put("/api/apps/gpuvpn/options", json={"gpu": "none"}).status_code == 200  # the gpu option beside it
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}


def test_a_write_made_during_the_dry_render_survives_the_put(papi, monkeypatch):
    install(papi.rt, "plain")
    rt, real = papi.rt, options.pending_redeploy

    def racing(rt_, m, old, new, exposure):
        rec = records.get_app(rt.db, "plain")  # e.g. app.pcd_check saving its state meanwhile
        records.upsert_app(rt.db, "plain", options={**rec.options, "pcd_state": {"held": {}}},
                           exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip
        return real(rt_, m, old, new, exposure)

    monkeypatch.setattr(options, "pending_redeploy", racing)
    assert papi.client().put("/api/apps/plain/options", json={"network": {}}).status_code == 200
    assert stored(rt, "plain") == {"network": {}, "pcd_state": {"held": {}}}


def test_an_ip_outside_the_subnet_is_a_per_field_error_and_nothing_is_stored(papi):
    install(papi.rt, "plain")
    got = errors(papi.client().put("/api/apps/plain/options", json={"network": {"static_v4": "198.51.100.9"}}))
    assert "network.static_v4" in got
    assert stored(papi.rt, "plain") == {}


def test_port_collision_is_a_per_field_error(papi):
    spec = {"NetworkSettings": {"Ports": {"1/tcp": [{"HostIp": "0.0.0.0", "HostPort": "7001"}]}, "Networks": {}}}  # noqa: S104
    papi.rt.docker.add_container("cs-other", labels={"io.stackhull.app": "other"}, inspect_extra=spec)
    install(papi.rt, "plain")
    body = {"network": {"binds": [{**BIND, "host_port": 7001}]}}
    got = errors(papi.client().put("/api/apps/plain/options", json=body))
    assert "other" in got["network.binds.0.host_port"]


def test_an_unknown_key_and_the_migration_only_keys_are_refused(papi):
    install(papi.rt, "plain")
    body = {"bogus": 1, **dict.fromkeys(options.FORBIDDEN, {"x": 1})}
    got = errors(papi.client().put("/api/apps/plain/options", json=body))
    assert got["bogus"] == "unknown option"
    assert got["mount_sources"] == "set by migration only"
    assert all(got[k] == "written by StackHull jobs only" for k in records.PRIVATE_OPTIONS)
    assert stored(papi.rt, "plain") == {}


def test_a_put_with_mount_sources_is_a_422_that_stores_nothing(papi):
    install(papi.rt, "plain", options={"mount_sources": {"main:/data": "/srv/docs"}})
    r = papi.client().put("/api/apps/plain/options", json={"mount_sources": {"main:/data": "/srv/other"}})
    assert r.status_code == 422
    assert errors(r) == {"mount_sources": "set by migration only"}
    assert stored(papi.rt, "plain") == {"mount_sources": {"main:/data": "/srv/docs"}}


def test_a_get_shows_mount_sources_read_only_and_hides_pcd_state(papi):
    install(papi.rt, "plain", options={"pcd_state": {"s": 1}, "mount_sources": {"main:/data": "/srv/docs"}})
    got = papi.client().get("/api/apps/plain/options").json()["options"]
    assert got == {"mount_sources": {"main:/data": "/srv/docs"}}


def test_an_auth_mode_outside_the_allowed_set_is_a_field_error(papi):
    install(papi.rt, "ssoonly")
    c = papi.client()
    for mode in ("app", "sso+bypass", "lan"):
        got = errors(c.put("/api/apps/ssoonly/options", json={"auth_mode": mode}))
        assert "is not allowed" in got["auth_mode"]
    assert c.put("/api/apps/ssoonly/options", json={"auth_mode": "sso"}).status_code == 200


def test_the_exposure_must_be_allowed_and_is_not_changed_here(papi):
    install(papi.rt, "plain", exposure="lan")
    c = papi.client()
    assert "is not allowed" in errors(c.put("/api/apps/plain/options", json={"exposure": "internal"}))["exposure"]
    assert "own card" in errors(c.put("/api/apps/plain/options", json={"exposure": "domain"}))["exposure"]


def test_an_app_put_with_vpn_credentials_is_a_422_and_the_view_round_trips(papi):
    install(papi.rt, "gpuvpn")
    tunnel(papi.rt)
    c = papi.client()
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"openvpn_user": "vpn-user-synthetic", "openvpn_password": "vpn-pass-synthetic"}})
    got = errors(r)
    assert "shared VPN" in got["vpn.openvpn_password"] and "shared VPN" in got["vpn.openvpn_user"]
    assert "vpn-pass-synthetic" not in r.text and "vpn-user-synthetic" not in r.text
    assert not papi.rt.secrets.exists("gpuvpn.vpn_openvpn_password") and "vpn" not in stored(papi.rt, "gpuvpn")
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"enabled": True}})
    assert r.status_code == 200, r.text
    assert r.json()["options"]["vpn"] == _VPN_VIEW | {"enabled": True, "mode": "shared"}
    echoed = c.get("/api/apps/gpuvpn/options")
    assert "synthetic" not in echoed.text
    r = c.put("/api/apps/gpuvpn/options", json=echoed.json()["options"])  # a round trip of the view changes nothing
    assert r.status_code == 200 and r.json()["changed"] == []
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"openvpn_password": ""}})  # an empty value is a clear
    assert r.status_code == 200 and not papi.rt.secrets.exists("gpuvpn.vpn_openvpn_password")
    install(papi.rt, "plain")
    assert "does not support a VPN" in errors(c.put("/api/apps/plain/options", json={"vpn": {"enabled": True}}))["vpn"]


def test_no_secret_value_lands_in_the_activity_log(papi):
    install(papi.rt, "gpuvpn")
    papi.client().put("/api/apps/gpuvpn/options", json={"vpn": {"openvpn_password": "vpn-pass-synthetic"}})
    rows = papi.rt.db.connection().execute("SELECT * FROM activity").fetchall()
    assert rows and "vpn-pass-synthetic" not in json.dumps([dict(r) for r in rows])


def test_pending_redeploy_is_true_only_when_the_render_hash_changed(papi):
    install(papi.rt, "plain")
    c = papi.client()
    assert c.put("/api/apps/plain/options", json={"gpu": "none"}).json()["pending_redeploy"] is False  # nothing deployed
    activate(papi.rt, "plain")
    same = c.put("/api/apps/plain/options", json={"gpu": "none", "network": {}})
    assert same.status_code == 200 and same.json()["pending_redeploy"] is False  # stored, but the render is identical
    moved = c.put("/api/apps/plain/options", json={"network": {"binds": [{**BIND, "host_port": 7777}]}})
    assert moved.status_code == 200, moved.text
    assert moved.json()["pending_redeploy"] is True and "network" in moved.json()["changed"]
    again = c.put("/api/apps/plain/options", json={"network": {"binds": [{**BIND, "host_port": 7777}]}})
    assert again.json()["changed"] == [] and again.json()["pending_redeploy"] is False
    assert not [j for j in papi.rt.runner.list() if j.kind == "app.redeploy"]  # never redeploys


def test_gpu_modes_are_null_without_the_capability_and_per_mode_with_it(papi):
    install(papi.rt, "plain")
    assert papi.client().get("/api/apps/plain/options").json()["gpu_modes"] is None
    c = papi.client()
    calls = []
    papi.rt.gpu_facts = lambda: calls.append(1) or GpuFacts(dri_nodes=("renderD128",), dri_render=True, dri_gids=(44,))
    got = c.get("/api/apps/gpuvpn/options").json()["gpu_modes"]  # an app that is not installed answers too
    assert len(calls) == 1  # the host is read once per request
    assert got["none"] == {"available": True, "hint": None}
    assert got["dri"] == {"available": True, "hint": None}
    assert got["nvidia"]["available"] is False and "nvidia-container-toolkit" in got["nvidia"]["hint"]
    assert c.put("/api/apps/gpuvpn/options", json={"gpu": "none"}).json()["gpu_modes"] == got  # a PUT answers too
    papi.rt.gpu_facts = lambda: GpuFacts()
    assert "no render device" in c.get("/api/apps/gpuvpn/options").json()["gpu_modes"]["dri"]["hint"]


def posted(papi, app_id, body, **kw):
    """POST an install; these apps sit on a LAN port with no login, so the operator's acknowledgement rides along."""
    return papi.client(**kw).post(f"/api/apps/{app_id}/install", json={"acknowledge": [app_id], **body})


def job_params(rt, job_id):
    return rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (job_id,)).fetchone()[0]


def test_an_install_with_settings_stores_them_and_keeps_values_out_of_the_job(papi):
    papi.rt.gpu_facts = lambda: GpuFacts(dri_nodes=("renderD128",), dri_render=True, dri_gids=(44,))
    tunnel(papi.rt)
    body = {"exposure": "domain", "auth_mode": "sso", "options": {"gpu": "dri", "vpn": {"enabled": True}}}
    r = posted(papi, "gpuvpn", body)
    assert r.status_code == 202, r.text
    params = job_params(papi.rt, r.json()["job_id"])
    assert json.loads(params)["choices"] == {"exposure": "domain", "auth_mode": "sso"}
    assert not any(x in params for x in ("p-synthetic", "u-synthetic", "dri", "example"))
    assert stored(papi.rt, "gpuvpn")["gpu"] == "dri" and stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}
    assert not papi.rt.secrets.exists("gpuvpn.vpn_openvpn_password")  # the tunnel's credentials are vpn.*
    shown = papi.client().get("/api/apps/gpuvpn/options").json()["options"]["vpn"]
    assert shown["openvpn_password"] == {"set": False} and "p-synthetic" not in json.dumps(shown)
    rows = papi.rt.db.connection().execute("SELECT detail_json FROM activity WHERE action = 'app.options'").fetchall()
    assert len(rows) == 1 and "p-synthetic" not in rows[0][0]


def test_install_choices_become_the_row_when_the_job_runs(papi, monkeypatch):
    monkeypatch.setattr(install_module, "redeploy_app", lambda *a, **k: None)
    monkeypatch.setattr(install_module, "_seed_secrets", lambda *a, **k: set())
    r = posted(papi, "bypass", {"exposure": "domain", "auth_mode": "app"})  # bypass's other mode
    assert r.status_code == 202, r.text
    choices = json.loads(job_params(papi.rt, r.json()["job_id"]))["choices"]
    install_module._install_one(StubCtx(papi.rt), "bypass", choices)
    row = records.get_app(papi.rt.db, "bypass")
    assert (row.exposure, row.auth_mode) == ("domain", "app")


def test_an_install_without_settings_has_no_choices(papi):
    r = posted(papi, "plain", {})
    assert "choices" not in json.loads(job_params(papi.rt, r.json()["job_id"]))
    assert records.get_app(papi.rt.db, "plain") is None


def test_install_settings_422_per_field_with_the_put_locs_and_store_nothing(papi):
    papi.rt.gpu_facts = lambda: GpuFacts()
    r = posted(papi, "gpuvpn", {"exposure": "wan", "auth_mode": "app",
                                "options": {"gpu": "dri", "network": {"static_v4": "198.51.100.9"}}})
    got = errors(r)
    assert "not allowed" in got["exposure"] and "not allowed" in got["auth_mode"]  # gpuvpn has no own login
    assert "no render device" in got["gpu"] and "network.static_v4" in got
    put = errors(papi.client().put("/api/apps/gpuvpn/options", json={"gpu": "dri"}))
    assert put["gpu"] == got["gpu"]  # the same loc and message as PUT /options
    r = posted(papi, "gpuvpn", {"auth_mode": "sso", "options": {"auth_mode": "sso"}})
    assert errors(r) == {"auth_mode": "set it on the install request, not in options"}
    assert records.get_app(papi.rt.db, "gpuvpn") is None


def test_install_settings_are_409_for_an_installed_app(papi):
    install(papi.rt, "plain")
    for body in ({"exposure": "domain"}, {"auth_mode": "sso"}, {"options": {"network": {}}}):
        r = posted(papi, "plain", body)
        assert (r.status_code, r.json()["code"]) == (409, "conflict"), body
        assert "Settings tab" in r.json()["message"]
    assert stored(papi.rt, "plain") == {}
    assert posted(papi, "plain", {}).status_code == 202  # a plain re-install still works


def test_auth_mode_app_needs_recent_reauth_unless_it_is_the_default(papi, monkeypatch):
    setup_admin(papi)
    clock = freeze(monkeypatch)
    b = Browser(papi)
    b.login()
    clock.advance(seconds=400)
    r = b.request("POST", "/api/apps/hooked/install", json={"auth_mode": "app"})  # default sso
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")
    assert records.get_app(papi.rt.db, "hooked") is None
    assert b.request("POST", "/api/apps/hooked/install", json={"auth_mode": "sso"}).status_code == 202
    assert b.request("POST", "/api/apps/login/install", json={"auth_mode": "app"}).status_code == 202  # default app
    assert b.request("POST", "/api/apps/plain/install", json={"acknowledge": ["plain"]}).status_code == 202
    assert posted(papi, "hooked", {"auth_mode": "app"}).status_code == 202  # the local token needs none


def test_the_login_guard_follows_a_successful_install_in_app_mode(papi, monkeypatch):
    """``login_guard._after_install`` (test_login_guard.py covers its filters) queues the check for the new row."""
    r = posted(papi, "hooked", {"auth_mode": "app"})
    assert r.status_code == 202
    records.upsert_app(papi.rt.db, "hooked", options={}, exposure="lan", auth_mode="app")  # what the job writes
    sub = []
    monkeypatch.setattr(papi.rt.runner, "submit", lambda *a, **k: sub.append(a))
    login_guard._after_install(papi.rt)(JobEvent(r.json()["job_id"], "status", {"status": "succeeded"}))
    assert sub == [(login_guard.KIND, {"app": "hooked"})]


def test_the_install_default_for_auto_update_applies_when_options_were_stored_first(papi, monkeypatch):
    monkeypatch.setattr(install_module, "redeploy_app", lambda *a, **k: None)
    monkeypatch.setattr(install_module, "_seed_secrets", lambda *a, **k: set())
    rt = papi.rt
    rt.store.update("updates", {"notify_only_default": True}, actor="operator")
    assert papi.client().put("/api/apps/plain/options", json={"network": {}}).status_code == 200  # creates the row
    assert records.get_app(rt.db, "plain").auto_update is False
    install_module._install_one(StubCtx(rt), "plain", None, acknowledged=("plain",))  # a LAN port, no login: acknowledged
    assert records.get_app(rt.db, "plain").auto_update is False
    records.set_auto_update(rt.db, "plain", True)  # the operator turns it on
    # a re-install keeps it; the stubbed redeploy never marks the app installed, so it is acknowledged again
    install_module._install_one(StubCtx(rt), "plain", {"exposure": "lan"}, acknowledged=("plain",))
    assert records.get_app(rt.db, "plain").auto_update is True


def test_a_stored_gpu_mode_the_host_cannot_serve_is_refused_before_anything_is_written(papi):
    install(papi.rt, "gpuvpn", options={"gpu": "dri"})
    papi.rt.db.connection().execute("UPDATE apps SET installed = 0 WHERE id = 'gpuvpn'")
    papi.rt.gpu_facts = lambda: GpuFacts()
    with pytest.raises(install_module.LifecycleError, match="no render device"):
        install_module._install_one(StubCtx(papi.rt), "gpuvpn", {"exposure": "lan"}, acknowledged=("gpuvpn",))


def _aged(papi, monkeypatch):
    setup_admin(papi)
    clock = freeze(monkeypatch)
    b = Browser(papi)
    b.login()
    clock.advance(seconds=400)  # past the re-auth window
    return b


@pytest.mark.parametrize("change", [
    {"server_countries": ["Norway"]},  # the tunnel's settings: PUT /api/vpn
    {"provider": "other-example"},
    {"openvpn_password": "vpn-pass-synthetic-2"},
])  # fmt: skip
def test_an_app_vpn_switch_needs_no_reauth_and_an_own_tunnel_setting_is_refused(papi, monkeypatch, change):
    """The credential rule moved with the tunnel: an app's switch carries no credential and no endpoint."""
    install(papi.rt, "gpuvpn")
    tunnel(papi.rt)
    b = _aged(papi, monkeypatch)
    assert b.request("PUT", "/api/apps/gpuvpn/options", json={"vpn": {"enabled": True}}).status_code == 200
    r = b.request("PUT", "/api/apps/gpuvpn/options", json={"vpn": {"enabled": True, **change}})
    assert (r.status_code, r.json()["code"]) == (403, "reauth_required")  # a credential or a destination
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}
    assert not papi.rt.secrets.exists("gpuvpn.vpn_openvpn_password")
    # membership stays free, and so does a round trip of the view
    assert b.request("PUT", "/api/apps/gpuvpn/options", json={"vpn": {"enabled": False}}).status_code == 200
    view = b.get("/api/apps/gpuvpn/options").json()["options"]
    assert b.request("PUT", "/api/apps/gpuvpn/options", json=view).status_code == 200
    assert b.post("/api/auth/reauth", {"password": "fake-password-for-tests-1"}).status_code == 200
    r = b.request("PUT", "/api/apps/gpuvpn/options", json={"vpn": {"enabled": True, **change}})
    assert "shared VPN" in errors(r)[f"vpn.{next(iter(change))}"]  # re-authed: still not an app setting


# what the panel's vpnOut (frontend/src/pages/apps/fields/model.ts) sends for an app whose VPN is off
PANEL_OFF = {"type": None, "provider": None, "endpoint_host": None, "endpoint_ip": None, "endpoint_port": None,
             "server_public_key": None, "server_countries": [], "server_cities": [], "server_hostnames": [],
             "lan_subnets": [], "wireguard_addresses": [], "endpoint_family": None, "enabled": False}  # fmt: skip


@pytest.mark.parametrize("mode", ["own", None])
def test_the_panel_s_vpn_off_body_is_accepted_without_reauth_and_stored_as_off(papi, monkeypatch, mode):
    """Review #1 of #614: empty values are a clear, and ``mode: own`` on a group that is off is a no-op."""
    install(papi.rt, "gpuvpn", options={"vpn": {"enabled": True}})
    b = _aged(papi, monkeypatch)  # an empty value is no endpoint change: no re-auth
    r = b.request("PUT", "/api/apps/gpuvpn/options", json={"vpn": {**PANEL_OFF, "mode": mode, **_VPN_VIEW}})
    assert r.status_code == 200, r.text
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": False}


def test_mode_own_on_a_group_that_is_on_is_still_refused(papi):
    install(papi.rt, "gpuvpn")
    tunnel(papi.rt)
    r = papi.client().put("/api/apps/gpuvpn/options", json={"vpn": {**PANEL_OFF, "enabled": True, "mode": "own"}})
    assert "shared VPN" in errors(r)["vpn.mode"]


def test_legacy_own_round_trips_unchanged_and_null_clears_it_with_its_credentials(papi):
    """Review #5 of #614: a GET -> PUT round trip works; ``legacy_own: null`` deletes the old settings and keys."""
    old = {"provider": "mullvad", "server_countries": ["DE"]}
    install(papi.rt, "gpuvpn", options={"vpn": {"enabled": True, "legacy_own": old}})
    tunnel(papi.rt)
    papi.rt.secrets.set("gpuvpn.vpn_wireguard_private_key", "synthetic-own-key", kind="password", owner_app="gpuvpn")
    c = papi.client()
    view = c.get("/api/apps/gpuvpn/options").json()["options"]
    assert view["vpn"]["legacy_own"] == old and "synthetic-own-key" not in json.dumps(view)
    r = c.put("/api/apps/gpuvpn/options", json=view)
    assert r.status_code == 200, r.text
    assert r.json()["changed"] == []
    assert stored(papi.rt, "gpuvpn")["vpn"]["legacy_own"] == old
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"legacy_own": {"provider": "other"}}})
    assert "upgrade only" in errors(r)["vpn.legacy_own"]
    r = c.put("/api/apps/gpuvpn/options", json={"vpn": {"legacy_own": None}})
    assert r.status_code == 200, r.text
    assert r.json()["changed"] == ["vpn", "vpn.wireguard_private_key"] and "synthetic-own-key" not in r.text
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}
    assert not papi.rt.secrets.exists("gpuvpn.vpn_wireguard_private_key")
    assert c.put("/api/apps/gpuvpn/options", json={"vpn": {"legacy_own": None}}).json()["changed"] == []  # a no-op


def test_the_legacy_own_doctor_warn_clears_once_legacy_own_is_put_to_null(papi):
    """The hint of ``vpn.legacy_own`` works; after the PUT the doctor no longer names the app."""
    from stackhull.core.checks import CheckContext
    from stackhull.net import preflight

    def doctor():
        rt = papi.rt
        return preflight.check_vpn_legacy_own(CheckContext(settings=rt.settings, docker=rt.docker, paths=None,
                                                           listen_port=0, host=None, secrets=rt.secrets, db=rt.db,
                                                           registry=rt.registry))  # fmt: skip

    install(papi.rt, "gpuvpn", options={"vpn": {"enabled": True, "legacy_own": {"provider": "mullvad"}}})
    tunnel(papi.rt)
    papi.rt.secrets.set("gpuvpn.vpn_wireguard_private_key", "synthetic-own-key", kind="password", owner_app="gpuvpn")
    res = doctor()
    assert (res.id, res.status, res.data) == ("vpn.legacy_own", "warn", {"apps": ["gpuvpn"]})
    assert '{"vpn": {"legacy_own": null}}' in res.hint
    r = papi.client().put("/api/apps/gpuvpn/options", json={"vpn": {"legacy_own": None}})
    assert r.status_code == 200, r.text
    assert doctor() is None  # both the settings and the credential are gone


def test_legacy_own_credentials_are_deleted_only_after_the_options_row_is_written(papi, monkeypatch):
    """A failed row write keeps both the old settings and their credentials."""
    old = {"provider": "mullvad"}
    install(papi.rt, "gpuvpn", options={"vpn": {"enabled": True, "legacy_own": old}})
    tunnel(papi.rt)
    key = "gpuvpn.vpn_wireguard_private_key"
    papi.rt.secrets.set(key, "synthetic-own-key", kind="password", owner_app="gpuvpn")
    m, order, real = papi.rt.registry.get("gpuvpn"), [], records.upsert_app

    def boom(*a, **kw):
        raise RuntimeError("disk full")

    monkeypatch.setattr(records, "upsert_app", boom)
    with pytest.raises(RuntimeError):
        options.store(papi.rt, m, {"vpn": {"legacy_own": None}})
    assert papi.rt.secrets.exists(key) and stored(papi.rt, "gpuvpn")["vpn"]["legacy_own"] == old

    def upsert(*a, **kw):
        order.append(("upsert", papi.rt.secrets.exists(key)))
        return real(*a, **kw)

    monkeypatch.setattr(records, "upsert_app", upsert)
    out = options.store(papi.rt, m, {"vpn": {"legacy_own": None}})
    assert order == [("upsert", True)]  # the key still existed while the row was written
    assert out["changed"] == ["vpn", "vpn.wireguard_private_key"] and not papi.rt.secrets.exists(key)
    assert stored(papi.rt, "gpuvpn")["vpn"] == {"enabled": True}


def test_install_options_follow_the_same_rule(papi, monkeypatch):
    b = _aged(papi, monkeypatch)
    creds = {"openvpn_user": "u-synthetic", "openvpn_password": "p-synthetic"}
    r = b.request("POST", "/api/apps/gpuvpn/install", json={"acknowledge": ["gpuvpn"],
                                                          "options": {"vpn": {"enabled": True, **TUNNEL, **creds}}})
    assert r.status_code == 422 and "shared VPN" in errors(r)["vpn.openvpn_password"] and "p-synthetic" not in r.text
    assert not papi.rt.secrets.exists("gpuvpn.vpn_openvpn_password")


def test_a_pcd_token_or_a_new_mirror_needs_a_reauth_and_the_rest_does_not(papi):
    """The profilarr mirror gets the kept token with every link, so a new ``repo_url`` is sensitive too."""
    m = papi.rt.registry.get("plain")
    url = "https://git.example.com/org/profiles.git"
    records.upsert_app(papi.rt.db, "plain", options={"pcd": {"repo_url": url, "branch": "main"}}, exposure="internal",
                       auth_mode="none")  # fmt: skip
    assert options.needs_reauth(papi.rt, m, {"pcd": {"token": "tok-synthetic"}})
    assert options.needs_reauth(papi.rt, m, {"pcd": {"repo_url": "https://git.example.net/x.git"}})
    assert not options.needs_reauth(papi.rt, m, {"pcd": {"repo_url": url, "branch": "dev", "token": {"set": True}}})
    assert not options.needs_reauth(papi.rt, m, {"gpu": "none", "network": {}})


def test_workspace_configs_is_refused_for_an_app_without_the_config_root_mount(papi):
    """Only an app that declares the allowlisted ``config_root`` mount takes the option."""
    install(papi.rt, "plain")
    got = errors(papi.client().put("/api/apps/plain/options", json={"workspace_configs": True}))
    assert "cannot mount the config root" in got["workspace_configs"]


def test_a_new_broad_lan_subnet_needs_acknowledgement_and_is_stored_once_confirmed(papi):
    """A newly added lan_subnets entry that contains the StackHull network is a 409 until acknowledged."""
    install(papi.rt, "gpuvpn")
    tunnel(papi.rt)
    c = papi.client()
    body = {"vpn": {"enabled": True, "lan_subnets": ["172.30.0.0/16"]}}  # contains the StackHull 172.30.0.0/24
    r = c.put("/api/apps/gpuvpn/options", json=body)
    assert (r.status_code, r.json()["code"]) == (409, "guardrail_confirmation_required")
    assert r.json()["detail"] == {"lan_subnets": ["vpn.lan_subnets[0]"]}
    assert stored(papi.rt, "gpuvpn") == {} and c.get("/api/apps/gpuvpn/options").json()["options"] == {}
    ok = c.put("/api/apps/gpuvpn/options", json={**body, "acknowledge": ["vpn.lan_subnets"]})
    assert ok.status_code == 200, ok.text
    assert stored(papi.rt, "gpuvpn")["vpn"]["lan_subnets"] == ["172.30.0.0/16"]
    assert any("contains the StackHull network" in w for w in ok.json()["warnings"])
    assert c.put("/api/apps/gpuvpn/options", json={"gpu": "none"}).status_code == 200  # no re-ask
