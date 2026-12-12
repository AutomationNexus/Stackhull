"""The API side of the no-domain rule (Store list, install preview, install route, stack and wizard plans)."""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api

from stackhull.apps.registry import Registry
from stackhull.lifecycle import exposure_default as ed
from stackhull.lifecycle import records
from stackhull.lifecycle import setup_install as si

# an app with no login of its own no longer allows a LAN port, so with no domain it needs one
NEEDS_DOMAIN = {"stalwart", "vaultwarden", "snappymail", "chrome", "firefox", "heimdall", "maintainerr", "threadfin",
                "cleanuparr", "homepage", "prometheus", "loki", "alloy"}
LAN_WITHOUT_LOGIN: set[str] = set()
SKIP_WITHOUT_DOMAIN = NEEDS_DOMAIN
FALLBACK_TO_LAN = {"jellyfin", "plex", "grafana"}  # a domain default that lan allows: these changed default


@pytest.fixture
def api(cli, cheap_hash):
    """The API on the bundled catalog; the shared test settings carry a domain."""
    built = make_api(cli, apps={})
    built.rt.registry = Registry.load()
    si.start_listener(built.rt)
    return built


@pytest.fixture
def no_domain(api):
    """The same API with no domain: the operator skipped the Domain step."""
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")
    assert not api.rt.settings.edge.domain
    return api


def members(api):
    r = api.client().get("/api/stacks")
    assert r.status_code == 200, r.text
    return {m["id"]: m for s in r.json()["stacks"] for m in s["members"]}


def apps(api):
    r = api.client().get("/api/apps")
    assert r.status_code == 200, r.text
    return {a["id"]: a for a in r.json()["apps"]}


def manifests(api):
    return {m.id: m for m in api.rt.registry.all()}


# -- GET /api/stacks -----------------------------------------------------------------------------


def test_a_stack_member_says_where_it_installs_with_no_domain(no_domain):
    found, reg = members(no_domain), manifests(no_domain)
    assert {i for i, m in found.items() if m["needs_domain"]} == NEEDS_DOMAIN
    assert {i for i, m in found.items() if m["install_exposure"] is None} == NEEDS_DOMAIN
    assert {i for i, m in found.items() if m["lan_without_login"]} == LAN_WITHOUT_LOGIN
    assert {i for i, m in found.items() if m["skip_without_domain"]} == SKIP_WITHOUT_DOMAIN
    for app_id in FALLBACK_TO_LAN:
        assert found[app_id]["install_exposure"] == "lan" and not found[app_id]["needs_domain"], app_id
    for app_id, m in found.items():  # everything else is the manifest default, as before
        if app_id not in NEEDS_DOMAIN | FALLBACK_TO_LAN and reg[app_id].exposure.default != "domain":
            assert m["install_exposure"] == reg[app_id].exposure.default, app_id


def test_a_stack_member_with_a_domain_is_the_manifest_default_and_nothing_is_flagged(api):
    found, reg = members(api), manifests(api)
    assert found, "the bundled catalog lists members"
    for app_id, m in found.items():
        assert m["install_exposure"] == reg[app_id].exposure.default, app_id
        assert (m["needs_domain"], m["lan_without_login"], m["skip_without_domain"]) == (False, False, False), app_id


def test_an_installed_apps_flags_still_describe_a_new_install(no_domain):
    """The flags are about a fresh install; the stored exposure of an installed app is shown by the app itself."""
    records.upsert_app(no_domain.rt.db, "plex", options={}, exposure="domain", auth_mode="sso")
    records.mark_installed(no_domain.rt.db, "plex", 1)
    assert members(no_domain)["plex"]["install_exposure"] == "lan"


# -- GET /api/apps -------------------------------------------------------------------------------


def test_the_store_list_carries_the_install_exposure_and_needs_domain(no_domain):
    found = apps(no_domain)
    assert {i for i, a in found.items() if a["needs_domain"]} == NEEDS_DOMAIN
    assert found["stalwart"]["install_exposure"] is None
    # heimdall has no login of its own, so a LAN port is not among its exposures: it needs a domain
    assert (found["plex"]["install_exposure"], found["heimdall"]["install_exposure"]) == ("lan", None)
    assert found["heimdall"]["needs_domain"] is True
    assert found["alloy"]["install_exposure"] is None  # domain by default, no LAN placement: it needs a domain
    assert "traefik" in found and not found["traefik"]["needs_domain"]


def test_the_store_list_with_a_domain_needs_no_domain_anywhere(api):
    found = apps(api)
    assert not any(a["needs_domain"] for a in found.values())
    assert found["plex"]["install_exposure"] == "domain" and found["stalwart"]["install_exposure"] == "domain"


# -- POST /api/apps/{id}/install/preview ---------------------------------------------------------


def preview(api, app_id):
    r = api.client().post(f"/api/apps/{app_id}/install/preview")
    assert r.status_code == 200, r.text
    return r.json()["exposure"]


def test_the_preview_shows_the_fallback_and_the_no_login_warning(no_domain):
    plex = preview(no_domain, "plex")
    assert (plex["mode"], plex["needs_domain"]) == ("lan", False) and "domain" in plex["allowed"]
    assert plex["lan_without_login"] is False and plex["own_login"] is True  # plex has a login of its own
    heimdall = preview(no_domain, "heimdall")
    # it has no login of its own and no LAN placement, so it needs a domain before it can install
    assert (heimdall["mode"], heimdall["lan_without_login"], heimdall["needs_domain"]) == ("domain", False, True)
    assert heimdall["own_login"] is False


def test_the_preview_of_an_app_that_needs_a_domain_says_so(no_domain):
    for app_id in NEEDS_DOMAIN:
        body = preview(no_domain, app_id)
        assert body["needs_domain"] is True and body["lan_without_login"] is False, app_id


def test_the_preview_with_a_domain_is_the_manifest_default(api):
    for app_id in ("plex", "heimdall", "stalwart"):
        body = preview(api, app_id)
        assert body["mode"] == manifests(api)[app_id].exposure.default and not body["needs_domain"], app_id
        assert body["lan_without_login"] is (app_id == "traefik"), app_id


# -- POST /api/apps/{id}/install -----------------------------------------------------------------


def jobs(api):
    return api.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


@pytest.mark.parametrize("app_id", sorted(NEEDS_DOMAIN))
def test_installing_an_app_that_needs_a_domain_is_a_422_before_anything_is_stored(no_domain, app_id):
    r = no_domain.client().post(f"/api/apps/{app_id}/install", json={})
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    assert "needs a domain" in r.json()["message"] and r.json()["detail"] == {"apps": [app_id]}
    assert records.get_app(no_domain.rt.db, app_id) is None and jobs(no_domain) == 0


def test_an_explicit_exposure_lets_a_domain_app_through_with_no_domain(no_domain):
    r = no_domain.client().post("/api/apps/vaultwarden/install", json={"exposure": "lan"})
    assert r.status_code == 422 and "Acknowledge the risk first" in r.json()["message"]  # plain http
    r = no_domain.client().post("/api/apps/vaultwarden/install", json={"exposure": "lan", "acknowledge": ["vaultwarden"]})
    assert r.status_code == 202, r.text
    row = no_domain.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],)).fetchone()
    assert json.loads(row["params_json"])["choices"] == {"exposure": "lan"}  # the operator's word reaches the job


def test_an_app_that_falls_back_to_lan_installs_with_no_domain(no_domain):
    r = no_domain.client().post("/api/apps/plex/install", json={})
    assert r.status_code == 202, r.text


def test_a_required_app_that_needs_a_domain_is_named_not_the_target(cli, cheap_hash, tmp_path):
    """The chosen exposure belongs to the target only: a required app in the batch is still refused."""
    api = make_api(cli, apps={"base": {}, "web": {"requires": ["base"]}})
    manifest = tmp_path / "apps" / "base" / "app.yml"
    manifest.write_text(manifest.read_text(encoding="utf-8").replace(
        "exposure: { default: lan, allowed: [lan] }", "exposure: { default: domain, allowed: [domain] }"), encoding="utf-8")
    api.rt.registry = Registry.load(tmp_path / "apps")
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")
    r = api.client().post("/api/apps/web/install", json={"with_requires": True, "exposure": "lan"})
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    assert r.json()["detail"] == {"apps": ["base"]} and "Base needs a domain" in r.json()["message"]
    assert records.get_app(api.rt.db, "base") is None and jobs(api) == 0
    api.rt.store.update("edge", {"domain": "example.com"}, actor="operator")  # with a domain the same request is fine
    assert api.client().post("/api/apps/web/install", json={"with_requires": True, "exposure": "lan"}).status_code == 202


# -- the stack plan and the wizard plan ----------------------------------------------------------


def start_stack(api, stack_id, app_ids):
    return api.client().post(f"/api/stacks/{stack_id}/install", json={"apps": app_ids})


def test_a_stack_plan_that_picks_stalwart_with_no_domain_is_a_422(no_domain):
    r = start_stack(no_domain, "mail", ["stalwart"])
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    assert r.json()["detail"] == {"apps": ["stalwart"]} and "Stalwart" in r.json()["message"]
    assert "needs a domain" in r.json()["message"] and "Networking" in r.json()["message"]
    assert si.rows(no_domain.rt.db) == [] and jobs(no_domain) == 0
    assert no_domain.client().get("/api/stacks/plan").json() == {"rows": [], "job_id": None, "stack": None}


def test_a_stack_plan_names_every_app_that_needs_a_domain(no_domain):
    r = start_stack(no_domain, "remote", ["chrome", "firefox"])
    assert r.status_code == 422 and r.json()["detail"] == {"apps": ["chrome", "firefox"]}
    assert "need a domain" in r.json()["message"]


def test_a_stack_plan_with_a_fallback_app_starts_with_no_domain(no_domain):
    r = start_stack(no_domain, "media", ["plex"])
    assert r.status_code == 202, r.text


def test_a_stack_plan_picking_stalwart_is_fine_with_a_domain(api):
    assert start_stack(api, "mail", ["stalwart", "snappymail"]).status_code == 202


def test_the_wizard_plan_refuses_an_app_that_needs_a_domain_too(no_domain):
    r = no_domain.client().post("/api/system/setup/install/start", json={"apps": ["stalwart"]})
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    assert r.json()["detail"] == {"apps": ["stalwart"]}
    assert si.rows(no_domain.rt.db) == [] and jobs(no_domain) == 0


def test_an_installed_app_in_the_plan_is_not_a_needs_a_domain_app(no_domain):
    """Only the apps the plan would install count: an installed Chrome (it has its row) is skipped, not refused."""
    records.upsert_app(no_domain.rt.db, "chrome", options={}, exposure="domain", auth_mode="sso")
    records.mark_installed(no_domain.rt.db, "chrome", 1)
    assert start_stack(no_domain, "remote", ["chrome", "firefox"]).status_code == 422  # firefox is not installed
    r = start_stack(no_domain, "remote", ["chrome", "rustdesk"])
    assert r.status_code == 202, r.text


def test_the_helper_and_the_api_agree_on_every_bundled_app(no_domain):
    reg, found = manifests(no_domain), members(no_domain)
    for app_id, m in found.items():
        assert m["install_exposure"] == ed.install_exposure(reg[app_id], no_domain.rt.settings), app_id
        assert m["skip_without_domain"] == ed.skip_without_domain(reg[app_id], no_domain.rt.settings, reg), app_id
