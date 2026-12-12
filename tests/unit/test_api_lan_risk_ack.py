"""A NEW app on a risky LAN port, or on a domain with no SSO in front, needs the acknowledgement.

It is asked on every route that installs one, and the job enforces it again (``test_install_exposure.py``).

The routes are the single-app install, the stack install and the wizard's ``install/start`` (the stack route and the
wizard share ``setup_install.start``). Each answers 422 without ``acknowledge`` and 202 with it; an acknowledgement
for an app with no risk is ignored; an app that is installed already is not asked again.
"""

from __future__ import annotations

import json

import pytest
from _api_helpers import make_api

from stackhull.apps.registry import Registry
from stackhull.lifecycle import exposure_default as ed
from stackhull.lifecycle import records
from stackhull.lifecycle import setup_install as si

# app id -> the one risk it has on a LAN port (no domain: all of them fall back to lan, see test_api_exposure_default).
# an app with no login of its own may no longer allow a LAN port, so the bundled LAN risks are first-visit
# admins only; a no-login LAN app is a custom app now (the two ``make_api`` tests at the end cover it).
RISKY = {"uptime-kuma": "first_visitor_admin", "wizarr": "first_visitor_admin", "seerr": "first_visitor_admin"}
# Seerr, Wizarr and Autobrr now start behind the StackHull sign-in on a first install, so no app has a domain
# risk by default any more; an explicit ``auth_mode: app`` still does (see test_api_app_exposure).
DOMAIN_RISKY: tuple[str, ...] = ()
SENTENCE_START = "Acknowledge the risk first. "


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


def jobs(api):
    return api.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def manifest(api, app_id):
    return api.rt.registry.get(app_id)


def install(api, app_id, **body):
    return api.client().post(f"/api/apps/{app_id}/install", json=body)


def stack_of(api, app_id):
    for s in api.client().get("/api/stacks").json()["stacks"]:
        if app_id in {m["id"] for m in s["members"]}:
            return s["id"]
    raise AssertionError(f"{app_id} is in no stack")


def start_stack(api, app_ids, acknowledge=None):
    body = {"apps": app_ids} | ({} if acknowledge is None else {"acknowledge": acknowledge})
    return api.client().post(f"/api/stacks/{stack_of(api, app_ids[0])}/install", json=body)


def start_wizard(api, app_ids, acknowledge=None):
    body = {"apps": app_ids} | ({} if acknowledge is None else {"acknowledge": acknowledge})
    return api.client().post("/api/system/setup/install/start", json=body)


def mark_installed(api, app_id, exposure="lan"):
    records.upsert_app(api.rt.db, app_id, options={}, exposure=exposure, auth_mode="sso")
    records.mark_installed(api.rt.db, app_id, 1)


def refused(r, api, app_ids, risks, where="lan", rows=True):
    """Assert the 422 of an unacknowledged risky install (on ``where``) and that nothing was stored or queued."""
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    body = r.json()
    assert body["message"].startswith(SENTENCE_START)
    assert body["detail"]["apps"] == app_ids and body["detail"]["risks"] == risks
    assert body["detail"]["messages"] == {
        a: {c: ed.risk_message(manifest(api, a), c, where) for c in codes} for a, codes in risks.items()}  # fmt: skip
    for a, codes in risks.items():  # the message the UI shows holds every sentence
        assert all(ed.risk_message(manifest(api, a), c, where) in body["message"] for c in codes)
    assert jobs(api) == 0 and si.rows(api.rt.db) == []
    assert not rows or all(records.get_app(api.rt.db, a) is None for a in app_ids)  # ``rows=False``: a row was there before


# -- POST /api/apps/{id}/install -------------------------------------------------------------------


@pytest.mark.parametrize("app_id", sorted(RISKY))
def test_a_new_install_on_a_risky_lan_port_is_a_422_without_the_acknowledgement(no_domain, app_id):
    refused(install(no_domain, app_id), no_domain, [app_id], {app_id: [RISKY[app_id]]})


@pytest.mark.parametrize("app_id", sorted(RISKY))
def test_the_same_install_with_the_acknowledgement_is_accepted(no_domain, app_id):
    r = install(no_domain, app_id, acknowledge=[app_id])
    assert r.status_code == 202, r.text
    assert jobs(no_domain) == 1


def test_an_explicit_lan_choice_for_an_https_app_needs_the_acknowledgement(no_domain):
    refused(install(no_domain, "vaultwarden", exposure="lan"), no_domain, ["vaultwarden"], {"vaultwarden": ["needs_https"]})
    assert install(no_domain, "vaultwarden", exposure="lan", acknowledge=["vaultwarden"]).status_code == 202


def test_a_default_install_on_a_host_with_a_domain_has_no_lan_risk(api):
    for app_id in RISKY.keys() - set(DOMAIN_RISKY):
        m = manifest(api, app_id)
        # a login-policy app's first install renders its SSO mode (``install_auth_mode``)
        assert ed.exposure_risks(m, ed.install_exposure(m, api.rt.settings), m.install_auth_mode) == (), app_id
    assert install(api, "heimdall").status_code == 202
    assert install(api, "uptime-kuma").status_code == 202  # behind SSO on its domain: nothing to ask


def test_a_first_visitor_app_on_a_domain_needs_no_acknowledgement(api):
    """A fresh Seerr has no account, so its first install starts behind the StackHull sign-in: no domain risk."""
    assert install(api, "seerr").status_code == 202
    assert install(api, "wizarr").status_code == 202


def test_an_explicit_own_login_on_a_domain_needs_the_acknowledgement(api):
    """Choosing ``auth_mode: app`` on a first install removes the StackHull sign-in, so the first visitor risk returns."""
    refused(install(api, "seerr", auth_mode="app"), api, ["seerr"], {"seerr": ["first_visitor_admin"]}, where="domain")
    assert install(api, "seerr", auth_mode="app", acknowledge=["seerr"]).status_code == 202


def test_the_domain_sentence_says_the_internet_and_to_finish_setup(api):
    detail = ed.risk_message(manifest(api, "seerr"), "first_visitor_admin", "domain")
    assert detail == ("Anyone on the internet who opens Seerr before you finish its setup becomes its admin. "
                      "Finish setup right after install.")  # fmt: skip


def test_an_app_behind_sso_on_a_domain_needs_no_acknowledgement_but_its_own_login_does(api):
    """Uptime Kuma is first-visitor, but SSO sits in front of it by default; ``auth_mode: app`` takes that away."""
    assert install(api, "uptime-kuma").status_code == 202


def test_the_job_carries_the_acknowledged_ids(no_domain):
    r = install(no_domain, "uptime-kuma", acknowledge=["uptime-kuma", "plex"])
    assert r.status_code == 202, r.text
    row = no_domain.rt.db.connection().execute("SELECT params_json FROM jobs WHERE id = ?", (r.json()["job_id"],)).fetchone()
    assert json.loads(row["params_json"])["acknowledge"] == ["uptime-kuma", "plex"]


def test_a_stale_lan_row_decides_where_the_new_install_lands_and_needs_the_acknowledgement(api):
    """A row ``mark_removed`` kept (or ``PUT options`` made) at ``lan`` wins over the domain."""
    records.upsert_app(api.rt.db, "uptime-kuma", options={}, exposure="lan", auth_mode="sso")  # not installed
    refused(install(api, "uptime-kuma"), api, ["uptime-kuma"], {"uptime-kuma": ["first_visitor_admin"]}, rows=False)
    assert records.get_app(api.rt.db, "uptime-kuma").exposure == "lan"  # the stale row is untouched by the refusal
    assert install(api, "uptime-kuma", acknowledge=["uptime-kuma"]).status_code == 202
    assert install(api, "uptime-kuma", exposure="domain").status_code == 202  # an explicit choice moves it off the LAN port


def test_an_explicit_lan_choice_on_a_host_with_a_domain_is_refused_without_it(api):
    refused(install(api, "wizarr", exposure="lan"), api, ["wizarr"], {"wizarr": ["first_visitor_admin"]})
    assert install(api, "wizarr", exposure="lan", acknowledge=["wizarr"]).status_code == 202


def test_an_acknowledgement_for_another_app_does_not_cover_this_one(no_domain):
    r = install(no_domain, "wizarr", acknowledge=["uptime-kuma", "plex"])
    refused(r, no_domain, ["wizarr"], {"wizarr": ["first_visitor_admin"]})


def test_an_app_with_no_risk_needs_no_acknowledgement(no_domain):
    """Plex has a login of its own: a LAN port is no risk for it."""
    assert ed.exposure_risks(manifest(no_domain, "plex"), "lan") == ()
    assert install(no_domain, "plex").status_code == 202


def test_an_acknowledgement_for_an_app_with_no_risk_is_ignored(no_domain):
    assert install(no_domain, "plex", acknowledge=["plex", "heimdall"]).status_code == 202


def test_an_installed_app_is_not_asked_again(no_domain):
    mark_installed(no_domain, "heimdall")
    r = install(no_domain, "heimdall")  # a re-install: it keeps what it has
    assert r.status_code == 202, r.text


@pytest.mark.parametrize("acknowledge", [["x"] * 65, ["Not An Id"], [""], "heimdall", [7]])
def test_a_malformed_acknowledgement_is_a_422_before_anything_else(no_domain, acknowledge):
    r = install(no_domain, "plex", acknowledge=acknowledge)
    assert r.status_code == 422 and jobs(no_domain) == 0


def test_the_bound_is_64_apps(no_domain):
    ids = [f"app-{i}" for i in range(64)]  # 64 ids of any app are fine: those that are no risk are ignored
    assert install(no_domain, "plex", acknowledge=ids).status_code == 202


# -- POST /api/stacks/{id}/install and POST /api/system/setup/install/start ------------------------


@pytest.mark.parametrize("start", [start_stack, start_wizard], ids=["stack", "wizard"])
def test_a_plan_with_a_risky_app_is_a_422_without_the_acknowledgement(no_domain, start):
    refused(start(no_domain, ["uptime-kuma"]), no_domain, ["uptime-kuma"], {"uptime-kuma": ["first_visitor_admin"]})
    assert no_domain.client().get("/api/stacks/plan").json() == {"rows": [], "job_id": None, "stack": None}


@pytest.mark.parametrize("start", [start_stack, start_wizard], ids=["stack", "wizard"])
def test_a_plan_with_the_acknowledgement_starts(no_domain, start):
    r = start(no_domain, ["uptime-kuma"], ["uptime-kuma"])
    assert r.status_code == 202, r.text
    assert [row.app for row in si.rows(no_domain.rt.db)] == ["uptime-kuma"] and jobs(no_domain) == 1


@pytest.mark.parametrize("start", [start_stack, start_wizard], ids=["stack", "wizard"])
def test_a_plan_with_a_first_visitor_app_on_a_domain_starts_behind_sso(api, start):
    """The stack dialog and the wizard start a fresh Seerr behind the StackHull sign-in, so the domain needs no ack."""
    assert start(api, ["seerr"]).status_code == 202


def test_the_wizard_apps_list_is_bounded_and_holds_app_ids(no_domain):
    """A body of more than 64 ids, or an id that is no app id, is a 422 before the handler."""
    for apps in (["plex"] * 65, ["Not An Id"], [""], ["x" * 33], "plex", [7]):
        r = start_wizard(no_domain, apps)
        assert r.status_code == 422, (apps, r.text)
    assert jobs(no_domain) == 0 and si.rows(no_domain.rt.db) == []
    assert start_wizard(no_domain, ["plex"] * 64).status_code == 202  # the bound itself is fine (the order drops repeats)


def test_a_plan_names_every_risky_app_not_acknowledged_and_its_risks(no_domain):
    """A no-login LAN app is a custom app now (a bundled one may not allow lan), so two first-visitor apps
    are the wizard case: wizarr (Media) and seerr (Arr) are in different stacks, so this is the wizard's order."""
    pick = ["wizarr", "seerr"]
    risks = {app_id: ["first_visitor_admin"] for app_id in pick}
    refused(start_wizard(no_domain, pick), no_domain, pick, risks)
    refused(start_wizard(no_domain, pick, ["wizarr"]), no_domain, ["seerr"], {"seerr": ["first_visitor_admin"]})


@pytest.mark.parametrize("start", [start_stack, start_wizard], ids=["stack", "wizard"])
def test_a_plan_ignores_an_acknowledgement_for_an_app_with_no_risk(no_domain, start):
    assert start(no_domain, ["plex"], ["plex", "heimdall"]).status_code == 202


@pytest.mark.parametrize("start", [start_stack, start_wizard], ids=["stack", "wizard"])
def test_a_plan_does_not_ask_for_an_app_that_is_installed_already(no_domain, start):
    mark_installed(no_domain, "maintainerr")  # it keeps the LAN port it has
    r = start(no_domain, ["maintainerr", "seerr"], ["seerr"])
    assert r.status_code == 202, r.text
    assert "seerr" in [row.app for row in si.rows(no_domain.rt.db)]  # the stack drops the installed one, the wizard keeps it


def test_a_plan_with_a_domain_asks_only_for_the_apps_with_no_sso_in_front(api):
    assert start_stack(api, ["maintainerr"]).status_code == 202  # no_login is a LAN risk; on the domain SSO is in front


def test_the_wizard_covers_the_required_app_the_caller_did_not_tick(cli, cheap_hash):
    """The server checks the whole order, so a ``requires`` app on a risky LAN port is named, ticked or not."""
    built = make_api(cli, apps={"base": {"own_login": False}, "web": {"own_login": False, "requires": ["base"]}})
    si.start_listener(built.rt)
    r = start_wizard(built, ["web"], ["web"])
    assert r.status_code == 422 and r.json()["detail"]["apps"] == ["base"], r.text
    assert start_wizard(built, ["web"], ["web", "base"]).status_code == 202


def test_the_single_app_route_covers_a_missing_requires_too(cli, cheap_hash):
    built = make_api(cli, apps={"base": {"own_login": False}, "web": {"own_login": False, "requires": ["base"]}})
    r = install(built, "web", with_requires=True, acknowledge=["web"])
    assert r.status_code == 422 and r.json()["detail"]["apps"] == ["base"] and "Base has no login" in r.json()["message"]
    assert jobs(built) == 0
    assert install(built, "web", with_requires=True, acknowledge=["web", "base"]).status_code == 202


# -- the payloads the UI reads ---------------------------------------------------------------------


def listed(api):
    return {a["id"]: a for a in api.client().get("/api/apps").json()["apps"]}


def members(api):
    return {m["id"]: m for s in api.client().get("/api/stacks").json()["stacks"] for m in s["members"]}


def preview(api, app_id):
    r = api.client().post(f"/api/apps/{app_id}/install/preview")
    assert r.status_code == 200, r.text
    return r.json()["exposure"]


def test_the_stacks_get_carries_the_risks_and_their_sentences(no_domain):
    found = members(no_domain)
    for app_id, code in RISKY.items():
        assert found[app_id]["lan_risks"] == [code], app_id
        assert found[app_id]["lan_risk_messages"] == {code: ed.risk_message(manifest(no_domain, app_id), code)}, app_id
    assert found["plex"]["lan_risks"] == [] and found["plex"]["lan_risk_messages"] == {}
    for app_id, m in found.items():  # the older flag is the no_login risk of the same placement
        assert m["lan_without_login"] is ("no_login" in m["lan_risks"]), app_id


def test_a_member_that_needs_a_domain_still_describes_its_lan_risk(no_domain):
    """Vaultwarden has no placement here (it needs a domain): no risk to acknowledge, but the LAN sentence is known."""
    m = members(no_domain)["vaultwarden"]
    assert m["needs_domain"] is True and m["lan_risks"] == []
    assert m["lan_risk_messages"] == {"needs_https": ed.risk_message(manifest(no_domain, "vaultwarden"), "needs_https")}


def test_with_a_domain_no_first_visitor_app_has_a_risk_to_acknowledge(api):
    """Every app now renders an SSO mode on a first install, so the domain has no first-visitor risk by default."""
    found = members(api)
    assert {i for i, m in found.items() if m["lan_risks"]} == set()
    assert found["wizarr"]["lan_risk_messages"] == {  # what a LAN pick in Advanced would say
        "first_visitor_admin": ed.risk_message(manifest(api, "wizarr"), "first_visitor_admin")}  # fmt: skip
    # an app that can run on its own login has the domain sentence ready for the dialog's Login switch
    assert found["uptime-kuma"]["domain_risk_messages"] == {
        "first_visitor_admin": ed.risk_message(manifest(api, "uptime-kuma"), "first_visitor_admin", "domain")}  # fmt: skip
    assert found["grafana"]["domain_risk_messages"] == {} and found["heimdall"]["domain_risk_messages"] == {}


def test_the_app_list_carries_the_risks_of_a_new_install(no_domain):
    found = listed(no_domain)
    # an app with no login of its own has no LAN placement at all now (it needs a domain)
    assert found["heimdall"]["needs_domain"] is True and found["heimdall"]["lan_risks"] == []
    assert found["uptime-kuma"]["lan_risks"] == ["first_visitor_admin"]
    assert found["plex"]["lan_risks"] == [] and found["plex"]["lan_risk_messages"] == {}
    assert found["wizarr"]["lan_risk_messages"]["first_visitor_admin"] == ed.risk_message(manifest(no_domain, "wizarr"), "first_visitor_admin")


def test_the_preview_carries_the_risks_of_its_mode_and_the_sentences_of_a_lan_pick(api):
    on_domain = preview(api, "wizarr")  # the shared test settings carry a domain
    # a first install renders the StackHull sign-in, so the domain has no risk (the dialog's Login switch adds it)
    assert on_domain["mode"] == "domain" and on_domain["lan_risks"] == []
    assert list(on_domain["lan_risk_messages"]) == ["first_visitor_admin"]  # a LAN pick in Advanced still says it
    assert on_domain["domain_risk_messages"] == {
        "first_visitor_admin": ed.risk_message(manifest(api, "wizarr"), "first_visitor_admin", "domain")}  # fmt: skip
    assert preview(api, "uptime-kuma")["lan_risks"] == []  # SSO in front of it on the domain
    api.rt.store.update("edge", {"domain": None, "domain_skipped": True}, actor="operator")  # now the Domain step is skipped
    kuma = preview(api, "uptime-kuma")
    assert (kuma["mode"], kuma["lan_risks"]) == ("lan", ["first_visitor_admin"])
    assert kuma["lan_risk_messages"] == {"first_visitor_admin": ed.risk_message(manifest(api, "uptime-kuma"), "first_visitor_admin")}
    assert preview(api, "plex")["lan_risks"] == []
