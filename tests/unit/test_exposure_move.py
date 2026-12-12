"""The move policy (``lifecycle.exposure_move``) and the ``edge.set_app`` job that enforces it."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from _move_helpers import (
    BUNDLED,
    ZONE,
    binds,
    dns_names,
    load,
    make_world,
    place,
    state,
    tcp_routers,
    web_routers,
)
from _render_helpers import FIXTURES

from stackhull.apps.registry import Registry
from stackhull.certs.store import CertStore
from stackhull.core import activity
from stackhull.core.jobs import JobCancelled
from stackhull.lifecycle import edge, exposure_default, exposure_move, login_guard, records
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.links import reconcile as links
from stackhull.render.traefik import EdgeRender, EdgeRenderError, app_hosts

FIXTURE_APPS = Registry.load(FIXTURES / "traefik")
WITH_DOMAIN = SimpleNamespace(edge=SimpleNamespace(domain="example.com"))
NO_DOMAIN = SimpleNamespace(edge=SimpleNamespace(domain=None))


def rec(exposure, auth="sso"):
    return SimpleNamespace(exposure=exposure, auth_mode=auth, options={}, publish_legacy=False)


def plan(app_id, src, dst, auth="sso", settings=WITH_DOMAIN, registry=BUNDLED):
    return exposure_move.plan(registry.get(app_id), settings, rec(src, auth), dst)


# -- the policy ---------------------------------------------------------------------------------


def test_lan_is_refused_for_an_app_with_a_web_page_and_no_login_of_its_own():
    """The guard holds on its own logic: a manifest that still lists ``lan`` (the catalog no longer lists it)."""
    m = FIXTURE_APPS.get("appsso")
    assert "lan" in m.exposure.allowed and m.http_port and not m.own_login
    for src in ("internal", "domain"):
        with pytest.raises(exposure_move.MoveRefused) as caught:
            plan("appsso", src, "lan", registry=FIXTURE_APPS)
        assert caught.value.code == exposure_move.LAN_NO_LOGIN
        assert "no login of its own" in str(caught.value)
    assert exposure_move.refusal(m, WITH_DOMAIN, "domain") is None  # StackHull sign-in is what puts it on the domain
    # no bundled app without its own login allows a LAN port, so the manifest's own list refuses first
    assert not BUNDLED.get("heimdall").own_login and "lan" not in BUNDLED.get("heimdall").exposure.allowed
    with pytest.raises(exposure_move.MoveRefused) as caught:
        plan("heimdall", "domain", "lan")
    assert caught.value.code == exposure_move.NOT_ALLOWED and "allowed: internal, domain" in str(caught.value)


def test_an_exposure_the_manifest_does_not_allow_is_refused():
    for dst in ("lan", "nowhere"):
        with pytest.raises(exposure_move.MoveRefused) as caught:
            plan("prometheus", "internal", dst)
        assert caught.value.code == exposure_move.NOT_ALLOWED and "allowed: internal, domain" in str(caught.value)


def test_the_domain_needs_a_domain():
    with pytest.raises(exposure_move.MoveRefused) as caught:
        plan("sonarr", "internal", "domain", settings=NO_DOMAIN)
    assert caught.value.code == exposure_move.NEEDS_DOMAIN and "needs a domain" in str(caught.value)
    assert plan("sonarr", "domain", "lan", settings=NO_DOMAIN).exposure_to == "lan"  # a LAN port needs none


@pytest.mark.parametrize("src", ["internal", "lan"])
def test_an_app_with_no_login_of_its_own_lands_on_the_domain_behind_cs_sign_in(src):
    move = plan("prometheus" if src == "internal" else "heimdall", src, "domain", auth="sso")
    assert (move.auth_to, move.signin, move.risks, move.changed) == ("sso", exposure_move.SIGNIN_CS, (), True)


def test_an_app_with_both_logins_keeps_its_mode_from_internal_and_takes_its_default_from_lan():
    assert plan("sonarr", "internal", "domain", auth="app").auth_to == "app"  # the mode kept for this move
    assert plan("sonarr", "internal", "domain", auth="sso+bypass").auth_to == "sso+bypass"
    assert plan("grafana", "internal", "domain", auth="sso").auth_to == "sso"
    # a LAN port skips StackHull sign-in, so a stored ``app`` was inert there: the manifest default decides
    # (sonarr's default is now its own login, so a stored ``app`` lands on ``app``, not the SSO mode)
    assert plan("sonarr", "lan", "domain", auth="app").auth_to == "app"
    assert plan("grafana", "lan", "domain", auth="sso").auth_to == "app"
    assert plan("sonarr", "internal", "domain", auth="app").signin == exposure_move.SIGNIN_OWN
    assert plan("sonarr", "lan", "domain", auth="app").signin == exposure_move.SIGNIN_OWN


def test_a_staged_app_keeps_the_sign_in_it_has_until_its_setup_is_finished():
    """While the stored mode is the SSO one the plan cannot probe here, so it keeps that mode (and its risks)."""
    move = plan("wizarr", "lan", "domain", auth="sso")
    assert (move.auth_to, move.signin, move.risks) == ("sso", exposure_move.SIGNIN_CS, ())
    assert plan("wizarr", "lan", "domain", auth="app").auth_to == "app"  # after the policy's switch


def test_an_app_with_only_its_own_login_lands_on_the_domain_with_it():
    move = plan("plex", "internal", "domain", auth="app")
    assert (move.auth_to, move.signin) == ("app", exposure_move.SIGNIN_OWN)


def test_a_stored_mode_the_manifest_no_longer_allows_is_normalised_by_a_move():
    """Plex's manifest allows ``app`` only; a row stored as ``sso`` still moves, on the mode it does allow."""
    assert "sso" not in BUNDLED.get("plex").auth_allowed
    assert plan("plex", "lan", "internal", auth="sso").auth_to == "app"
    assert plan("plex", "domain", "internal", auth="sso").auth_to == "app"


def test_a_lan_port_runs_an_app_on_its_own_login_and_internal_keeps_the_mode():
    move = plan("sonarr", "domain", "lan", auth="sso+bypass")
    assert (move.auth_to, move.signin, move.risks) == ("app", exposure_move.SIGNIN_OWN, ())
    kept = plan("sonarr", "domain", "internal", auth="sso+bypass")
    assert (kept.auth_to, kept.signin) == ("sso+bypass", exposure_move.SIGNIN_NONE)


def test_a_risky_landing_needs_the_261g_acknowledgement():
    seerr = BUNDLED.get("seerr")
    move = plan("seerr", "internal", "domain", auth="app")
    assert move.risks == ("first_visitor_admin",)
    with pytest.raises(exposure_default.LanRiskUnacknowledged) as caught:
        exposure_move.require_acknowledged(seerr, move, [], settings=WITH_DOMAIN)
    assert caught.value.apps == ["seerr"]
    with pytest.raises(exposure_default.LanRiskUnacknowledged):
        exposure_move.require_acknowledged(seerr, move, ["sonarr"], settings=WITH_DOMAIN)  # another app's ack is nothing
    exposure_move.require_acknowledged(seerr, move, ["seerr"], settings=WITH_DOMAIN)
    lan = plan("seerr", "domain", "lan", auth="app")
    assert lan.risks == ("first_visitor_admin",)
    vault = plan("vaultwarden", "domain", "lan", auth="app")
    assert "needs_https" in vault.risks
    sonarr = plan("sonarr", "domain", "lan", auth="sso+bypass")
    exposure_move.require_acknowledged(BUNDLED.get("sonarr"), sonarr, [], settings=WITH_DOMAIN)  # no risk


def test_moving_to_the_exposure_an_app_has_is_a_no_op_even_when_the_manifest_dropped_it():
    """A row that sits on ``lan`` where the manifest no longer allows it is never refused for staying."""
    move = plan("heimdall", "lan", "lan")
    assert not move.changed and move.risks == () and move.auth_from == move.auth_to
    exposure_move.require_acknowledged(BUNDLED.get("heimdall"), move, [], settings=WITH_DOMAIN)


def test_the_policy_never_names_an_app():
    text = Path(exposure_move.__file__).read_text(encoding="utf-8")
    assert [m.id for m in BUNDLED.all() if f'"{m.id}"' in text or f"'{m.id}'" in text] == []


# -- the view the Address control reads -----------------------------------------------------------


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    return make_world(life, tmp_path, monkeypatch)


def option(view, exposure):
    return next(o for o in view["options"] if o["exposure"] == exposure)


def test_the_view_lists_each_exposure_with_its_plan_refusal_and_link(world):
    m = place(world, "sonarr", "domain")
    v = exposure_move.view(world, m, records.get_app(world.db, "sonarr"))
    assert (v["app"], v["exposure"], v["domain"]) == ("sonarr", "domain", True)
    assert [o["exposure"] for o in v["options"]] == ["internal", "lan", "domain"]
    assert option(v, "domain")["current"] and option(v, "domain")["url"] == "https://sonarr.example.com"
    lan = option(v, "lan")
    assert (lan["signin"], lan["auth_mode"], lan["refusal"], lan["lan_port"]) == ("own", "app", None, 8989)
    assert option(v, "internal")["signin"] == "none" and option(v, "internal")["url"] is None


def test_the_view_refuses_a_lan_port_for_an_app_with_no_login_and_the_domain_with_no_domain(world):
    # no bundled app without its own login allows a LAN port, so the view lists internal and domain only
    m = place(world, "heimdall", "domain")
    v = exposure_move.view(world, m, records.get_app(world.db, "heimdall"))
    assert [o["exposure"] for o in v["options"]] == ["internal", "domain"]
    assert option(v, "domain")["signin"] == "cs" and option(v, "domain")["refusal"] is None
    world.settings = world.settings.model_copy(update={"edge": world.settings.edge.model_copy(update={"domain": None})})
    p = place(world, "prometheus", "internal")
    v = exposure_move.view(world, p, records.get_app(world.db, "prometheus"))
    assert option(v, "domain")["refusal_code"] == "needs_domain" and v["domain"] is False
    assert [o["exposure"] for o in v["options"]] == ["internal", "domain"]  # lan is not in its manifest


def test_the_view_carries_the_risk_sentences_and_the_current_exposure_a_manifest_dropped(world):
    s = place(world, "seerr", "internal", auth="app")
    v = exposure_move.view(world, s, records.get_app(world.db, "seerr"))
    assert option(v, "domain")["risks"] == ["first_visitor_admin"]
    assert "Anyone on the internet" in option(v, "domain")["messages"]["first_visitor_admin"]
    prom = place(world, "prometheus", "domain")
    records.upsert_app(world.db, "prometheus", options={}, exposure="lan", auth_mode="sso")  # a row left on lan
    v = exposure_move.view(world, prom, records.get_app(world.db, "prometheus"))
    assert [o["exposure"] for o in v["options"]] == ["internal", "lan", "domain"]
    assert option(v, "lan")["current"] and option(v, "lan")["refusal"] is None


def test_a_stored_mode_the_manifest_no_longer_allows_is_shown_and_moved_on_the_allowed_one(world):
    """The panel must never offer a move the job then refuses: plex stored ``sso`` still goes to internal, as ``app``."""
    m = place(world, "plex", "lan", auth="sso")
    v = exposure_move.view(world, m, records.get_app(world.db, "plex"))
    assert option(v, "internal")["refusal"] is None and option(v, "internal")["auth_mode"] == "app"
    edge.set_app_edge(StubCtx(world), "plex", exposure="internal", acknowledge=["plex"])  # a closed port too
    assert records.get_app(world.db, "plex").auth_mode == "app"


# -- the job ----------------------------------------------------------------------------------


def links_sent(world):
    sent = []
    world.runner = SimpleNamespace(accepting=True, submit=lambda *a, **k: sent.append((a, k)) or len(sent))
    return sent


@pytest.mark.parametrize("app_id", ["prometheus", "alloy"])
def test_an_observe_app_goes_from_internal_to_the_domain_behind_cs_sign_in(world, app_id):
    m = place(world, app_id, "internal")
    sent = links_sent(world)
    assert web_routers(world, m) == {} and dns_names(world, m) == set()
    host = f"{m.http_host}.{ZONE}"
    assert host not in CertStore(world).names()
    ctx = StubCtx(world)
    edge.set_app_edge(ctx, app_id, exposure="domain")
    row = records.get_app(world.db, app_id)
    assert (row.exposure, row.auth_mode) == ("domain", "sso")
    main = web_routers(world, m)[f"app-{app_id}"]
    assert main["middlewares"] == ["cs-hsts@file", "cs-sso@file"] and main["tls"] is not None
    assert dns_names(world, m) == {host} and host in CertStore(world).names()
    assert ("redeploy_app", app_id) in world.acts
    assert sent == [(("links.sync", {"app": app_id}), {"app_id": app_id, "actor": "system"})]
    assert any("queued links sync job" in line for line in ctx.lines)
    moved = [r for r in activity.list_recent(world.db, 20) if r.action == "app.exposure"]
    assert len(moved) == 1 and moved[0].target == app_id
    assert moved[0].detail == {"from": "internal", "to": "domain", "auth_from": "sso", "auth_to": "sso"}


def test_the_post_apply_hooks_run_so_a_new_host_queues_its_certificate(world, monkeypatch):
    seen = []
    monkeypatch.setattr(edge, "POST_APPLY", [lambda rt: seen.append(sorted(CertStore(rt).names()))])
    place(world, "prometheus", "internal")
    seen.clear()
    edge.set_app_edge(StubCtx(world), "prometheus", exposure="domain")
    assert seen and f"prometheus.{ZONE}" in seen[-1]


def test_domain_to_lan_for_an_app_with_its_own_login_drops_the_route_and_publishes_the_port(world):
    m = place(world, "sonarr", "domain")
    host = f"sonarr.{ZONE}"
    assert host in CertStore(world).names() and ("main", 8989, "tcp") not in binds(world, m)
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan")
    row = records.get_app(world.db, "sonarr")
    assert (row.exposure, row.auth_mode) == ("lan", "app")
    assert web_routers(world, m) == {} and ("main", 8989, "tcp") in binds(world, m)
    assert host not in CertStore(world).names()  # dropped from the cert names, no forced re-issue
    assert dns_names(world, m) == {host}  # a LAN app keeps its name


def test_a_risky_move_is_refused_without_the_acknowledgement_and_changes_nothing(world, monkeypatch):
    m = place(world, "seerr", "internal", auth="app")
    monkeypatch.setattr(login_guard, "setup_state", lambda ctx, app_id, **k: "on")  # its account exists already
    before = state(world, m)
    with pytest.raises(LifecycleError, match="Acknowledge the risk first"):
        edge.set_app_edge(StubCtx(world), "seerr", exposure="domain")
    assert state(world, m) == before and world.acts == []
    edge.set_app_edge(StubCtx(world), "seerr", exposure="domain", acknowledge=["seerr"])
    assert records.get_app(world.db, "seerr").exposure == "domain"
    assert "cs-strip@file" in web_routers(world, m)["app-seerr"]["middlewares"]


def test_the_job_refuses_lan_for_an_app_with_no_login_and_runs_nothing(world):
    m = place(world, "heimdall", "domain")
    before = state(world, m)
    world.acts.clear()
    # the manifest no longer allows it at all (and the policy would still refuse a manifest that did)
    with pytest.raises(LifecycleError, match="exposure 'lan' is not allowed \\(allowed: internal, domain\\)"):
        edge.set_app_edge(StubCtx(world), "heimdall", exposure="lan", acknowledge=["heimdall"])
    assert state(world, m) == before and world.acts == []


def test_the_domain_needs_a_domain_in_the_job_too(world):
    m = place(world, "prometheus", "internal")
    world.settings = world.settings.model_copy(update={"edge": world.settings.edge.model_copy(update={"domain": None})})
    before = state(world, m)
    with pytest.raises(LifecycleError, match="needs a domain"):
        edge.set_app_edge(StubCtx(world), "prometheus", exposure="domain")
    assert state(world, m) == before


def test_moving_to_internal_removes_the_route_and_the_dns_name_and_keeps_the_mode(world):
    m = place(world, "sonarr", "domain", auth="app")
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="internal")
    row = records.get_app(world.db, "sonarr")
    assert (row.exposure, row.auth_mode) == ("internal", "app")
    assert web_routers(world, m) == {} and dns_names(world, m) == set()
    assert f"sonarr.{ZONE}" not in CertStore(world).names()
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="domain")  # and back: the kept mode is what it lands on
    row = records.get_app(world.db, "sonarr")
    assert (row.exposure, row.auth_mode) == ("domain", "app")
    assert "cs-strip@file" in web_routers(world, m)["app-sonarr"]["middlewares"]


def test_an_app_whose_own_login_is_off_lands_on_the_domain_behind_cs_sign_in(world, monkeypatch):
    m = place(world, "grafana", "lan", auth="app")
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: "off")
    ctx = StubCtx(world)
    edge.set_app_edge(ctx, "grafana", exposure="domain")
    assert records.get_app(world.db, "grafana").auth_mode == "sso"
    assert web_routers(world, m)["app-grafana"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert any("its own login is not on (off)" in line for line in ctx.lines)


@pytest.mark.parametrize(("state", "lands"), [("on", "app"), ("off", "sso+bypass"), ("unknown", "sso+bypass")])
def test_a_policy_app_back_on_the_domain_lands_on_its_login_only_when_checked_on(world, monkeypatch, state, lands):
    """Sonarr's default is now ``app``, so the way back from a LAN port re-checks the login.

    A LAN port ran it on its own login; landing on the domain is the one place the plan cannot see the app, so the
    move itself is the backstop (``lifecycle/edge._settled_auth``): only ``on`` lands on ``app``, and ``off`` or an
    answer StackHull could not get lands on its SSO mode, where ``login_guard`` keeps it if the login stays off.
    """
    m = place(world, "sonarr", "lan", auth="app")
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: state)
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="domain")
    assert records.get_app(world.db, "sonarr").auth_mode == lands
    middlewares = web_routers(world, m)["app-sonarr"]["middlewares"]
    assert ("cs-sso@file" in middlewares) is (lands != "app")


@pytest.mark.parametrize("probe", ["off", "unknown"])
def test_a_lan_landing_of_an_unconfirmed_login_is_refused(world, monkeypatch, probe):
    """A LAN port skips StackHull's sign-in, so its own login must be confirmed before it lands there."""
    m = place(world, "sonarr", "domain", auth="sso")  # the unconfirmed row a first install leaves
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: probe)
    before, redeploys = state(world, m), list(world.acts)
    with pytest.raises(LifecycleError, match="cannot take a LAN port"):
        edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan", acknowledge=["sonarr"])
    assert state(world, m) == before and world.acts == redeploys  # nothing recorded, nothing redeployed


def test_a_lan_landing_of_a_confirmed_login_proceeds(world, monkeypatch):
    m = place(world, "sonarr", "domain", auth="sso")
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: "on")
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan", acknowledge=["sonarr"])
    assert records.get_app(world.db, "sonarr").auth_mode == "app"
    assert binds(world, m) >= {("main", 8989, "tcp")} and web_routers(world, m) == {}


@pytest.mark.parametrize(("state", "lands"), [("off", "sso"), ("unknown", "sso"), ("on", "app")])
def test_a_staged_app_back_on_the_domain_keeps_sign_in_until_its_setup_is_finished(world, monkeypatch, state, lands):
    """The setup check, not a login check, is what lets a staged app take its own login after a move."""
    m = place(world, "wizarr", "lan", auth="app")
    monkeypatch.setattr(login_guard, "setup_state", lambda ctx, app_id, **k: state)
    # the acknowledgement covers the app's own-login domain risk; the settle step below is what staged sign-in changes
    edge.set_app_edge(StubCtx(world), "wizarr", exposure="domain", acknowledge=["wizarr"])
    assert records.get_app(world.db, "wizarr").auth_mode == lands
    middlewares = web_routers(world, m)["app-wizarr"]["middlewares"]
    assert ("cs-sso@file" in middlewares) is (lands != "app")


def test_a_staged_app_cannot_take_a_lan_port_until_its_setup_is_finished(world, monkeypatch):
    m = place(world, "wizarr", "domain", auth="sso")
    monkeypatch.setattr(login_guard, "setup_state", lambda ctx, app_id, **k: "off")
    before, redeploys = state(world, m), list(world.acts)
    with pytest.raises(LifecycleError, match="finish its setup first"):
        edge.set_app_edge(StubCtx(world), "wizarr", exposure="lan", acknowledge=["wizarr"])
    assert state(world, m) == before and world.acts == redeploys  # nothing recorded, nothing redeployed
    monkeypatch.setattr(login_guard, "setup_state", lambda ctx, app_id, **k: "on")
    edge.set_app_edge(StubCtx(world), "wizarr", exposure="lan", acknowledge=["wizarr"])
    assert records.get_app(world.db, "wizarr").auth_mode == "app"


def test_a_lan_landing_of_an_app_outside_the_policy_is_not_re_verified(world, monkeypatch):
    """L4 stays on the policy's apps: one StackHull preseeded before the first start is not probed again (``login_policy``)."""
    calls = []
    monkeypatch.setattr(login_guard, "login_state", lambda ctx, app_id: calls.append(app_id) or "unknown")
    m = place(world, "adguard", "domain", auth="app")
    assert not m.login_policy
    edge.set_app_edge(StubCtx(world), "adguard", exposure="lan", acknowledge=["adguard"])
    assert records.get_app(world.db, "adguard").auth_mode == "app" and calls == []
    assert binds(world, m) >= {("main", 3000, "tcp")}


def test_an_explicit_auth_mode_wins_over_the_planned_one(world):
    m = place(world, "grafana", "lan", auth="app")
    edge.set_app_edge(StubCtx(world), "grafana", exposure="domain", auth="sso")
    assert records.get_app(world.db, "grafana").auth_mode == "sso"
    assert web_routers(world, m)["app-grafana"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]


def test_a_tcp_app_has_its_entrypoints_follow_the_move(life, tmp_path, monkeypatch):
    rt = make_world(life, tmp_path, monkeypatch, registry=FIXTURE_APPS)
    m = place(rt, "apptcp", "internal")
    assert tcp_routers(rt, m) == {}
    edge.set_app_edge(StubCtx(rt), "apptcp", exposure="domain")
    assert sorted(tcp_routers(rt, m)) == ["apptcp-tcp-imaps", "apptcp-tcp-submission"]
    edge.set_app_edge(StubCtx(rt), "apptcp", exposure="internal")
    assert tcp_routers(rt, m) == {} and web_routers(rt, m) == {}
    tcp = {**rt.settings.edge.tcp_entrypoints, "sftp": 2022}
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"tcp_entrypoints": tcp})})
    only = place(rt, "apptcponly", "internal")  # no web page at all: it has no file of its own
    edge.set_app_edge(StubCtx(rt), "apptcponly", exposure="domain")
    assert sorted(tcp_routers(rt, only)) == ["apptcponly-tcp-sftp"] and web_routers(rt, only) == {}


# -- the post-condition and the rollback --------------------------------------------------------


def without_the_guard(real, app_id, calls):
    """Wrap ``render_edge`` so its first call leaves ``app_id``'s router without StackHull sign-in (a broken render)."""

    def render(settings, apps, manager, **kw):
        out = real(settings, apps, manager, **kw)
        calls.append(1)
        if len(calls) > 1:  # the restore's apply is rendered properly
            return out
        files = dict(out.files)
        doc = yaml.safe_load(files[f"dynamic/{app_id}.yml"])
        for router in doc["http"]["routers"].values():
            router["middlewares"] = [x for x in router.get("middlewares", []) if x != "cs-sso@file"]
        files[f"dynamic/{app_id}.yml"] = yaml.safe_dump(doc).encode()
        return EdgeRender(files, out.pending)

    return render


def test_a_render_without_the_cs_guard_is_caught_and_the_app_is_put_back(world, monkeypatch):
    m = place(world, "prometheus", "internal")
    before = state(world, m)
    sent = links_sent(world)
    calls: list[int] = []
    monkeypatch.setattr(edge, "render_edge", without_the_guard(edge.render_edge, "prometheus", calls))
    ctx = StubCtx(world)
    with pytest.raises(LifecycleError) as caught:
        edge.set_app_edge(ctx, "prometheus", exposure="domain")
    assert "was put back on internal" in str(caught.value) and "does not carry cs-sso@file" in str(caught.value)
    assert "would be public with no StackHull sign-in" in str(caught.value)
    assert state(world, m) == before  # row, routers, ports and DNS names are as they were
    assert len(calls) == 2 and ("redeploy_app", "prometheus") in world.acts
    assert sent == [] and not [r for r in activity.list_recent(world.db, 20) if r.action == "app.exposure"]
    assert f"prometheus.{ZONE}" not in CertStore(world).names()


def test_a_route_that_stays_after_a_move_off_the_domain_is_caught(world, monkeypatch):
    m = place(world, "sonarr", "domain")
    before = state(world, m)
    real, calls = edge.render_edge, []

    def stale(settings, apps, manager, **kw):  # renders every app as if it were still on the domain
        calls.append(1)
        shown = [a if len(calls) > 1 else type(a)(a.manifest, "domain", a.auth_mode, a.cert_domain, a.extra_hosts)
                 for a in apps]  # fmt: skip
        return real(settings, shown, manager, **kw)

    monkeypatch.setattr(edge, "render_edge", stale)
    with pytest.raises(LifecycleError, match="its web route is still on the edge"):
        edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan", acknowledge=["sonarr"])
    assert state(world, m) == before


def test_a_failure_while_applying_restores_the_row_the_ports_and_the_edge(world, monkeypatch):
    m = place(world, "sonarr", "domain")
    before = state(world, m)
    real, calls = edge.render_edge, []

    def flaky(settings, apps, manager, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise EdgeRenderError("sonarr: duplicate host")
        return real(settings, apps, manager, **kw)

    monkeypatch.setattr(edge, "render_edge", flaky)
    ctx = StubCtx(world)
    with pytest.raises(EdgeRenderError):
        edge.set_app_edge(ctx, "sonarr", exposure="lan")
    assert state(world, m) == before
    assert any("putting it back on domain" in line for line in ctx.lines)
    assert "app-sonarr" in load(world, "sonarr.yml")["http"]["routers"]


def test_a_cancel_during_the_redeploy_puts_the_app_back(world, monkeypatch):
    m = place(world, "sonarr", "domain")
    before = state(world, m)
    redeploy = edge.redeploy_app
    seen = []

    def cancelled(ctx, app_id):
        redeploy(ctx, app_id)  # the ports were changed ...
        if not seen:
            seen.append(1)
            raise JobCancelled()  # ... and then the operator cancelled

    monkeypatch.setattr(edge, "redeploy_app", cancelled)
    with pytest.raises(JobCancelled):
        edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan")
    assert state(world, m) == before


def test_an_unchanged_exposure_is_not_checked_against_the_manifest(world):
    """A row left on ``lan`` by an older manifest can still change its login mode (grandfathered)."""
    m = place(world, "sonarr", "lan", auth="app")
    edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan", auth="sso+bypass")
    assert records.get_app(world.db, "sonarr").auth_mode == "sso+bypass"
    assert web_routers(world, m) == {}


def test_a_failed_check_after_an_auth_only_change_restores_the_row_too(world, monkeypatch):
    place(world, "sonarr", "domain", auth="sso+bypass")  # its default is its own login now
    real, calls = edge.check_app_edge, []

    def once(*a, **k):
        calls.append(1)
        return ["something is wrong"] if len(calls) == 1 else real(*a, **k)

    monkeypatch.setattr(edge, "check_app_edge", once)
    with pytest.raises(LifecycleError, match="was put back on domain: something is wrong"):
        edge.set_app_edge(StubCtx(world), "sonarr", auth="app")
    assert records.get_app(world.db, "sonarr").auth_mode == "sso+bypass"
    assert len(calls) == 2  # the failing check, then the one after the restore


def test_a_rollback_that_does_not_complete_says_so_and_names_what_is_still_wrong(world, monkeypatch):
    place(world, "prometheus", "internal")
    calls = []

    def flaky(*a, **k):
        calls.append(1)
        return ["its web route is missing"] if len(calls) == 1 else ["its web route is missing (still)"]

    monkeypatch.setattr(edge, "check_app_edge", flaky)
    with pytest.raises(LifecycleError) as caught:
        edge.set_app_edge(StubCtx(world), "prometheus", exposure="domain")
    assert "was put back on internal, but not completely" in str(caught.value)
    assert "its web route is missing; its web route is missing (still)" in str(caught.value)


def test_a_failed_restore_step_is_reported_with_the_original_failure(world, monkeypatch):
    place(world, "sonarr", "domain")
    checks, applies = [], []
    real_apply = edge.apply_edge

    def check(*a, **k):
        checks.append(1)
        return ["something is wrong"] if len(checks) == 1 else []

    def apply(ctx):
        applies.append(1)
        if len(applies) == 2:  # the restore's re-apply
            raise LifecycleError("traefik restart failed")
        real_apply(ctx)

    monkeypatch.setattr(edge, "check_app_edge", check)
    monkeypatch.setattr(edge, "apply_edge", apply)
    with pytest.raises(LifecycleError) as caught:
        edge.set_app_edge(StubCtx(world), "sonarr", exposure="lan")
    assert "was put back on domain, but not completely: something is wrong" in str(caught.value)
    assert "the edge apply failed while putting it back (LifecycleError: traefik restart failed)" in str(caught.value)


def test_a_cancel_whose_restore_fails_still_cancels_and_logs_the_rest(world, monkeypatch):
    place(world, "sonarr", "domain")
    redeploy = edge.redeploy_app

    def cancelled(ctx, app_id):
        redeploy(ctx, app_id)
        raise JobCancelled()

    def bad_apply(ctx):
        raise RuntimeError("edge write failed")

    monkeypatch.setattr(edge, "redeploy_app", cancelled)
    monkeypatch.setattr(edge, "apply_edge", bad_apply)
    ctx = StubCtx(world)
    with pytest.raises(JobCancelled):
        edge.set_app_edge(ctx, "sonarr", exposure="lan")
    assert any("the edge apply failed while putting it back" in line for line in ctx.lines)
    assert records.get_app(world.db, "sonarr").exposure == "domain"  # the row is back; the edge failure is reported


def test_the_links_sync_failure_never_fails_a_move(world):
    place(world, "prometheus", "internal")

    def boom(*a, **k):
        raise RuntimeError("queue gone")

    world.runner = SimpleNamespace(accepting=True, submit=boom)
    ctx = StubCtx(world)
    edge.set_app_edge(ctx, "prometheus", exposure="domain")
    assert records.get_app(world.db, "prometheus").exposure == "domain"
    assert any(line.startswith("warning: the links sync could not be queued: RuntimeError") for line in ctx.lines)


def test_a_stopped_runner_queues_no_links_sync(world, monkeypatch):
    place(world, "prometheus", "internal")
    sent = links_sent(world)
    world.runner.accepting = False
    monkeypatch.setattr(links, "request_sync", lambda *a, **k: sent.append("called"))
    edge.set_app_edge(StubCtx(world), "prometheus", exposure="domain")
    assert sent == []


def test_the_job_wrapper_passes_the_exposure_and_the_acknowledgement(world, monkeypatch):
    got = []
    monkeypatch.setattr(edge, "set_app_edge", lambda ctx, app_id, **kw: got.append((app_id, kw)))
    edge._set_job(StubCtx(world), {"app": "seerr", "exposure": "domain", "acknowledge": ["seerr"]})
    edge._set_job(StubCtx(world), {"app": "seerr", "auth": "app"})
    assert got == [("seerr", {"exposure": "domain", "auth": None, "acknowledge": ["seerr"]}),
                   ("seerr", {"exposure": None, "auth": "app"})]  # fmt: skip


def test_the_move_triggers_the_dns_reconcile_and_the_forward_check():
    from stackhull.dns import reconcile
    from stackhull.net import forward

    assert "edge.set_app" in reconcile.TRIGGERS and "edge.set_app" in forward.TRIGGERS
    assert "edge.recover_move" in reconcile.TRIGGERS and "edge.recover_move" in forward.TRIGGERS  # a settled move too


def test_every_host_of_a_moved_app_follows_the_domain(world):
    m = place(world, "prometheus", "internal")
    edge.set_app_edge(StubCtx(world), "prometheus", exposure="domain")
    assert {f"{h}.{ZONE}" for h in app_hosts(m)} <= set(CertStore(world).names())


# -- a watcher's tile hrefs follow the exposure -------------------------------------------


def test_an_exposure_move_refreshes_the_watchers_and_an_auth_change_does_not(world, monkeypatch):
    from stackhull.lifecycle import watchers

    refreshed = []
    monkeypatch.setattr(watchers, "after_change", lambda ctx, before=None: refreshed.append(before))
    place(world, "sonarr", "domain")
    links_sent(world)
    edge._set_job(StubCtx(world), {"app": "sonarr", "exposure": "lan"})  # the href turns into host:port
    assert records.get_app(world.db, "sonarr").exposure == "lan" and refreshed == [None]
    edge._set_job(StubCtx(world), {"app": "sonarr", "auth": "app"})  # the login mode is not on a tile
    assert refreshed == [None]


def test_a_failed_exposure_move_does_not_refresh_the_watchers(world, monkeypatch):
    from stackhull.lifecycle import watchers

    refreshed = []
    monkeypatch.setattr(watchers, "after_change", lambda ctx, before=None: refreshed.append(before))
    place(world, "seerr", "internal", auth="app")
    with pytest.raises(LifecycleError, match="Acknowledge the risk first"):
        edge._set_job(StubCtx(world), {"app": "seerr", "exposure": "domain"})
    assert refreshed == []
