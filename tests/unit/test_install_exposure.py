"""The install takes the no-domain fallback, refuses an app that needs a domain before it writes
anything, and asks again for the risk acknowledgement the API asked for (the job is the enforcement point)."""

from __future__ import annotations

import pytest
from _lifecycle_helpers import StubCtx, serve, write_app
from _render_helpers import SETTINGS

from stackhull.core.settings import Settings
from stackhull.lifecycle import alloc, edge, login_policy, preview, records
from stackhull.lifecycle.install import SYSTEM_INSTALLS, install_app
from stackhull.lifecycle.redeploy import LifecycleError

NO_DOMAIN = Settings.model_validate({**SETTINGS, "edge": {}})
WITH_DOMAIN = Settings.model_validate(SETTINGS)

LAN_ONLY = "exposure: { default: lan, allowed: [lan] }"  # what the shared fixture writes
EXPOSURES = {
    "any": "exposure: { default: domain, allowed: [internal, lan, domain] }",
    "domain_only": "exposure: { default: domain, allowed: [domain] }",
    "https": "exposure: { default: domain, allowed: [internal, lan, domain], needs_https: true }",
    # Seerr's shape: its own login only (no SSO in front), and the first visitor is its admin
    "visitor": "exposure: { default: domain, allowed: [internal, lan, domain] }\n"
               "auth: { default: app, allowed: [app] }\nown_login: true\nfirst_visitor_admin: true",
    # a first install starts behind StackHull's sign-in; a later install must keep the operator's mode
    "staged": "exposure: { default: domain, allowed: [internal, lan, domain] }\n"
              "own_login: true\nauth: { default: app, allowed: [app] }\n"
              "setup_check: { path: /s, expect: [403] }\ninstall_auth: sso",
}
ACK = ("web", "base", "other", "more")  # the operator accepted every risk of these fixture apps (their LAN port has no login)


@pytest.fixture
def server():
    srv, port = serve()
    srv.port = port
    yield srv
    srv.shutdown()


@pytest.fixture
def build(life, tmp_path, server):
    """``build(web="any", ..., domain=False, requires={"web": ["base"]})``: a runtime over fixture apps.

    The value of an app is a key of ``EXPOSURES``; ``domain=False`` takes the domain away (the fixture has one).
    """

    def make(*, domain=True, requires=None, **apps):
        root = tmp_path / "apps"
        for app_id, kind in apps.items():
            write_app(root, app_id, port=server.port, requires=(requires or {}).get(app_id, ()), own_login=False)
            path = root / app_id / "app.yml"
            text = path.read_text(encoding="utf-8")
            assert LAN_ONLY in text
            path.write_text(text.replace(LAN_ONLY, EXPOSURES[kind]), encoding="utf-8")
        rt = life.build()
        rt.settings = WITH_DOMAIN if domain else NO_DOMAIN
        return rt

    return make


def stored(rt, app_id):
    return records.get_app(rt.db, app_id)


def test_with_no_domain_a_domain_default_app_is_stored_as_lan(build):
    rt = build(web="any", domain=False)
    install_app(StubCtx(rt), "web", acknowledged=ACK)
    assert stored(rt, "web").exposure == "lan" and stored(rt, "web").installed


def test_with_a_domain_the_manifest_default_is_stored(build):
    rt = build(web="any")
    install_app(StubCtx(rt), "web")
    assert stored(rt, "web").exposure == "domain"


@pytest.mark.parametrize("kind", ["domain_only", "https"])
def test_an_app_that_needs_a_domain_is_refused_before_anything_is_written(build, life, kind):
    rt = build(web=kind, domain=False)
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError, match=r"Web needs a domain: set one in Networking → Domain & certs, or choose an exposure"):
        install_app(ctx, "web")
    assert stored(rt, "web") is None  # no apps row, so no options, secrets or exposure either
    assert not (rt.paths.stacks / "web").exists()
    assert not [c for c in life.calls if c[0] == "dirs"]
    assert not [c for c in rt.docker.calls if c.method.startswith("compose_")]
    assert ctx.steps == []  # not even the preflight ran


def test_an_explicit_choice_wins(build):
    rt = build(web="any", other="domain_only", more="any", domain=False)
    install_app(StubCtx(rt), "web", choices={"exposure": "domain"})
    install_app(StubCtx(rt), "more", choices={"exposure": "internal"})
    install_app(StubCtx(rt), "other", choices={"exposure": "domain"})  # as today: the operator's word
    assert [stored(rt, a).exposure for a in ("web", "more", "other")] == ["domain", "internal", "domain"]


def test_a_choice_without_an_exposure_still_falls_back(build):
    rt = build(web="any", domain=False)
    install_app(StubCtx(rt), "web", choices={"auth_mode": "sso"}, acknowledged=ACK)
    assert stored(rt, "web").exposure == "lan"


def test_a_reinstall_keeps_the_stored_exposure(build):
    rt = build(web="any", domain=False)
    install_app(StubCtx(rt), "web", acknowledged=ACK)
    rt.settings = WITH_DOMAIN  # a domain added later leaves the LAN app on the LAN (by design)
    install_app(StubCtx(rt), "web")  # installed: never asked again
    assert stored(rt, "web").exposure == "lan"


def test_an_existing_row_is_not_a_first_install(build):
    """A row that exists already (a failed first attempt, an earlier choice) keeps its exposure: no refusal."""
    rt = build(web="domain_only", domain=False)
    records.upsert_app(rt.db, "web", options={}, exposure="domain", auth_mode="sso")
    install_app(StubCtx(rt), "web")
    assert stored(rt, "web").exposure == "domain" and stored(rt, "web").installed


def test_a_staged_app_installs_behind_the_sign_in_and_a_later_install_keeps_the_operators_mode(build):
    """Staging applies to the first install only: after the switch (or a manual choice) a reinstall never restages it."""
    rt = build(web="staged")
    install_app(StubCtx(rt), "web")
    assert stored(rt, "web").auth_mode == "sso"
    assert login_policy.rows(rt) == {"web": {"state": "pending", "detail": None}}  # the switch may judge it
    rt.db.connection().execute("UPDATE apps SET auth_mode = 'app' WHERE id = 'web'")  # the policy switched it
    install_app(StubCtx(rt), "web")
    assert stored(rt, "web").auth_mode == "app"
    assert login_policy.rows(rt) == {"web": {"state": "pending", "detail": None}}  # never restaged, never new


def test_a_removed_staged_app_is_staged_again_when_it_is_reinstalled(build):
    """Rows survive removal, and an upgraded host's app got a ``kept`` row: a reinstall is a fresh install."""
    rt = build(web="staged")
    install_app(StubCtx(rt), "web")
    records.mark_removed(rt.db, "web")
    rt.db.connection().execute(
        "UPDATE login_policy SET state = 'kept', detail = 'stored mode ''sso'' left alone' WHERE app_id = 'web'")
    rt.db.connection().commit()
    install_app(StubCtx(rt), "web")
    assert stored(rt, "web").auth_mode == "sso" and stored(rt, "web").installed
    assert login_policy.rows(rt) == {"web": {"state": "pending", "detail": None}}


def test_a_first_install_that_chooses_its_own_login_is_not_staged(build):
    rt = build(web="staged")
    install_app(StubCtx(rt), "web", choices={"auth_mode": "app"})
    assert stored(rt, "web").auth_mode == "app"
    assert login_policy.rows(rt) == {}  # the operator's explicit choice: nothing to switch later


def test_a_required_app_that_needs_a_domain_stops_the_batch_before_the_first_install(build, life):
    rt = build(web="any", base="domain_only", requires={"web": ["base"]}, domain=False)
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError, match="Base needs a domain"):
        install_app(ctx, "web", with_requires=True)
    assert stored(rt, "base") is None and stored(rt, "web") is None
    assert not [c for c in life.calls if c[0] == "dirs"]
    assert ctx.steps == []


def test_a_required_app_takes_the_fallback_and_the_choice_is_the_targets_only(build):
    rt = build(web="any", base="any", requires={"web": ["base"]}, domain=False)
    install_app(StubCtx(rt), "web", with_requires=True, choices={"exposure": "internal"}, acknowledged=ACK)
    assert (stored(rt, "base").exposure, stored(rt, "web").exposure) == ("lan", "internal")


def test_the_install_preview_shows_the_same_fallback(build):
    rt = build(web="any", other="domain_only", domain=False)
    web = preview.install_sections(rt, rt.registry.get("web"))["exposure"]
    assert (web["mode"], web["needs_domain"], web["lan_without_login"]) == ("lan", False, True)
    other = preview.install_sections(rt, rt.registry.get("other"))["exposure"]
    assert other["needs_domain"] is True and other["allowed"] == ["domain"]
    rt.settings = WITH_DOMAIN
    again = preview.install_sections(rt, rt.registry.get("web"))["exposure"]
    assert (again["mode"], again["needs_domain"], again["lan_without_login"]) == ("domain", False, False)


def test_the_network_options_of_a_new_app_use_the_fallback_exposure(build):
    rt = build(web="any", other="domain_only", domain=False)
    assert alloc.exposure_of(rt, rt.registry.get("web")) == "lan"
    assert alloc.exposure_of(rt, rt.registry.get("other")) == "domain"  # nothing to fall back to: the install refuses
    install_app(StubCtx(rt), "web", acknowledged=ACK)
    rt.settings = WITH_DOMAIN
    assert alloc.exposure_of(rt, rt.registry.get("web")) == "lan"  # the row wins once it exists


def test_a_switch_refuses_a_target_that_needs_a_domain_before_the_old_app_is_removed(build):
    """The install would refuse it only after the switch removed ``from``; the preflight says so first."""
    from stackhull.lifecycle import switch

    rt = build(web="domain_only", other="any", domain=False)
    with pytest.raises(LifecycleError, match="Web needs a domain"):
        switch._install_refusals(rt, "web")
    switch._install_refusals(rt, "other", ["other"])  # an app that falls back to lan is fine once acknowledged
    with pytest.raises(LifecycleError, match="Acknowledge the risk first"):
        switch._install_refusals(rt, "other")
    rt.settings = WITH_DOMAIN
    switch._install_refusals(rt, "web")


# -- the job asks for the acknowledgement the API asked for ------------------------------


def refused(rt, ctx, *args, **kw):
    """Run an install that must be refused for the risk; assert nothing was stored, written or run."""
    with pytest.raises(LifecycleError, match=r"^Acknowledge the risk first\. ") as exc:
        install_app(ctx, *args, **kw)
    assert ctx.steps == [] and not (rt.paths.stacks / args[0]).exists()
    assert not [c for c in rt.docker.calls if c.method.startswith("compose_")]
    return str(exc.value)


def test_a_domain_cleared_after_the_acknowledgement_asks_again_in_the_job(build):
    """The API let the install through on a domain (SSO in front, nothing to ask); the domain was cleared before the
    job ran, so the install falls back to a LAN port with no login: the job refuses it."""
    rt = build(web="any", domain=True)
    rt.settings = NO_DOMAIN
    message = refused(rt, StubCtx(rt), "web")
    assert "Web has no login of its own" in message and stored(rt, "web") is None
    install_app(StubCtx(rt), "web", acknowledged=["web"])
    assert stored(rt, "web").exposure == "lan" and stored(rt, "web").installed


def test_a_stale_lan_row_decides_the_job_placement_and_needs_the_acknowledgement(build):
    """``mark_removed`` keeps the row (and ``PUT options`` can create one): a later install lands where the row says."""
    rt = build(web="any")  # the host has a domain, and the manifest default is the domain
    records.upsert_app(rt.db, "web", options={}, exposure="lan", auth_mode="sso")
    refused(rt, StubCtx(rt), "web")
    assert stored(rt, "web").exposure == "lan" and not stored(rt, "web").installed  # the refusal left the row alone
    install_app(StubCtx(rt), "web", acknowledged=["web"])
    assert stored(rt, "web").installed
    install_app(StubCtx(rt), "web")  # an installed app is never asked again: a redeploy needs no acknowledgement


def test_an_acknowledgement_names_the_app_it_covers(build):
    rt = build(web="any", other="any", domain=False)
    refused(rt, StubCtx(rt), "web", acknowledged=["other"])
    refused(rt, StubCtx(rt), "web", acknowledged=[])
    assert stored(rt, "web") is None


def test_a_first_visitor_app_on_a_domain_with_no_sso_asks_in_the_job_too(build):
    rt = build(web="visitor")
    message = refused(rt, StubCtx(rt), "web")
    assert "Anyone on the internet who opens Web before you finish its setup becomes its admin" in message
    install_app(StubCtx(rt), "web", acknowledged=["web"])
    assert stored(rt, "web").exposure == "domain" and stored(rt, "web").installed


def test_an_app_behind_sso_on_a_domain_asks_nothing(build):
    rt = build(web="any")
    install_app(StubCtx(rt), "web")  # the fixture manifest has SSO in front on its domain
    assert stored(rt, "web").exposure == "domain" and stored(rt, "web").installed


def test_the_required_apps_of_an_install_are_asked_about_before_the_first_one_is_installed(build, life):
    """``with_requires`` installs ``base`` first: its risk is checked over the whole plan, before any write."""
    rt = build(web="any", base="any", requires={"web": ["base"]}, domain=False)
    ctx = StubCtx(rt)
    message = refused(rt, ctx, "web", with_requires=True, acknowledged=["web"])
    assert "Base has no login of its own" in message
    assert stored(rt, "base") is None and stored(rt, "web") is None
    assert not [c for c in life.calls if c[0] == "dirs"]
    install_app(StubCtx(rt), "web", with_requires=True, acknowledged=["web", "base"])
    assert stored(rt, "base").installed and stored(rt, "web").installed


def test_the_managers_own_proxy_is_a_system_install_that_is_never_asked(build):
    """``edge._bring_up`` installs Traefik (a LAN port, no login of its own) with no operator in the loop."""
    assert SYSTEM_INSTALLS == {edge.TRAEFIK}
    rt = build(traefik="any", web="any", domain=False)
    install_app(StubCtx(rt), edge.TRAEFIK)  # no acknowledgement, and none needed
    assert stored(rt, edge.TRAEFIK).installed
    with pytest.raises(LifecycleError, match=r"^Acknowledge the risk first\. "):
        install_app(StubCtx(rt), "web")  # any other app on the same LAN port is asked
