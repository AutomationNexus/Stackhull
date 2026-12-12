"""Every servarr hook turns on the forms login for all addresses, never only for local ones.

``DisabledForLocalAddresses`` lets any request from a proxy-like source address in without a login, which is what the
StackHull sign-in hands it. The configure hook of each app must therefore leave ``authenticationRequired`` at ``enabled``.
Every fake starts from the app's own default (``none``/``disabledForLocalAddresses``), so each run proves the change.
"""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx

SERVARR = ("sonarr", "radarr", "whisparr", "lidarr", "prowlarr")


@pytest.mark.parametrize("app", SERVARR)
def test_configure_requires_the_forms_login_for_every_address(pilot, app):
    env = pilot(app)
    fake = getattr(env, app)
    assert fake.host["authenticationRequired"] == "disabledForLocalAddresses"  # the app's own default
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install")
    assert res.ok, res.message
    assert fake.host["authenticationRequired"] == "enabled"
    assert fake.host["authenticationMethod"] == "forms" and fake.host["username"] == "admin"


@pytest.mark.parametrize("app", SERVARR)
def test_an_operator_login_already_on_is_kept_but_the_required_flag_stays_enabled(pilot, app):
    env = pilot(app)
    fake = getattr(env, app)
    fake.host.update(authenticationMethod="forms", authenticationRequired="enabled", username="operator")
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install")
    assert res.ok, res.message
    assert fake.host["authenticationRequired"] == "enabled" and fake.host["username"] == "operator"
    assert fake.host_puts == []  # its own login stays: nothing was written


@pytest.mark.parametrize("app", SERVARR)
@pytest.mark.parametrize("stage", [None, "rotate"])
def test_external_authentication_is_never_rewritten(pilot, app, stage):
    env = pilot(app)
    fake = getattr(env, app)
    fake.host.update(authenticationMethod="external", authenticationRequired="enabled", username="")
    extra = {"stage": stage} if stage else {}
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install", **extra)
    assert res.ok, res.message
    assert fake.host_puts == []  # the operator's own proxy answers for the app: no PUT at all
    assert fake.host["authenticationMethod"] == "external" and fake.host["username"] == ""


@pytest.mark.parametrize("app", SERVARR)
@pytest.mark.parametrize("stage", [None, "rotate"])
def test_an_oidc_login_is_never_overwritten(pilot, app, stage):
    env = pilot(app)
    fake = getattr(env, app)
    env.rt.secrets.generate(f"{app}.ui_password", kind="password", owner_app=app)  # an unconfirmed value
    fake.host.update(authenticationMethod="oidc", authenticationRequired="enabled", username="",
                     oidcClientSecret="idp-client-secret")
    extra = {"stage": stage} if stage else {}
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install", **extra)
    assert res.ok, res.message
    assert fake.host_puts == []  # the IdP login and its client secret are the operator's: no PUT at all
    assert fake.host["authenticationMethod"] == "oidc" and fake.host["oidcClientSecret"] == "idp-client-secret"
    assert env.rt.secrets.meta(f"{app}.ui_password").in_use is False  # recorded as kept, never the app's password


@pytest.mark.parametrize("app", SERVARR)
@pytest.mark.parametrize("method", ["forms", "basic"])
def test_an_operator_login_keeps_its_method_and_credentials_but_must_require_every_address(pilot, app, method):
    env = pilot(app)
    fake = getattr(env, app)
    fake.host.update(authenticationMethod=method, authenticationRequired="disabledForLocalAddresses", username="operator")
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install")
    assert res.ok, res.message
    (put,) = fake.host_puts  # one PUT, and it only brings the required flag to enabled
    assert put["authenticationMethod"] == method and put["username"] == "operator"
    assert "passwordConfirmation" not in put and put["authenticationRequired"] == "enabled"
    assert fake.host["authenticationRequired"] == "enabled" and fake.host["username"] == "operator"


@pytest.mark.parametrize("app", SERVARR)
def test_a_basic_login_with_no_username_is_replaced_by_the_forms_login(pilot, app):
    env = pilot(app)
    fake = getattr(env, app)
    fake.host.update(authenticationMethod="basic", authenticationRequired="enabled", username="")
    res = hookctx.run_phase(LinkCtx(env.rt), app, "configure", mode="install")
    assert res.ok, res.message
    assert fake.host["authenticationMethod"] == "forms" and fake.host["username"] == "admin"
    assert fake.host["authenticationRequired"] == "enabled"
