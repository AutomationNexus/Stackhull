"""WP-261c, WP-261g: the risks of a new install (one function, one sentence each) and the manifest flag behind them."""

from __future__ import annotations

import textwrap
from types import SimpleNamespace
from typing import get_args

import pytest
import yaml
from _custom_helpers import definition
from pydantic import ValidationError

from stackhull.apps import custom
from stackhull.apps.manifest import ManifestError, parse_manifest
from stackhull.apps.registry import Registry
from stackhull.lifecycle import exposure_default as ed

# no preseeded admin, first visitor wins; better-ccflare joined later (open until its first key)
FIRST_VISITOR_ADMIN = {"uptime-kuma", "wizarr", "seerr", "better-ccflare"}
# WP-261i moved heimdall, maintainerr and threadfin to internal/domain: an app with a web port and no login of its own
# may not allow a LAN port, so an install without a domain cannot land them where the Stackhull sign-in is skipped
NO_LOGIN_ON_A_LAN_PORT = set()  # only traefik still allows a LAN port, and it serves no web UI of its own
NEEDS_HTTPS_ON_A_LAN_PORT = {"snappymail", "vaultwarden"}


def fake(*, own_login=True, first=False, https=False, app_id="demo", name="Demo"):
    """Return the few manifest fields ``lan_risks`` reads."""
    return SimpleNamespace(id=app_id, name=name, own_login=own_login, first_visitor_admin=first,
                           exposure=SimpleNamespace(needs_https=https))  # fmt: skip


@pytest.fixture(scope="module")
def catalog():
    return {m.id: m for m in Registry.load().all()}


# -- the function ----------------------------------------------------------------------------------


def test_the_risk_codes_are_the_api_literal():
    assert set(get_args(ed.LanRisk)) == set(ed.RISK_CODES) and len(ed.RISK_CODES) == 4


@pytest.mark.parametrize("exposure", ["domain", "internal", None])
def test_only_a_lan_port_has_risks_unless_a_domain_has_no_sso_in_front(exposure):
    assert ed.exposure_risks(fake(own_login=False, first=True, https=True), exposure) == ()  # no auth mode said: no risk
    assert ed.exposure_risks(fake(first=True), exposure, "sso") == ()  # SSO in front of it


def test_a_domain_with_no_sso_in_front_has_the_first_visitor_risk_only():
    """WP-261g: whoever opens a first-visitor app on a domain with ``auth: app`` first takes control, anywhere."""
    assert ed.exposure_risks(fake(first=True), "domain", "app") == ("first_visitor_admin",)
    assert ed.exposure_risks(fake(first=True, https=True, own_login=False), "domain", "app") == ("first_visitor_admin",)
    assert ed.exposure_risks(fake(first=False), "domain", "app") == ()  # an own login that has no first-visitor window
    for mode in ("sso", "sso+bypass", None):
        assert ed.exposure_risks(fake(first=True), "domain", mode) == ()
    assert ed.exposure_risks(fake(first=True), "internal", "app") == ()
    assert ed.exposure_risks(fake(first=True), None, "app") == ()


@pytest.mark.parametrize(
    ("kwargs", "codes"),
    [
        ({}, ()),
        ({"own_login": False}, ("no_login",)),
        ({"first": True}, ("first_visitor_admin",)),
        ({"https": True}, ("needs_https",)),
        ({"own_login": False, "https": True}, ("no_login", "needs_https")),
        ({"first": True, "https": True}, ("first_visitor_admin", "needs_https")),
        ({"own_login": False, "first": True, "https": True}, ("no_login", "first_visitor_admin", "needs_https")),
    ],
)
def test_a_lan_port_has_the_risks_of_the_manifest_in_a_fixed_order(kwargs, codes):
    assert ed.exposure_risks(fake(**kwargs), "lan") == codes


def test_lan_without_login_is_the_no_login_risk():
    assert ed.lan_without_login(fake(own_login=False), "lan") is True
    assert ed.lan_without_login(fake(own_login=False), "domain") is False
    assert ed.lan_without_login(fake(own_login=False, first=True), "domain") is False  # a domain has no no_login risk
    assert ed.lan_without_login(fake(first=True, https=True), "lan") is False  # a login of its own, risks of another kind


def test_a_manifest_without_the_flag_has_no_first_visitor_risk():
    """A custom app (or any object that predates the flag) is read as ``False``."""
    m = SimpleNamespace(own_login=True, exposure=SimpleNamespace(needs_https=False))
    assert ed.exposure_risks(m, "lan") == ()


# -- the sentences ---------------------------------------------------------------------------------


def test_each_risk_has_one_sentence_that_names_the_app_and_the_cure():
    m = fake(name="Demo")
    said = {code: ed.risk_message(m, code) for code in ("no_login", "first_visitor_admin", "needs_https")}
    assert len(set(said.values())) == 3 and all("Demo" in s and s.endswith(".") for s in said.values())
    assert "no login of its own" in said["no_login"] and "anyone on your network" in said["no_login"]
    assert "own login is not set up yet" in said["first_visitor_admin"] and "whoever opens it first takes control" in said["first_visitor_admin"]
    assert "set it up right after the install" in said["first_visitor_admin"]
    assert "needs https" in said["needs_https"] and "set a domain" in said["needs_https"]
    # WP-323a: the landing that closes host ports names them, and says which one cannot work while internal
    closed = ed.risk_message(m, "internal_ports_closed", "internal", ports=[SimpleNamespace(host_port=8096, proto="tcp")])
    assert "8096/tcp" in closed and "Demo" in closed and closed.endswith(".")


def test_the_first_visitor_sentence_on_a_domain_says_the_internet_and_what_to_do():
    m = fake(name="Demo")
    said = ed.risk_message(m, "first_visitor_admin", "domain")
    assert said == ("Anyone on the internet who opens Demo before you finish its setup becomes its admin. "
                    "Finish setup right after install.")  # fmt: skip
    assert said != ed.risk_message(m, "first_visitor_admin", "lan") == ed.risk_message(m, "first_visitor_admin")


def test_an_unknown_risk_has_no_sentence():
    with pytest.raises(ValueError, match="unknown risk"):
        ed.risk_message(fake(), "bogus")


def test_risk_messages_are_the_sentence_of_each_risk_on_the_exposure():
    m = fake(own_login=False, https=True)
    assert ed.risk_messages(m, "lan") == {c: ed.risk_message(m, c) for c in ("no_login", "needs_https")}
    assert ed.risk_messages(m, "domain") == {} and ed.risk_messages(m, None) == {}
    first = fake(first=True)
    assert ed.risk_messages(first, "domain", "app") == {"first_visitor_admin": ed.risk_message(first, "first_visitor_admin", "domain")}
    assert ed.risk_messages(first, "domain", "sso") == {}


# -- the acknowledgement ---------------------------------------------------------------------------


def test_a_risky_row_without_an_acknowledgement_is_refused_with_the_apps_risks_and_sentences():
    a, b = fake(own_login=False, app_id="a", name="Alpha"), fake(first=True, https=True, app_id="b", name="Beta")
    with pytest.raises(ed.LanRiskUnacknowledged) as exc:
        ed.require_acknowledged([(a, "lan", None, None), (b, "lan", None, None)], [], settings=SimpleNamespace())
    e = exc.value
    assert e.apps == ["a", "b"] and e.risks == {"a": ["no_login"], "b": ["first_visitor_admin", "needs_https"]}
    assert e.messages["a"] == {"no_login": ed.risk_message(a, "no_login")}
    assert set(e.messages["b"]) == {"first_visitor_admin", "needs_https"}
    assert str(e).startswith("Acknowledge the risk first. ") and "Alpha has no login" in str(e) and "Beta needs https" in str(e)


def test_only_the_apps_not_acknowledged_are_named():
    a, b = fake(own_login=False, app_id="a"), fake(own_login=False, app_id="b")
    with pytest.raises(ed.LanRiskUnacknowledged) as exc:
        ed.require_acknowledged([(a, "lan", None, None), (b, "lan", None, None)], ["a"], settings=SimpleNamespace())
    assert exc.value.apps == ["b"]
    ed.require_acknowledged([(a, "lan", None, None), (b, "lan", None, None)], ["a", "b"],
                            settings=SimpleNamespace())  # all of them: no error  # fmt: skip


def test_an_acknowledgement_for_an_app_with_no_risk_or_not_in_the_request_is_ignored():
    risky, safe = fake(own_login=False, app_id="risky"), fake(app_id="safe")
    ed.require_acknowledged([(safe, "lan", None, None), (risky, "domain", None, None)], [],
                            settings=SimpleNamespace())  # no risk on either placement  # fmt: skip
    ed.require_acknowledged([(safe, "lan", None, None)], ["safe", "risky", "nowhere"], settings=SimpleNamespace())
    with pytest.raises(ed.LanRiskUnacknowledged):
        ed.require_acknowledged([(risky, "lan", None, None)], ["safe", "nowhere"],
                                settings=SimpleNamespace())  # an acknowledgement does not move to another app  # fmt: skip


def test_no_rows_need_nothing():
    ed.require_acknowledged([], [], settings=SimpleNamespace())


def test_a_domain_with_no_sso_is_refused_with_the_domain_sentence_until_acknowledged():
    m = fake(first=True, app_id="seerr", name="Seerr")
    with pytest.raises(ed.LanRiskUnacknowledged) as exc:
        ed.require_acknowledged([(m, "domain", "app", None)], [], settings=SimpleNamespace())
    assert exc.value.apps == ["seerr"] and exc.value.risks == {"seerr": ["first_visitor_admin"]}
    assert exc.value.messages == {"seerr": {"first_visitor_admin": ed.risk_message(m, "first_visitor_admin", "domain")}}
    assert "Anyone on the internet who opens Seerr" in str(exc.value)
    ed.require_acknowledged([(m, "domain", "app", None)], ["seerr"], settings=SimpleNamespace())
    ed.require_acknowledged([(m, "domain", "sso", None)], [], settings=SimpleNamespace())  # SSO: nothing to ask


# -- where a first install lands -------------------------------------------------------------------


def placed(*, default="domain", domain="example.com", allowed=("internal", "lan", "domain"), https=False, auth="sso"):
    """Return ``(manifest, settings)`` for ``placement``: the few fields it reads."""
    m = SimpleNamespace(exposure=SimpleNamespace(default=default, allowed=list(allowed), needs_https=https),
                        auth=SimpleNamespace(default=auth), effective_auth_mode=lambda stored: stored)
    return m, SimpleNamespace(edge=SimpleNamespace(domain=domain))


def row(exposure, auth_mode):
    return SimpleNamespace(exposure=exposure, auth_mode=auth_mode)


def test_the_placement_takes_the_choice_then_the_stored_row_then_the_install_default():
    m, s = placed(auth="app")
    assert ed.placement(m, s, None, None) == ("domain", "app", {})  # nothing stored, nothing chosen: the manifest's
    assert ed.placement(m, s, None, {"exposure": "lan", "auth_mode": "sso"}) == ("lan", "sso", {})
    assert ed.placement(m, s, row("lan", "sso"), None) == ("lan", "sso", {})  # a stale row still decides
    assert ed.placement(m, s, row("lan", "sso"), {"exposure": "domain"}) == ("domain", "sso", {})  # the choice wins
    assert ed.placement(m, s, row("lan", "sso"), {"auth_mode": "app"}) == ("lan", "app", {})
    # WP-323a: the third element is the merge the install will store, so the risk gate judges the ports it would publish
    assert ed.placement(m, s, row("lan", "sso"), {"options": {"network": {"binds": []}}}) == \
        ("lan", "sso", {"network": {"binds": []}})  # fmt: skip


def test_the_placement_with_no_domain_is_the_lan_fallback_or_none():
    m, s = placed(domain="")
    assert ed.placement(m, s, None, None) == ("lan", "sso", {})  # the domain was cleared after the acknowledgement
    https, s = placed(domain="", https=True)
    assert ed.placement(https, s, None, None)[0] is None  # needs a domain: no placement
    assert ed.placement(https, s, row("lan", "sso"), None)[0] == "lan"  # a stored row is not "needs a domain"


def test_domain_risk_messages_are_those_of_an_app_that_can_use_its_own_login(catalog):
    assert set(catalog["seerr"].auth_allowed) == {"app", "sso"}  # D1 stages it; "app" stays a real choice
    assert set(ed.domain_risk_messages(catalog["seerr"])) == {"first_visitor_admin"}
    assert set(ed.domain_risk_messages(catalog["uptime-kuma"])) == {"first_visitor_admin"}  # when its login is switched on
    assert ed.domain_risk_messages(catalog["grafana"]) == {} and ed.domain_risk_messages(catalog["heimdall"]) == {}


# -- the manifest flag and the catalog -------------------------------------------------------------

BASE = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main:
    image: lscr.io/linuxserver/demo
    runs_as: lsio
    web_port: 80
    mounts:
      - { kind: config, subpath: config, target: /config }
exposure: { default: domain, allowed: [internal, lan, domain] }
health: { http: { container: main, port: 80, path: /, expect: [200, "3xx"] }, timeout: 120 }
"""


def parsed(**over):
    data = yaml.safe_load(textwrap.dedent(BASE))
    data.update(over)
    return parse_manifest(yaml.safe_dump(data))


def test_the_flag_defaults_to_false_and_is_read_from_the_manifest():
    assert parsed().first_visitor_admin is False
    assert parsed(own_login=True, login_check="hook", first_visitor_admin=True).first_visitor_admin is True


def test_the_flag_needs_a_login_of_its_own():
    """An app with no login has no administrator to hand to the first visitor: it is ``no_login`` instead."""
    with pytest.raises(ManifestError, match="first_visitor_admin: needs own_login: true"):
        parsed(first_visitor_admin=True)


def test_a_custom_app_never_carries_the_flag_and_the_form_cannot_say_it():
    """The form has no such field (``extra="forbid"``): a custom app with a login of its own is not first-visitor."""
    d = definition(own_login=True, login_check={"path": "/login", "expect": [200]}, auth="app")
    m = custom.to_manifest(d)
    assert m.own_login is True and m.first_visitor_admin is False
    assert ed.exposure_risks(m, "lan") == ()
    with pytest.raises(ValidationError):
        definition(first_visitor_admin=True)
    assert ed.exposure_risks(custom.to_manifest(definition()), "lan") == ("no_login",)  # no login of its own: the other risk


def test_the_flag_is_set_on_the_reviewed_apps_only(catalog):
    assert {i for i, m in catalog.items() if m.first_visitor_admin} == FIRST_VISITOR_ADMIN
    assert all(catalog[i].own_login for i in FIRST_VISITOR_ADMIN)


def test_the_apps_on_a_risky_domain_default_are_the_ones_with_no_sso_in_front(catalog):
    """WP-261g: Seerr and Wizarr have no Stackhull sign-in (``auth: app``), so on their default domain the first visitor is admin.

    WP-261i: a new install of a login-policy app renders its SSO mode first (``install_auth_mode``), so Uptime Kuma and
    better-ccflare, which default to ``app``, need no acknowledgement on the domain: the Stackhull sign-in stands in front.
    """
    by_default = {i for i, m in catalog.items() if ed.exposure_risks(m, "domain", m.install_auth_mode)}
    assert by_default == set()  # D1: Seerr, Wizarr and Autobrr start behind the Stackhull sign-in on a first install
    assert {i for i, m in catalog.items() if ed.exposure_risks(m, "domain", "sso")} == set()  # behind SSO: none
    # an app whose login can be switched on has the risk once it is: Uptime Kuma and better-ccflare
    assert {i for i, m in catalog.items() if ed.exposure_risks(m, "domain", "app")} == FIRST_VISITOR_ADMIN


def test_the_apps_that_can_land_on_a_risky_lan_port_are_the_reviewed_ones(catalog):
    risky = {i: ed.exposure_risks(m, "lan") for i, m in catalog.items() if "lan" in m.exposure.allowed and ed.exposure_risks(m, "lan")}
    assert {i for i, codes in risky.items() if "no_login" in codes} == NO_LOGIN_ON_A_LAN_PORT | {"traefik"}
    # WP-261i: the three apps with no login of their own no longer allow a LAN port at all
    assert all("lan" not in catalog[i].exposure.allowed for i in ("heimdall", "maintainerr", "threadfin"))
    assert {i for i, codes in risky.items() if "first_visitor_admin" in codes} == FIRST_VISITOR_ADMIN
    assert {i for i, codes in risky.items() if "needs_https" in codes} == NEEDS_HTTPS_ON_A_LAN_PORT
    assert all(len(codes) == 1 for codes in risky.values())  # no bundled app has two risks today
