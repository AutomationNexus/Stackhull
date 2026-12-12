"""Where a new install lives with no domain (the LAN fallback, "needs a domain", the no-login warning).

The set tests run over EVERY bundled manifest and guard the sets: an app that changes one of them must update the
test on purpose. The install side is in test_install_exposure.py.
"""

from __future__ import annotations

import textwrap

import pytest
import yaml
from _render_helpers import SETTINGS, settings

from stackhull.apps.manifest import ManifestError, parse_manifest
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle import exposure_default as ed

NO_DOMAIN = Settings.model_validate({**SETTINGS, "edge": {}})
WITH_DOMAIN = settings()

# The sets the default rule yields over the bundled catalog (no domain). A new app that changes one fails these tests
# until the set is updated on purpose.
# an app with no login of its own no longer allows a LAN port, so with no domain it needs one
NEEDS_DOMAIN = {"stalwart", "vaultwarden", "snappymail", "chrome", "firefox", "heimdall", "maintainerr", "threadfin",
                "cleanuparr", "homepage", "prometheus", "loki", "alloy"}
LAN_WITHOUT_LOGIN: set[str] = set()
SKIP_WITHOUT_DOMAIN = NEEDS_DOMAIN

BASE = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/demo
    runs_as: image
    web_port: 8080
exposure: { default: domain, allowed: [internal, lan, domain] }
health: { http: { container: main, port: 8080, path: /, expect: [200] }, timeout: 30 }
"""


def make(**over):
    data = yaml.safe_load(textwrap.dedent(BASE))
    data.update(over)
    return data


def manifest(**over):
    return parse_manifest(yaml.safe_dump(make(**over)), "demo/app.yml")


def exposure(default="domain", allowed=("internal", "lan", "domain"), **extra):
    return {"default": default, "allowed": list(allowed), **extra}


@pytest.fixture(scope="module")
def bundled():
    return {m.id: m for m in Registry.load().all()}


# -- the rule ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "want"),
    [
        (exposure(), "lan"),  # a domain default falls back to LAN
        (exposure(allowed=("internal", "domain")), None),  # LAN is not allowed: needs a domain
        (exposure(allowed=("domain",)), None),
        (exposure(needs_https=True), None),  # a LAN port is plain http
        (exposure("lan", ("lan", "domain")), "lan"),  # a lan default is unchanged
        (exposure("internal", ("internal", "domain")), "internal"),  # so is an internal one
    ],
)
def test_no_domain_rule(spec, want):
    m = manifest(exposure=spec)
    assert ed.install_exposure(m, NO_DOMAIN) == want
    assert ed.needs_domain(m, NO_DOMAIN) is (want is None)


@pytest.mark.parametrize("spec", [
    exposure(), exposure(allowed=("domain",)), exposure(needs_https=True), exposure("lan", ("lan", "domain")),
    exposure("internal", ("internal", "domain")),
])
def test_with_a_domain_the_manifest_default_stands(spec):
    m = manifest(exposure=spec)
    assert ed.install_exposure(m, WITH_DOMAIN) == m.exposure.default
    assert not ed.needs_domain(m, WITH_DOMAIN)


def test_a_skipped_domain_is_no_domain():
    skipped = Settings.model_validate({**SETTINGS, "edge": {"domain_skipped": True}})
    assert ed.install_exposure(manifest(), skipped) == "lan"


def test_lan_without_login_is_a_lan_port_of_an_app_with_no_login():
    plain, login = manifest(), manifest(own_login=True, login_check="hook")
    assert ed.lan_without_login(plain, "lan") and not ed.lan_without_login(login, "lan")
    assert not ed.lan_without_login(plain, "domain") and not ed.lan_without_login(plain, "internal")
    assert not ed.lan_without_login(plain, None)


def test_needs_https_with_a_lan_default_is_refused():
    with pytest.raises(ManifestError, match="needs_https cannot go with a lan default"):
        manifest(exposure=exposure("lan", ("lan", "domain"), needs_https=True))
    assert manifest(exposure=exposure(needs_https=True)).exposure.needs_https is True  # fine with a domain default
    assert manifest().exposure.needs_https is False


# -- over every bundled manifest -----------------------------------------------------------------


def test_the_needs_a_domain_set(bundled):
    assert {i for i, m in bundled.items() if ed.needs_domain(m, NO_DOMAIN)} == NEEDS_DOMAIN


def test_the_reasons_behind_the_needs_a_domain_set(bundled):
    """Stalwart allows only domain, chrome and firefox allow no lan, vaultwarden and snappymail need https.

    an app with no login of its own has no LAN placement either, so with no domain it needs one too.
    """
    assert bundled["stalwart"].exposure.allowed == ("domain",)
    for app in ("chrome", "firefox"):
        assert "lan" not in bundled[app].exposure.allowed
    for app in ("heimdall", "maintainerr", "threadfin", "homepage"):
        assert "lan" not in bundled[app].exposure.allowed and not bundled[app].own_login
    vw = bundled["vaultwarden"].exposure
    assert "lan" in vw.allowed and vw.needs_https and vw.default == "domain"
    sm = bundled["snappymail"].exposure  # its secure-only session cookie is never sent back over a LAN port
    assert "lan" in sm.allowed and sm.needs_https and sm.default == "domain"


def test_the_lan_without_login_set(bundled):
    """The builtin traefik is left out: its LAN exposure is the edge itself (its dashboard is off)."""
    found = {i for i, m in bundled.items()
             if m.group != "builtin" and ed.lan_without_login(m, ed.install_exposure(m, NO_DOMAIN))}  # fmt: skip
    assert found == LAN_WITHOUT_LOGIN
    builtin = {i for i, m in bundled.items()
               if m.group == "builtin" and ed.lan_without_login(m, ed.install_exposure(m, NO_DOMAIN))}  # fmt: skip
    assert builtin == {"traefik"}


def test_the_skip_without_domain_set_is_the_needs_a_domain_set(bundled):
    found = {i for i, m in bundled.items() if ed.skip_without_domain(m, NO_DOMAIN, bundled)}
    assert found == SKIP_WITHOUT_DOMAIN == NEEDS_DOMAIN


def test_snappymail_prefers_a_provider_that_needs_a_domain(bundled):
    prefer = [c.prefer for c in bundled["snappymail"].consumes if c.prefer]
    assert prefer == [("stalwart",)]
    assert ed.needs_domain(bundled["snappymail"], NO_DOMAIN)  # it needs https itself, so it needs a domain too


def test_an_app_that_prefers_a_provider_needing_a_domain_is_skipped_but_not_refused(bundled):
    """The preferred-provider rule on its own: no bundled app is left that only prefers a provider."""
    m = manifest(consumes=[{"capability": "mail-server", "need": "optional", "cardinality": "one",
                            "prefer": ["stalwart"]}])  # fmt: skip
    assert not ed.needs_domain(m, NO_DOMAIN)  # it can be ticked by hand
    assert ed.skip_without_domain(m, NO_DOMAIN, {"stalwart": bundled["stalwart"]})
    assert not ed.skip_without_domain(m, NO_DOMAIN, {})  # a provider it does not know is not assumed to need one
    assert not ed.skip_without_domain(m, WITH_DOMAIN, {"stalwart": bundled["stalwart"]})


def test_with_a_domain_every_app_gets_its_manifest_default(bundled):
    for app_id, m in bundled.items():
        assert ed.install_exposure(m, WITH_DOMAIN) == m.exposure.default, app_id
        assert not ed.skip_without_domain(m, WITH_DOMAIN, bundled), app_id


def test_with_no_domain_only_a_domain_default_changes(bundled):
    for app_id, m in bundled.items():
        got = ed.install_exposure(m, NO_DOMAIN)
        if m.exposure.default != "domain":
            assert got == m.exposure.default, app_id
        else:
            assert got in ("lan", None), app_id


def test_a_fallback_lan_app_is_never_a_needs_https_app(bundled):
    for app_id, m in bundled.items():
        if ed.install_exposure(m, NO_DOMAIN) == "lan" and m.exposure.default == "domain":
            assert "lan" in m.exposure.allowed and not m.exposure.needs_https, app_id


def test_the_new_defaults(bundled):
    for app_id in ("plex", "grafana", "jellyfin"):
        assert bundled[app_id].exposure.default == "domain", app_id
        assert ed.install_exposure(bundled[app_id], NO_DOMAIN) == "lan"  # still reachable with no domain


def test_the_monitoring_apps_default_to_a_signed_in_domain_page(bundled):
    """Prometheus, Loki and Alloy have no login of their own: the domain behind the sign-in, or internal on request."""
    for app_id in ("prometheus", "loki", "alloy"):
        m = bundled[app_id]
        assert (m.exposure.default, m.exposure.allowed) == ("domain", ("internal", "domain")), app_id
        assert m.auth.default == "sso" and m.auth_allowed == ("sso",) and not m.own_login, app_id
        assert ed.install_exposure(m, NO_DOMAIN) is None, app_id  # no LAN placement to fall back to
