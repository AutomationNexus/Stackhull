"""A certificate-assigned Homepage is allowed on, and linked to, the host the edge answers on.

The edge routes an app on its certificate's base domain first (``lifecycle.edge.app_fqdn``). ``app.fqdn`` (so
``HOMEPAGE_ALLOWED_HOSTS``), the installed-apps view and the tile hrefs must read that same domain, else Homepage
answers 400 on every request. The render goes through the real ``redeploy._prepare``.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx, make_runtime

from stackhull.apps.registry import Registry
from stackhull.certs.store import CertStore
from stackhull.lifecycle import alloc, options, records, redeploy
from stackhull.lifecycle.edge import app_fqdn, route_domain
from stackhull.lifecycle.hookctx import _installed_views


def digest(image, tag):
    return "sha256:" + hashlib.sha256(f"{image}:{tag}".encode()).hexdigest()


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    (tmp_path / "apps").mkdir()
    rt = make_runtime(state_dir, tmp_path / "apps")
    rt.registry = Registry.load()
    rt.images = SimpleNamespace(resolve=lambda image, tag: SimpleNamespace(digest=digest(image, tag)))
    for k, v in (("config_root", str(tmp_path / "cfg")), ("data_root", str(tmp_path / "data"))):
        object.__setattr__(rt.settings.paths, k, v)  # native paths are not POSIX on Windows
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    records.upsert_app(rt.db, "homepage", options={}, exposure="domain", auth_mode="sso")
    records.mark_installed(rt.db, "homepage", 1)
    yield rt
    rt.db.close()


def allowed_hosts(rt):
    """Render Homepage through the real ``_prepare`` and return the compose ``HOMEPAGE_ALLOWED_HOSTS`` value."""
    m = rt.registry.get("homepage")
    app, active = records.get_app(rt.db, "homepage"), records.active_deployment(rt.db, "homepage")
    redeploy._prepare(StubCtx(rt), m, app, active, alloc.allocate_app(rt, m, app.options, app.exposure))
    compose = yaml.safe_load((rt.paths.stacks / "homepage" / "compose.yml").read_text(encoding="utf-8"))
    return compose["services"]["homepage"]["environment"]["HOMEPAGE_ALLOWED_HOSTS"]


def assign(rt, base="apps.example.org"):
    store = CertStore(rt)
    store.add("apps", base, challenge="http01")
    store.assign("homepage", "apps")


def deploy(rt):
    """Render through the real ``_prepare`` and make the result the active deployment (a redeploy, then activate)."""
    m, app = rt.registry.get("homepage"), records.get_app(rt.db, "homepage")
    active = records.active_deployment(rt.db, "homepage")
    _, dep_id = redeploy._prepare(StubCtx(rt), m, app, active, alloc.allocate_app(rt, m, app.options, app.exposure))
    if dep_id is not None:  # a changed render inserted a pending row; a reused one did not
        records.activate(rt.db, dep_id)


def test_without_an_assignment_the_hosts_are_on_edge_domain(rt):
    assert allowed_hosts(rt) == "homepage.example.com,homepage.example.com:443,homepage:3000"
    assert route_domain(rt, "homepage") == "example.com"


def test_a_certificate_assigned_homepage_is_allowed_on_the_certificates_base_domain(rt):
    assign(rt)
    hosts = allowed_hosts(rt)
    assert hosts == "homepage.apps.example.org,homepage.apps.example.org:443,homepage:3000"
    assert "example.com" not in hosts  # the edge no longer answers there, so a name on it would 400 every request


def test_the_installed_view_and_the_edge_name_the_same_host(rt):
    assign(rt)
    (view,) = _installed_views(rt)
    assert view.fqdn == app_fqdn(rt, rt.registry.get("homepage")) == "homepage.apps.example.org"
    assert view.url == "https://homepage.apps.example.org"  # the tile href of an app on the certificate's domain


def test_an_https_port_other_than_443_follows_the_route_host_too(rt):
    assign(rt)
    object.__setattr__(rt.settings.edge, "https_port", 8443)
    (view,) = _installed_views(rt)
    assert view.url == "https://homepage.apps.example.org:8443"
    assert allowed_hosts(rt) == "homepage.apps.example.org,homepage.apps.example.org:8443,homepage:3000"


def test_a_domain_app_on_a_certificate_needs_no_edge_domain(rt):
    assign(rt)
    object.__setattr__(rt.settings.edge, "domain", None)  # the certificate's base domain still names the route
    assert route_domain(rt, "homepage") == "apps.example.org"
    assert _installed_views(rt)[0].url == "https://homepage.apps.example.org"


def test_a_redeploy_onto_a_certificate_leaves_no_pending_options(rt):
    """The dry render follows the certificate's base domain, so nothing stays undeployed."""
    m = rt.registry.get("homepage")
    deploy(rt)  # the running deployment, on edge.domain
    assert options.has_pending(rt, m) is False
    assign(rt)
    deploy(rt)  # the real redeploy; its render hash now carries the certificate's base domain
    assert options.has_pending(rt, m) is False  # a dry render on edge.domain would never match, so 409 forever
