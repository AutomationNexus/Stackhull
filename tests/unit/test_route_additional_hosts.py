"""WP-30a: ``routes.http.additional_hosts`` (schema, registry and install checks)."""

from __future__ import annotations

import pytest

from stackhull.apps.manifest import ManifestError, parse_manifest
from stackhull.apps.registry import Registry, RegistryError
from stackhull.render.traefik import app_hosts

TEMPLATE = """
id: {id}
name: X
group: manage
manifest_version: 1
containers:
  main: {{ image: example.com/x, tag: "1", runs_as: image, web_port: 80 }}
exposure: {{ default: lan, allowed: [lan] }}
health: {{ tcp: {{ container: main, port: 80 }} }}
routes: {{ http: {{ port: 80, host: {host}, additional_hosts: {extra} }} }}
"""


def manifest(app_id="alpha", host="alpha", extra="[mail]"):
    return parse_manifest(TEMPLATE.format(id=app_id, host=host, extra=extra), f"{app_id}/app.yml")


def test_app_hosts_lists_the_route_host_then_the_extras():
    assert app_hosts(manifest(extra="[mail, autodiscover]")) == ["alpha", "mail", "autodiscover"]


@pytest.mark.parametrize("bad", ["[Mail]", "[a.b]", "[-x]", "[mail, mail]", "['']"])
def test_a_bad_or_duplicate_label_is_refused(bad):
    with pytest.raises(ManifestError):
        manifest(extra=bad)


def test_the_bundled_stalwart_declares_its_hosts():
    stalwart = Registry.load().get("stalwart")
    assert app_hosts(stalwart) == ["stalwart", "mail", "autodiscover", "autoconfig", "mta-sts"]


def problems(*manifests):
    return list(Registry._host_problems({m.id: m for m in manifests}))


def test_a_label_two_apps_share_is_a_registry_problem():
    out = problems(manifest("alpha", "alpha", "[mail]"), manifest("beta", "beta", "[mail]"))
    assert out == ["beta: host 'mail' is already used by alpha"]


def test_an_extra_label_equal_to_another_apps_host_is_a_problem():
    out = problems(manifest("alpha", "alpha", "[beta]"), manifest("beta", "beta", "[]"))
    assert out == ["beta: host 'beta' is already used by alpha"]


def test_the_panel_host_is_reserved():
    assert problems(manifest("alpha", "alpha", "[cs]")) == ["alpha: host 'cs' is already used by the panel"]


def test_with_fixtures_rejects_a_clash_with_a_bundled_app():
    reg = Registry.load()
    with pytest.raises(RegistryError, match="zeta: host 'mail' is already used by stalwart"):
        reg.with_fixtures({"zeta": manifest("zeta", "zeta", "[mail]")}, {})


def test_install_refuses_a_host_an_installed_app_or_the_panel_owns(state_dir):
    from types import SimpleNamespace

    from _lifecycle_helpers import make_runtime
    from _links_helpers import install

    from stackhull.lifecycle import install as lc
    from stackhull.lifecycle.redeploy import LifecycleError

    bundled = Registry.load()
    rt = make_runtime(state_dir, bundled_root())
    rt.registry = bundled.with_fixtures({}, {})
    ctx = SimpleNamespace(runtime=rt)
    lc._host_conflicts(ctx, "stalwart")  # nothing else installed: fine
    install(rt, "heimdall")
    lc._host_conflicts(ctx, "stalwart")
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"panel_host": "mail"})})
    with pytest.raises(LifecycleError, match="host 'mail' is already used by the panel"):
        lc._host_conflicts(ctx, "stalwart")


def test_install_skips_an_installed_app_the_registry_no_longer_knows(state_dir):
    from types import SimpleNamespace

    from _lifecycle_helpers import make_runtime

    from stackhull.lifecycle import install as lc
    from stackhull.lifecycle import records

    rt = make_runtime(state_dir, bundled_root())
    rt.registry = Registry.load().with_fixtures({}, {})
    records.upsert_app(rt.db, "gone", options={}, exposure="lan", auth_mode="sso")
    records.mark_installed(rt.db, "gone", 1)
    lc._host_conflicts(SimpleNamespace(runtime=rt), "stalwart")  # no RegistryError


def test_the_certificate_covers_every_stalwart_host(state_dir):
    from _lifecycle_helpers import make_runtime

    from stackhull.certs import jobs
    from stackhull.lifecycle import records

    rt = make_runtime(state_dir, bundled_root())
    rt.registry = Registry.load().with_fixtures({}, {})
    edge = rt.settings.edge.model_copy(update={"domain": "example.com", "panel_host": "cs"})
    certs = rt.settings.certs.model_copy(update={"wildcard": False})
    rt.settings = rt.settings.model_copy(update={"edge": edge, "certs": certs})
    records.upsert_app(rt.db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "stalwart", 1)
    names = jobs.required_names(rt)
    assert names[0] == "cs.example.com"
    assert {f"{h}.example.com" for h in ("stalwart", "mail", "autodiscover", "autoconfig", "mta-sts")} <= set(names)


def bundled_root():
    from pathlib import Path

    return Path(__file__).resolve().parents[2] / "src" / "stackhull" / "apps"
