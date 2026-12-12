"""External routes: validation, storage, the edge provider, the guards and the doctor check."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from _render_helpers import FIXTURES

from stackhull.apps.registry import Registry
from stackhull.certs.store import CertStore
from stackhull.core.checks import CheckContext
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import edge, external_routes, install, records
from stackhull.lifecycle.external_routes import (
    ExternalRouteError,
    RouteConflict,
    RouteNotFound,
    create_route,
    delete_route,
    update_route,
    validate_backend,
    validate_host,
)
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.migrate.readonly import ReadOnlyDocker, ReadOnlyViolation

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "external" / "_external.yml"


@pytest.fixture
def env(life, tmp_path, monkeypatch):
    root = tmp_path / "manifests"
    shutil.copytree(FIXTURES / "traefik", root)
    (tmp_path / "apps").mkdir()
    rt = life.build()
    rt.registry = Registry.load(root)
    rt.bootstrap = SimpleNamespace(port=8800)
    for name in ("install_app", "start_app", "redeploy_app", "restart_app"):
        monkeypatch.setattr(edge, name, lambda ctx, app_id: None)
    return rt


def add_app(rt, app_id, exposure="domain"):
    records.upsert_app(rt.db, app_id, options={}, exposure=exposure, auth_mode="sso")
    records.mark_installed(rt.db, app_id, 1)


def add(rt, host, url="http://192.0.2.10:8080", **kw):
    return create_route(rt, host, url, trigger=False, **kw)


def check(rt):
    ctx = CheckContext(rt.settings, rt.docker, rt.paths, 8800, None, None, rt.db, rt.registry)
    return external_routes.check_external_routes(ctx)


def no_domain(rt):
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"domain": None})})


# -- validation ---------------------------------------------------------------------------------


@pytest.mark.parametrize(("url", "want"), [
    ("http://192.0.2.10:8080", "http://192.0.2.10:8080"),
    ("https://[2001:db8::5]:8443", "https://[2001:db8::5]:8443"),
    ("https://[2001:DB8:0::5]", "https://[2001:db8::5]"),
    ("http://nas.example.com", "http://nas.example.com"),
    ("HTTP://NAS.Example.com:080/", "http://nas.example.com:80"),
    ("https://10.0.0.2", "https://10.0.0.2"),
])  # fmt: skip
def test_good_backends_are_normalised(url, want):
    assert validate_backend(url) == want


@pytest.mark.parametrize("url", ["http://[64:ff9b::c000:201]", "http://[2002:c000:201::1]:8080", "http://[fd00::1]"])
def test_nat64_and_6to4_wrapping_a_lan_address_are_allowed(url):
    assert validate_backend(url).startswith("http://[")


@pytest.mark.parametrize("url", [
    "", "ftp://192.0.2.10", "192.0.2.10:80", "http://127.0.0.1:80", "http://localhost:8080", "http://[::1]:80",
    "http://0.0.0.0", "http://[::]", "http://169.254.1.1", "http://[fe80::1]", "http://224.0.0.1",
    "http://[::ffff:127.0.0.1]", "http://[fe80::1%eth0]", "http://user:pw@192.0.2.10", "http://192.0.2.10/admin",
    "http://192.0.2.10/?a=1", "http://192.0.2.10#x", "http://192.0.2.10:0", "http://192.0.2.10:65536",
    "http://192.0.2.10:8o", "http://2001:db8::5", "http://[2001:db8::5", "http://192.0.2.10`)",
    "http://nas example.com", "http://nas.example.com\n", "http://-bad.example.com", "http://1.2.3", "http://",
    "http://" + "a" * 2050,
    # reserved, 0/8, broadcast, localhost.*, numbers in disguise, wrapped IPv4
    "http://240.0.0.1", "http://255.255.255.255", "http://0.1.2.3", "http://localhost.example.com",
    "http://0x7f000001", "http://2130706433", "http://0x7f.0x0.0x0.0x1", "http://nas.0x10",
    "http://[64:ff9b::7f00:1]", "http://[2002:7f00:1::1]", "http://[64:ff9b::a9fe:a9fe]", "http://[100::1]",
])  # fmt: skip
def test_bad_backends_are_refused_without_echoing_the_url(url):
    with pytest.raises(ExternalRouteError) as ei:
        validate_backend(url)
    assert ei.value.field == "backend_url"
    if len(url) > 12:
        assert url not in str(ei.value)


@pytest.mark.parametrize(("host", "ok"), [
    ("router", True), ("Proxmox", True), ("a-1", True), ("-a", False), ("a-", False), ("a.b", False),
    ("", False), ("a" * 64, False), ("a_b", False), (None, False),
])  # fmt: skip
def test_host_is_one_dns_label(host, ok):
    if ok:
        assert validate_host(host) == host.lower()
    else:
        with pytest.raises(ExternalRouteError):
            validate_host(host)


# -- storage and conflicts ----------------------------------------------------------------------


def test_crud_and_activity_carry_no_backend(env):
    r = add(env, "Router", "https://192.0.2.1:8443", tls_verify=False)
    assert (r.host, r.backend_url, r.tls_verify, r.auth, r.enabled, r.source) == (
        "router", "https://192.0.2.1:8443", False, "sso", True, "operator")
    update_route(env, "router", auth="none", enabled=False, trigger=False)
    got = external_routes.get_route(env.db, "router")
    assert (got.auth, got.enabled, got.backend_url) == ("none", False, "https://192.0.2.1:8443")
    assert got.source == "operator"
    assert external_routes.stored_hosts(env.db) == ["router"] and external_routes.enabled_hosts(env.db) == []
    delete_route(env, "router", trigger=False)
    assert external_routes.list_routes(env.db) == []
    rows = env.db.connection().execute(
        "SELECT action, detail_json FROM activity WHERE action LIKE 'edge.external_route.%' ORDER BY id").fetchall()
    assert [r[0] for r in rows] == ["edge.external_route.added", "edge.external_route.updated",
                                    "edge.external_route.removed"]  # fmt: skip
    for _, detail in rows:
        assert "192.0.2.1" not in detail and set(json.loads(detail)) == {"host", "auth", "enabled", "source"}


def test_editing_a_migrated_route_makes_it_the_operators(env):
    add(env, "old", source="migrate", auth="none")
    update_route(env, "old", enabled=False, trigger=False)
    assert external_routes.get_route(env.db, "old").source == "operator"
    assert external_routes.remove_imported(env, ["old"]) == []  # a rollback leaves it alone


def test_missing_routes_raise_not_found(env):
    with pytest.raises(RouteNotFound):
        update_route(env, "nope", enabled=False, trigger=False)
    with pytest.raises(RouteNotFound):
        delete_route(env, "nope", trigger=False)


@pytest.mark.parametrize(("host", "owner"), [("cs", "the panel"), ("appsso", "appsso"), ("dup", "an external route")])
def test_a_taken_host_is_a_conflict(env, host, owner):
    add_app(env, "appsso")
    add(env, "dup")
    with pytest.raises(RouteConflict) as ei:
        add(env, host)
    assert owner in str(ei.value)


def dashboard_on(rt):
    rt.settings = rt.settings.model_copy(update={"edge": rt.settings.edge.model_copy(update={"traefik_dashboard": True})})


def test_the_traefik_dashboard_host_is_reserved_while_on(env):
    """``traefik`` is the dashboard's while it is on (the same check every external route goes through)."""
    dashboard_on(env)
    with pytest.raises(RouteConflict, match="the Traefik dashboard"):
        add(env, "traefik")
    assert "traefik.example.com" in CertStore(env).names()


def test_bad_fields_name_the_field(env):
    for kw, field in (({"auth": "basic"}, "auth"), ({"source": "x"}, "source")):
        with pytest.raises(ExternalRouteError) as ei:
            add(env, "router", **kw)
        assert ei.value.field == field
    assert external_routes.list_routes(env.db) == []


def test_create_queues_an_edge_apply_only_with_trigger(env, monkeypatch):
    calls = []
    monkeypatch.setattr(edge, "trigger_apply", lambda rt, **kw: calls.append(1))
    create_route(env, "router", "http://192.0.2.10")
    update_route(env, "router", enabled=False)
    delete_route(env, "router")
    add(env, "other")
    assert calls == [1, 1, 1]


def test_install_refuses_an_app_on_an_external_routes_host(env):
    add(env, "appsso", enabled=False)  # a disabled route still holds its host
    with pytest.raises(LifecycleError, match="external route appsso"):
        install._host_conflicts(StubCtx(env), "appsso")


def test_install_refuses_an_app_whose_sni_label_is_an_external_route(env):
    add(env, "mail")
    with pytest.raises(LifecycleError, match="external route mail"):
        install._host_conflicts(StubCtx(env), "apptcp")


def test_tcp_sni_labels_own_their_host_but_a_wildcard_does_not(env):
    add_app(env, "apptcp")
    add_app(env, "apptcponly")
    owners = external_routes.host_owners(env)
    assert owners["mail"] == "apptcp" and "*" not in owners
    with pytest.raises(RouteConflict, match="apptcp"):
        add(env, "mail")


def test_remove_imported_deletes_only_migrated_rows(env):
    add(env, "mine")
    add(env, "old", source="migrate", auth="none")
    assert external_routes.remove_imported(env, ["mine", "old", "gone"]) == ["old"]
    assert external_routes.stored_hosts(env.db) == ["mine"]


# -- render and the edge --------------------------------------------------------------------------


def populate(env):
    add_app(env, "appsso")
    add(env, "router", "https://192.0.2.1:8443", tls_verify=False)
    add(env, "nas", "http://nas.example.com:5000", auth="none")
    add(env, "pve", "https://[2001:db8::5]:8006")
    add(env, "off", enabled=False)
    with env.db.transaction() as conn:  # a row that predates the app now holding the host
        conn.execute("INSERT INTO external_routes VALUES ('appsso', 'http://192.0.2.9', 1, 'sso', 1, 'operator', 'x', 'x')")


def test_provider_matches_the_golden(env):
    populate(env)
    files = external_routes.provider(env)
    assert list(files) == ["dynamic/_external.yml"]
    got = files["dynamic/_external.yml"]
    if os.environ.get("HULL_UPDATE_GOLDENS"):
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_bytes(got)
    assert got == GOLDEN.read_bytes()
    doc = yaml.safe_load(got)["http"]
    assert sorted(doc["routers"]) == ["ext-nas", "ext-pve", "ext-router"]  # disabled + conflicting skipped
    assert doc["routers"]["ext-router"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert doc["routers"]["ext-nas"]["middlewares"] == ["cs-hsts@file", "cs-strip@file"]  # open route: cs_* cookies stripped
    assert doc["routers"]["ext-pve"]["rule"] == "Host(`pve.example.com`)"
    assert doc["serversTransports"] == {"ext-router": {"insecureSkipVerify": True}}


def test_no_domain_or_no_enabled_route_renders_nothing(env):
    assert external_routes.provider(env) == {}
    add(env, "off", enabled=False)
    assert external_routes.provider(env) == {}
    add(env, "on")
    no_domain(env)
    assert external_routes.provider(env) == {}


def test_apply_edge_writes_and_keeps_the_external_file(env):
    add(env, "router")
    first = edge.apply_edge(StubCtx(env))
    assert "dynamic/_external.yml" in first.written
    assert edge.apply_edge(StubCtx(env)).written == ()
    assert (env.paths.root / "traefik" / "dynamic" / "_external.yml").is_file()
    delete_route(env, "router", trigger=False)
    edge.apply_edge(StubCtx(env))
    assert not (env.paths.root / "traefik" / "dynamic" / "_external.yml").exists()


def test_the_default_certificate_covers_enabled_external_hosts(env):
    add(env, "router")
    add(env, "off", enabled=False)
    assert CertStore(env).names() == ("cs.example.com", "router.example.com")


def test_the_default_certificate_leaves_out_conflicting_and_invalid_routes(env):
    populate(env)  # appsso: a route row on the app's host; off: disabled
    add_app(env, "appown", exposure="local")  # its host is taken, but this certificate does not carry it
    with env.db.transaction() as conn:  # a row on that host, and a row that no longer validates
        conn.execute("INSERT INTO external_routes VALUES ('appown', 'http://192.0.2.9', 1, 'sso', 1, 'operator', 'x', 'x')")
        conn.execute("INSERT INTO external_routes VALUES ('bad', 'http://127.0.0.1', 1, 'sso', 1, 'operator', 'x', 'x')")
    assert CertStore(env).names() == ("cs.example.com", "appsso.example.com", "nas.example.com",
                                      "pve.example.com", "router.example.com")  # fmt: skip


def test_a_wildcard_default_certificate_ignores_external_routes(env):
    env.settings = env.settings.model_copy(update={"certs": env.settings.certs.model_copy(update={"wildcard": True})})
    add(env, "router")
    assert CertStore(env).names() == ("example.com", "*.example.com")


# -- doctor --------------------------------------------------------------------------------------


def test_doctor_ok_warn_fail(env):
    r = check(env)
    assert (r.status, r.data) == ("ok", {"count": 0, "failed": [], "no_login": []})
    add(env, "router")
    assert check(env).status == "ok"
    add(env, "nas", auth="none")
    r = check(env)
    assert r.status == "warn" and "nas" in r.summary and "--auth sso" in r.hint
    add(env, "appsso")
    add_app(env, "appsso")
    r = check(env)
    assert r.status == "fail" and r.data["failed"] == ["appsso"] and "192.0.2" not in json.dumps(r.data)


def test_a_disabled_route_is_no_conflict_but_still_must_validate(env):
    add(env, "appsso", enabled=False)
    add_app(env, "appsso")
    assert check(env).status == "ok"
    r = external_routes.get_route(env.db, "appsso")
    assert external_routes.conflict(r, external_routes.host_owners(env)) is None
    with env.db.transaction() as conn:
        conn.execute("INSERT INTO external_routes VALUES ('bad', 'http://127.0.0.1', 1, 'sso', 0, 'operator', 'x', 'x')")
    assert check(env).data["failed"] == ["bad"]


# -- the dry-run's narrow env read ----------------------------------------------------------------


def test_env_values_returns_only_named_non_secret_variables():
    d = FakeDocker()
    d.add_container("traefik", env=("DOMAIN=example.com", "NAS_IP=192.0.2.5", "CF_API_TOKEN=x", "DB_PASSWORD=y",
                                    "NAS_PATH=/srv", "PVE_HOST=pve.example.com", "BAD_HOST=a b", "V6_ADDR=2001:db8::5",
                                    "UI_PORT=8443", "AUTH_HOST=sso.example.com", "WEB_HOST=x;rm"))  # fmt: skip
    ro = ReadOnlyDocker(d)
    assert ro.env_values("traefik", ["DOMAIN", "CF_API_TOKEN", "DB_PASSWORD", "MISSING"]) == {"DOMAIN": "example.com"}
    assert ro.env_values("traefik", ["API_KEY"]) == {}
    got = ro.env_values("traefik", ["NAS_IP", "NAS_PATH", "PVE_HOST", "BAD_HOST", "V6_ADDR", "UI_PORT", "AUTH_HOST",
                                    "WEB_HOST"])  # fmt: skip
    assert got == {"NAS_IP": "192.0.2.5", "PVE_HOST": "pve.example.com", "V6_ADDR": "2001:db8::5", "UI_PORT": "8443"}
    assert ro.env_present("traefik", ["CF_API_TOKEN", "NOPE"]) == {"CF_API_TOKEN"}
    with pytest.raises(ReadOnlyViolation):
        ro.inspect_container("traefik", include_env=True)
