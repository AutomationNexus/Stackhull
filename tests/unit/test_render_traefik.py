"""Traefik static config and dynamic files (pure render, no Docker, no network)."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest
import yaml
from _render_helpers import FIXTURES, ROOT, ctx
from _render_helpers import settings as make_settings

from stackhull.apps.manifest import load_manifest
from stackhull.lifecycle.alloc import desired_binds
from stackhull.net.network import trusted_cidrs
from stackhull.render.compose import render_app
from stackhull.render.traefik import (
    AppEdge,
    DynamicFile,
    EdgeRenderError,
    Http,
    Middleware,
    Router,
    _validate_set,
    app_hosts,
    render_edge,
    render_static,
)

MANAGER = ("172.30.0.1", 8800)


def app(name):
    return load_manifest(FIXTURES / "traefik" / name / "app.yml")


def edge(apps, settings=None):
    out = render_edge(settings or make_settings(), apps, MANAGER)
    return {k.removeprefix("dynamic/"): v for k, v in out.files.items()}, out


def load(files, name):
    return yaml.safe_load(files[name])["http"]


def routers(files):
    return {
        n: r
        for k, v in files.items()
        if k != "static.yml"
        for n, r in (yaml.safe_load(v)["http"].get("routers") or {}).items()
    }


def with_bypass(m, *paths):
    return m.model_copy(update={"auth": m.auth.model_copy(update={"bypass_paths": paths})})


def with_host(m, host):
    http = m.routes.http.model_copy(update={"host": host})
    return m.model_copy(update={"routes": m.routes.model_copy(update={"http": http})})


@pytest.mark.parametrize("exposure", ["internal", "lan", "domain"])
def test_traefik_is_on_the_cs_network_and_cs_observe(exposure):
    """Prometheus scrapes Traefik on 8082 over cs-observe; its routes stay on the StackHull network."""
    m = load_manifest(ROOT / "src/stackhull/apps/traefik/app.yml")
    doc = yaml.safe_load(render_app(m, ctx(exposure=exposure), {}).compose_yaml)
    nets = doc["services"]["traefik"]["networks"]
    assert set(nets) == {"stackhull", "cs-observe"} and nets["cs-observe"] == {"aliases": ["traefik"]}
    assert doc["networks"]["cs-observe"] == {"external": True, "name": "cs-observe"}


def test_traefik_has_no_docker_socket():
    m = load_manifest(ROOT / "src/stackhull/apps/traefik/app.yml")
    doc = yaml.safe_load(render_app(m, ctx(exposure="lan"), {}).compose_yaml)
    svc = doc["services"]["traefik"]
    assert not [v for v in svc["volumes"] if "docker.sock" in str(v)]
    assert "DOCKER_HOST" not in svc.get("environment", {})
    assert not svc.get("privileged") and "cap_add" not in svc


def dashboard(**edge_over):
    return make_settings(edge={"domain": "example.com", "traefik_dashboard": True, **edge_over})


def test_traefik_api_dashboard_off_by_default():
    """With ``edge.traefik_dashboard`` off (the default): no API, no dashboard, nothing on ``:8080``."""
    assert make_settings().edge.traefik_dashboard is False
    files, _ = edge([AppEdge(app("appsso"), "domain", "sso")])
    static = yaml.safe_load(files["static.yml"])
    assert "api" not in static
    assert not [e for e in static["entryPoints"].values() if e["address"].endswith(":8080")]
    assert list(static["providers"]) == ["file"]
    assert all(b"api@internal" not in v for v in files.values())
    assert "_dashboard.yml" not in files


def test_traefik_dashboard_on_is_one_router_behind_cs_sso():
    """``api: {dashboard: true}`` only, reachable through one forwardAuth router."""
    files, _ = edge([AppEdge(app("appsso"), "domain", "sso")], dashboard())
    static = yaml.safe_load(files["static.yml"])
    assert static["api"] == {"dashboard": True}  # never insecure, never debug
    assert set(static["entryPoints"]) == {"ping", "web", "websecure"}
    assert not [e for e in static["entryPoints"].values() if e["address"].endswith(":8080")]
    assert list(static["providers"]) == ["file"]
    assert [k for k, v in files.items() if b"api@internal" in v] == ["_dashboard.yml"]
    doc = yaml.safe_load(files["_dashboard.yml"])
    assert list(doc) == ["http"] and list(doc["http"]) == ["routers"]
    assert doc["http"]["routers"] == {"cs-traefik-dashboard": {
        "entryPoints": ["websecure"], "rule": "Host(`traefik.example.com`)", "priority": 100, "tls": {},
        "middlewares": ["cs-hsts@file", "cs-sso@file"], "service": "api@internal",
    }}
    assert load(files, "_middlewares.yml")["middlewares"]["cs-sso"]["forwardAuth"]["address"].endswith(
        "/api/auth/verify")  # the SSO guard itself, not the strip variant
    # every other file is the same as with the dashboard off
    off, _ = edge([AppEdge(app("appsso"), "domain", "sso")])
    assert {k: v for k, v in files.items() if k not in ("static.yml", "_dashboard.yml")} == {
        k: v for k, v in off.items() if k != "static.yml"}


def test_traefik_dashboard_needs_a_domain():
    with pytest.raises(ValueError, match="needs a domain"):
        make_settings(edge={"domain": None, "traefik_dashboard": True})
    with pytest.raises(ValueError, match="needs a domain"):
        make_settings(edge={"domain": None, "domain_skipped": True, "traefik_dashboard": True})


def test_traefik_dashboard_host_collides_with_an_app_and_the_panel():
    with pytest.raises(EdgeRenderError, match="already used by the Traefik dashboard"):
        edge([AppEdge(with_host(app("appinsecure"), "traefik"), "domain", "sso")], dashboard())
    with pytest.raises(ValueError, match="Traefik dashboard"):
        dashboard(panel_host="traefik")
    edge([AppEdge(with_host(app("appinsecure"), "traefik"), "domain", "sso")])  # off: the name is not reserved here


def test_ping_entrypoint_is_internal_and_never_published():
    static = yaml.safe_load(render_static(make_settings()))
    assert static["ping"] == {"entryPoint": "ping"}
    assert static["entryPoints"]["ping"]["address"] == ":8082"
    assert static["entryPoints"]["ping"]["http"] == {"middlewares": ["cs-ping-allow@file"]}
    m = load_manifest(ROOT / "src/stackhull/apps/traefik/app.yml")
    c = ctx()
    c = replace(c, binds=desired_binds(m, c.options, c.exposure, c.settings))
    svc = yaml.safe_load(render_app(m, c, {}).compose_yaml)["services"]["traefik"]
    assert svc["ports"]
    assert 8082 not in [p["target"] for p in svc["ports"]]


def test_prometheus_metrics_ride_the_internal_ping_entrypoint():
    """``/metrics`` beside ``/ping`` on ``:8082``: no new entrypoint, port or router labels."""
    for tcp in (None, {"imaps": 993}):
        static = yaml.safe_load(render_static(make_settings(), tcp))
        assert static["metrics"] == {
            "prometheus": {"entryPoint": "ping", "addRoutersLabels": False, "addServicesLabels": True}
        }
        assert static["entryPoints"]["ping"] == {"address": ":8082", "http": {"middlewares": ["cs-ping-allow@file"]}}
        assert set(static["entryPoints"]) == {"ping", "web", "websecure", *(tcp or {})}
    assert list(static["metrics"]) == ["prometheus"]  # no second exporter, no tracing


def test_trusted_ips_follow_the_subnets():
    s = make_settings()
    static = yaml.safe_load(render_static(s))
    for ep in ("web", "websecure"):
        assert static["entryPoints"][ep]["forwardedHeaders"]["trustedIPs"] == trusted_cidrs(s)
    other = make_settings(
        network={
            "v4_subnet": "10.99.0.0/24", "v4_gateway": "10.99.0.1",
            "v6_subnet": "2001:db8:99::/64", "v6_gateway": "2001:db8:99::1",
        }
    )
    changed = yaml.safe_load(render_static(other))
    assert changed != static
    assert changed["entryPoints"]["web"]["forwardedHeaders"]["trustedIPs"] == [
        "10.99.0.0/24", "2001:db8:99::/64",
    ]
    v4only = make_settings(
        network={"v4_subnet": "10.99.0.0/24", "v4_gateway": "10.99.0.1", "v6_mode": "off"}
    )
    got = yaml.safe_load(render_static(v4only))["entryPoints"]["web"]["forwardedHeaders"]
    assert got["trustedIPs"] == ["10.99.0.0/24"]


def test_the_public_entrypoints_allow_a_long_upload_and_no_other_entrypoint_changes():
    """Traefik's own 60 s read timeout ends a video upload to Immich with a 499; web and websecure read for 10 minutes."""
    for tcp in (None, {"imaps": 993}):
        points = yaml.safe_load(render_static(make_settings(), tcp))["entryPoints"]
        for ep in ("web", "websecure"):
            assert points[ep]["transport"] == {"respondingTimeouts": {"readTimeout": "600s", "idleTimeout": "600s"}}
            assert set(points[ep]) == {"address", "forwardedHeaders", "transport"}  # nothing else moved
        assert all("transport" not in points[ep] for ep in points if ep not in ("web", "websecure"))


# forwardAuth.trustForwardHeader is deprecated at the pinned Traefik (the entry point's forwardedHeaders.trustedIPs
# replaces it) and is a removal candidate. The middleware keys below were checked against this release's schema; moving
# the pin trips the test, so they are checked again against the new release before it ships.
_FORWARD_AUTH_CHECKED_AT = "v3.7.19"
_FORWARD_AUTH_KEYS = {"address", "trustForwardHeader", "authResponseHeaders"}


def test_the_forward_auth_keys_were_checked_against_the_pinned_traefik():
    from stackhull.docker import images

    tag = images.pin_parts("traefik")[1]
    assert tag == _FORWARD_AUTH_CHECKED_AT, (
        f"Traefik moved to {tag}: check that forwardAuth still accepts {sorted(_FORWARD_AUTH_KEYS)} "
        "(trustForwardHeader is deprecated; drop it and rely on the entry point's forwardedHeaders once it is removed), "
        "then update _FORWARD_AUTH_CHECKED_AT"
    )
    files, _ = edge([])
    mw = load(files, "_middlewares.yml")["middlewares"]
    for name in ("cs-sso", "cs-strip"):
        assert set(mw[name]["forwardAuth"]) == _FORWARD_AUTH_KEYS, name
        assert mw[name]["forwardAuth"]["trustForwardHeader"] is False, name  # strips what a client sent
    points = yaml.safe_load(render_static(make_settings()))["entryPoints"]
    assert all("forwardedHeaders" in points[ep] for ep in ("web", "websecure"))  # the replacement it relies on


def test_middlewares_use_the_bridge_gateway_and_filtered_cookie():
    files, _ = edge([])
    mw = load(files, "_middlewares.yml")["middlewares"]
    assert mw["cs-sso"]["forwardAuth"] == {
        "address": "http://172.30.0.1:8800/api/auth/verify",
        "trustForwardHeader": False,
        "authResponseHeaders": ["Cookie"],
    }
    assert mw["cs-strip"]["forwardAuth"]["address"].endswith("/api/auth/verify?mode=strip")
    assert mw["cs-https-redirect"] == {"redirectScheme": {"scheme": "https"}}
    odd = make_settings(edge={"domain": "example.com", "https_port": 8443})
    files, _ = edge([], odd)
    redirect = load(files, "_middlewares.yml")["middlewares"]["cs-https-redirect"]
    assert redirect["redirectScheme"] == {"scheme": "https", "port": "8443"}


@pytest.mark.parametrize(
    ("name", "mode", "guard", "bypass"),
    [
        ("appsso", "sso", "cs-sso@file", False),
        ("appown", "sso", "cs-sso@file", False),
        ("appown", "app", "cs-strip@file", False),
        ("appbypass", "sso+bypass", "cs-sso@file", True),
    ],
)
def test_each_auth_mode_renders_its_middleware(name, mode, guard, bypass):
    files, _ = edge([AppEdge(app(name), "domain", mode)])
    rs = routers(files)
    assert rs[f"app-{name}"]["middlewares"] == ["cs-hsts@file", guard]
    assert (f"app-{name}-bypass" in rs) is bypass
    assert all(
        r["middlewares"][-1] in ("cs-sso@file", "cs-strip@file")
        for n, r in rs.items()
        if n.startswith("app-")
    )
    if bypass:
        assert rs[f"app-{name}-bypass"]["middlewares"] == ["cs-hsts@file", "cs-strip@file"]


def test_login_toggle_changes_only_that_apps_file():
    a, b = app("appown"), app("appsso")
    sso, _ = edge([AppEdge(a, "domain", "sso"), AppEdge(b, "domain", "sso")])
    only, _ = edge([AppEdge(a, "domain", "app"), AppEdge(b, "domain", "sso")])
    assert load(sso, "appown.yml")["routers"]["app-appown"]["middlewares"] == ["cs-hsts@file", "cs-sso@file"]
    assert load(only, "appown.yml")["routers"]["app-appown"]["middlewares"] == ["cs-hsts@file", "cs-strip@file"]
    assert {k for k in sso if sso[k] != only[k]} == {"appown.yml"}
    back, _ = edge([AppEdge(a, "domain", "sso"), AppEdge(b, "domain", "sso")])
    assert back == sso


def test_auth_mode_not_allowed_by_the_manifest_is_refused():
    with pytest.raises(EdgeRenderError, match="appsso.*not allowed"):
        edge([AppEdge(app("appsso"), "domain", "app")])


def matches(rule, path):
    terms = re.findall(r"(PathPrefix|Path)\(`([^`]*)`\)", rule)
    return any(path == p if kind == "Path" else path.startswith(p) for kind, p in terms)


def test_bypass_router_outranks_and_matches_path_and_subpaths_only():
    files, _ = edge([AppEdge(app("appbypass"), "domain", "sso+bypass")])
    rs = routers(files)
    main, byp = rs["app-appbypass"], rs["app-appbypass-bypass"]
    assert byp["priority"] > main["priority"]
    assert byp["rule"].startswith("Host(`appbypass.example.com`) && (")
    for ok in ("/api", "/api/", "/api/x/y", "/hook", "/hook/a"):
        assert matches(byp["rule"], ok), ok
    for no in ("/apix", "/hooks", "/", "/ap"):
        assert not matches(byp["rule"], no), no


@pytest.mark.parametrize("path", ["/a`b", '/a"b', "/a'b", "/a b", "/a\\b", "/a\nb", "/", "//", "///", "p"])
def test_unsafe_bypass_paths_raise(path):
    m = with_bypass(app("appbypass"), path)
    with pytest.raises(EdgeRenderError, match="bypass_paths"):
        edge([AppEdge(m, "domain", "sso+bypass")])


def test_non_ldh_hosts_raise():
    bad = with_host(app("appinsecure"), "Bad_Host")
    with pytest.raises(EdgeRenderError, match="LDH"):
        edge([AppEdge(bad, "domain", "sso")])
    s = make_settings()
    bad_domain = s.model_copy(update={"edge": s.edge.model_copy(update={"domain": "exa mple.com"})})
    with pytest.raises(EdgeRenderError, match="edge.domain"):
        edge([], bad_domain)
    bad_panel = s.model_copy(update={"edge": s.edge.model_copy(update={"panel_host": "c`s"})})
    with pytest.raises(EdgeRenderError, match="panel_host"):
        edge([], bad_panel)


def test_duplicate_host_fails_validation():
    clash = with_host(app("appinsecure"), "appsso")
    with pytest.raises(EdgeRenderError, match="already used by appsso"):
        edge([AppEdge(app("appsso"), "domain", "sso"), AppEdge(clash, "domain", "sso")])


def test_app_host_equal_to_the_panel_host_fails():
    clash = with_host(app("appinsecure"), make_settings().edge.panel_host)
    with pytest.raises(EdgeRenderError, match="the panel"):
        edge([AppEdge(clash, "domain", "sso")])


def test_app_hosts_lists_the_route_host():
    assert app_hosts(app("appsso")) == ["appsso"]
    assert app_hosts(app("appinsecure")) == ["secure"]


def test_duplicate_name_and_dangling_middleware_fail_validation():
    r = Router(entryPoints=("web",), rule="PathPrefix(`/`)", service="noop@internal")
    one = DynamicFile(http=Http(routers={"dup": r}))
    with pytest.raises(EdgeRenderError, match="duplicate router 'dup'"):
        _validate_set({"a.yml": one, "b.yml": one})
    dangling = Router(
        entryPoints=("web",), rule="PathPrefix(`/`)", service="noop@internal",
        middlewares=("missing@file",),
    )
    bad = DynamicFile(http=Http(routers={"x": dangling}))
    with pytest.raises(EdgeRenderError, match="unknown middleware"):
        _validate_set({"a.yml": bad})
    ok = DynamicFile(http=Http(middlewares={"missing": Middleware(redirectScheme={"scheme": "https"})}))
    _validate_set({"a.yml": bad, "m.yml": ok})
    with pytest.raises(ValueError, match="exactly one"):
        Middleware()


def test_tls_verify_false_renders_a_transport_for_that_app_only():
    files, _ = edge(
        [AppEdge(app("appsso"), "domain", "sso"), AppEdge(app("appinsecure"), "domain", "sso")]
    )
    insecure = load(files, "appinsecure.yml")
    assert insecure["serversTransports"] == {"app-appinsecure": {"insecureSkipVerify": True}}
    lb = insecure["services"]["app-appinsecure"]["loadBalancer"]
    assert lb["serversTransport"] == "app-appinsecure@file"
    assert lb["servers"] == [{"url": "https://appinsecure:8443"}]
    plain = load(files, "appsso.yml")
    assert "serversTransports" not in plain
    lb = plain["services"]["app-appsso"]["loadBalancer"]
    assert "serversTransport" not in lb and lb["servers"] == [{"url": "http://appsso:8080"}]


def test_acme_outranks_every_router_on_web_and_panel_has_no_forward_auth():
    files, _ = edge([AppEdge(app("appbypass"), "domain", "sso+bypass")])
    rs = routers(files)
    web = {n: r for n, r in rs.items() if "web" in r["entryPoints"]}
    assert max(web, key=lambda n: web[n]["priority"]) == "cs-acme"
    assert all(r["priority"] < rs["cs-acme"]["priority"] for n, r in web.items() if n != "cs-acme")
    assert "middlewares" not in rs["cs-acme"] and rs["cs-acme"]["service"] == "cs-manager@file"
    assert rs["cs-panel"]["rule"] == "Host(`cs.example.com`)"
    assert rs["cs-panel"]["middlewares"] == ["cs-hsts@file"] and rs["cs-panel"]["tls"] == {}
    assert rs["cs-redirect"]["priority"] == 1 and rs["cs-redirect"]["service"] == "noop@internal"


def test_only_domain_exposed_apps_get_files_and_no_domain_means_no_routes():
    apps = [AppEdge(app("appsso"), "lan", "sso"), AppEdge(app("appown"), "domain", "sso")]
    files, _ = edge(apps)
    assert sorted(files) == ["_edge.yml", "_middlewares.yml", "appown.yml", "static.yml"]
    files, out = edge(apps, make_settings(edge={}))
    assert sorted(files) == ["_middlewares.yml", "static.yml"]
    assert out.pending == ("appown",)


def test_panel_host_setting_moves_the_panel_router():
    s = make_settings(edge={"domain": "example.com", "panel_host": "panel"})
    files, _ = edge([], s)
    assert routers(files)["cs-panel"]["rule"] == "Host(`panel.example.com`)"


def test_render_is_deterministic_lf_and_order_independent():
    a, b = AppEdge(app("appsso"), "domain", "sso"), AppEdge(app("appown"), "domain", "app")
    one, _ = edge([a, b])
    two, _ = edge([b, a])
    assert one == two and list(one) == sorted(one)
    assert all(b"\r" not in v for v in one.values())


def test_a_failing_app_renders_nothing():
    bad = with_bypass(app("appbypass"), "/a`b")
    with pytest.raises(EdgeRenderError):
        render_edge(
            make_settings(),
            [AppEdge(app("appsso"), "domain", "sso"), AppEdge(bad, "domain", "sso+bypass")],
            MANAGER,
        )


@pytest.mark.usefixtures("cheap_hash")
def test_cs_cookies_stripped_before_upstream(cli, monkeypatch):
    """Every app router's guard replaces Cookie with the filtered one, whichever verifier it names."""
    from urllib.parse import urlsplit

    from _api_helpers import BRIDGE, make_api
    from _auth_helpers import PANEL, PASSWORD, PROXY, USER, Browser, cookies_of, setup_admin, trust_proxy

    renders = [  # one render per set: a host may appear once (appown is checked in both modes)
        edge([AppEdge(app("appsso"), "domain", "sso"), AppEdge(app("appown"), "domain", "sso"),
              AppEdge(app("appbypass"), "domain", "sso+bypass")])[0],
        edge([AppEdge(app("appown"), "domain", "app")])[0],
    ]
    mw = load(renders[0], "_middlewares.yml")["middlewares"]
    api = make_api(cli)
    setup_admin(api)
    trust_proxy(monkeypatch)
    api.rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    login = Browser(api, base=BRIDGE, peer=PROXY, headers=PANEL)
    sso = cookies_of(login.post("/api/auth/login", {"username": USER, "password": PASSWORD}))["cs_sso"].value
    cookie = f"cs_admin=a; theme=dark; cs_sso={sso}; cs_csrf=c"
    seen = 0
    for name, router in ((n, r) for f in renders for n, r in routers(f).items()):
        if not name.startswith("app-"):
            continue
        fa = mw[router["middlewares"][-1].removesuffix("@file")]["forwardAuth"]
        assert fa["authResponseHeaders"] == ["Cookie"], name
        url = urlsplit(fa["address"])  # the verifier the middleware names
        r = api.client(base=BRIDGE, peer=PROXY, token=False).get(
            f"{url.path}?{url.query}", headers={"cookie": cookie, "x-forwarded-method": "GET"}
        )
        assert r.status_code == 200 and r.headers["cookie"] == "theme=dark", name
        seen += 1
    assert seen >= 4


def test_ping_allow_middleware_is_sorted_deduplicated_and_always_has_loopback():
    """The middleware the static file names exists in the dynamic set; its range is never empty."""
    static = yaml.safe_load(render_static(make_settings()))
    name = static["entryPoints"]["ping"]["http"]["middlewares"][0]
    assert name.endswith("@file")
    sources = ["10.77.0.0/24", "172.30.0.1/32", "10.77.0.0/24", "2001:db8:77::/64"]
    for given in ((), sources):
        files = render_edge(make_settings(), [], ("172.30.0.1", 8800), ping_sources=given).files
        mw = load(files, "dynamic/_middlewares.yml")["middlewares"]
        assert name.removesuffix("@file") in mw
        rng = mw["cs-ping-allow"]["ipAllowList"]["sourceRange"]
        assert rng == sorted(set(rng)) and {"127.0.0.1/32", "::1/128"} <= set(rng)
    assert rng == sorted({"127.0.0.1/32", "::1/128", *sources})


def test_middleware_needs_exactly_one_kind():
    from stackhull.render.traefik import ForwardAuth, IPAllowList, Middleware

    with pytest.raises(ValueError, match="exactly one kind"):
        Middleware()
    with pytest.raises(ValueError, match="exactly one kind"):
        Middleware(ipAllowList=IPAllowList(sourceRange=("127.0.0.1/32",)),
                   forwardAuth=ForwardAuth(address="http://x", trustForwardHeader=False, authResponseHeaders=()))
