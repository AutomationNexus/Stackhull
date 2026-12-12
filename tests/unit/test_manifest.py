"""Schema rules of the app manifest, on inline YAML fixtures."""

from __future__ import annotations

import textwrap

import pytest
import yaml

from stackhull.apps.manifest import (
    AppManifest,
    ManifestError,
    load_manifest,
    parse_manifest,
)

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


def make(**over):
    """Return the base manifest dict with top-level overrides applied."""
    data = yaml.safe_load(textwrap.dedent(BASE))
    data.update(over)
    return data


def main_with(**over):
    """Return the base ``containers`` block with main-container overrides."""
    data = make()
    data["containers"]["main"].update(over)
    return data["containers"]


def bad(data, needle):
    """Assert validation fails with a message containing ``needle``."""
    with pytest.raises(ManifestError) as exc:
        parse_manifest(yaml.safe_dump(data), "demo/app.yml")
    assert needle in str(exc.value)
    return exc.value


def ok(data):
    """Parse a manifest dict that must be valid."""
    return parse_manifest(yaml.safe_dump(data))


def test_base_is_valid():
    m = ok(make())
    assert m.manifest_version == 1
    assert m.auth_allowed == ("sso",)
    assert m.http_port == 80 and m.http_host == "demo"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(bogus=1),
        lambda d: d["containers"]["main"].update(bogus=1),
        lambda d: d["containers"]["main"]["mounts"][0].update(bogus=1),
        lambda d: d["health"]["http"].update(bogus=1),
        lambda d: d["health"].update(bogus=1),
    ],
)
def test_unknown_keys_rejected(mutate):
    data = make()
    mutate(data)
    bad(data, "bogus")


@pytest.mark.parametrize("v", ["Demo", "1demo", "de_mo", "demo-", "a" * 33, "de--mo"])
def test_id_pattern(v):
    bad(make(id=v), "id")


@pytest.mark.parametrize("v", [".", "..", "a/b", "-x", "a b", ""])
def test_name_is_safe_segment(v):
    bad(make(name=v), "name")


@pytest.mark.parametrize("key", ["Redis", "re-dis", "main", "1x"])
def test_sidecar_key_pattern(key):
    side = {"image": "redis", "runs_as": "image"}
    bad(make(sidecars={key: side}), "sidecar key")


def test_sidecar_no_web_port():
    side = {"image": "redis", "runs_as": "image", "web_port": 1}
    bad(make(sidecars={"redis": side}), "web_port")


def test_missing_health_rejected():
    data = make()
    del data["health"]
    bad(data, "health")


def test_at_least_one_probe_and_docker_or_running_alone():
    bad(make(health={}), "at least one")
    probes = {"tcp": {"container": "main", "port": 80},
              "http": {"container": "main", "port": 80, "path": "/"}}
    bad(make(health={"docker": {"container": "main"}, **probes}), "docker or running")
    bad(make(health={"running": {"container": "main"}, **probes}), "docker or running")
    ok(make(health={"docker": {"container": "main"}}))
    ok(make(health={"tcp": {"container": "main", "port": 80}}))


def test_tcp_and_http_probes_share_one_gate():
    """Both checks run: the port connects and the readiness path answers (a socket alone is not health)."""
    h = {"tcp": {"container": "main", "port": 80},
         "http": {"container": "main", "port": 80, "path": "/api/health/ready"}}
    m = ok(make(health=h))
    assert [type(p).__name__ for p in m.health.probes()] == ["TcpProbe", "HttpProbe"]
    assert m.health.probe().path == "/api/health/ready"  # http stays the primary probe


@pytest.mark.parametrize(
    "expect,want",
    [(200, (200,)), ("2xx", ("2xx",)), ([200, "3xx"], (200, "3xx"))],
)
def test_expect_forms(expect, want):
    h = {"http": {"container": "main", "port": 80, "path": "/", "expect": expect}}
    assert ok(make(health=h)).health.http.expect == want


@pytest.mark.parametrize("expect", [[], "5xx", 99, 700, [True], "ok"])
def test_expect_invalid(expect):
    h = {"http": {"container": "main", "port": 80, "path": "/", "expect": expect}}
    bad(make(health=h), "expect")


def test_expect_defaults_to_200():
    h = {"http": {"container": "main", "port": 80, "path": "/"}}
    assert ok(make(health=h)).health.http.expect == (200,)


def test_health_path_needs_slash():
    h = {"http": {"container": "main", "port": 80, "path": "x"}}
    bad(make(health=h), "path")


@pytest.mark.parametrize(
    "image", ["a/b:1", "a/b@sha256:abc", "a/b:latest", "localhost:5000/a:1", "A/B", ""]
)
def test_image_with_tag_or_digest_rejected(image):
    bad(make(containers=main_with(image=image)), "image")


def test_image_registry_port_allowed():
    ok(make(containers=main_with(image="localhost:5000/team/app")))


@pytest.mark.parametrize(
    "key", ["COMPOSE_PROJECT_NAME", "DOCKER_HOST", "DOCKER_BUILDKIT", "lower", "1X"]
)
def test_env_keys_rejected(key):
    bad(make(containers=main_with(env={key: "x"})), "env")


def test_env_docker_mods_accepted():
    ok(make(containers=main_with(env={"DOCKER_MODS": "a|b", "X": "{{ y }}"})))


def test_data_mount_rejects_subpath():
    c = main_with(mounts=[{"kind": "data", "target": "/data", "subpath": "tv"}])
    bad(make(containers=c), "subpath")


def test_data_mount_ok():
    ok(make(containers=main_with(mounts=[{"kind": "data", "target": "/data"}])))


def test_certs_mount_needs_capability():
    c = main_with(mounts=[{"kind": "certs", "target": "/certs"}])
    bad(make(containers=c), "certs")
    ok(make(containers=c, capabilities=["certs"]))


@pytest.mark.parametrize(
    "sub", ["/abs", "../x", "a/../b", "a\\b", "a//b", "", "./a", "a/"]
)
def test_mounts_from_subpath_confined(sub):
    mf = [{"app": "other", "subpath": sub, "target": "/x"}]
    bad(make(containers=main_with(mounts_from=mf)), "subpath")


def test_mounts_from_read_only_must_be_true():
    mf = [{"app": "other", "subpath": "a", "target": "/x", "read_only": False}]
    bad(make(containers=main_with(mounts_from=mf)), "read_only")
    mf[0]["read_only"] = True
    ok(make(containers=main_with(mounts_from=mf)))


def test_mounts_from_self_rejected():
    mf = [{"app": "demo", "subpath": "a", "target": "/x"}]
    bad(make(containers=main_with(mounts_from=mf)), "cannot mount itself")


def test_error_path_is_dotted():
    c = main_with(
        mounts=[
            {"kind": "config", "target": "/config"},
            {"kind": "files", "subpath": "../x", "target": "/s"},
        ]
    )
    err = bad(make(containers=c), "containers.main.mounts[1].subpath")
    assert err.source == "demo/app.yml"


def test_duplicate_mount_target_rejected():
    c = main_with(
        mounts=[
            {"kind": "config", "target": "/a"},
            {"kind": "data", "target": "/a"},
        ]
    )
    bad(make(containers=c), "duplicate mount target")
    mf = [{"app": "other", "subpath": "a", "target": "/config"}]
    bad(make(containers=main_with(mounts_from=mf)), "duplicate mount target")


def test_ports_unique_and_ranged():
    p = {"container": 1, "proto": "tcp", "default_host": 1}
    bad(make(containers=main_with(ports=[p, p])), "duplicate")
    bad(make(containers=main_with(ports=[{**p, "container": 70000}])), "container")


def test_prefer_needs_cardinality_one():
    c = [{"capability": "cf-solver", "need": "optional", "prefer": ["byparr"]}]
    bad(make(consumes=c), "prefer needs cardinality")
    c[0]["cardinality"] = "one"
    ok(make(consumes=c))


def test_consumes_duplicates_and_unknown_capability():
    c = {"capability": "cf-solver", "need": "optional"}
    bad(make(consumes=[c, c]), "duplicate capability")
    bad(make(consumes=[{"capability": "nope", "need": "optional"}]), "capability")


def test_provides_auth_secret_must_exist():
    auth = {"header": "X-Api-Key", "secret": "api_key"}
    p = [{"capability": "webhook-sink", "auth": auth, "webhook": {"fields": {"infoHash": "$5"}}}]
    bad(make(provides=p), "unknown secret")
    s = [{"name": "api_key", "kind": "api_key", "harvest": "preseed"}]
    ok(make(provides=p, secrets=s))


def _sink(**over):
    sink = {"capability": "webhook-sink", "auth": {"header": "X-Api-Key", "secret": "api_key"},
            "webhook": {"fields": {"infoHash": "$5"}}, **over}
    return make(provides=[sink], secrets=[{"name": "api_key", "kind": "api_key", "harvest": "preseed"}])


def test_a_webhook_sink_declares_the_fields_it_accepts():
    ok(_sink())
    bad(_sink(webhook=None), "declares the form fields")


def test_a_webhook_sink_credential_is_a_bare_key_or_a_scheme():
    bad(_sink(auth={"header": "Authorization", "secret": "api_key", "value": "Token {secret}"}), "auth.value")
    ok(_sink(auth={"header": "Authorization", "secret": "api_key", "scheme": "Bearer"}))


def test_a_webhook_sink_uses_only_the_tokens_the_script_receives():
    ok(_sink(webhook={"fields": {"a": "$6"}, "require": ["$6"]}))
    bad(_sink(webhook={"fields": {"a": "$7"}}), "only $6 arguments")
    bad(_sink(webhook={"fields": {"a": "$5", "b": "$9"}, "require": ["$5", "$9"]}), "only $6 arguments")


def test_provides_one_provider_per_capability():
    # the ADR-093 reach check judges a provide's container networks; two provides of one capability would make
    # that ambiguous (WP-267 review)
    p = {"capability": "metrics", "port": 9090, "path": "/metrics"}
    bad(make(provides=[p, p]), "provides: duplicate capability")


def test_bare_provides_string():
    assert ok(make(provides=["arr:tv"])).provides[0].capability == "arr:tv"


def test_secret_kind_registry_rejected():
    s = [{"name": "k", "kind": "registry", "harvest": "none"}]
    bad(make(secrets=s), "kind")


def test_secret_env_and_containers():
    s = [{"name": "k", "kind": "api_key", "harvest": "preseed", "env": "COMPOSE_X"}]
    bad(make(secrets=s), "env")
    s = [{"name": "k", "kind": "api_key", "harvest": "none", "containers": ["redis"]}]
    bad(make(secrets=s), "unknown container")
    side = {"redis": {"image": "redis", "runs_as": "image"}}
    s[0]["containers"] = ["main", "redis"]
    ok(make(secrets=s, sidecars=side))


def test_unknown_health_container_rejected():
    bad(make(health={"docker": {"container": "ghost"}}), "unknown container")


def test_exposure_default_in_allowed():
    bad(make(exposure={"default": "domain", "allowed": ["lan"]}), "default must be")


def test_domain_needs_http_port_or_tcp_route():
    data = make(containers=main_with(web_port=None))
    bad(data, "domain needs")
    data["exposure"] = {"default": "lan", "allowed": ["lan"]}
    ok(data)
    data = make(containers=main_with(web_port=None))
    data["routes"] = {"http": {"port": 8080}}
    ok(data)
    tcp = {"entrypoint": "smtp", "port": 25, "tls": "none", "host_sni": "*"}
    data["routes"] = {"tcp": [tcp]}
    ok(data)


def test_requires_not_self_and_unique():
    bad(make(requires=["demo"]), "itself")
    bad(make(requires=["a", "a"]), "duplicate")


@pytest.mark.parametrize("auth", [{"default": "app"}, {"allowed": ["sso", "app"]}])
def test_app_auth_needs_own_login(auth):
    bad(make(auth=auth, login_check="hook"), "own_login")
    ok(make(auth=auth, login_check="hook", own_login=True))


def test_toggle_needs_login_check():
    bad(make(own_login=True), "login_check")
    ok(make(own_login=True, login_check="hook"))
    ok(make(own_login=True, login_check={"path": "/", "expect": [403]}))
    # locked to app: no toggle, no check needed
    ok(make(own_login=True, auth={"default": "app", "allowed": ["app"]}))


@pytest.mark.parametrize(
    "lc",
    [
        {"path": "login", "expect": [403]},
        {"path": "/", "expect": []},
        {"path": "/", "expect": [403], "location": "/login"},
    ],
)
def test_login_check_shape(lc):
    bad(make(own_login=True, login_check=lc), "login_check")


def test_login_check_location_with_3xx():
    lc = {"path": "/", "expect": ["3xx"], "location": "/login"}
    assert ok(make(own_login=True, login_check=lc)).login_check.location == "/login"


def test_auth_allowed_resolution():
    m = ok(make(own_login=True, login_check="hook"))
    assert m.auth_allowed == ("sso", "app") and m.sso_mode == "sso"
    bad(make(auth={"default": "sso+bypass", "allowed": ["sso"]}), "not in allowed")
    bad(make(auth={"allowed": ["sso", "sso"]}), "unique")
    bad(make(auth={"bypass_paths": ["api"]}), "bypass_paths")


def test_extra_hosts():
    def hosts(name, target):
        return make(containers=main_with(extra_hosts=[{"name": name, "target": target}]))

    ok(hosts("host.internal", "gateway"))
    bad(hosts("10.0.0.1", "gateway"), "IP")
    bad(hosts("-x", "gateway"), "hostname")
    bad(hosts("x", "1.2.3.4"), "target")


def test_capabilities_enum_and_unique():
    bad(make(capabilities=["root"]), "capabilities")
    bad(make(capabilities=["gpu", "gpu"]), "duplicate")


def test_routes_defaults_applied_by_method():
    m = ok(make(routes={"http": {"host": "dash"}}))
    assert m.routes.http.port is None and m.http_port == 80 and m.http_host == "dash"
    bad(make(routes={"http": {"host": "Bad_Host"}}), "host")


def test_manifest_version_minimum():
    bad(make(manifest_version=0), "manifest_version")


def test_yaml_errors_and_non_mapping():
    with pytest.raises(ManifestError):
        parse_manifest("a: [", "x")
    with pytest.raises(ManifestError, match="mapping"):
        parse_manifest("- 1", "x")


def test_load_manifest_reads_file(tmp_path):
    p = tmp_path / "app.yml"
    p.write_text(textwrap.dedent(BASE), encoding="utf-8")
    assert isinstance(load_manifest(p), AppManifest)
    with pytest.raises(ManifestError, match="cannot read"):
        load_manifest(tmp_path / "missing.yml")


def test_secret_rotatable_defaults_unset_and_preseed_still_rotates():
    # tri-state, so an explicit ``true`` can be told from the default; a preseed secret still rotates.
    from stackhull.lifecycle import rotate

    s = [{"name": "k", "kind": "password", "harvest": "preseed"}]
    spec = ok(make(secrets=s)).secrets[0]
    assert spec.rotatable is None and rotate.rotatable(spec) is True
    s[0]["rotatable"] = True
    assert ok(make(secrets=s)).secrets[0].rotatable is True
    s[0]["rotatable"] = False
    assert ok(make(secrets=s)).secrets[0].rotatable is False
    s[0]["rotatable"] = "maybe"
    bad(make(secrets=s), "rotatable")


# -- raw TCP routes: a client-facing route outside the Stackhull sign-in (edge.raw_tcp)


def raw(route=None, **over):
    """A base manifest with one ``raw_tcp`` route on main's web port, plus top-level overrides."""
    data = make(own_login=True, auth={"default": "app", "allowed": ["app"]},
                raw_tcp=[route if route is not None else {"name": "direct", "port": 80, "host_port": 32400}])
    data.update(over)
    return data


def test_raw_tcp_route_is_valid_on_an_own_login_app():
    m = ok(raw())
    route = m.raw_tcp[0]
    assert (route.name, route.port, route.host_port) == ("direct", 80, 32400)
    assert (route.tls, route.host_sni, route.forward, route.probe) == ("passthrough", "*", None, None)


@pytest.mark.parametrize("name", ["", "Bad_Name", "a.b", "-x"])
def test_raw_tcp_name_must_be_a_label(name):
    bad(raw({"name": name, "port": 80, "host_port": 32400}), "String should match pattern")


def test_raw_tcp_entrypoint_must_not_be_reserved(monkeypatch):
    """The ``<app>-<name>`` entrypoint is never one of the edge's own (``render_static`` would overwrite it)."""
    from stackhull.apps import manifest as manifest_mod

    m = ok(raw())
    monkeypatch.setattr(manifest_mod, "RESERVED_ENTRYPOINTS", frozenset({f"{m.id}-{m.raw_tcp[0].name}"}))
    assert any("is reserved by the edge" in p for p in m._raw_tcp_problems())  # the validator is the unit


def test_raw_tcp_names_are_unique():
    dup = [{"name": "direct", "port": 80, "host_port": 32400}, {"name": "direct", "port": 80, "host_port": 32401}]
    bad(raw(raw_tcp=dup), "raw_tcp: duplicate name")


def test_raw_tcp_port_must_be_a_tcp_port_of_the_main_container():
    bad(raw({"name": "direct", "port": 9999, "host_port": 32400}), "is not a tcp port of the main container")
    data = main_with(web_port=None, ports=[{"container": 32400, "proto": "tcp", "default_host": 64209}])
    ok(raw({"name": "direct", "port": 32400, "host_port": 32400}, containers=data))


def test_raw_tcp_port_on_a_sidecar_is_refused():
    data = raw(
        {"name": "direct", "port": 9999, "host_port": 32400},
        capabilities=["certs"],
        containers=main_with(web_port=None),
        sidecars={
            "proxy": {"image": "example.com/proxy", "runs_as": "image",
                      "mounts": [{"kind": "certs", "target": "/certs"}],
                      "ports": [{"container": 9999, "proto": "tcp", "default_host": 9999}]},
        },
    )
    bad(data, "is not a tcp port of the main container")


def test_raw_tcp_port_must_not_be_a_udp_port():
    data = main_with(web_port=None, ports=[{"container": 9999, "proto": "udp", "default_host": 64209}])
    bad(raw({"name": "direct", "port": 9999, "host_port": 32400}, containers=data),
        "is a udp port; a raw TCP route needs a tcp port")


def test_raw_tcp_needs_own_login():
    data = raw()
    data.pop("own_login")
    data["auth"] = {"default": "sso"}
    bad(data, "raw_tcp: needs own_login: true")


def test_raw_tcp_terminate_needs_a_host_label():
    bad(raw({"name": "direct", "port": 80, "host_port": 32400, "tls": "terminate", "host_sni": "*"}),
        "tls terminate needs a host label")
    bad(raw({"name": "direct", "port": 80, "host_port": 32400, "tls": "terminate", "host_sni": "Bad Host"}),
        "tls terminate needs a host label")
    ok(raw({"name": "direct", "port": 80, "host_port": 32400, "tls": "terminate", "host_sni": "plex"}))


@pytest.mark.parametrize("tls", ["passthrough", "none"])
def test_raw_tcp_without_termination_is_a_catch_all(tls):
    bad(raw({"name": "direct", "port": 80, "host_port": 32400, "tls": tls, "host_sni": "plex"}),
        "cannot be routed by SNI")
    ok(raw({"name": "direct", "port": 80, "host_port": 32400, "tls": tls}))


def test_raw_tcp_probe_needs_forward():
    bad(raw({"name": "direct", "port": 80, "host_port": 32400, "probe": "tcp"}), "probe needs forward")
    bad(raw({"name": "direct", "port": 80, "host_port": 32400, "probe": "quic", "forward": "required"}), "quic is a udp probe")


def test_a_raw_tcp_route_satisfies_the_domain_requirement():
    data = make(containers=main_with(web_port=None), own_login=True, auth={"default": "app", "allowed": ["app"]})
    data["exposure"] = {"default": "domain", "allowed": ["domain"]}
    data["raw_tcp"] = [{"name": "direct", "port": 80, "host_port": 32400}]
    bad(data, "is not a tcp port of the main container")  # web_port is removed, so the port is undeclared
    data["containers"]["main"]["ports"] = [{"container": 80, "proto": "tcp", "default_host": 32400}]
    ok(data)  # an HTTP-less app with only a raw route may still be exposed on the domain
