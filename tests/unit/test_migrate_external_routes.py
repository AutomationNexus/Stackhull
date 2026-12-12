"""v1 file-provider routes in the dry-run, their import at step 6 and its rollback."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from _edge_helpers import edge_world
from test_migrate_dryrun import go, section
from v1_fixture import build_v1

from stackhull.lifecycle import external_routes
from stackhull.migrate import edge, v1_file_routes
from stackhull.migrate.dryrun import Probes, plan_hash
from stackhull.migrate.steps import s06_edge

ROUTES = """\
http:
  routers:
    router:
      rule: "Host(`router.{{ env "DOMAIN" }}`)"
      entryPoints: [websecure]
      service: router
    nas:
      rule: Host(`nas.example.com`)
      service: nas@file
      tls: {}
    mw:
      rule: Host(`mw.example.com`)
      middlewares: [basic]
      service: nas
    sonarr:
      rule: Host(`sonarr.example.com`)
      service: nas
    ghost:
      rule: Host(`ghost.{{env "NOPE"}}`)
      service: nas
    down:
      rule: Host(`down.example.com`)
      service: down
    web:
      rule: Host(`web.example.com`)
      entryPoints: [web]
      service: nas
  services:
    router:
      loadBalancer:
        servers:
          - url: "https://{{-   env "ROUTER_IP"   -}}:8443"
          # - url: "https://192.0.2.99"
        serversTransport: insecure
    nas:
      loadBalancer:
        passHostHeader: true
        servers: [{url: "http://192.0.2.5:5000"}]
    down:
      loadBalancer:
        servers: [{url: "http://198.51.100.7"}]
  serversTransports:
    insecure: {insecureSkipVerify: true}
tcp:
  routers:
    ssh: {rule: "HostSNI(`*`)", service: ssh}
"""

TRANSPORTS = """\
http:
  serversTransports:
    insecure:
      insecureSkipVerify: true
"""


def v1(tmp_path, args=("--providers.file.directory=/rules",)):
    fx = build_v1(tmp_path)
    rules = fx.config_root / "Traefik" / "rules"
    (rules / "more").mkdir(parents=True)
    (rules / "routes.yml").write_text(ROUTES, encoding="utf-8")
    (rules / "more" / "transports.yaml").write_text(TRANSPORTS, encoding="utf-8")
    (rules / "legacy.toml").write_text("[http]\n", encoding="utf-8")
    (rules / "notes.txt").write_text("ignored\n", encoding="utf-8")
    c = fx.docker.containers["Traefik"]
    c.inspect_extra["Mounts"].append({"Type": "bind", "Source": str(rules), "Destination": "/rules", "RW": False})
    c.inspect_extra["Args"] = list(args)
    c.env = ["DOMAIN=example.com", "ROUTER_IP=192.0.2.1", "CF_API_TOKEN=not-read"]
    return fx


def run(fx, tmp_path, down=("198.51.100.7",), dns=None, **kw):
    seen = []
    probes = Probes(statvfs=None, tcp=lambda h, p, t: seen.append((h, p, t)) or h not in down,
                    resolve=lambda h, p, t: list((dns or {}).get(h, ())))  # fmt: skip
    return go(fx, tmp_path, probes=probes, **kw), seen


def add_file(fx, name, text):
    (fx.config_root / "Traefik" / "rules" / name).write_text(text, encoding="utf-8")


def by_router(rep):
    return {e["router"]: e for e in rep.plan.edge["external"]}


def test_the_dry_run_lists_each_route_with_why(tmp_path):
    rep, seen = run(v1(tmp_path), tmp_path)
    got = by_router(rep)
    assert got["router"] | {} == {"file": "routes.yml", "router": "router", "host": "router",
                                  "backend_url": "https://192.0.2.1:8443", "tls_verify": False,
                                  "importable": True, "reason": None}  # fmt: skip
    probes = {e["router"]: e["probe"] for e in section(rep, 5).data["external_routes"]}
    assert (probes["router"], probes["down"], probes["mw"]) == ("ok", "refused", None)
    assert (got["nas"]["backend_url"], got["nas"]["tls_verify"], got["nas"]["importable"]) == (
        "http://192.0.2.5:5000", True, True)
    assert got["down"]["reason"] == v1_file_routes.UNREACHABLE
    assert got["down"]["backend_url"] == "http://198.51.100.7" and not got["down"]["importable"]
    assert got["mw"]["reason"] == "uses middlewares"
    assert got["sonarr"]["reason"] == "not imported: host taken by sonarr"
    assert got["ghost"]["reason"] == "unknown env var NOPE"
    assert got["web"]["reason"] == "not on the websecure entrypoint"
    assert got["ssh"]["reason"] == "TCP router (only HTTP routers are imported)"
    assert all(e["backend_url"] is None for e in got.values() if e["reason"] not in (None, v1_file_routes.UNREACHABLE))
    assert sorted(seen) == [("192.0.2.1", 8443, 2.0), ("192.0.2.5", 5000, 2.0), ("198.51.100.7", 80, 2.0)]
    s = section(rep, 5)
    assert "external routes (v1 file provider): 8 found, 2 importable" in s.lines
    assert "external router: https backend, tls verify off -> imported with auth none (as in v1)" in s.lines
    assert any(line.startswith("external down: skipped: backend unreachable") and "cs routes add" in line
               for line in s.lines)  # fmt: skip
    assert "routes.yml:down: skipped: backend unreachable" in s.warnings
    assert "routes.yml:mw: uses middlewares" in s.warnings
    assert "legacy.toml: a TOML file is not read; its routes are not imported" in s.warnings
    assert not any("transports" in w for w in s.warnings)  # identical in two files, no routers: silent
    assert not any(b["code"].startswith("external") for b in rep.blockers)


def test_a_transport_defined_differently_in_two_files_is_not_imported(tmp_path):
    fx = v1(tmp_path)
    (fx.config_root / "Traefik" / "rules" / "more" / "transports.yaml").write_text(
        TRANSPORTS.replace("true", "false"), encoding="utf-8")
    rep, _ = run(fx, tmp_path)
    assert by_router(rep)["router"]["reason"] == "serversTransport insecure is defined differently in two files"


STATIC = """\
entryPoints:
  websecure: {address: ":443"}
providers:
  file: {directory: /rules}
certificatesResolvers:
  LE: {acme: {email: ops@example.com}}
"""


def with_static(fx, text=STATIC):
    """Mount ``<config>/Traefik/etc/traefik`` at ``/etc/traefik`` with a static ``traefik.yml``."""
    etc = fx.config_root / "Traefik" / "etc" / "traefik"
    etc.mkdir(parents=True)
    (etc / "traefik.yml").write_text(text, encoding="utf-8")
    fx.docker.containers["Traefik"].inspect_extra["Mounts"].append(
        {"Type": "bind", "Source": str(etc), "Destination": "/etc/traefik", "RW": False})
    return etc


def test_the_provider_from_a_static_traefik_yml(tmp_path):
    fx = v1(tmp_path, args=())
    with_static(fx)
    add_file(fx, "le.yml", "http:\n  routers:\n    le:\n      rule: Host(`le.example.com`)\n      service: nas\n"
                           "      tls: {certResolver: le}\n")  # fmt: skip
    rep, _ = run(fx, tmp_path)
    got = by_router(rep)
    assert got["nas"]["importable"] and got["router"]["importable"]
    assert got["le"]["importable"]  # resolver names compare case-insensitively (LE == le)


def test_a_static_config_path_through_dotdot_is_refused_even_when_it_exists(tmp_path):
    fx = v1(tmp_path, args=("--configfile", "/rules/../etc/traefik/traefik.yml"))
    with_static(fx)
    rules = fx.config_root / "Traefik" / "rules"
    assert Path(rules, "..", "etc", "traefik", "traefik.yml").is_file()  # the escape would land on a real file
    rep, _ = run(fx, tmp_path)
    assert rep.plan.edge["external"] == []
    mounts = [{"Source": str(rules), "Destination": "/rules"}]
    assert v1_file_routes.host_path(mounts, "/rules/../etc/traefik/traefik.yml") is None
    assert v1_file_routes.host_path(mounts, "rules/routes.yml") is None
    assert v1_file_routes.host_path(mounts, "/rules/./routes.yml") == rules / "routes.yml"


def test_space_separated_flags_ignore_case(tmp_path):
    fx = v1(tmp_path, args=("--PROVIDERS.FILE.DIRECTORY", "/rules"))
    rep, _ = run(fx, tmp_path)
    assert by_router(rep)["nas"]["importable"]


@pytest.mark.parametrize("args", [
    ("--providers.file.directory=/rules", "--entrypoints.websecure.http.middlewares=auth@file"),
    ("--providers.file.directory=/rules", "--entryPoints.websecure.http.tls.options=modern@file"),
])  # fmt: skip
def test_entry_point_middlewares_or_tls_options_from_flags_block_every_route(tmp_path, args):
    rep, seen = run(v1(tmp_path, args=args), tmp_path)
    got = by_router(rep)
    want = v1_file_routes.EP_MIDDLEWARES if "middlewares" in args[1] else v1_file_routes.EP_TLS_OPTIONS
    assert got["nas"]["reason"] == got["router"]["reason"] == want and not got["nas"]["importable"]
    assert seen == []  # nothing importable, nothing probed
    assert f"routes.yml:nas: {want}" in section(rep, 5).warnings


def test_entry_point_middlewares_in_the_static_traefik_yml_block_every_route(tmp_path):
    fx = v1(tmp_path, args=())
    with_static(fx, STATIC.replace('websecure: {address: ":443"}',
                                   'websecure: {address: ":443", http: {middlewares: [auth@file]}}'))
    rep, _ = run(fx, tmp_path)
    assert {e["reason"] for e in rep.plan.edge["external"] if e["host"] in ("nas", "router")} == {
        v1_file_routes.EP_MIDDLEWARES}


def test_a_toml_static_config_or_provider_env_vars_warn_instead_of_zero_found(tmp_path):
    fx = v1(tmp_path, args=())
    etc = fx.config_root / "Traefik" / "etc"
    etc.mkdir()
    (etc / "traefik.toml").write_text("[providers.file]\ndirectory = \"/rules\"\n", encoding="utf-8")
    fx.docker.containers["Traefik"].inspect_extra["Mounts"].append(
        {"Type": "bind", "Source": str(etc), "Destination": "/etc/traefik", "RW": False})
    rep, _ = run(fx, tmp_path)
    assert any("static config /etc/traefik/traefik.toml is TOML" in w for w in section(rep, 5).warnings)
    fx2 = v1(tmp_path / "b", args=())
    fx2.docker.containers["Traefik"].env.append("TRAEFIK_PROVIDERS_FILE_DIRECTORY=/rules")
    rep2, _ = run(fx2, tmp_path / "b")
    w = [x for x in section(rep2, 5).warnings if "TRAEFIK_PROVIDERS_FILE_DIRECTORY" in x]
    assert w and "/rules" not in w[0] and rep2.plan.edge["external"] == []


def test_an_env_value_or_name_outside_the_allowlist_stays_unknown(tmp_path):
    fx = v1(tmp_path)
    fx.docker.containers["Traefik"].env += ["NAS_HOST=nas.example.com:80/x?y", "NAS_PATH=/srv", "SECRET_HOST=x"]
    add_file(fx, "env.yml", """\
http:
  routers:
    bad: {rule: "Host(`bad.example.com`)", service: bad}
    path: {rule: "Host(`path.example.com`)", service: path}
    tok: {rule: "Host(`{{ env "CF_API_TOKEN" }}.example.com`)", service: nas}
  services:
    bad: {loadBalancer: {servers: [{url: 'http://{{ env "NAS_HOST" }}'}]}}
    path: {loadBalancer: {servers: [{url: 'http://192.0.2.5{{ env "NAS_PATH" }}'}]}}
""")
    rep, _ = run(fx, tmp_path)
    got = by_router(rep)
    assert got["bad"]["reason"] == "unknown env var NAS_HOST"  # the value is no host: not substituted
    assert got["path"]["reason"] == "unknown env var NAS_PATH"  # the name has no allowed shape
    assert got["tok"]["reason"] == "unknown env var CF_API_TOKEN"
    assert "not-read" not in str(rep.plan.edge) and "nas.example.com:80" not in str(rep.plan.edge)


def test_no_file_provider_is_zero_routes_and_an_unmounted_one_warns(tmp_path):
    fx = build_v1(tmp_path)
    rep, seen = run(fx, tmp_path)
    assert rep.plan.edge["external"] == [] and seen == []
    fx2 = build_v1(tmp_path / "b")
    fx2.docker.containers["Traefik"].inspect_extra["Args"] = ["--providers.file.filename=/elsewhere/x.yml"]
    rep2, _ = run(fx2, tmp_path / "b")
    assert any("is not mounted from the host" in w for w in section(rep2, 5).warnings)


def test_the_plan_hash_moves_only_with_a_skip(tmp_path):
    fx = v1(tmp_path)
    a, _ = run(fx, tmp_path)
    b, _ = run(fx, tmp_path, down=("198.51.100.7", "192.0.2.5"))
    assert plan_hash(a.plan) != plan_hash(b.plan)  # an IP backend refusing the connect is skipped
    assert not by_router(b)["nas"]["importable"]
    assert all("probe" not in e and "reachable" not in e for e in a.plan.edge["external"])


DNS_ROUTE = """\
http:
  routers:
    dns: {rule: "Host(`dns.example.com`)", service: dns}
  services:
    dns: {loadBalancer: {servers: [{url: "http://box.example.com:8080"}]}}
"""


def test_a_name_that_does_not_resolve_is_imported_with_a_warning(tmp_path):
    fx = v1(tmp_path)
    add_file(fx, "dns.yml", DNS_ROUTE)
    rep, seen = run(fx, tmp_path)
    assert by_router(rep)["dns"]["importable"]
    assert not any(h == "box.example.com" for h, _, _ in seen)
    assert ("dns.yml:dns: the backend could not resolve from the StackHull host; imported anyway"
            in section(rep, 5).warnings)  # fmt: skip
    ok, _ = run(fx, tmp_path, dns={"box.example.com": ["192.0.2.50"]})
    assert plan_hash(ok.plan) == plan_hash(rep.plan)  # resolving or not: the same plan
    gone, seen = run(fx, tmp_path, dns={"box.example.com": ["192.0.2.50", "2001:db8::50"]},
                     down=("198.51.100.7", "192.0.2.50", "2001:db8::50"))  # fmt: skip
    assert by_router(gone)["dns"]["reason"] == v1_file_routes.UNREACHABLE  # resolved, and refused on each address
    assert ("192.0.2.50", 8080, 2.0) in seen and ("2001:db8::50", 8080, 2.0) in seen


def test_once_the_probe_budget_is_spent_the_rest_is_imported_unprobed(tmp_path, monkeypatch):
    fx = v1(tmp_path)
    a, _ = run(fx, tmp_path, down=())
    monkeypatch.setattr(v1_file_routes, "PROBE_DEADLINE", 0.0)
    b, seen = run(fx, tmp_path)  # 198.51.100.7 would refuse, but it is never asked
    assert seen == [] and by_router(b)["down"]["importable"]
    assert plan_hash(a.plan) == plan_hash(b.plan)
    assert any(w.startswith("routes.yml:down: not probed") and w.endswith("imported anyway")
               for w in section(b, 5).warnings)  # fmt: skip


def test_the_budget_also_bounds_a_slow_probe(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(v1_file_routes, "clock", lambda: now[0])
    asked = []

    def slow(h, p, t):
        asked.append(t)
        now[0] += 15.0
        return False

    probes = type("P", (), {"tcp": staticmethod(slow), "resolve": staticmethod(lambda h, p, t: [])})()
    assert v1_file_routes._probe(probes, "http://192.0.2.5", 20.0) == "refused"  # now 15
    assert v1_file_routes._probe(probes, "http://192.0.2.6", 16.0) == "refused"  # 1 s left: the connect gets 1 s
    assert v1_file_routes._probe(probes, "http://192.0.2.7", 20.0) == "not probed"  # now 30: spent
    assert v1_file_routes._probe(probes, "http://nas.example.com", 20.0) == "not probed"
    assert asked == [2.0, 1.0]


def test_a_hung_resolver_returns_within_its_timeout(monkeypatch):
    monkeypatch.setattr(v1_file_routes.socket, "getaddrinfo", lambda *a, **kw: time.sleep(5) or [])
    t0 = time.monotonic()
    assert v1_file_routes.resolve("box.example.com", 80, 0.2) == []
    assert time.monotonic() - t0 < 2.0


def test_hosts_of_apps_cs_already_runs_and_their_sni_labels_are_taken(tmp_path):
    fx = v1(tmp_path)
    add_file(fx, "mail.yml", "http:\n  routers:\n    mail: {rule: \"Host(`mail.example.com`)\", service: nas}\n")
    rep, _ = run(fx, tmp_path, cs_hosts={"nas": "appsso", "mail": "apptcp"})
    got = by_router(rep)
    assert got["nas"]["reason"] == "not imported: host taken by appsso"
    assert got["mail"]["reason"] == "not imported: host taken by apptcp"


# -- step 6: import and rollback ----------------------------------------------------------------


def entry(host, url="http://192.0.2.5:5000", verify=True, importable=True, reason=None):
    return {"file": "r.yml", "router": host, "host": host, "backend_url": url, "tls_verify": verify,
            "importable": importable, "reason": reason}  # fmt: skip


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(edge.lifecycle_edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(edge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(edge.swap, "current_version", lambda store, name: None)
    w.asked = []
    monkeypatch.setattr(edge, "http_status", lambda a, p, host: w.asked.append(host) or (None if "down" in host else 200))
    w.env.plan["edge"]["external"] = [
        entry("nas"), entry("router", "https://192.0.2.1:8443", verify=False),
        entry("down", "http://198.51.100.7", importable=False, reason=v1_file_routes.UNREACHABLE),
        entry("mw", None, None, importable=False, reason="uses middlewares"),
    ]  # fmt: skip
    return w


def test_step6_imports_only_the_importable_routes_with_no_login(x):
    external_routes.create_route(x.rt, "mine", "http://192.0.2.8", trigger=False)
    s06_edge.do(x.env)
    got = {r.host: r for r in external_routes.list_routes(x.rt.db)}
    assert sorted(got) == ["mine", "nas", "router"]
    assert (got["router"].auth, got["router"].source, got["router"].tls_verify) == ("none", "migrate", False)
    assert got["mine"].source == "operator"
    assert x.led.data["facts"][edge.IMPORTED] == ["nas", "router"]
    assert {"nas.example.com", "router.example.com"} <= set(x.asked)
    s06_edge.do(x.env)  # a re-run is idempotent
    assert len(external_routes.list_routes(x.rt.db)) == 3


def test_undo_removes_only_the_imported_rows_the_operator_left_alone(x):
    s06_edge.do(x.env)
    external_routes.create_route(x.rt, "mine", "http://192.0.2.8", trigger=False)
    external_routes.update_route(x.rt, "nas", auth="sso", trigger=False)  # the operator kept editing it
    assert external_routes.get_route(x.rt.db, "nas").source == "operator"
    s06_edge.undo(x.env)
    assert external_routes.stored_hosts(x.rt.db) == ["mine", "nas"]


def test_v1_is_restored_even_when_removing_the_imported_rows_fails(x, monkeypatch):
    s06_edge.do(x.env)
    restored = []
    monkeypatch.setattr(edge.cutover, "restore", lambda env, app, targets: restored.append(app) or True)
    monkeypatch.setattr(edge.cutover, "targets", lambda env, app: [])

    def boom(rt, hosts):
        assert restored, "v1 comes back before the cleanup"
        raise RuntimeError("db locked")

    monkeypatch.setattr(edge.external_routes, "remove_imported", boom)
    assert edge.restore_edge(x.env) is True
    assert restored
    assert any("nas, router" in c and "cs routes remove" in c for c in x.led.data["checklist"])
    assert sorted(external_routes.stored_hosts(x.rt.db)) == ["nas", "router"]


def test_a_host_taken_since_the_dry_run_is_logged_not_fatal(x):
    x.env.plan["edge"]["external"].append(entry("cs"))
    s06_edge.do(x.env)
    assert "cs" not in external_routes.stored_hosts(x.rt.db)
