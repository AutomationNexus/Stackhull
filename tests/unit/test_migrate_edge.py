"""Step 6, the edge cutover and its restore (fake daemon; the TLS and HTTP calls are seams)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _edge_helpers import DUMPER, EDGE, calls, edge_world

from stackhull.core import locks
from stackhull.lifecycle import records
from stackhull.migrate import edge
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s06_edge, s11_verify

LEAF = SimpleNamespace(serial="1a", sha256="00", not_after="x")


@pytest.fixture
def x(life, tmp_path, monkeypatch):
    w = edge_world(life, tmp_path, monkeypatch)
    expose(w, "domain")  # what step 5's cutover left: v2 serves alpha on its hostname
    w.applied = []
    w.shakes, w.statuses, w.consumers = [], {}, []
    monkeypatch.setattr(edge.lifecycle_edge, "apply_edge", lambda ctx: w.applied.append(locks.held()))
    monkeypatch.setattr(edge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(edge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(edge, "handshake", lambda a, p, sni, exp, wait: w.shakes.append(sni) or True)
    monkeypatch.setattr(edge, "http_status", lambda a, p, host: w.statuses.get(host, 200))
    ticks = iter([100.0, 107.5])
    monkeypatch.setattr(edge, "clock", lambda: next(ticks))
    return w


def expose(x, exposure):
    records.upsert_app(x.rt.db, "alpha", options={}, exposure=exposure, auth_mode="sso")


def host(x):
    return f"{x.rt.registry.get('alpha').http_host}.example.com"


def with_cert(x, monkeypatch, failing=()):
    monkeypatch.setattr(edge.swap, "current_version", lambda store, name: 3)
    monkeypatch.setattr(edge.swap, "expected_leaf", lambda store, name, n: LEAF)
    monkeypatch.setattr(edge.swap, "consumers_of", lambda rt, name: ["plexlike", "stalwart"])
    monkeypatch.setattr(edge.swap, "_consumer", lambda ctx, name, a, n: x.consumers.append(a) or (["restart failed"] if a in failing else []))


def test_edge_names_are_the_traefik_and_the_dumper_only(x):
    assert edge.edge_names(x.env) == [EDGE, DUMPER]


def test_cutover_stops_v1_then_brings_the_builtin_edge_up_and_records_the_downtime(x):
    s06_edge.do(x.env)
    assert calls(x, "v1_stop") == [("v1_stop", EDGE), ("v1_stop", DUMPER)]
    assert len(x.applied) == 1 and "app:traefik" in x.applied[0]  # the edge bring-up holds traefik
    assert x.shakes == []  # no imported cert: routes are checked for an answer only
    assert x.led.data["facts"]["edge"]["downtime_s"] == 7.5
    assert any("no imported cert" in i for i in x.led.data["checklist"])
    assert not calls(x, "v1_remove")  # the removal is step 10's


def test_every_routed_app_is_handshaken_on_its_hostname_and_the_consumers_restart(x, monkeypatch):
    with_cert(x, monkeypatch)
    s06_edge.do(x.env)
    assert x.shakes == [f"{x.rt.registry.get('alpha').http_host}.example.com"]
    assert x.consumers == ["plexlike", "stalwart"]


def test_cutover_restarts_the_consumers_while_network_and_edge_are_held(x, monkeypatch):
    """The migration holds network+edge (no app locks); the swap's skip rule is opt-in, so it restarts."""
    monkeypatch.setattr(edge.swap, "current_version", lambda store, name: 3)
    monkeypatch.setattr(edge.swap, "expected_leaf", lambda store, name, n: LEAF)
    monkeypatch.setattr(edge.swap, "consumers_of", lambda rt, name: ["plexlike", "stalwart"])
    monkeypatch.setattr(edge.swap, "cert_info", lambda rt, name, n, m: SimpleNamespace(
        serial="1a", not_after="x", pfx_passphrase_secret=None))  # fmt: skip
    monkeypatch.setattr(edge.swap, "_running", lambda rt, m: True)
    monkeypatch.setattr(edge.swap, "_renew_step", lambda ctx, name, m, info, mode: x.consumers.append(m.id) or None)
    monkeypatch.setattr(edge.swap, "_verify_ports", lambda ctx, name, m, expected, wait: [])
    real_get = x.rt.registry.get
    monkeypatch.setattr(x.rt.registry, "get",
                        lambda aid: SimpleNamespace(id=aid) if aid in {"plexlike", "stalwart"} else real_get(aid))  # fmt: skip
    with x.ctx.locked("network", "edge"):  # what migrate.apply holds for every non-pre-lock step
        s06_edge.do(x.env)
    assert x.consumers == ["plexlike", "stalwart"]  # the REAL swap._consumer/_unlocked ran
    assert not any("skipped" in line for line in x.ctx.lines)


@pytest.mark.parametrize("status", [None, 404, 502])
def test_a_route_that_answers_wrongly_fails_the_step(x, status):
    x.statuses[f"{x.rt.registry.get('alpha').http_host}.example.com"] = status
    with pytest.raises(StepError) as ei:
        s06_edge.do(x.env)
    assert ei.value.code == "route_down"


def test_a_route_serving_the_wrong_cert_fails_the_step(x, monkeypatch):
    with_cert(x, monkeypatch)
    monkeypatch.setattr(edge, "handshake", lambda *a: False)
    with pytest.raises(StepError) as ei:
        s06_edge.do(x.env)
    assert ei.value.code == "route_cert"
    assert x.consumers == []  # nothing restarts onto a cert the edge does not serve


def test_a_failed_consumer_restart_fails_the_step_and_undo_restores_v1(x, monkeypatch):
    with_cert(x, monkeypatch, failing=("stalwart",))
    with pytest.raises(StepError) as ei:
        s06_edge.do(x.env)
    assert ei.value.code == "consumer_restart"
    s06_edge.undo(x.env)
    assert [n for m, n in calls(x, "v1_start")] == [EDGE, DUMPER]
    assert all(x.docker.containers[n].status == "running" for n in (EDGE, DUMPER))


def test_undo_composes_down_the_new_edge_and_recreates_a_removed_v1_container(x):
    s06_edge.do(x.env)
    (x.rt.paths.stacks / "traefik").mkdir(parents=True)
    (x.rt.paths.stacks / "traefik" / "compose.yml").write_text("services: {}\n", encoding="utf-8")
    x.docker.v1_remove(DUMPER)
    s06_edge.undo(x.env)
    assert [str(c.args["project"]) for c in x.docker.calls[x.mark:] if c.method == "compose_down"] == ["cs-traefik"]
    assert calls(x, "v1_start") == [("v1_start", EDGE)]
    assert calls(x, "v1_scoped_up_no_deps") == [("v1_scoped_up_no_deps", "traefik_cert_dumper")]
    assert x.docker.containers[DUMPER].status == "running"


def test_undo_does_nothing_when_the_edge_was_never_stopped(x):
    s06_edge.undo(x.env)
    assert not [c for c in x.docker.calls[x.mark:] if c.method.startswith(("v1_", "compose_"))]


def test_no_v1_edge_container_is_an_error(x):
    for n in (EDGE, DUMPER):
        x.docker.v1_remove(n)
    with pytest.raises(StepError) as ei:
        s06_edge.do(x.env)
    assert ei.value.code == "no_v1_edge"


def test_http_status_is_none_when_the_edge_is_unreachable(monkeypatch):
    def refuse(*a, **kw):
        raise ConnectionRefusedError

    monkeypatch.setattr(edge.socket, "create_connection", refuse)
    assert edge.http_status("127.0.0.1", 9, "app.example.com") is None


# ------------------------------------------------------------------ only what the built-in edge serves


@pytest.mark.parametrize("exposure", ["internal", "lan"])
def test_a_v1_route_to_an_app_v2_keeps_internal_is_not_probed_and_the_step_passes(x, monkeypatch, exposure):
    with_cert(x, monkeypatch)
    expose(x, exposure)
    x.statuses[host(x)] = 404  # the built-in edge has no router for it: a 404 is right, not a failure
    probed = []
    monkeypatch.setattr(edge, "http_status", lambda a, p, h: probed.append(h) or x.statuses.get(h, 200))
    s06_edge.do(x.env)
    assert x.shakes == [] and probed == []
    assert "edge: alpha was routed by v1; v2 keeps it internal (not probed)" in x.ctx.lines
    assert not any(host(x) in line for line in x.ctx.lines)  # names only


def test_a_domain_exposed_app_answering_404_still_fails_route_down(x):
    x.statuses[host(x)] = 404
    with pytest.raises(StepError) as ei:
        s06_edge.do(x.env)
    assert ei.value.code == "route_down"
    assert f"edge: {host(x)} answered 404" in x.ctx.lines


def test_the_probed_host_is_the_one_the_edge_renders(x, monkeypatch):
    monkeypatch.setattr(edge.lifecycle_edge, "_cert_domain", lambda rt, aid: "other.example.com")
    assert edge._routes(x.env) == [f"{x.rt.registry.get('alpha').http_host}.other.example.com"]


def test_an_app_without_a_deployment_row_is_not_probed(x, monkeypatch):
    monkeypatch.setattr(edge.records, "get_app", lambda db, aid: None)
    assert edge._routes(x.env) == []
    assert any("alpha was routed by v1" in line for line in x.ctx.lines)


@pytest.fixture
def verify(x, monkeypatch):
    x.rt.check_context = object()
    monkeypatch.setattr(s11_verify, "run_checks", lambda ctx, phase, ids: [])
    monkeypatch.setattr(s11_verify.health, "probe_once", lambda app, rt, opts: SimpleNamespace(ok=True))
    monkeypatch.setattr(s11_verify.reconcile, "rows", lambda rt: [])
    monkeypatch.setattr(s11_verify, "CertStore", lambda rt: object())
    monkeypatch.setattr(s11_verify.swap, "current_version", lambda store, name: None)
    x.statuses[host(x)] = 404
    return x


def test_verify_skips_an_internal_app_the_same_way(verify):
    expose(verify, "internal")
    s11_verify.do(verify.env)
    assert verify.led.data["facts"]["verify"]["failed"] == []


def test_verify_still_fails_a_domain_route_that_answers_404(verify):
    with pytest.raises(StepError):
        s11_verify.do(verify.env)
    assert verify.led.data["facts"]["verify"]["failed"] == ["route.route_down"]


def test_every_v1_route_v2_keeps_internal_is_skipped_not_just_one_app(x, monkeypatch):
    # host B: crossseed, then flaresolverr (both internal-only manifests) answered 404
    x.env.plan["edge"]["routers"] = {"alpha-router": "alpha", "cs": "crossseed", "fs": "flaresolverr"}
    for aid in ("crossseed", "flaresolverr"):
        x.led.set_app(aid, "configured")
        records.upsert_app(x.rt.db, aid, options={}, exposure="internal", auth_mode="app")
    probed = []
    monkeypatch.setattr(edge, "http_status", lambda a, p, h: probed.append(h) or (200 if h == host(x) else 404))
    s06_edge.do(x.env)
    assert probed == [host(x)]  # the domain-exposed app is still checked
    for aid in ("crossseed", "flaresolverr"):
        assert f"edge: {aid} was routed by v1; v2 keeps it internal (not probed)" in x.ctx.lines


# ------------------------------------------------------------------ step 5 keeps a v1-public app on its domain


def fake_manifest(aid, default, allowed):
    return SimpleNamespace(id=aid, exposure=SimpleNamespace(default=default, allowed=tuple(allowed)),
                           auth=SimpleNamespace(default="sso"))  # fmt: skip


@pytest.fixture
def opts(x, monkeypatch):
    from stackhull.migrate import cutover

    monkeypatch.setattr(cutover, "mount_sources", lambda env, app, m: {})
    monkeypatch.setattr(cutover, "network_options", lambda env, app: {})
    monkeypatch.setattr(cutover, "install_default", lambda m, settings: False)
    x.env.plan["edge"]["routers"] = {"alpha-router": "alpha", "p": "plexlike", "c": "crossseed"}

    def write(aid, default, allowed):
        cutover.write_options(x.env, {"app_id": aid}, fake_manifest(aid, default, allowed))
        return records.get_app(x.rt.db, aid).exposure

    return write


def test_a_v1_routed_app_with_a_lan_default_gets_domain(opts):
    assert opts("plexlike", "lan", ["internal", "lan", "domain"]) == "domain"


def test_a_v1_routed_internal_only_app_keeps_its_default(opts):
    assert opts("crossseed", "internal", ["internal"]) == "internal"


def test_an_app_v1_never_routed_gets_its_default(opts):
    assert opts("unrouted", "lan", ["internal", "lan", "domain"]) == "lan"


def test_an_existing_row_keeps_its_exposure(opts, x):
    records.upsert_app(x.rt.db, "plexlike", options={}, exposure="internal", auth_mode="sso")
    assert opts("plexlike", "lan", ["internal", "lan", "domain"]) == "internal"


def test_a_new_row_the_default_puts_on_the_domain_is_named_in_the_log(opts, x):
    opts("fresh", "domain", ["internal", "domain"])
    assert ("fresh: v1 never routed it; it now gets a signed-in page on the domain "
            "(choose internal to keep it off the domain)") in x.ctx.lines  # fmt: skip


def test_no_log_line_when_v1_routed_it_or_the_default_is_not_domain(opts, x):
    opts("internal-only", "internal", ["internal", "domain"])
    opts("plexlike", "lan", ["internal", "lan", "domain"])  # routed by v1: kept on its hostname, not the default
    assert not [line for line in x.ctx.lines if "signed-in page on the domain" in line]
