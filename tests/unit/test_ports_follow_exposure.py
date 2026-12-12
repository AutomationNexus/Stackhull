"""Host ports follow the exposure.

An ``internal`` app publishes no host port, neither a manifest ``default_host`` nor an operator bind, unless
migration 2140 grandfathered the install (``publish_legacy``). ``lan`` and ``domain`` publish what they did before.
An install that lands on ``internal`` and would have published a port is a risk the operator must acknowledge
(``internal_ports_closed``), on the route and again in the job.
"""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from _api_helpers import make_api
from _lifecycle_helpers import StubCtx, serve
from _ports_helpers import BIND_OPTIONS, BOUND, DECLARED, HPORT, OPERATOR, bind_set, compose_ports, port_rows, write_ported
from _render_helpers import SETTINGS, ctx, digest

import stackhull
from stackhull.apps.registry import Registry
from stackhull.core.settings import Settings
from stackhull.lifecycle import exposure_default as ed
from stackhull.lifecycle import records, switch_preview
from stackhull.lifecycle.alloc import default_ports, desired_binds, p2p_ports
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.render.compose import render_app
from stackhull.render.files import load_templates

BUNDLED = Registry.load()
S = Settings.model_validate(SETTINGS)
SHARED_VPN = {"enabled": True}


def declared(m):
    """Return the manifest's ``default_host`` ports: the list every exposure published earlier."""
    return {(key, p.container, p.proto, p.default_host) for key, spec in m.all_containers.items()
            for p in spec.ports if p.default_host is not None}  # fmt: skip


def web(m):
    """Return the lan web port bind of ``m`` (it keeps its number on the host); nothing when a declared port is it."""
    taken = {(key, cport, proto) for key, cport, proto, _ in declared(m)}
    return {("main", m.http_port, "tcp", m.http_port)} if m.http_port and ("main", m.http_port, "tcp") not in taken else set()


def at(m, exposure, options=None, **kw):
    return bind_set(desired_binds(m, options or {}, exposure, S, **kw))


def operator_bind(m):
    """Return ``(options, bind)``: the operator moved the first declared port of ``m`` to another host port."""
    key, cport, proto, _ = sorted(declared(m))[0]
    entry = {"container": key, "container_port": cport, "proto": proto, "host_port": BOUND}
    return {"network": {"binds": [entry]}}, (key, cport, proto, BOUND)


PORTED = sorted(m.id for m in BUNDLED.all() if declared(m) and m.id != "traefik")


def test_the_bundled_apps_with_host_ports_are_the_ones_this_pins():
    assert PORTED == ["betterdesk", "cortendesk", "plex", "qbittorrent", "rustdesk", "sftpgo", "wg-easy"]


# -- the gate: alloc.default_ports / alloc.desired_binds ---------------------------------------------


@pytest.mark.parametrize("app_id", PORTED)
def test_an_internal_app_publishes_nothing(app_id):
    m = BUNDLED.get(app_id)
    assert desired_binds(m, {}, "internal", S) == []
    assert default_ports(m, "internal") == {}


@pytest.mark.parametrize("app_id", PORTED)
def test_lan_and_domain_publish_what_they_did_before(app_id):
    m = BUNDLED.get(app_id)
    assert at(m, "domain") == declared(m)
    assert at(m, "lan") == declared(m) | web(m)  # plus the lan web port, on the same number


@pytest.mark.parametrize("app_id", PORTED)
def test_a_grandfathered_internal_app_keeps_the_list_it_had(app_id):
    m = BUNDLED.get(app_id)
    assert at(m, "internal", publish_legacy=True) == declared(m)
    assert default_ports(m, "internal", publish_legacy=True) == default_ports(m, "domain")


@pytest.mark.parametrize("app_id", PORTED)
def test_an_operator_bind_is_not_published_at_internal_either(app_id):
    m = BUNDLED.get(app_id)
    options, bind = operator_bind(m)
    assert desired_binds(m, options, "internal", S) == []
    if (bind[0], bind[1], bind[2]) in p2p_ports(m):
        assert bind not in at(m, "lan", options)  # a p2p port takes no operator bind at all
        return
    assert bind in at(m, "lan", options) and bind in at(m, "domain", options)
    assert bind in at(m, "internal", options, publish_legacy=True)  # the grandfathered install keeps its bind too


def test_the_lan_web_port_is_unchanged():
    m = BUNDLED.get("heimdall")  # a web page and no declared port
    assert not declared(m) and m.http_port == 80
    assert at(m, "lan") == {("main", 80, "tcp", 80)}
    assert at(m, "internal") == set() and at(m, "domain") == set()
    assert at(m, "internal", publish_legacy=True) == set()  # the flag brings back the old list, which had no web port


def test_traefik_is_never_internal_and_keeps_its_edge_ports():
    m = BUNDLED.get("traefik")
    assert list(m.exposure.allowed) == ["lan"]
    assert at(m, "lan") == {("main", 80, "tcp", 80), ("main", 443, "tcp", 443)}


def test_a_shared_vpn_member_publishes_nothing_at_internal():
    m = BUNDLED.get("qbittorrent")
    assert desired_binds(m, {"vpn": SHARED_VPN}, "internal", S) == []
    assert {(b.container, b.proto, b.host_port) for b in desired_binds(m, {"vpn": SHARED_VPN}, "domain", S)} == {
        (key, proto, host) for key, cport, proto, host in declared(m)
        if (key, cport, proto) not in p2p_ports(m)}  # fmt: skip  (a p2p port is never published on the VPN)


# -- the compose file ---------------------------------------------------------------------------------


def published(m, exposure, **kw):
    """Return ``{service: [host port, ...]}`` of the compose file ``m`` renders at ``exposure``."""
    c = ctx(exposure=exposure, options={}, digests={k: digest(k) for k in m.all_containers})
    binds = desired_binds(m, {}, exposure, c.settings, **kw)
    doc = yaml.safe_load(render_app(m, replace(c, binds=binds), load_templates(m.id)).compose_yaml)
    return {name: sorted({int(p["published"]) for p in svc["ports"]})
            for name, svc in doc["services"].items() if svc.get("ports")}  # fmt: skip


@pytest.mark.parametrize("app_id", PORTED)
def test_the_compose_file_of_an_internal_app_publishes_no_port(app_id):
    m = BUNDLED.get(app_id)
    assert published(m, "internal") == {}
    hosts = sorted({host for _, _, _, host in declared(m)})
    assert sorted({p for ports in published(m, "domain").values() for p in ports}) == hosts
    assert published(m, "internal", publish_legacy=True) == published(m, "domain")


def test_traefik_still_publishes_its_edge_ports():
    assert published(BUNDLED.get("traefik"), "lan") == {"traefik": [80, 443]}


# -- every caller of the gate is classified ------------------------------------------------------------

# ``True``: the call passes the record's flag (or an explicit one); ``False``: it has no installed row to read, so
# it asks for the ungated default and the app's real exposure decides. A new caller must be added here.
CALLERS = {
    ("api/routers/custom_apps.py", "preview_custom_app"): False,
    ("certs/swap.py", "edge_addresses"): True,
    ("lifecycle/alloc.py", "allocate_app"): True,
    ("lifecycle/alloc.py", "auto_default_ports"): False,
    ("lifecycle/alloc.py", "desired_binds"): True,  # its own call of ``default_ports``
    ("lifecycle/alloc.py", "lan_web_port"): False,
    ("lifecycle/alloc.py", "preview_lines"): True,
    ("lifecycle/alloc.py", "rendered_plan"): True,
    ("lifecycle/alloc.py", "validate_network_options"): True,
    ("lifecycle/edge.py", "_port_problems"): True,
    ("lifecycle/exposure_default.py", "internal_ports"): True,
    ("lifecycle/exposure_move.py", "_published"): True,
    # the install preview's clash list reads the same binds an install would publish, before the move
    ("lifecycle/preview.py", "port_conflicts"): False,
    ("lifecycle/shared_vpn.py", "member_pending"): True,
    ("lifecycle/switch_preview.py", "_to_binds"): True,
    ("migrate/dryrun.py", "_edge_ports"): False,
}


def test_every_caller_of_the_gate_is_classified():
    root = Path(stackhull.__file__).parent
    found: dict[tuple[str, str], set[bool]] = {}
    for path in sorted(root.rglob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for node in ast.walk(fn):
                name = getattr(getattr(node, "func", None), "attr", None) or getattr(getattr(node, "func", None), "id", None)
                if isinstance(node, ast.Call) and name in ("desired_binds", "default_ports"):
                    passes = any(k.arg == "publish_legacy" for k in node.keywords)
                    found.setdefault((path.relative_to(root).as_posix(), fn.name), set()).add(passes)
    assert {k: v for k, v in found.items() if len(v) != 1} == {}  # one function never mixes the two
    assert {k: next(iter(v)) for k, v in found.items()} == CALLERS


# -- the preview and the app list carry the same risk, and a switch keeps the VALUE it means


def test_the_preview_and_the_app_list_carry_the_internal_risk_of_a_default_internal_app(api):
    built = api(default="internal")  # the manifest default is internal: a fresh install lands there
    exposure = built.client().post("/api/apps/web/install/preview").json()["exposure"]
    assert exposure["mode"] == "internal" and exposure["lan_risks"] == [ed.INTERNAL_PORTS_CLOSED]
    assert f"host ports {HPORT}/tcp" in exposure["risk_messages"][ed.INTERNAL_PORTS_CLOSED]
    assert ed.INTERNAL_PORTS_CLOSED not in exposure["lan_risk_messages"]  # the map the dialog reads for a LAN pick
    listed = next(a for a in built.client().get("/api/apps").json()["apps"] if a["id"] == "web")
    assert listed["lan_risks"] == [ed.INTERNAL_PORTS_CLOSED]  # the app list says what the preview says


def test_a_switch_preview_keeps_a_legacy_row_only_when_it_is_installed(world):
    rt = world(default="internal")
    m = rt.registry.get("web")
    records.upsert_app(rt.db, "web", options={}, exposure="internal", auth_mode=m.auth.default)
    records.set_publish_legacy(rt.db, "web", 1)  # the row an earlier install left behind
    assert bind_set(switch_preview._to_binds(rt, m, [])) == set()  # a first install clears the flag: nothing kept
    records.mark_installed(rt.db, "web", 1)
    assert bind_set(switch_preview._to_binds(rt, m, [])) == declared(m)  # an installed row keeps what it published


# -- the install: the route and the job ask for the acknowledgement -----------------------------------


@pytest.fixture
def api(cli, cheap_hash, tmp_path):
    """``api(**write_ported)``: the API over one fixture app ``web`` that declares host port 39000."""

    def make(**kw):
        write_ported(tmp_path / "apps", "web", **kw)
        return make_api(cli, apps={})

    return make


@pytest.fixture
def world(life, tmp_path):
    """``world(**write_ported)``: a lifecycle runtime over the same app, with a live health target."""
    server, port = serve()

    def make(**kw):
        write_ported(tmp_path / "apps", "web", port=port, **kw)
        return life.build()

    yield make
    server.shutdown()


def install(built, **body):
    return built.client().post("/api/apps/web/install", json=body)


def jobs(built):
    return built.rt.db.connection().execute("SELECT COUNT(*) FROM jobs").fetchone()[0]


def refused(r, built, port):
    """Assert the 422 of an install that would close ``port`` without the acknowledgement; nothing was queued."""
    assert r.status_code == 422 and r.json()["code"] == "validation_error", r.text
    body = r.json()
    m = built.rt.registry.get("web")
    assert body["message"].startswith("Acknowledge the risk first. ")
    assert body["detail"]["apps"] == ["web"] and body["detail"]["risks"] == {"web": [ed.INTERNAL_PORTS_CLOSED]}
    sentence = body["detail"]["messages"]["web"][ed.INTERNAL_PORTS_CLOSED]
    assert sentence == (f"{m.name} would stop publishing host ports {port}/tcp on internal, where it is reachable "
                        "only inside its stack.")  # fmt: skip
    assert sentence in body["message"] and jobs(built) == 0


def test_the_route_refuses_an_internal_install_that_would_close_a_port(api):
    built = api()
    refused(install(built, exposure="internal"), built, HPORT)
    assert records.get_app(built.rt.db, "web") is None  # refused before anything was stored


def test_the_route_accepts_it_with_the_acknowledgement(api):
    built = api()
    r = install(built, exposure="internal", acknowledge=["web"])
    assert r.status_code == 202, r.text
    assert jobs(built) == 1


def test_the_route_asks_nothing_on_lan_or_for_an_app_with_no_port(api):
    built = api()
    r = install(built, exposure="lan")
    assert r.status_code == 202, r.text


def test_an_internal_install_of_an_app_with_no_published_port_is_not_a_risk(api):
    built = api(host_port=None)  # ``default_host: null``: nothing is published until the operator binds it
    r = install(built, exposure="internal")
    assert r.status_code == 202, r.text


def test_a_first_install_at_internal_with_a_bind_in_the_request_options_is_refused(api):
    built = api(host_port=None)
    refused(install(built, exposure="internal", options=BIND_OPTIONS), built, BOUND)
    assert records.get_app(built.rt.db, "web") is None  # the options were not stored either
    r = install(built, exposure="internal", options=BIND_OPTIONS, acknowledge=["web"])
    assert r.status_code == 202, r.text


def test_the_job_refuses_the_same_install(world):
    rt = world()
    with pytest.raises(LifecycleError, match=rf"^Acknowledge the risk first\. .*host ports {HPORT}/tcp on internal"):
        install_app(StubCtx(rt), "web", choices={"exposure": "internal"})
    assert records.get_app(rt.db, "web") is None and port_rows(rt, "web") == set()


def test_the_job_refuses_a_bind_in_the_choices_too(world):
    rt = world(host_port=None)
    with pytest.raises(LifecycleError, match=rf"^Acknowledge the risk first\. .*host ports {BOUND}/tcp on internal"):
        install_app(StubCtx(rt), "web", choices={"exposure": "internal", "options": BIND_OPTIONS})
    assert records.get_app(rt.db, "web") is None


def test_the_acknowledged_internal_install_publishes_nothing(world):
    rt = world()
    install_app(StubCtx(rt), "web", choices={"exposure": "internal"}, acknowledged=["web"])
    rec = records.get_app(rt.db, "web")
    assert (rec.installed, rec.exposure, rec.publish_legacy) == (True, "internal", False)
    assert port_rows(rt, "web") == set() and compose_ports(rt, "web") == []


def test_the_same_app_on_lan_publishes_its_port_and_its_bind(world):
    rt = world()
    install_app(StubCtx(rt), "web", choices={"exposure": "lan", "options": BIND_OPTIONS})
    assert OPERATOR in port_rows(rt, "web") and DECLARED not in port_rows(rt, "web")  # the bind replaces the default
    assert BOUND in compose_ports(rt, "web")


def test_an_off_vpn_remap_of_a_p2p_port_is_not_kept_by_design():
    """A p2p port takes no operator bind (the forwarded port is the way in), so a remap stored by an
    older release is ignored, off the VPN too, and the port returns to its manifest default."""
    m = BUNDLED.get("qbittorrent")
    options = {"network": {"binds": [{"container": "main", "container_port": 42069, "proto": "tcp", "host_port": 52000}]}}
    got = at(m, "lan", options)
    assert ("main", 42069, "tcp", 52000) not in got and ("main", 42069, "tcp", 42069) in got
