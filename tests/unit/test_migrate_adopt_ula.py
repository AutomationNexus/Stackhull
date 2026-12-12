"""A v1 host whose network was renumbered to a ULA ``/80`` before migration is adopted as ``ula``.

The v1 state is the synthetic install with its network edited the way the operator renumbers v1 by
hand: v1's ``edit_network`` writes ``site.network.subnet_v6``/``gateway_v6``, and ``trusted_proxy_cidrs`` (no
v1 setter) is rewritten in state by script as a comma string. Synthetic prefixes only .
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _cutover_helpers import build_world
from _edge_helpers import edge_world
from _lifecycle_helpers import StubCtx
from test_migrate_steps import DASH, UNITS, Rt, make_env
from v1_fixture import add_app, build_v1

from stackhull.apps.registry import Registry
from stackhull.apps.stalwart import hooks as stalwart_hooks
from stackhull.core.systemd import Systemd
from stackhull.lifecycle.hookctx import _subnets
from stackhull.links.formats import toml_get
from stackhull.migrate import cutover, rollback
from stackhull.migrate import edge as medge
from stackhull.migrate.apply import StepError
from stackhull.migrate.dryrun import Probes, render_text, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps import s02_network as S2
from stackhull.migrate.steps import s05_cutover, s06_edge, s10_removals
from stackhull.migrate.steps import s09_subnet_settings as S9
from stackhull.net.ipam import ULA_WARNING
from stackhull.net.network import adopt_network
from stackhull.render.traefik import render_static

V1_NET = "cognitivesystems"
ULA_V4, ULA_V6, ULA_GW6 = "10.11.12.0/24", "fd10:11:12::/80", "fd10:11:12::1"
OLD_V6 = "2001:db8:10:11:12::/80"  # the prefix before the operator's renumbering; must appear nowhere
SONARR_V4, SONARR_V6 = "10.11.12.20", "fd10:11:12::20"
STATIC_V4, STATIC_V6 = "10.11.12.50", "fd10:11:12::50"


def renumber(docker) -> None:
    """Replace the fake daemon's v1 network with the renumbered one (same name, both families)."""
    del docker.networks[V1_NET]
    docker.add_network(V1_NET, subnets=[ULA_V4, ULA_V6], enable_ipv6=True,
                       labels={"com.docker.compose.project": V1_NET, "com.docker.compose.network": "default"})  # fmt: skip


def build_ula_v1(tmp_path, *, stalwart=True, **kw):
    """The synthetic v1 install after the operator's renumbering, with a static v6 on Sonarr and a v1 Stalwart."""
    fx = build_v1(tmp_path, **kw)
    fx.state["site"]["network"] = {
        "subnet_v4": ULA_V4, "subnet_v6": ULA_V6, "gateway_v6": ULA_GW6, "enable_ipv6": True,
        "trusted_proxy_cidrs": f"{ULA_V4},{ULA_V6}",
    }  # fmt: skip
    fx.rewrite_state()
    renumber(fx.docker)
    fx.docker.containers["Sonarr"].networks[V1_NET]["IPAMConfig"] = {"IPv4Address": SONARR_V4, "IPv6Address": SONARR_V6}
    if stalwart:  # v1 trusted only the IPv6 /80 on its PROXY listeners
        cfg = fx.config_root / "Stalwart"
        (cfg / "etc").mkdir(parents=True)
        rows = "".join(f'server.listener.{n}.proxy.trusted-networks = ["{ULA_V6}"]\n' for n in S9.LISTENERS)
        (cfg / "etc" / "config.toml").write_text(rows, encoding="utf-8")
        add_app(fx, "Stalwart", mounts=((cfg, "/opt/stalwart"),))
    return fx


def dry_run(fx, tmp_path):
    return run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                       state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip


def codes(rep):
    return {b["code"] for b in rep.blockers}


# ------------------------------------------------------------------ dry-run and adoption


def test_the_dry_run_passes_on_a_ula_v1_network(tmp_path):
    rep = dry_run(build_ula_v1(tmp_path / "ula"), tmp_path / "ula")
    s4 = rep.sections[3]
    assert not [b for b in rep.blockers if b["section"] == 4] and s4.status != "fail"
    assert s4.data["network"] == {"v6_mode": "ula", "derived_trusted_proxy_cidrs": [ULA_V4, ULA_V6]}
    for code in ("traefik_trusted_ips", "stalwart_trusted_networks"):
        assert s4.data[code]["ok"] is True and s4.data[code]["rendered"] == [ULA_V4, ULA_V6]
    assert s4.data["traefik_trusted_ips"]["v1"] == [ULA_V4, ULA_V6]  # the comma string, read as a list
    assert s4.data["stalwart_trusted_networks"]["v1"] == [ULA_V6]
    assert rep.plan.network == {"name": V1_NET, "enable_ipv6": True, "subnets": [ULA_V4, ULA_V6]}
    assert rep.plan.v1_values == {"trusted_proxy_cidrs": [ULA_V4, ULA_V6], "stalwart_trusted_networks": [ULA_V6]}
    nat66 = dry_run(build_v1(tmp_path / "nat66"), tmp_path / "nat66")
    assert codes(rep) == codes(nat66)  # the family adds no blocker the 2001:db8 fixture does not have
    assert OLD_V6 not in json.dumps(rep.to_dict(), default=str)


def test_the_dry_run_plan_keeps_the_static_v6(tmp_path):
    plan = dry_run(build_ula_v1(tmp_path), tmp_path).plan
    sonarr = next(a for a in plan.apps if a["app_id"] == "sonarr")
    assert sonarr["static_ips"][V1_NET] == {"ipv4": SONARR_V4, "ipv6": SONARR_V6}


def test_adopt_network_reports_ula_and_changes_nothing(tmp_path):
    fx = build_ula_v1(tmp_path)
    before, mark = json.dumps(fx.docker.networks[V1_NET], sort_keys=True), len(fx.docker.calls)
    net = adopt_network(V1_NET, fx.docker)
    assert (net.v6_mode, net.adopted, str(net.v6_subnet), str(net.v6_gateway)) == ("ula", True, ULA_V6, ULA_GW6)
    assert (str(net.v4_subnet), net.trusted_proxy_cidrs) == (ULA_V4, [ULA_V4, ULA_V6])
    assert {c.method for c in fx.docker.calls[mark:]} == {"network_inspect"}
    assert json.dumps(fx.docker.networks[V1_NET], sort_keys=True) == before


def test_ula_warning_is_one_informational_note(tmp_path):
    rep = dry_run(build_ula_v1(tmp_path), tmp_path)
    doc = rep.to_dict()
    assert json.dumps(doc, default=str).count(ULA_WARNING) == 1
    assert rep.sections[3].lines.count(f"note: {ULA_WARNING}") == 1
    assert not any(ULA_WARNING in w for s in rep.sections for w in s.warnings)
    assert not any(ULA_WARNING in str(b) for b in rep.blockers)
    assert sum(ULA_WARNING in ln for ln in render_text(doc)) == 1


def test_a_nat66_v1_network_gets_no_ula_note(tmp_path):
    rep = dry_run(build_v1(tmp_path), tmp_path)
    assert rep.sections[3].data["network"]["v6_mode"] == "nat66"
    assert ULA_WARNING not in json.dumps(rep.to_dict(), default=str)


# ------------------------------------------------------------------ step 2 and step 9


@pytest.fixture
def adopted(tmp_path, fresh_db):
    """Step 2 run on the ULA v1 install: the runtime, the env and the dry-run report it used."""
    fx = build_ula_v1(tmp_path, extras=True)
    doc = dry_run(fx, tmp_path).to_dict()
    doc["blockers"], doc["generated_at"] = [], datetime.now(UTC).isoformat()
    doc["plan"]["units"], doc["plan"]["dashboard"] = UNITS, {"kind": "unit", "unit": DASH}
    doc["plan"]["settings"] |= {"config_root": "/srv/v1/config", "data_root": "/srv/v1/storage/data"}  # POSIX only
    db = fresh_db(tmp_path / "cs.db")
    (tmp_path / "state").mkdir()
    rt = Rt(tmp_path / "state", fx.docker, db)
    env = make_env(rt, fx, doc)
    S2.do(env)
    yield SimpleNamespace(fx=fx, rt=rt, env=env, doc=doc)
    db.close()


def test_step_2_persists_the_ula_network_as_adopted(adopted):
    net = adopted.rt.settings.network
    assert (net.adopted, net.v6_mode, str(net.v6_subnet), str(net.v6_gateway)) == (True, "ula", ULA_V6, ULA_GW6)
    assert net.trusted_proxy_cidrs == [ULA_V4, ULA_V6]
    assert not {"network_create", "network_remove"} & {c.method for c in adopted.fx.docker.calls}
    assert not adopted.env.ledger.data["checklist"]  # a fact about the adopted network, not an operator task


def stalwart_file(adopted) -> Path:
    """The v1 Stalwart ``etc/config.toml`` the plan carries over: the file the hook edits after cutover."""
    app = next(a for a in adopted.env.plan["apps"] if a["app_id"] == "stalwart")
    return Path(next(iter(app["config_mounts"].values()))) / "etc" / "config.toml"


def stalwart_configure(adopted) -> str:
    """Run the real Stalwart ``configure`` hook on the carried-over file, with the subnets the hook context derives."""
    path = stalwart_file(adopted)
    files: dict[str, bytes] = {"etc/config.toml": path.read_bytes()}
    ctx = SimpleNamespace(
        app=SimpleNamespace(id="stalwart"),
        settings=SimpleNamespace(subnets=_subnets(adopted.rt.settings.network), domain="", mta_sts_mode="testing"),
        files=SimpleNamespace(read=lambda kind, rel: files.get(rel), write=lambda kind, rel, data: files.__setitem__(rel, data)),
        docker=SimpleNamespace(inspect=lambda name: {"State": {"Running": False}, "Mounts": []}),
        secrets=SimpleNamespace(applied=lambda name: True),
    )  # fmt: skip
    stalwart_hooks.configure(ctx)
    path.write_bytes(files["etc/config.toml"])
    return files["etc/config.toml"].decode("utf-8")


def test_the_stalwart_hook_renders_the_ula(adopted):
    text = stalwart_configure(adopted)
    for lid in S9.LISTENERS:
        assert toml_get(text, f"server.listener.{lid}.proxy.trusted-networks") == [ULA_V4, ULA_V6]
    assert OLD_V6 not in text and "2001:db8" not in text


def render_traefik(adopted, tcp=None) -> Path:
    static = adopted.rt.paths.root / "traefik" / "static.yml"
    static.parent.mkdir(parents=True, exist_ok=True)
    static.write_bytes(render_static(adopted.rt.settings, tcp))
    return static


def test_step_9_trust_lists_hold_the_ula_and_not_the_old_prefix(adopted):
    render_traefik(adopted)
    stalwart_configure(adopted)
    S9.do(adopted.env)
    facts = adopted.env.ledger.data["facts"]["subnet_settings"]
    for code in ("traefik_trusted_ips", "stalwart_trusted_networks"):
        assert facts[code]["found"] is True and facts[code]["networks"] == sorted([ULA_V4, ULA_V6])
        assert OLD_V6 not in facts[code]["networks"]


def test_step_9_reads_the_real_render_with_its_ping_and_tcp_entrypoints(adopted):
    """``render_static`` opens ``ping`` (and TCP entrypoints) without forwarded headers; they trust nothing."""
    static = render_traefik(adopted, tcp={"smtp": 25})
    assert {"ping", "smtp"} <= set(yaml.safe_load(static.read_text("utf-8"))["entryPoints"])
    assert S9.traefik_trusted(adopted.env) == sorted([ULA_V4, ULA_V6])


def test_step_9_fails_on_a_render_still_holding_the_old_prefix(adopted):
    render_traefik(adopted)
    rows = "".join(f'server.listener.{n}.proxy.trusted-networks = ["{ULA_V4}", "{OLD_V6}"]\n' for n in S9.LISTENERS)
    stalwart_file(adopted).write_text(rows, encoding="utf-8")
    with pytest.raises(StepError) as ei:
        S9.do(adopted.env)
    assert ei.value.code == "stalwart_trusted_networks"


# ------------------------------------------------------------------ cutover and rollback


def ula_world(x):
    """Put a fake-daemon world on the renumbered network, with the settings step 2 would have persisted."""
    renumber(x.docker)
    x.rt.settings = x.rt.settings.model_copy(update={"network": adopt_network(V1_NET, x.docker)})
    x.app["static_ips"] = {V1_NET: {"ipv4": STATIC_V4, "ipv6": STATIC_V6}}
    x.mark = len(x.docker.calls)
    return x


def test_cutover_carries_the_static_v6_unchanged(life, tmp_path, monkeypatch):
    x = ula_world(build_world(life, tmp_path, monkeypatch))
    assert cutover.network_options(x.env, x.app)["static_v6"] == STATIC_V6
    cutover.cutover(x.env, x.app)
    doc = yaml.safe_load((x.rt.paths.stacks / "alpha" / "compose.yml").read_text("utf-8"))
    net = doc["services"]["alpha"]["networks"][V1_NET]
    assert (net["ipv4_address"], net["ipv6_address"]) == (STATIC_V4, STATIC_V6)
    assert x.led.data["apps"]["alpha"]["state"] == "configured"


class _LockCtx(StubCtx):
    @contextmanager
    def locked(self, *names):
        yield

    def progress(self, *a, **k):
        pass


def net_facts(docker):
    n = docker.networks[V1_NET]
    return {"Id": n["Id"], "subnets": [p["Subnet"] for p in n["IPAM"]["Config"]], "EnableIPv6": n["EnableIPv6"]}


def test_rollback_leaves_the_ula_network_untouched(life, tmp_path, monkeypatch):
    x = ula_world(edge_world(life, tmp_path, monkeypatch))
    monkeypatch.setattr(medge.lifecycle_edge, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(medge.swap, "edge_addresses", lambda rt: ["127.0.0.1"])
    monkeypatch.setattr(medge.swap, "current_version", lambda store, name: None)
    monkeypatch.setattr(medge, "http_status", lambda a, p, h: 200)
    x.ctx = x.env.ctx = _LockCtx(x.rt)
    before = net_facts(x.docker)
    assert before == {"Id": before["Id"], "subnets": [ULA_V4, ULA_V6], "EnableIPv6": True}
    x.led.set_app("alpha", "pending")
    x.led.set_state("stopped")
    for step, mod in (("s5", s05_cutover), ("s6", s06_edge), ("s10", s10_removals)):
        x.led.set_step(step, "running")
        mod.do(x.env)
        x.led.set_step(step, "done")
    sd = Systemd(run=lambda argv: SimpleNamespace(returncode=0, stdout="", stderr=""))
    assert rollback.run_rollback(x.rt, x.ctx, systemd=sd, report=x.env.report).state == "rolled_back"
    assert net_facts(x.docker) == before
    assert not [c for c in x.docker.calls[x.mark:] if c.method.startswith(("network_create", "network_remove", "network_connect", "network_disconnect"))]
