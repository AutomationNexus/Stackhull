"""Real-Docker network tests for the per-stack segmentation: every fact the 2026-12-01 experiments
established on WSL Ubuntu, asserted against a live daemon.

Skipped unless ``DOCKER_REAL=1`` and the local default daemon answers (see :mod:`realdocker._guard`); CI has no
daemon, so the normal gate collects and skips these. Run them serially on Linux (WSL Ubuntu is the reference host)::

    DOCKER_REAL=1 PYTHONPATH=./src python -m pytest tests/realdocker -q --no-cov -p no:cacheprovider

Every object is ``hullrd-``-prefixed (and labelled) on the 10.220.0.0/16 / fd00:220::/48 pool and removed by the
``lab`` fixture; the session preflight refuses to start while anything is left over and asserts nothing is left at
the end. No production network, container or volume is ever touched.

Every "unreachable" verdict below has a positive control next to it: the same listener answers from a caller that
is allowed to reach it, so a dead listener can never pass as a filtered one.
"""

from __future__ import annotations

import json
import tempfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.core.paths import StatePaths
from realdocker.conftest import Ctr, Lab, Net, docker, v4, v6
from realdocker.lab import gluetun, input_rules, member, put_control, rerun_post_rules, wait_filter

pytestmark = pytest.mark.realdocker


_LOCK_PATHS = StatePaths(Path(tempfile.gettempdir()) / "hullrd-locks")


@contextmanager
def _app_scope(rt, app_id):
    """Hold what the production path holds around a live join (``_alloc_lock``): ``network``, then the app."""
    from stackhull.core import locks

    with locks.acquire("network", f"app:{app_id}", timeout=10, owner="realdocker", paths=rt.paths):
        yield


def _unreachable(result: dict) -> bool:
    """A refused connect: a DROP (timeout), a closed port (refused) or no route at all."""
    return result["result"] in ("timeout", "refused") or result["result"].startswith("error:")


def _dropped(result: dict) -> bool:
    """A filter DROP specifically: the connect times out (a closed port would answer ``refused`` instead)."""
    return result["result"] == "timeout"


def _open(result: dict, banner: str | None = None) -> bool:
    return result["result"] == "open" and (banner is None or banner in result.get("banner", ""))


def _default_gw(lab: Lab, ctr: str, family: int) -> str:
    cmd = "ip route show default" if family == 4 else "ip -6 route show default"
    out = lab.exec(ctr, "sh", "-c", cmd)
    assert "default via" in out, out
    return out.split("via", 1)[1].split()[0]


# ---- isolation --------------------------------------------------------------------------------------------------


def test_isolation_v4_v6(lab):
    """Two stack networks: a peer answers on its own net, and is unreachable across (v4 and v6)."""
    a, b = lab.net("hullrd-arr"), lab.net("hullrd-dl")
    host = lab.run("hullrd-a-host", [(a, ["host-a"])], serve=(8080,))
    peer = lab.run("hullrd-a-peer", [(a, ["peer-a"])], serve=(8081,))
    far = lab.run("hullrd-b-host", [(b, ["host-b"])], serve=(8080,))
    lab.run("hullrd-b-peer", [(b, ["peer-b"])])
    far4, far6 = v4(far.ip4(b), 8080), v6(far.ip6(b), 8080)
    control = lab.check("hullrd-b-peer", [far4, far6])  # positive control: far's listener is up on its own net
    assert _open(control[far4], "hullrd-b-host 8080") and _open(control[far6], "hullrd-b-host 8080"), control
    got = lab.check("hullrd-a-host", [v4(peer.ip4(a), 8081), v6(peer.ip6(a), 8081), far4, far6])
    assert _open(got[v4(peer.ip4(a), 8081)], "hullrd-a-peer")
    assert _open(got[v6(peer.ip6(a), 8081)], "hullrd-a-peer")
    assert _unreachable(got[far4]), got[far4]
    assert _unreachable(got[far6]), got[far6]
    assert set(host.inspect()["NetworkSettings"]["Networks"]) == {a.name}  # only ever on its own net


# ---- live joins -------------------------------------------------------------------------------------------------


def _app_stack(lab: Lab, home: Net) -> dict:
    return {
        "services": {"app": {
            "image": lab.images["probe"], "container_name": "hullrd-app", "hostname": "hullrd-app",
            "cap_add": ["NET_ADMIN"], "volumes": [f"{lab.tmp / 'probe.py'}:/hullrd/probe.py:ro"],
            "command": ["python", "/hullrd/probe.py", "serve", "8080"],
            "networks": {home.name: {}}}},
        "networks": {home.name: {"external": True, "name": home.name}},
    }


def _reapply_over_real_docker(monkeypatch, home: Net, others: list[Net], desired: set[str]):
    """Return ``(rt, m)`` driving the PRODUCTION ``stack_net.reapply`` (and its ``connect``/``disconnect``) against
    the real daemon.

    Only reapply's ledger and link lookups are stubbed (the stored stack rows, the app's home net, the providers'
    nets in ``desired``, the timed grants (none), the record and the ``cs-<id>`` container name -> ``hullrd-app``); the
    inspect / connect / disconnect decisions and the alias reapply chooses (``m.id`` for ``main``) run unchanged
    through the real ``docker.controller.Docker``.
    """
    from stackhull.apps import linknet, stacknet
    from stackhull.docker.controller import Docker
    from stackhull.lifecycle import net_grants, records, stack_net

    monkeypatch.setattr(stack_net, "container_name", lambda app_id, key: "hullrd-app")
    monkeypatch.setattr(stack_net, "rows", lambda conn: [{"network": n.name} for n in (home, *others)])
    monkeypatch.setattr(stack_net, "_home", lambda rt, m: home.name)
    monkeypatch.setattr(stack_net, "_core", lambda rt: "hullrd-core-absent")
    monkeypatch.setattr(stack_net, "_desired", lambda rt, m: set(desired))
    monkeypatch.setattr(stacknet, "stack_of", lambda m: "lab")
    monkeypatch.setattr(records, "get_app", lambda db, app_id: None)
    monkeypatch.setattr(net_grants, "active_networks", lambda db, tool, now=None: set())  # no timed grants here
    monkeypatch.setattr(linknet, "on_cs", lambda m, key, exposure: True)
    monkeypatch.setattr(linknet, "declared", lambda m: ())
    rt = SimpleNamespace(docker=Docker(), db=SimpleNamespace(connection=lambda: None),
                       paths=_LOCK_PATHS)  # the lock files, in one fixed scratch dir (no per-call mkdtemp leak)
    m = SimpleNamespace(id="app", all_containers={"main": SimpleNamespace(network_mode=None)})
    return rt, m


def test_join_lost_on_recreate_and_reapplied(lab, monkeypatch):
    """A live join made by the production ``stack_net.reapply`` survives a plain restart, is lost on a Compose
    recreate, and reapply puts it back with the same alias (the contract); it leaves again on unlink.

    The default route is asserted separately (``test_live_join_keeps_the_home_default_route``).
    """
    from stackhull.lifecycle import stack_net

    home, dl = lab.net("hullrd-zzz"), lab.net("hullrd-aaa")
    desired = {dl.name}
    rt, m = _reapply_over_real_docker(monkeypatch, home, [dl], desired)
    doc = _app_stack(lab, home)
    lab.compose("hullrd-app-stack", doc, "up", "-d")
    lab.wait_running("hullrd-app")
    lab.run("hullrd-peer", [(dl, ["peer"])], serve=(7000,))
    app = Ctr("hullrd-app")
    assert "error" in lab.resolve("hullrd-peer", "app")  # not joined yet: the peer's net does not know it

    with _app_scope(rt, m.id):
        assert stack_net.reapply(rt, m) == [dl.name]
    ep = app.endpoint(dl)
    assert ep and "app" in ep["Aliases"], ep
    assert lab.resolve("hullrd-peer", "app")["v4"] == [ep["IPAddress"]]
    assert _open(lab.check("hullrd-peer", [v4(ep["IPAddress"], 8080)])[v4(ep["IPAddress"], 8080)], "hullrd-app 8080")
    with _app_scope(rt, m.id):
        assert stack_net.reapply(rt, m) == []  # idempotent: already joined

    docker("restart", app.name)  # a daemon-level restart keeps the join
    assert (after := app.endpoint(dl)) and "app" in after["Aliases"]
    assert after["IPAddress"] == ep["IPAddress"]

    lab.compose("hullrd-app-stack", doc, "up", "-d", "--force-recreate")  # a recreate drops it
    lab.wait_running("hullrd-app")
    assert app.endpoint(dl) is None and "error" in lab.resolve("hullrd-peer", "app")

    with _app_scope(rt, m.id):
        assert stack_net.reapply(rt, m) == [dl.name]  # the reapply after an up puts it back
    assert (back := app.endpoint(dl)) and "app" in back["Aliases"], back
    assert lab.resolve("hullrd-peer", "app")["v4"] == [back["IPAddress"]]

    desired.clear()  # unlink: reapply leaves the provider's net again, the home net stays
    with _app_scope(rt, m.id):
        assert stack_net.reapply(rt, m) == [dl.name]
    assert app.endpoint(dl) is None and app.endpoint(home) is not None


def test_live_join_keeps_the_home_default_route(lab, monkeypatch):
    """After the production reapply joins a provider net, the app's default route (v4 and v6) stays on its home
    net (the live join passes ``gw_priority: -1``, so a joined net whose name sorts first does not win).
    Measured on Docker 29.1.3: without the priority it does (``hullrd-aaa`` < ``hullrd-zzz``, as ``cs-arr`` <
    ``cs-media`` in production).
    """
    from stackhull.lifecycle import stack_net

    def routes() -> tuple[str, str]:
        return _default_gw(lab, "hullrd-app", 4), _default_gw(lab, "hullrd-app", 6)

    home, dl = lab.net("hullrd-zzz"), lab.net("hullrd-aaa")
    rt, m = _reapply_over_real_docker(monkeypatch, home, [dl], {dl.name})
    lab.compose("hullrd-app-stack", _app_stack(lab, home), "up", "-d")
    lab.wait_running("hullrd-app")
    assert routes() == (home.gw4, home.gw6)  # before the join the default route is the home net
    with _app_scope(rt, m.id):
        assert stack_net.reapply(rt, m) == [dl.name]
    after = routes()
    assert after == (home.gw4, home.gw6), f"the live join moved the default route to {after}"


def test_default_route_follows_name_and_gw_priority(lab):
    """Without gw_priority the default gateway follows the alphabetically first network name; gw_priority on
    another network wins instead (v4 and v6 together)."""
    zzz, aaa = lab.net("hullrd-zzz"), lab.net("hullrd-aaa")
    plain = lab.run("hullrd-r1", [(zzz, ["r1"]), (aaa, ["r1"])])
    assert _default_gw(lab, plain.name, 4) == aaa.gw4
    assert _default_gw(lab, plain.name, 6) == aaa.gw6
    pinned = lab.run("hullrd-r2", [(zzz, ["r2"]), (aaa, ["r2"])], gw={zzz.name: 100})
    assert _default_gw(lab, pinned.name, 4) == zzz.gw4
    assert _default_gw(lab, pinned.name, 6) == zzz.gw6


def test_dns_alias_per_caller_net(lab):
    """A container with the same alias on two networks resolves to the address of the caller's shared net only;
    a caller on neither net gets no answer."""
    p, q, other = lab.net("hullrd-p"), lab.net("hullrd-q"), lab.net("hullrd-other")
    svc = lab.run("hullrd-svc", [(p, ["svc"]), (q, ["svc"])], serve=(8080,))
    lab.run("hullrd-cp", [(p, ["cp"])])
    lab.run("hullrd-cq", [(q, ["cq"])])
    lab.run("hullrd-co", [(other, ["co"])])
    assert lab.resolve("hullrd-cp", "svc")["v4"] == [svc.ip4(p)]
    assert lab.resolve("hullrd-cq", "svc")["v4"] == [svc.ip4(q)]
    assert "error" in lab.resolve("hullrd-co", "svc")


def test_edge_reach_all_nets(lab):
    """The edge joins every stack network: it answers from each one (the Traefik contract)."""
    arr, dl = lab.net("hullrd-arr"), lab.net("hullrd-dl")
    edge = lab.run("hullrd-edge", [(n, [f"edge-{n.name}"]) for n in (arr, dl)], serve=(80,))
    on_arr = lab.run("hullrd-on-arr", [(arr, ["on-arr"])])
    on_dl = lab.run("hullrd-on-dl", [(dl, ["on-dl"])])
    for caller, net in ((on_arr.name, arr), (on_dl.name, dl)):
        got = lab.check(caller, [v4(edge.ip4(net), 80), v6(edge.ip6(net), 80)])
        assert _open(got[v4(edge.ip4(net), 80)], "hullrd-edge 80")
        assert _open(got[v6(edge.ip6(net), 80)], "hullrd-edge 80")


def test_firefox_to_vaultwarden_refused(lab):
    """Cross-stack direct reach is refused; reach is by domain, i.e. through the edge (the documented design)."""
    remote, security = lab.net("hullrd-remote"), lab.net("hullrd-security")
    lab.run("hullrd-firefox", [(remote, ["firefox"])], serve=(3000,))
    vw = lab.run("hullrd-vaultwarden", [(security, ["vaultwarden"])], serve=(8080,))
    lab.run("hullrd-edge", [(remote, ["edge"]), (security, ["edge"])],
            cmd=["proxy", "1800", "hullrd-vaultwarden", "8080"])
    vw4, vw6 = v4(vw.ip4(security), 8080), v6(vw.ip6(security), 8080)
    control = lab.check("hullrd-edge", [vw4, vw6])  # positive control: vaultwarden answers on its own net
    assert _open(control[vw4], "hullrd-vaultwarden 8080") and _open(control[vw6], "hullrd-vaultwarden 8080"), control
    direct = lab.check("hullrd-firefox", [vw4, vw6])
    assert _unreachable(direct[vw4]), direct[vw4]
    assert _unreachable(direct[vw6]), direct[vw6]
    edge = Ctr("hullrd-edge")
    via = lab.check("hullrd-firefox", [v4(edge.ip4(remote), 1800)])
    assert _open(via[v4(edge.ip4(remote), 1800)], "hullrd-vaultwarden 8080")


# ---- the gluetun port filter ---------------------------------------------------------------------------

MEMBER = "hullrd-qb"
ARR_PORT, DL_PORT, STRAY = 8080, 8081, 9998  # arr's member port, dl's member port, a port no net may reach


def _assert_chainless(gluetun_name: str, family: str, subnets: list[str], label: str) -> None:
    """Every rule for our subnets is a plain ACCEPT or DROP in INPUT, each net's ACCEPT ABOVE its own DROP, and
    INPUT jumps to no custom chain at all (no ``CS_IN``, no RETURN verdict)."""
    cmd = "iptables" if family == "v4" else "ip6tables"
    whole = docker("exec", gluetun_name, cmd, "-S").stdout  # every chain: the -N lines live here, not in -S INPUT
    custom = {ln.split()[1] for ln in whole.splitlines() if ln.startswith("-N ")}
    lines = [ln for ln in whole.splitlines() if ln.startswith("-A INPUT ")]
    for ln in lines:
        target = ln.split(" -j ", 1)[1].split()[0] if " -j " in ln else None
        assert target not in custom, f"{label}: INPUT jumps to the custom chain {target}:\n{ln}"
        if any(f"-s {sub} " in ln for sub in subnets):
            assert target in ("ACCEPT", "DROP"), f"{label}: a rule for our subnet has target {target}:\n{ln}"
    for sub in subnets:
        drop = next((i for i, ln in enumerate(lines) if f"-s {sub} " in ln and ln.endswith(" -j DROP")), None)
        acc = next((i for i, ln in enumerate(lines) if f"-s {sub} " in ln and ln.endswith(" -j ACCEPT")), None)
        assert drop is not None and acc is not None, f"{label}: no ACCEPT/DROP pair for {sub}:\n{whole}"
        assert acc < drop, f"{label}: the ACCEPT for {sub} is below its DROP:\n{whole}"


def _assert_rules(env: dict, label: str) -> None:
    g, nets = env["gluetun"].name, (env["arr"], env["dl"], env["core"])
    _assert_chainless(g, "v4", [n.v4 for n in nets], label)
    _assert_chainless(g, "v6", [n.v6 for n in nets], f"{label} ip6")


def _vpn_env(lab: Lab, core_only: tuple[int, ...] = ()) -> dict:
    """A tunnel on core + two stack nets, the production filter for it, one member and its clients.

    arr's member port and dl's member port DIFFER, so each stack net must refuse the other's port; ``core_only``
    adds a legacy (not yet segmented) member that lives on core alone.
    """
    from stackhull.render import port_filter as pf

    core, arr, dl = lab.net("hullrd-core"), lab.net("hullrd-arr"), lab.net("hullrd-dl")
    subnets = {n.name: (n.v4, n.v6) for n in (core, arr, dl)}
    members = [((arr.name,), {ARR_PORT}), ((dl.name,), {DL_PORT})] + ([((), set(core_only))] if core_only else [])
    wanted = pf.compute(members, subnets, core.name)
    text = pf.render(wanted)
    by = {n.name: n for n in wanted}
    assert by[arr.name].ports == {ARR_PORT} and by[dl.name].ports == {DL_PORT}
    assert {ARR_PORT, DL_PORT, *core_only, pf.CONTROL_PORT} == by[core.name].ports  # core: every member port + API
    assert "CS port filter" in text and " -j RETURN" not in text and "-N " not in text
    assert "ip6tables" not in pf.render(pf.without_v6(wanted))  # an IPv4-only tunnel: no v6 lines
    g = gluetun(lab, "hullrd-gluetun", [core, arr, dl], text)
    wait_filter(g.name, text)
    # one member process serves both stacks' ports and a stray one: the filter is per port, not per container
    member(lab, MEMBER, g.name, (ARR_PORT, DL_PORT, STRAY, *core_only))
    onarr = lab.run("hullrd-onarr", [(arr, ["onarr"])], cmd=["serve", "7000"])
    ondl = lab.run("hullrd-ondl", [(dl, ["ondl"])])
    oncore = lab.run("hullrd-oncore", [(core, ["oncore"])])
    outsider_net = lab.net("hullrd-outsider")
    outsider = lab.run("hullrd-outsider", [(outsider_net, ["outsider"])])
    return {"core": core, "arr": arr, "dl": dl, "gluetun": g, "rules": text, "wanted": wanted,
            "core_only": core_only, "onarr": onarr, "ondl": ondl, "oncore": oncore, "outsider": outsider}


@pytest.fixture
def vpn_lab(lab):
    return _vpn_env(lab)


def _matrix(lab: Lab, env: dict) -> None:
    """The allowed/refused verdicts the filter must hold, v4 and v6, in every state."""
    g = env["gluetun"]
    ports = (ARR_PORT, DL_PORT, STRAY)
    # positive control: every member listener is up (loopback inside the shared namespace never meets INPUT's filter)
    lo = lab.check(MEMBER, [t for p in ports for t in (v4("127.0.0.1", p), v6("::1", p))])
    assert all(_open(r, f"{MEMBER} ") for r in lo.values()), lo
    for caller, net, allowed in ((env["onarr"].name, env["arr"], {ARR_PORT}),
                                 (env["ondl"].name, env["dl"], {DL_PORT}),
                                 (env["oncore"].name, env["core"], {ARR_PORT, DL_PORT})):  # fmt: skip
        targets = {(p, fam): (v4(g.ip4(net), p) if fam == 4 else v6(g.ip6(net), p)) for p in ports for fam in (4, 6)}
        got = lab.check(caller, list(targets.values()))
        for (p, fam), t in targets.items():
            if p in allowed:
                assert _open(got[t], f"{MEMBER} {p}"), f"{caller} -> {t} (v{fam}) blocked: {got[t]}"
            else:  # STRAY everywhere; and arr's port from dl / dl's port from arr (the cross-denials)
                assert _dropped(got[t]), f"{caller} -> {t} (v{fam}) was not dropped: {got[t]}"
    # the member's own replies still leave the namespace (the conntrack guard is why)
    out = lab.check(MEMBER, [v4(env["onarr"].ip4(env["arr"]), 7000)])
    assert _open(out[v4(env["onarr"].ip4(env["arr"]), 7000)], "hullrd-onarr 7000")
    # a net the tunnel does not join cannot reach it at all (positive control: onarr reached the same port above)
    far = lab.check(env["outsider"].name, [v4(g.ip4(env["arr"]), ARR_PORT)])
    assert _unreachable(far[v4(g.ip4(env["arr"]), ARR_PORT)])


def _cold_v6(lab: Lab, env: dict) -> None:
    """Cold neighbour discovery: flush the clients' caches; a v6 connect to an allowed port must still work."""
    g = env["gluetun"]
    for caller, net, port in ((env["onarr"].name, env["arr"], ARR_PORT), (env["ondl"].name, env["dl"], DL_PORT)):
        lab.flush_neigh(caller)
        t = v6(g.ip6(net), port)
        assert _open(lab.check(caller, [t])[t], f"{MEMBER} {port}"), f"cold v6 {caller} -> {t} failed"


def test_gluetun_port_filter(vpn_lab, lab):
    """Only each net's members' ports, from the production post-rules file; members share the namespace; cold
    IPv6 needs the ND accepts. Re-running the whole file inside the live namespace (what a second gluetun start
    with surviving rules would do) duplicates rules without changing a verdict (port_filter.render's claim)."""
    env = vpn_lab
    _matrix(lab, env)
    _assert_rules(env, "first run")
    _cold_v6(lab, env)

    rerun_post_rules(env["gluetun"].name, env["rules"])  # every rendered line again, as argv, in file order
    v4_rules, _ = input_rules(env["gluetun"].name)
    assert v4_rules.count(f"-s {env['arr'].v4} ") >= 4, f"the re-run did not land:\n{v4_rules}"  # 2 runs x pair
    _matrix(lab, env)
    _assert_rules(env, "after a re-run of the file")
    _cold_v6(lab, env)


def _outcome(resp: dict) -> str:
    assert resp["status"] == 200, resp
    return str(json.loads(resp["body"])["outcome"])


def _reconnect(lab: Lab, env: dict) -> None:
    """One VPN stop/start through gluetun's control API, asserted to have happened.

    The never-handshaking tunnel's health loop also logs ``[vpn] stopping``/``starting`` every few seconds, so a
    log count proves nothing; the proof is the API's own answers -- exactly ``stopped`` (never ``already
    stopped``), then exactly ``running`` -- plus gluetun's log showing both PUTs served and a ``[vpn] starting``
    after the stop's answer.
    """
    g = env["gluetun"].name
    since = docker("exec", g, "date", "-u", "+%Y-%m-%dT%H:%M:%SZ").stdout.strip()
    assert _outcome(put_control(lab, MEMBER, "stopped")) == "stopped"
    assert _outcome(put_control(lab, MEMBER, "running")) == "running"
    logs = docker("logs", "--since", since, g, check=False)
    lines = (logs.stdout + logs.stderr).splitlines()
    served = [i for i, ln in enumerate(lines) if "200 PUT /v1/vpn/status" in ln]
    # the stop's answer is logged once the loop has stopped; a start after it is the one our "running" caused
    assert len(served) >= 2, "gluetun logged fewer than two served control PUTs:\n" + "\n".join(lines[-40:])
    assert any("[vpn] starting" in ln for ln in lines[served[-2] + 1:]), (
        "no [vpn] starting after the stop was served:\n" + "\n".join(lines[-40:]))


def test_gluetun_filter_survives_reconnects_and_a_restart(vpn_lab, lab):
    """Gluetun runs the file once per process start -- not on a reconnect. After
    each of two control-API reconnects and after a plain ``docker restart`` the same verdicts hold (cold v6
    included) and the rules are the same chainless ACCEPT-above-DROP pairs."""
    env = vpn_lab
    g = env["gluetun"]
    _matrix(lab, env)

    for i in range(2):  # two reconnect cycles through the control API (inside the tunnel's namespace)
        _reconnect(lab, env)
        _matrix(lab, env)
        _assert_rules(env, f"after reconnect {i + 1}")
        _cold_v6(lab, env)

    docker("restart", g.name)  # a plain restart re-runs the file
    wait_filter(g.name, env["rules"])
    lab.restart(MEMBER)  # the member must rejoin the new namespace (the production semantics)
    _matrix(lab, env)
    _assert_rules(env, "after restart")
    _cold_v6(lab, env)


def test_live_rules_reads_the_real_listing(lab):
    """The doctor's parser (``port_filter.live_rules``) reads the REAL ``iptables -S INPUT`` / ``ip6tables -S
    INPUT`` of a filtered gluetun: per joined subnet a DROP and exactly the rendered ports.

    Real iptables prints the DROP's state match as ``--ctstate INVALID,NEW`` (kernel bit order), not the rendered
    ``NEW,INVALID`` (the parser compares the state set, so either order reads back). A setup failure is a
    ``pytest.fail``, never this test's assertion.
    """
    from stackhull.render import port_filter as pf

    try:
        env = _vpn_env(lab)
        v4_rules, v6_rules = input_rules(env["gluetun"].name)
    except AssertionError as exc:
        pytest.fail(f"setup failed (not the parser): {exc}")
    for listing, pick in ((v4_rules, lambda n: n.v4), (v6_rules, lambda n: n.v6)):
        live = pf.live_rules(listing)
        for n in env["wanted"]:
            ports, drop = live.get(pf.norm_subnet(pick(n)), (None, False))
            assert drop is True, f"{n.name}: live_rules saw no DROP for {pick(n)}:\n{listing}"
            assert ports == set(n.ports), f"{n.name}: live_rules ports {ports} != rendered {set(n.ports)}"


def test_core_with_more_ports_than_one_multiport_rule(lab):
    """Core carries more distinct member ports than one ``-m multiport`` rule takes (15): the renderer splits them
    (``pf.MULTIPORT_MAX``), gluetun runs every line, and every port is reachable from core (v4 and v6)
    while the per-net matrix still holds."""
    from stackhull.render import port_filter as pf

    if not hasattr(pf, "MULTIPORT_MAX"):
        pytest.skip("needs port_filter.MULTIPORT_MAX: one multiport rule takes at most 15 ports")
    core_only = tuple(range(9100, 9100 + max(16, pf.MULTIPORT_MAX + 1)))
    env = _vpn_env(lab, core_only)
    g = env["gluetun"]
    assert len({n.name: n for n in env["wanted"]}[env["core"].name].ports) > 15  # more than one rule takes
    targets = [t for p in core_only for t in (v4(g.ip4(env["core"]), p), v6(g.ip6(env["core"]), p))]
    got = lab.check(env["oncore"].name, targets)
    assert all(_open(got[t], f"{MEMBER} ") for t in targets), {t: r for t, r in got.items() if not _open(r)}
    _matrix(lab, env)
    _assert_rules(env, "16+ core ports")
