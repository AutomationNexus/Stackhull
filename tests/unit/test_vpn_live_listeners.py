"""WP-144 (R66): live listeners in the shared VPN namespace, undeclared ones included, are a clash too.

Campaign D leg (b): heimdall's php-fpm (127.0.0.1:9000) and portainer's or snappymail's 9000 met in one namespace.
WP-89 declared the ones it found; this reads ``/proc`` (faked here) so an undeclared one is caught as well.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx, serve
from test_shared_vpn import member, srt  # noqa: F401 - the shared-VPN runtime fixture

from stackhull.apps import vpn
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import records, shared_vpn, vpn_listeners
from stackhull.lifecycle.install import install_app
from stackhull.lifecycle.redeploy import LifecycleError
from stackhull.net import preflight

HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
V4_LOOP, V4_ANY = "0100007F", "00000000"
V6_LOOP, V6_ANY = "00000000000000000000000001000000", "0" * 32


def row(addr, port, inode, state="0A", remote=None):
    rem = remote or ("0" * len(addr) + ":0000")
    return f"   0: {addr}:{port:04X} {rem} {state} 00000000:00000000 00:00000000 00000000     0        0 {inode} 1 0\n"


class FakeProc:
    """``/proc`` as dicts: ``files`` (text), ``links`` (symlink targets), ``dirs`` (entries)."""

    def __init__(self):
        self.files, self.links, self.dirs = {}, {}, {"": []}

    def read(self, rel):
        return self.files.get(rel)

    def link(self, rel):
        return self.links.get(rel)

    def ls(self, rel=""):
        return list(self.dirs.get(rel, []))

    def ns(self, name, tcp="", tcp6="", udp="", udp6=""):
        """Return a namespace: its tables, read through whichever pid is asked."""
        return SimpleNamespace(name=name, tables={"tcp": tcp, "tcp6": tcp6, "udp": udp, "udp6": udp6})

    def process(self, pid, ns, cid, inodes):
        """Add one process of container ``cid`` in namespace ``ns`` holding the socket ``inodes``."""
        p = str(pid)
        self.dirs[""].append(p)
        self.links[f"{p}/ns/net"] = f"net:[{ns.name}]"
        self.files[f"{p}/cgroup"] = f"0::/system.slice/docker-{cid}.scope\n"
        for t, text in ns.tables.items():
            self.files[f"{p}/net/{t}"] = HEAD + text
        self.dirs[f"{p}/fd"] = [str(n) for n in range(len(inodes) + 1)]
        self.links[f"{p}/fd/0"] = "/dev/null"
        for n, inode in enumerate(inodes, 1):
            self.links[f"{p}/fd/{n}"] = f"socket:[{inode}]"


@pytest.fixture
def proc(monkeypatch):
    fake = FakeProc()
    monkeypatch.setattr(vpn_listeners, "_proc", fake)
    return fake


def container(docker, name, pid):
    docker.add_container(name, inspect_extra={"State": {"Running": True, "Status": "running", "Pid": pid}})
    return docker.inspect_container(name)["Id"]


# --- the /proc tables ----------------------------------------------------------------------------


def test_the_table_keeps_listeners_on_any_address_and_family_and_drops_clients_and_shared_binds():
    tcp = row(V4_LOOP, 9000, 11) + row(V4_ANY, 80, 12) + row(V4_LOOP, 9001, 13, state="01")  # 01: a connection
    tcp6 = row(V6_LOOP, 9000, 21) + row(V6_ANY, 443, 22) + row(V6_ANY, 41234, 23)  # 41234: an ephemeral port
    udp = row(V4_ANY, 7359, 31, state="07") + row(V4_ANY, 1900, 32, state="07") \
        + row(V4_ANY, 5000, 33, state="01", remote="0100007F:0035")  # SSDP is shared; 5000 is a connected client
    assert vpn_listeners.parse_table("tcp", HEAD + tcp) == {11: ("tcp", 9000), 12: ("tcp", 80)}
    assert vpn_listeners.parse_table("tcp", HEAD + tcp6) == {21: ("tcp", 9000), 22: ("tcp", 443)}  # ::1 and ::
    assert vpn_listeners.parse_table("udp", HEAD + udp) == {31: ("udp", 7359)}
    assert vpn_listeners.parse_table("tcp", HEAD + "garbage\n   0: zz:zz\n") == {}


def test_sockets_are_mapped_to_containers_by_inode_and_cgroup(proc):
    docker = FakeDocker()
    heim, snappy, glu = container(docker, "cs-heimdall", 100), container(docker, "cs-snappymail", 200), \
        container(docker, vpn.SHARED_CONTAINER, 300)
    shared = proc.ns("4026532001", tcp=row(V4_LOOP, 9000, 11) + row(V4_ANY, 8888, 12) + row(V4_LOOP, 8000, 13),
                     tcp6=row(V6_LOOP, 9000, 14))  # fmt: skip
    proc.process(300, shared, glu, [13])
    proc.process(200, shared, snappy, [12])
    proc.process(201, shared, snappy, [14])  # a php-fpm worker of the same container
    proc.process(100, shared, heim, [11])
    proc.process(999, proc.ns("4026531999", tcp=row(V4_ANY, 22, 91)), "f" * 64, [91])  # the host's sshd: no owner
    got = vpn_listeners.held(docker, {"heimdall": "cs-heimdall", "snappymail": "cs-snappymail",
                                      "gluetun": vpn.SHARED_CONTAINER})  # fmt: skip
    assert got == {"heimdall": {("tcp", 9000)}, "snappymail": {("tcp", 8888), ("tcp", 9000)},
                   "gluetun": {("tcp", 8000)}}  # fmt: skip
    found = vpn_listeners.clashes({}, got, ())
    assert found == ["port 9000/tcp is held by heimdall and snappymail at once"]  # 127.0.0.1 and ::1: one port


def test_nothing_readable_is_none_never_an_empty_ok(proc):
    docker = FakeDocker()
    docker.add_container("cs-a")  # no Pid: the fake, or not running
    assert vpn_listeners.held(docker, {"a": "cs-a", "b": "cs-missing"}) is None
    container(docker, "cs-b", 7)  # a pid whose namespace link cannot be read (not root)
    assert vpn_listeners.held(docker, {"b": "cs-b"}) is None


# --- the clash rule --------------------------------------------------------------------------------


def test_an_undeclared_loopback_listener_in_two_members_is_a_clash_naming_the_port_and_both_apps(proc):
    docker = FakeDocker()
    heim, snappy = container(docker, "cs-heimdall", 100), container(docker, "cs-snappymail", 200)
    own = proc.ns("own", tcp=row(V4_LOOP, 9000, 11) + row(V4_ANY, 80, 12))  # heimdall on its own network
    shared = proc.ns("shared", tcp=row(V4_LOOP, 9000, 21) + row(V4_ANY, 8888, 22))
    proc.process(100, own, heim, [11, 12])
    proc.process(200, shared, snappy, [21, 22])
    before = vpn_listeners.held(docker, {"heimdall": "cs-heimdall", "snappymail": "cs-snappymail"})
    assert before == {"heimdall": {("tcp", 80), ("tcp", 9000)}, "snappymail": {("tcp", 8888), ("tcp", 9000)}}
    after = {"heimdall": {("tcp", 80)}, "snappymail": {("tcp", 8888), ("tcp", 9000)}}  # heimdall lost the bind
    found = vpn_listeners.clashes(before, after, ["heimdall", "snappymail"])
    assert found == ["port 9000/tcp of heimdall is held by snappymail"]
    text = vpn_listeners.message("heimdall", found)
    assert text.startswith("heimdall: listener clash in the shared VPN's namespace: port 9000/tcp of heimdall")
    assert "127.0.0.1" in text and "move one of them off the shared VPN" in text


def test_a_newcomer_that_wins_the_port_names_the_member_that_lost_it():
    before = {"snappymail": {("tcp", 9000), ("tcp", 8888)}}  # snappymail has since exited: it is not in after
    after = {"heimdall": {("tcp", 9000), ("tcp", 80)}, vpn.SHARED_CONTAINER: {("tcp", 8000)}}
    assert vpn_listeners.clashes(before, after, ["heimdall", "snappymail"]) == [
        "port 9000/tcp of snappymail is held by heimdall"]
    assert vpn_listeners.clashes(before, after, ["heimdall"]) == []  # snappymail left: its ports are not claims


def test_different_ports_and_tcp_against_udp_are_no_clash():
    before = {"a": {("tcp", 9000)}, "b": {("tcp", 9010), ("udp", 9000)}}
    after = {"a": {("tcp", 9000)}, "b": {("tcp", 9010), ("udp", 9000)}, vpn.SHARED_CONTAINER: {("tcp", 8000)}}
    assert vpn_listeners.clashes(before, after, ["a", "b"]) == []


def test_a_joiner_seen_on_its_own_network_drops_the_ports_it_moves_on_the_shared_vpn(monkeypatch):
    portainer = SimpleNamespace(vpn_shared=SimpleNamespace(ports={9000: 9010}))
    rt = SimpleNamespace(docker=None, db=object(), registry=SimpleNamespace(get=lambda a: portainer))
    monkeypatch.setattr(vpn_listeners, "_members", lambda rt: ["heimdall"])
    monkeypatch.setattr(shared_vpn, "is_member", lambda rt, a: a == "portainer")
    seen = {"portainer": {("tcp", 9000), ("tcp", 9443)}, "heimdall": {("tcp", 9000)}}
    monkeypatch.setattr(vpn_listeners, "held", lambda docker, owners: {o: set(seen[o]) for o in owners})
    assert vpn_listeners.snapshot(rt, "portainer") == {"portainer": {("tcp", 9443)}, "heimdall": {("tcp", 9000)}}
    assert vpn_listeners.snapshot(rt, "other") is None  # not involved: nothing is read
    monkeypatch.setattr(vpn_listeners, "_members", lambda rt: [])
    assert vpn_listeners.snapshot(rt, None) is None


# --- the jobs fail on a clash ----------------------------------------------------------------------


@pytest.fixture
def port():
    srv, number = serve()
    yield number
    srv.shutdown()


def scripted(monkeypatch, after):
    monkeypatch.setattr(vpn_listeners, "snapshot", lambda rt, app_id: {"b": {("tcp", 9000)}})
    monkeypatch.setattr(vpn_listeners, "on_shared", lambda rt, a: True)
    monkeypatch.setattr(vpn_listeners, "_members", lambda rt: ["a", "b"])
    monkeypatch.setattr(vpn_listeners, "live", lambda rt: after)


def test_an_install_whose_listener_takes_a_members_port_fails_and_is_not_recorded(life, monkeypatch, port):
    rt = life.build(a={"port": port})
    scripted(monkeypatch, {"a": {("tcp", 9000)}, "b": set()})
    ctx = StubCtx(rt)
    with pytest.raises(LifecycleError, match=r"a: listener clash .*port 9000/tcp of b is held by a"):
        install_app(ctx, "a")
    assert not records.get_app(rt.db, "a").installed  # the same failure path as a failed health gate
    assert "configure hook" not in ctx.steps


def test_an_install_without_a_clash_goes_through(life, monkeypatch, port):
    rt = life.build(a={"port": port})
    scripted(monkeypatch, {"a": {("tcp", 9001)}, "b": {("tcp", 9000)}})
    install_app(StubCtx(rt), "a")
    assert records.get_app(rt.db, "a").installed


def test_a_vpn_redeploy_whose_members_swap_a_port_fails_naming_it(srt, monkeypatch):  # noqa: F811
    scripted(monkeypatch, {"a": {("tcp", 9000)}, "b": set()})
    monkeypatch.setattr(shared_vpn, "_redeploy", lambda ctx: None)
    with pytest.raises(LifecycleError, match=r"^listener clash .*port 9000/tcp of b is held by a"):
        shared_vpn._redeploy_job(StubCtx(srt), {})


def test_an_image_update_with_a_clashing_listener_is_rolled_back(upd, monkeypatch):
    monkeypatch.setattr(vpn_listeners, "snapshot", lambda rt, app_id: {"other": {("tcp", 9000)}})
    monkeypatch.setattr(vpn_listeners, "on_shared", lambda rt, a: True)
    monkeypatch.setattr(vpn_listeners, "_members", lambda rt: ["other", "web"])
    monkeypatch.setattr(vpn_listeners, "live", lambda rt: {"web": {("tcp", 9000)}})
    rec = upd.run()
    assert rec.status == "failed" and "rolled back" in rec.error
    r = upd.rt.db.connection().execute("SELECT last_result FROM updates WHERE container = 'main'").fetchone()
    assert r["last_result"] == "error:health"
    assert [x["status"] for x in upd.deployments()] == ["active", "rolled_back"]


# --- doctor --------------------------------------------------------------------------------------


def test_doctor_reports_a_live_clash_on_the_shared_namespace(srt, proc):  # noqa: F811
    ctx = SimpleNamespace(db=srt.db, docker=srt.docker, registry=srt.registry)
    assert preflight.check_vpn_listeners(ctx) is None  # no member
    member(srt, "a")
    member(srt, "b")
    shared_vpn._record(srt, ["a", "b"])
    assert preflight.check_vpn_listeners(ctx) is None  # nothing readable: nothing to report
    a, b = container(srt.docker, "cs-a", 100), container(srt.docker, "cs-b", 200)
    glu = container(srt.docker, vpn.SHARED_CONTAINER, 300)
    ns = proc.ns("shared", tcp=row(V4_LOOP, 9000, 11) + row(V4_LOOP, 8000, 13), tcp6=row(V6_ANY, 9000, 12))
    proc.process(100, ns, a, [11])
    proc.process(200, ns, b, [])
    proc.process(300, ns, glu, [13])
    got = preflight.check_vpn_listeners(ctx)
    assert (got.id, got.status) == ("vpn.listeners", "ok") and "a, b" in got.summary
    proc.process(201, ns, b, [12])  # b also listens on [::]:9000 (v6 only): one port in one namespace
    got = preflight.check_vpn_listeners(ctx)
    assert (got.id, got.status) == ("vpn.listeners", "warn")
    assert got.data["clashes"] == ["port 9000/tcp is held by a and b at once"]
    assert "alternate port (vpn_shared.ports) or turn one app's VPN off" in got.hint  # D22


def test_doctor_reports_an_undeclared_listener_on_a_members_declared_port(srt, proc):  # noqa: F811
    ctx = SimpleNamespace(db=srt.db, docker=srt.docker, registry=srt.registry)
    member(srt, "a")
    member(srt, "b")
    shared_vpn._record(srt, ["a", "b"])
    a, b = container(srt.docker, "cs-a", 100), container(srt.docker, "cs-b", 200)
    ns = proc.ns("shared", tcp=row(V4_ANY, 1, 11))  # a declares port 1 (its probe); b's undeclared listener has it
    proc.process(100, ns, a, [])
    proc.process(200, ns, b, [11])
    got = preflight.check_vpn_listeners(ctx)
    assert got.status == "warn" and got.data["clashes"] == ["port 1 of a is held by b"]
