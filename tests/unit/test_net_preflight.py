import json
import socket
import subprocess
import sys
import threading
from contextlib import contextmanager

import pytest

from stackhull.core import activity, checks
from stackhull.core.checks import CheckContext, SystemHostProbe
from stackhull.core.db import Database
from stackhull.core.settings import NetworkSettings, Settings
from stackhull.docker.controller import DaemonInfo, DockerUnavailable
from stackhull.docker.fake import FakeDocker
from stackhull.docker.images import helper_image
from stackhull.docker.versions import VersionCheck
from stackhull.net import preflight as pf
from stackhull.net.network import ensure_network

V4 = "10.89.0.0/24"
V6 = "2001:db8:1:2:3::/80"
FWD = "/proc/sys/net/ipv6/conf/all/forwarding"


class FakeHost:
    def __init__(self, files=None, routes=None, runs=None, open_ports=()):
        self.files, self.routes, self.runs = dict(files or {}), routes, dict(runs or {})
        self.open_ports, self.written, self.ran, self.listened = set(open_ports), {}, [], []
        self.uid, self.can_bind = 0, True

    def read_text(self, path):
        return self.files.get(path)

    def ip_json(self, *args):
        return self.routes

    def geteuid(self):
        return self.uid

    def write_text(self, path, text, mode=0o644):
        self.written[path] = (text, mode)

    def run(self, argv):
        self.ran.append(list(argv))
        return self.runs.get(tuple(argv))

    def tcp_open(self, host, port):
        return (host, port) in self.open_ports

    @contextmanager
    def listen(self, host, port):
        self.listened.append((host, port))
        yield self.can_bind


STATE = {}


@pytest.fixture(autouse=True)
def _state(state_dir):
    STATE["paths"] = state_dir


def settings(mode="nat66"):
    net = {"v4_subnet": V4, "v6_mode": mode, "v6_subnet": None if mode == "off" else V6}
    return Settings(network=NetworkSettings(**net))


def make(mode="nat66", host=None, network=True, docker=None):
    s, d = settings(mode), docker or FakeDocker()
    if network:
        ensure_network(s, d, paths=STATE["paths"])
    return CheckContext(s, d, None, 8080, host or FakeHost())


def info(**kw):
    base = dict(operating_system="Ubuntu 24.04 LTS", security_options=("name=seccomp",),
                cgroup_version="2", cgroup_driver="systemd", docker_root_dir="/var/lib/docker",
                server_version="28.1.1")  # fmt: skip
    return DaemonInfo(**{**base, **kw})


# ---- docker.daemon / os.cgroup / docker.version


def test_registered_checks():
    ids = {"docker.daemon", "os.cgroup", "docker.version", "docker.ip6tables",
           "ipv6.nat_available", "ipv6.default_route", "ipv6.forwarding", "ipv6.accept_ra",
           "net.default_network", "net.bridge_host", "ipv6.probe.musl", "ipv6.probe.glibc"}  # fmt: skip
    assert ids <= set(checks._REGISTRY)
    assert checks._REGISTRY["ipv6.accept_ra"].phases == {"setup", "install", "doctor"}
    assert "setup" not in checks._REGISTRY["net.bridge_host"].phases


def test_daemon_ok_and_no_daemon_skips_others():
    ctx = make()
    assert pf._daemon(ctx).status == "ok"
    ctx.docker.fail_next("info", DockerUnavailable("down"))
    assert pf._daemon(ctx).status == "fail"
    for fn in (pf.check_cgroup, pf.check_version, pf.check_ip6tables, pf.check_forwarding,
               pf.check_default_network, pf.check_bridge_host):
        ctx.docker.fail_next("info", DockerUnavailable("down"))
        res = fn(ctx)
        assert res.status == "warn" and res.data["skipped"], fn.__name__


@pytest.mark.parametrize(
    "kw",
    [
        {"security_options": ("name=seccomp", "name=rootless")},
        {"operating_system": "Docker Desktop"},
        {"operating_system": "Podman Engine"},
    ],
)
def test_daemon_refuses_unsupported(kw):
    ctx = make()
    ctx.docker.set_info(**kw)
    res = pf._daemon(ctx)
    assert res.status == "fail" and "Install Docker Engine (rootful)" in res.summary


def test_daemon_refuses_podman_component():
    ctx = make()
    ctx.docker.set_versions(components=("Podman Engine",))
    assert pf._daemon(ctx).status == "fail"


def test_daemon_snap_warns():
    ctx = make()
    ctx.docker.set_info(docker_root_dir="/var/snap/docker/common/var-lib-docker")
    assert pf._daemon(ctx).status == "warn"


def test_cgroup_v1_warns():
    ctx = make()
    assert pf.check_cgroup(ctx).status == "ok"
    ctx.docker.set_info(cgroup_version="1")
    assert pf.check_cgroup(ctx).status == "warn"


@pytest.mark.parametrize(
    ("engine", "compose", "status"),
    [("27.9.0", "2.33.0", "fail"), ("28.0.0", "2.32.9", "fail"), ("28.0.0", "2.33.0", "ok"),
     ("v28.1.1-ce", "v2.33.1", "ok")],
)  # fmt: skip
def test_version_floors(engine, compose, status):
    ctx = make()
    ctx.docker.set_versions(engine=engine, compose=compose)
    assert pf.check_version(ctx).status == status


def test_version_is_passed_through_check_versions(monkeypatch):
    seen = []

    def fake(v):
        seen.append(v)
        return VersionCheck("warn", "1", "2", "patched message")

    monkeypatch.setattr(pf, "check_versions", fake)
    res = pf.check_version(make())
    assert (res.id, res.status, res.summary) == ("docker.version", "warn", "patched message")
    assert seen and res.data == {"engine": "1", "compose": "2"}


# ---- docker.ip6tables / nat_available


def test_ip6tables_fails_on_daemon_json():
    host = FakeHost({"/etc/docker/daemon.json": json.dumps({"ip6tables": False, "secret": "x"})})
    res = pf.check_ip6tables(make(host=host))
    assert res.status == "fail" and res.data == {"ip6tables": False, "dockerd_flag": False}


def test_ip6tables_fails_on_dockerd_flag():
    host = FakeHost(runs={("ps", "-C", "dockerd", "-o", "args="): (0, "dockerd --ip6tables=false")})
    assert pf.check_ip6tables(make(host=host)).status == "fail"


def test_ip6tables_skipped_for_routed_and_off():
    for mode in ("routed", "off"):
        ctx = make(mode)
        assert pf.check_ip6tables(ctx).data["skipped"]


def test_ip6tables_masquerade_rule():
    cmd = ("ip6tables", "-t", "nat", "-S", "POSTROUTING")
    rule = f"-A POSTROUTING -s {V6} ! -o br-x -j MASQUERADE\n"
    assert pf.check_ip6tables(make(host=FakeHost(runs={cmd: (0, rule)}))).status == "ok"
    assert pf.check_ip6tables(make(host=FakeHost(runs={cmd: (0, "-P POSTROUTING ACCEPT\n")}))).status == "fail"
    assert pf.check_ip6tables(make(host=FakeHost())).status == "warn"  # no tool installed
    assert pf.check_ip6tables(make(network=False)).status == "ok"  # no network yet


def test_ip6tables_nft_backend():
    ruleset = {"nftables": [{"rule": {"expr": [
        {"match": {"right": {"prefix": {"addr": "2001:db8:1:2:3::", "len": 80}}}},
        {"masquerade": None}]}}]}  # fmt: skip
    host = FakeHost(
        {"/etc/docker/daemon.json": json.dumps({"firewall-backend": "nftables"})},
        runs={("nft", "-j", "list", "ruleset"): (0, json.dumps(ruleset))},
    )
    assert pf.check_ip6tables(make(host=host)).status == "ok"
    other = json.dumps({"nftables": [{"rule": {"expr": [{"masquerade": None}]}}]})
    host.runs[("nft", "-j", "list", "ruleset")] = (0, other)
    assert pf.check_ip6tables(make(host=host)).status == "fail"
    host.runs[("nft", "-j", "list", "ruleset")] = (0, "not json")
    assert pf.check_ip6tables(make(host=host)).status == "warn"


def test_nat_available():
    ipt = ("ip6tables", "-t", "nat", "-S")
    assert pf.check_nat_available(make(host=FakeHost(runs={ipt: (0, "")}))).status == "ok"
    nft = {("nft", "-j", "list", "ruleset"): (0, "{}")}
    assert pf.check_nat_available(make(host=FakeHost(runs=nft))).data["tool"] == "nft"
    assert pf.check_nat_available(make(host=FakeHost(runs={ipt: (3, "")}))).status == "fail"
    assert pf.check_nat_available(make(host=FakeHost())).status == "warn"
    assert pf.check_nat_available(make("off")).data["skipped"]


# ---- ipv6.default_route / forwarding / accept_ra

RA = [{"dst": "default", "dev": "eth0", "protocol": "ra"}]
STATIC = [{"dst": "default", "dev": "eth0", "protocol": "static"}]


def test_default_route():
    res = pf.check_default_route(make(host=FakeHost(routes=[])))
    assert res.status == "fail" and "--v6-mode off" in res.hint
    res = pf.check_default_route(make(host=FakeHost(routes=STATIC)))
    assert res.status == "ok" and res.data["uplinks"] == ["eth0"]
    assert pf.check_default_route(make("off", host=FakeHost(routes=[]))).data["skipped"]


def test_forwarding_warns_before_network_and_fails_after():
    host = FakeHost({FWD: "0\n"})
    assert pf.check_forwarding(make(host=host, network=False)).status == "warn"
    assert pf.check_forwarding(make(host=host)).status == "fail"
    assert pf.check_forwarding(make(host=FakeHost({FWD: "1\n"}))).status == "ok"
    assert pf.check_forwarding(make("off", host=host)).data["skipped"]


def ra_host(value, routes=RA):
    return FakeHost({"/proc/sys/net/ipv6/conf/eth0/accept_ra": value}, routes=routes)


def test_accept_ra():
    res = pf.check_accept_ra(make(host=ra_host("1\n")))
    assert res.status == "fail" and res.hint == "cs doctor --fix ipv6.accept_ra"
    assert res.data["uplinks"] == [{"dev": "eth0", "accept_ra": "1"}]
    assert pf.check_accept_ra(make(host=ra_host("2\n"))).status == "ok"
    assert pf.check_accept_ra(make(host=ra_host("1\n", STATIC))).status == "ok"
    assert pf.check_accept_ra(make("off", host=ra_host("1\n"))).data["skipped"]


# ---- fix_accept_ra


@pytest.fixture
def db(state_dir):
    d = Database(state_dir.db)
    d.migrate()
    yield d
    d.close()


def test_fix_requires_confirm(db):
    host = FakeHost()
    with pytest.raises(PermissionError):
        pf.fix_accept_ra(["eth0"], confirm=False, host=host, db=db)
    assert not host.written and not host.ran and not activity.list_recent(db)


def test_fix_writes_dropin_applies_and_records(db):
    host = FakeHost(runs={("sysctl", "-w", "net.ipv6.conf.eth0.accept_ra=2"): (0, "")})
    keys = pf.fix_accept_ra(["eth0", "eth0"], confirm=True, host=host, db=db)
    assert keys == ["net.ipv6.conf.eth0.accept_ra"]
    assert host.written[pf.SYSCTL_DROPIN] == ("net.ipv6.conf.eth0.accept_ra = 2\n", 0o644)
    (row,) = activity.list_recent(db)
    assert (row.actor, row.action) == ("operator", "host.sysctl.accept_ra")
    assert row.detail["uplinks"] == ["eth0"] and row.detail["applied"] is True


def test_fix_validates_and_reports_sysctl_failure(db):
    for bad in ([], ["eth0;rm"], ["../x"]):
        with pytest.raises(ValueError):
            pf.fix_accept_ra(bad, confirm=True, host=FakeHost(), db=db)
    for uid in (1000, -1):  # -1: an OS without uids is not root either
        host = FakeHost()
        host.uid = uid
        with pytest.raises(PermissionError):
            pf.fix_accept_ra(["eth0"], confirm=True, host=host, db=db)
    with pytest.raises(RuntimeError):
        pf.fix_accept_ra(["eth0.100"], confirm=True, host=FakeHost(), db=db)
    (row,) = activity.list_recent(db)
    assert row.detail["applied"] is False


def test_fix_writes_real_file_through_system_probe(db, tmp_path):
    host = SystemHostProbe(root=tmp_path)
    host.run = lambda argv: (0, "")  # no real sysctl
    host.geteuid = lambda: 0  # CI runs as non-root; the root guard is tested above
    pf.fix_accept_ra(["eth0"], confirm=True, host=host, db=db)
    text = (tmp_path / pf.SYSCTL_DROPIN.lstrip("/")).read_text(encoding="utf-8")
    assert text.strip() == "net.ipv6.conf.eth0.accept_ra = 2"


# ---- net.default_network / net.bridge_host


def test_default_network():
    assert pf.check_default_network(make()).status == "ok"
    res = pf.check_default_network(make(network=False))
    assert res.status == "fail" and res.hint == "cs setup"
    ctx = make()
    ctx.docker.networks[ctx.settings.network.name]["EnableIPv6"] = False
    res = pf.check_default_network(ctx)
    assert res.status == "fail" and "Docker dropped IPv6" in res.summary


def script(ctx, out, **kw):
    ctx.docker.script_oneshot(helper_image("probe-musl"), json.dumps(out), **kw)


def test_bridge_host_uses_listen_port_with_temp_listener():
    ctx = make()
    script(ctx, {"connected": True, "status": None})
    res = pf.check_bridge_host(ctx)
    assert res.status == "ok" and res.data["manager_listening"] is False
    assert ctx.host.listened == [("10.89.0.1", 8080)]
    (call,) = [c for c in ctx.docker.calls if c.method == "run_oneshot"]
    assert call.args["argv"][-3:] == ["10.89.0.1", "8080", "tcp"]
    assert call.args["labels"]["io.stackhull.probe"] == "bridge-host"


def test_bridge_host_fails_on_firewall():
    ctx = make()
    script(ctx, {"connected": False, "status": None})
    res = pf.check_bridge_host(ctx)
    assert res.status == "fail" and "tcp/8080" in res.hint and "allow it" in res.hint
    ctx = make()
    script(ctx, {}, timed_out=True)
    assert pf.check_bridge_host(ctx).status == "fail"


def test_bridge_host_existing_listener_needs_health_200():
    host = FakeHost(open_ports={("10.89.0.1", 8080)})
    ctx = make(host=host)
    script(ctx, {"connected": True, "status": 200})
    assert pf.check_bridge_host(ctx).status == "ok" and not host.listened
    script(ctx, {"connected": True, "status": 503})
    assert pf.check_bridge_host(ctx).status == "fail"
    (call, _) = [c for c in ctx.docker.calls if c.method == "run_oneshot"]
    assert call.args["argv"][-1] == "http"


def test_bridge_probe_host_header_passes_the_bridge_allowlist(monkeypatch):
    # run the real probe script against a socket, then hand its Host header to the real allowlist
    # as if it arrived on the bridge listener (seen on a real host: "Host: manager" was rejected with 400)
    from stackhull.api import hosts

    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    seen = {}

    def serve():
        conn, _ = srv.accept()
        with conn:
            seen["req"] = conn.recv(1024).decode("latin-1")
            conn.sendall(b"HTTP/1.0 200 OK\r\n\r\n")

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    run = subprocess.run([sys.executable, "-c", pf._BRIDGE_SCRIPT, "127.0.0.1", str(port), "http"],
                         capture_output=True, text=True, timeout=30)  # fmt: skip
    t.join(5)
    srv.close()
    assert json.loads(run.stdout.strip().splitlines()[-1]) == {"connected": True, "status": 200}
    header = next(ln.split(":", 1)[1].strip() for ln in seen["req"].split("\r\n")
                  if ln.lower().startswith("host:"))  # fmt: skip
    monkeypatch.setattr(hosts, "LOOPBACK_ADDR", "192.0.2.1")  # treat 127.0.0.1 as the bridge listener
    policy = hosts.HostPolicy()
    assert policy.allows(header, {"server": ("127.0.0.1", port), "path": "/api/health"})
    policy.domain = "example.com"  # a saved domain must not change the answer
    assert policy.allows(header, {"server": ("127.0.0.1", port), "path": "/api/health"})


def test_bridge_host_skips_without_network_or_bind():
    assert pf.check_bridge_host(make(network=False)).status == "warn"
    ctx = make()
    ctx.host.can_bind = False
    assert pf.check_bridge_host(ctx).status == "warn"


def test_summaries_never_carry_fixture_secrets():
    # data keeps only whitelisted daemon.json keys
    assert "secret" not in json.dumps(
        pf.check_ip6tables(
            make(host=FakeHost({"/etc/docker/daemon.json": '{"ip6tables": false, "secret": "s"}'}))
        ).data
    )
