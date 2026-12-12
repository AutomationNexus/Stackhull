"""The port allocator, listener parsing and the backfill."""

import ipaddress as ip
from pathlib import Path

import pytest

from stackhull.core.db import Database
from stackhull.docker.fake import FakeDocker
from stackhull.net.ports import (
    WILDCARD,
    HostBind,
    HostListenerProbe,
    PortAllocator,
    PortConflict,
    parse_proc,
    parse_ss,
)

FIX = Path(__file__).parent.parent / "fixtures" / "net"
APP = "io.stackhull.app"
SERVICE = "io.stackhull.service"


def read(name):
    return (FIX / name).read_text(encoding="utf-8")


def proc_files():
    return {n: read(f"proc_{n}.txt") for n in ("tcp", "tcp6", "udp", "udp6")}


def bind(port, family="v4", proto="tcp", host_ip=None, container="main", cport=80):
    return HostBind(proto, port, family, host_ip or WILDCARD[family], container, cport)


class Probe:
    def __init__(self, listeners=()):
        self._l = list(listeners)

    def listeners(self):
        return self._l


@pytest.fixture
def db(tmp_path):
    d = Database(tmp_path / "t.db")
    d.migrate()
    return d


def alloc(db, docker=None, text=None):
    listeners = parse_ss(read(text)) if text else []
    return PortAllocator(db, docker or FakeDocker(), Probe(listeners))


def published(ports, networks=None):
    return {"NetworkSettings": {"Ports": ports, "Networks": networks or {}}}


def test_tcp_and_udp_do_not_conflict(db):
    a = alloc(db)
    a.allocate("one", [bind(4000)])
    assert a.check([bind(4000, proto="udp")], "two") == []
    assert a.check([bind(4000)], "two")


def test_wildcard_and_specific_hosts(db):
    a = alloc(db)
    a.allocate("one", [bind(4000, host_ip="192.0.2.5"), bind(4001, "v6", host_ip="2001:db8::5")])
    assert a.check([bind(4000)], "two")  # the v4 wildcard vs a specific v4
    assert a.check([bind(4000, host_ip="192.0.2.6")], "two") == []
    assert a.check([bind(4001, "v6")], "two")  # the v6 wildcard vs a specific v6
    assert a.check([bind(4001, "v6", host_ip="2001:db8::6")], "two") == []


def test_v4_and_v6_binds_never_conflict(db):
    a = alloc(db)
    a.allocate("one", [bind(4000)])
    assert a.check([bind(4000, "v6")], "two") == []


def test_own_rows_are_fine_and_other_app_is_named(db):
    a = alloc(db)
    a.allocate("one", [bind(4000)])
    assert a.check([bind(4000)], "one") == []
    (c,) = a.check([bind(4000)], "two")
    assert c.kind == "app" and c.holder == "one"


def test_ss_dual_stack_listener_blocks_both_families(db):
    a = alloc(db, text="ss_bindv6only0.txt")
    assert a.check([bind(8080)], "x") and a.check([bind(8080, "v6")], "x")
    (c,) = a.check([bind(8080)], "x")
    assert c.kind == "process" and c.holder == "webd" and "pid 1200" in c.message


def test_ss_v6_only_and_v4_only_listeners(db):
    a = alloc(db, text="ss_bindv6only1.txt")
    assert a.check([bind(8080, "v6")], "x") and a.check([bind(8080)], "x") == []
    assert a.check([bind(5000)], "x") and a.check([bind(5000, "v6")], "x") == []
    assert a.check([bind(3000, host_ip="192.0.2.10")], "x")
    assert a.check([bind(3000, host_ip="192.0.2.11")], "x") == []
    assert a.check([bind(5353, proto="udp")], "x") and a.check([bind(5353)], "x") == []


@pytest.mark.parametrize("v6only", [False, True])
def test_proc_fallback_matches_ss(v6only):
    ss = parse_ss(read("ss_bindv6only1.txt" if v6only else "ss_bindv6only0.txt"))
    proc = parse_proc(proc_files(), bindv6only=v6only)

    def key(x):
        return (x.proto, x.port, x.ip, x.dual)

    assert {key(x) for x in proc} <= {key(x) for x in ss}
    assert {x.port for x in proc} == {5000, 3000, 8080, 9000, 5353}
    assert all(x.process is None for x in proc)


class Host:
    def __init__(self, ss, files, v6only="0"):
        self.ss, self.files, self.v6only = ss, files, v6only

    def run(self, argv):
        return (0, self.ss) if self.ss is not None else None

    def read_text(self, path):
        if path.endswith("bindv6only"):
            return self.v6only
        return self.files.get(path.rsplit("/", 1)[1])


def test_probe_prefers_ss_then_falls_back_to_proc():
    via_ss = HostListenerProbe(Host(read("ss_bindv6only0.txt"), {})).listeners()
    via_proc = HostListenerProbe(Host(None, proc_files())).listeners()
    assert any(x.process == "webd" for x in via_ss)
    assert any(x.port == 8080 and x.dual for x in via_proc)
    only = HostListenerProbe(Host(None, proc_files(), "1")).listeners()
    assert any(x.port == 8080 and not x.dual for x in only)


def test_published_port_explains_the_listener(db):
    d = FakeDocker()
    ports = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5000"}]}
    d.add_container("cs-web", labels={APP: "web"}, inspect_extra=published(ports))
    a = alloc(db, d, "ss_bindv6only0.txt")
    assert a.check([bind(5000)], "web") == []  # the same app's own container
    (c,) = a.check([bind(5000)], "other")
    assert (c.kind, c.holder) == ("app", "web")


def test_a_shared_vpn_publication_is_skipped_only_when_a_members_row_backs_it(db):
    from stackhull.lifecycle import records

    d = FakeDocker()
    ports = {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18080"}],
             "81/tcp": [{"HostIp": "0.0.0.0", "HostPort": "18081"}]}  # fmt: skip
    records.upsert_app(db, "vpn", options={"members": ["m"]}, exposure="internal", auth_mode="none")
    a = alloc(db, d)
    a.allocate("m", [bind(18080)])  # the member's row first; then cs-vpn publishes it
    d.add_container("cs-vpn-gluetun", labels={APP: "vpn", SERVICE: "vpn-gluetun"}, inspect_extra=published(ports))
    a.allocate("m", [bind(18080)])  # a member's own redeploy keeps its port
    assert a.check([bind(18080)], "m") == []  # the member's own row: cs-vpn publishes it for m
    assert {(c.kind, c.holder) for c in a.check([bind(18080)], "x")} == {("app", "m")}
    (c,) = a.check([bind(18081)], "x")  # no member's row backs it: still a real publication
    assert (c.kind, c.holder) == ("app", "vpn")


def test_non_cs_container_is_named(db):
    d = FakeDocker()
    ports = {"80/tcp": [{"HostIp": "", "HostPort": "6000"}]}
    d.add_container("nginx-old", inspect_extra=published(ports))
    a = alloc(db, d)
    (c,) = a.check([bind(6000)], "web")
    assert c.kind == "container" and c.holder == "nginx-old"
    assert a.check([bind(6000, "v6")], "web")  # an empty HostIp publishes on both families


def test_suggest_is_next_free_and_never_privileged(db):
    a = alloc(db, text="ss_bindv6only0.txt")
    a.allocate("one", [bind(5001)])
    assert a.suggest("tcp", 5000, "v4") == 5002  # 5000 is a listener, 5001 is allocated
    assert a.suggest("tcp", 53, "v4") == 1024
    assert a.suggest("tcp", 1, "v4") == 1024


def test_allocate_is_all_or_nothing_and_release(db):
    a = alloc(db)
    a.allocate("one", [bind(4000)])
    with pytest.raises(PortConflict) as ei:
        a.allocate("two", [bind(4100), bind(4000)])
    assert "already assigned to one" in str(ei.value)
    count = db.connection().execute("SELECT COUNT(*) FROM ports WHERE app_id='two'").fetchone()[0]
    assert count == 0
    assert a.release("one") == 1 and a.release("one") == 0
    a.allocate("two", [bind(4000)])


def test_duplicate_requested_bind_is_a_conflict(db):
    (c,) = alloc(db).check([bind(4000), bind(4000)], "one")
    assert c.kind == "bind"


def test_addresses_compare_as_objects(db):
    a = alloc(db)
    a.allocate("one", [bind(4000, "v6", host_ip="2001:db8:0::5")])
    assert a.check([bind(4000, "v6", host_ip="2001:db8::0005")], "two")
    row = db.connection().execute("SELECT host_ip FROM ports").fetchone()[0]
    assert ip.ip_address(row) == ip.ip_address("2001:db8::5")


def test_backfill_inserts_rows_and_is_idempotent(db):
    d = FakeDocker()
    ports = {
        "80/tcp": [
            {"HostIp": "0.0.0.0", "HostPort": "8080"},
            {"HostIp": "::", "HostPort": "8080"},
        ],
        "53/udp": None,
    }
    nets = {"cs": {"IPAMConfig": {"IPv4Address": "172.30.0.20"}}, "other": {"IPAMConfig": None}}
    d.add_container(
        "cs-web", labels={APP: "web", SERVICE: "main"}, inspect_extra=published(ports, nets)
    )
    a = alloc(db, d)
    assert a.backfill("web") == 3
    assert a.backfill("web") == 0
    c = db.connection()
    got = {(r["family"], r["host_port"], r["container"]) for r in c.execute("SELECT * FROM ports")}
    assert got == {("v4", 8080, "main"), ("v6", 8080, "main")}
    assert c.execute("SELECT address FROM addresses").fetchone()[0] == "172.30.0.20"
    assert a.backfill("nothing-installed") == 0
