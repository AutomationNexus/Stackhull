"""``net.privileged_ports``."""

import dataclasses
from types import SimpleNamespace

from stackhull.core.checks import CheckContext
from stackhull.core.db import Database
from stackhull.docker.fake import FakeDocker
from stackhull.net.ports import WILDCARD, HostBind
from stackhull.net.preflight import check_privileged_ports

APP = "io.stackhull.app"
FREE = ["443/tcp", "80/tcp"]


def ss_line(port, proc, pid, host="*", proto="tcp"):
    state = "LISTEN" if proto == "tcp" else "UNCONN"
    return f'{proto}   {state} 0 4096 {host}:{port} *:* users:(("{proc}",pid={pid},fd=3))\n'


class Host:
    def __init__(self, ss=""):
        self.ss = ss

    def run(self, argv):
        return (0, self.ss)

    def read_text(self, path):
        return None


def ctx(tmp_path, ss="", docker=None, https=443, v6="nat66"):
    db = Database(tmp_path / "p.db")
    db.migrate()
    settings = SimpleNamespace(
        edge=SimpleNamespace(http_port=80, https_port=https),
        network=SimpleNamespace(v6_mode=v6),
    )
    return CheckContext(settings, docker or FakeDocker(), None, 8080, Host(ss), db=db)


def owned(docker, name, app, port, proto="tcp", host_ip=""):
    ports = {f"{port}/{proto}": [{"HostIp": host_ip, "HostPort": str(port)}]}
    docker.add_container(
        name, labels={APP: app}, inspect_extra={"NetworkSettings": {"Ports": ports}}
    )


def test_free_ports_are_ok(tmp_path):
    r = check_privileged_ports(ctx(tmp_path))
    assert r.id == "net.privileged_ports" and r.status == "ok"
    assert sorted(r.data["checked"]) == FREE


def test_443_held_by_cs_traefik_is_ok(tmp_path):
    d = FakeDocker()
    owned(d, "cs-traefik", "traefik", 443)
    r = check_privileged_ports(ctx(tmp_path, ss_line(443, "docker-proxy", 9), d))
    assert r.status == "ok"


def test_443_held_by_another_process_fails_naming_it(tmp_path):
    r = check_privileged_ports(ctx(tmp_path, ss_line(443, "nginx", 1200)))
    assert r.status == "fail" and "443/tcp held by nginx (pid 1200)" in r.summary


def test_custom_https_port_is_checked_and_443_is_not(tmp_path):
    ss = ss_line(443, "nginx", 1) + ss_line(8443, "other", 2)
    r = check_privileged_ports(ctx(tmp_path, ss, https=8443))
    assert r.status == "fail" and "8443/tcp held by other" in r.summary
    assert "nginx" not in r.summary
    assert "8443/tcp" in r.data["checked"] and "443/tcp" not in r.data["checked"]


def test_mail_ports_only_when_requested(tmp_path):
    c = ctx(tmp_path, ss_line(25, "postfix", 77))
    assert check_privileged_ports(c).status == "ok"
    r = check_privileged_ports(c, mail=True)
    assert r.status == "fail" and "25/tcp held by postfix" in r.summary


def test_operator_bind_below_1024(tmp_path):
    held = ss_line(53, "systemd-resolve", 5, "127.0.0.53", "udp")
    resolver = HostBind("udp", 53, "v4", "127.0.0.53", "main", 53)
    r = check_privileged_ports(ctx(tmp_path, held), binds=[resolver], app_id="adguard")
    assert r.status == "fail" and "53/udp on 127.0.0.53 held by systemd-resolve" in r.summary
    # a bind of 53/udp held by the same app's own container is ok
    d = FakeDocker()
    owned(d, "cs-adguard", "adguard", 53, "udp", "0.0.0.0")
    own = HostBind("udp", 53, "v4", WILDCARD["v4"], "main", 53)
    c2 = ctx(tmp_path, ss_line(53, "docker-proxy", 6, "0.0.0.0", "udp"), d)
    assert check_privileged_ports(c2, binds=[own], app_id="adguard").status == "ok"


def test_binds_at_or_above_1024_are_not_checked(tmp_path):
    hi = HostBind("tcp", 8080, "v4", WILDCARD["v4"])
    r = check_privileged_ports(ctx(tmp_path), binds=[hi], app_id="x")
    assert sorted(r.data["checked"]) == FREE


def test_runs_without_a_db(tmp_path):
    c = dataclasses.replace(ctx(tmp_path, ss_line(443, "nginx", 7)), db=None)
    r = check_privileged_ports(c)
    assert r.status == "fail" and "nginx" in r.summary


def test_v6_off_checks_v4_only(tmp_path):
    held = ss_line(80, "nginx", 3, "[::]")
    assert check_privileged_ports(ctx(tmp_path, held, v6="off")).status == "ok"
    assert check_privileged_ports(ctx(tmp_path, held)).status == "fail"
