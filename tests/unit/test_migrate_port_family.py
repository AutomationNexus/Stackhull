"""A v1 port published without a host IP keeps both families through the migration."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import yaml
from _cutover_helpers import build_world
from test_migrate_dryrun import go
from v1_fixture import build_v1

from stackhull.migrate import cutover

ENV = SimpleNamespace(plan={"network": {"name": "stackhull"}})


def binds(*ports):
    return cutover.network_options(ENV, {"ports": list(ports)}).get("binds") or []


@pytest.mark.parametrize("text", ["*:64209->32400/tcp", ":64209->32400/tcp"])
def test_unset_host_ip_is_both_families(text):
    (b,) = binds(text)
    assert b == {"container": "main", "container_port": 32400, "proto": "tcp", "host_port": 64209, "family": "both"}


@pytest.mark.parametrize(("text", "fam"), [("0.0.0.0:2222->2022/tcp", "v4"), (":::2222->2022/tcp", "v6")])
def test_explicit_wildcard_keeps_its_one_family(text, fam):
    (b,) = binds(text)
    assert b["family"] == fam and not any(k.startswith("host_ip_") for k in b)


def test_v4_and_v6_wildcards_together_are_both():
    (b,) = binds("0.0.0.0:2222->2022/tcp", ":::2222->2022/tcp")
    assert b["family"] == "both" and not any(k.startswith("host_ip_") for k in b)


def test_tcp_and_udp_on_one_port_are_two_binds():
    out = binds("*:42069->42069/tcp", "*:42069->42069/udp")
    assert sorted((b["proto"], b["family"]) for b in out) == [("tcp", "both"), ("udp", "both")]


@pytest.mark.parametrize(("text", "fam", "ip"), [
    ("192.0.2.5:8080->80/tcp", "v4", "192.0.2.5"),
    ("2001:db8::5:8080->80/tcp", "v6", "2001:db8::5"),
])  # fmt: skip
def test_specific_host_ip_is_kept(text, fam, ip):
    (b,) = binds(text)
    assert b["family"] == fam and b[f"host_ip_{fam}"] == ip


def test_dryrun_entry_with_empty_host_ip_becomes_a_both_bind(tmp_path):
    fx = build_v1(tmp_path)
    fx.docker.containers["Sonarr"].inspect_extra["HostConfig"]["PortBindings"] = {
        "8989/tcp": [{"HostIp": "", "HostPort": "64209"}],
        "6881/udp": [{"HostIp": "0.0.0.0", "HostPort": "6881"}],  # noqa: S104 - a fixture value, binds nothing
    }
    app = next(a for a in go(fx, tmp_path).plan.apps if a["app_id"] == "sonarr")
    assert app["ports"] == ["*:64209->8989/tcp", "0.0.0.0:6881->6881/udp"]
    out = {b["proto"]: b for b in cutover.network_options(ENV, app)["binds"]}
    assert (out["tcp"]["host_port"], out["tcp"]["family"]) == (64209, "both")
    assert out["udp"]["family"] == "v4"


def test_cutover_renders_both_families_for_an_unset_host_ip(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch, ports=("*:8080->80/tcp",))
    cutover.cutover(x.env, x.app)
    doc = yaml.safe_load((x.rt.paths.stacks / "alpha" / "compose.yml").read_text("utf-8"))
    got = sorted(p["host_ip"] for p in doc["services"]["alpha"]["ports"] if p["published"] == "8080")
    assert got == ["0.0.0.0", "::"]  # noqa: S104 - the rendered wildcard, binds nothing
