"""Passthrough PROXY-v2 verify endpoints, ``swap.locked``, per-cert safety-net problems, a stopped Traefik."""

from __future__ import annotations

from contextlib import contextmanager

import pytest
from _swap_helpers import Ctx, TlsStub, build, first_version, renewal

from stackhull.apps.registry import Registry
from stackhull.certs import swap
from stackhull.certs.store import CertStore
from stackhull.core.settings import Settings
from stackhull.docker.controller import MANAGED_LABEL

ROUTE = "routes:\n  tcp:\n    - {{ entrypoint: imaps, port: {port}, tls: passthrough, proxy_protocol: {proxy}, host_sni: mail }}\n"


def with_route(rt, tmp_path, proxy: int, entry_port: int) -> None:
    """Give ``plexlike`` a passthrough route on its verify port and open the ``imaps`` entrypoint."""
    path = tmp_path / "manifests" / "plexlike" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8") + ROUTE.format(proxy=proxy, port=rt.stubs["plexlike"].port), encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "manifests")
    data = rt.settings.model_dump(exclude_defaults=True)
    data.get("network", {}).pop("trusted_proxy_cidrs", None)  # a computed field
    data.setdefault("edge", {})["tcp_entrypoints"] = {"imaps": entry_port}
    rt.settings = Settings.model_validate(data)


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = build(life, tmp_path, monkeypatch)
    rt.docker.add_container("cs-traefik", labels={MANAGED_LABEL: "true"}, networks=[rt.settings.network.name])
    rt.entry = TlsStub(tmp_path)
    rt.all_stubs.append(rt.entry)
    yield rt
    for stub in rt.all_stubs:
        stub.close()


def test_a_passthrough_proxy_v2_port_is_checked_through_its_entrypoint(rt, tmp_path):
    cs = first_version(rt)
    with_route(rt, tmp_path, 2, rt.entry.port)
    rt.entry.serve_version(cs, "default", 1)
    rt.stubs["plexlike"].ctx = None  # a direct handshake would find nothing to serve
    rows = {r["endpoint"]: r for r in swap.verify_all(rt, "default")}
    assert rows[f"plexlike:{rt.stubs['plexlike'].port}"]["state"] == "ok"
    assert rt.entry.seen == ["mail.example.com"]


def test_a_stale_passthrough_entrypoint_is_reported(rt, tmp_path):
    cs = first_version(rt)
    with_route(rt, tmp_path, 2, rt.entry.port)
    rt.entry.serve(*renewal(rt))
    bad = [r["endpoint"] for r in swap.verify_all(rt, "default") if r["state"] != "ok"]
    assert bad == [f"plexlike:{rt.stubs['plexlike'].port}"] and cs.row("default")["version"] == 1


def test_a_passthrough_port_without_proxy_protocol_stays_on_the_bridge(rt, tmp_path):
    first_version(rt)
    with_route(rt, tmp_path, 0, rt.entry.port)
    rows = {r["endpoint"]: r for r in swap.verify_all(rt, "default")}
    assert rows[f"plexlike:{rt.stubs['plexlike'].port}"]["state"] == "ok" and rt.entry.seen == []


def test_locked_takes_every_lock_through_the_job_context(rt):
    got = []

    class Job(Ctx):
        @contextmanager
        def locked(self, *names):
            got.append(names)
            yield

    with swap.locked(Job(rt), ("extra",)):
        pass
    assert got == [(*swap.locks(rt), "extra")]


def test_the_safety_net_names_the_cert_in_its_problems(rt):
    first_version(rt)
    rt.stubs["stalwartlike"].serve(*renewal(rt))
    real = rt.docker.restart_container
    rt.docker.restart_container = lambda name, timeout=30: None if name == "cs-stalwartlike" else real(name, timeout)
    ctx = Ctx(rt)
    with pytest.raises(swap.SwapError, match=r"default: .*stalwartlike"):
        swap.safety_net(ctx)
    assert any(line.startswith("default: ") and "problem" in line for line in ctx.lines)


def test_an_operator_stopped_traefik_is_left_stopped(rt):
    cs = first_version(rt)
    rt.edge.serve(*renewal(rt))  # the edge would otherwise cost a Traefik restart
    rt.docker.stop_container("cs-traefik")
    rt.restarts.clear()
    ctx = Ctx(rt)
    swap.safety_net(ctx)
    assert "cs-traefik" not in rt.restarts and rt.docker.containers["cs-traefik"].status != "running"
    assert any("Traefik is stopped" in line for line in ctx.lines)
    assert CertStore(rt).row("default")["version"] == cs.row("default")["version"]
