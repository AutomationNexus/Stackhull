"""Every branch of the ``net.stack_networks`` doctor check."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from _lifecycle_helpers import StubCtx
from test_link_network_lifecycle import OBS, lrt, put  # noqa: F401 - the fixture is used by name

from stackhull.apps import linknet
from stackhull.core import checks
from stackhull.docker.controller import DockerUnavailable
from stackhull.lifecycle import records, stack_net
from stackhull.net import preflight


def doctor(rt, **over):
    ctx = SimpleNamespace(db=rt.db, docker=rt.docker, registry=rt.registry, settings=rt.settings)
    for k, v in over.items():
        setattr(ctx, k, v)
    return preflight.check_stack_networks(ctx)


def deployed(rt, *ids, exposure="internal"):
    """Install ``ids`` and put each main on the networks its render gives it, as a real ``up`` does."""
    stack_net.ensure_app(StubCtx(rt), rt.registry.get(ids[0]))
    for a in ids:
        put(rt, a, exposure)
        m = rt.registry.get(a)
        nets = [OBS] + ([rt.settings.network.name] if linknet.on_cs(m, "main", exposure) else [])
        rt.docker.add_container(f"cs-{a}", project=f"cs-{a}", service="main", networks=nets)


def test_it_is_registered_for_the_doctor_only():
    assert checks._REGISTRY["net.stack_networks"].phases == {"doctor"}


@pytest.mark.parametrize("missing", ["db", "registry", "docker"], ids=["no-db", "no-registry", "no-daemon"])
def test_none_without_its_inputs(lrt, missing):  # noqa: F811
    assert doctor(lrt, **{missing: None}) is None


def test_none_when_no_member_is_installed_and_no_network_exists(lrt):  # noqa: F811
    assert doctor(lrt) is None


def test_ok_names_what_it_carries(lrt):  # noqa: F811
    deployed(lrt, "loki", "grafana")
    res = doctor(lrt)
    assert (res.status, res.summary) == ("ok", f"{OBS} carries only cs-grafana, cs-loki")


def test_fails_when_a_needed_network_is_missing(lrt):  # noqa: F811
    put(lrt, "loki")
    res = doctor(lrt)
    assert res.status == "fail" and f"{OBS} is missing" in res.summary and "cs redeploy loki" in res.hint


def test_fails_for_an_unmanaged_same_name_network(lrt):  # noqa: F811
    put(lrt, "loki")
    lrt.docker.network_create(OBS, driver="bridge", enable_ipv6=False, ipam=[], labels={})
    res = doctor(lrt)
    assert res.status == "fail" and f"a network named {OBS} exists and is not managed" in res.summary


def test_fails_for_a_container_that_belongs_to_no_member(lrt):  # noqa: F811
    deployed(lrt, "loki")
    lrt.docker.add_container("intruder", networks=[OBS])
    res = doctor(lrt)
    assert res.status == "fail" and "no member's: intruder" in res.summary


def test_fails_for_a_member_not_on_it(lrt):  # noqa: F811
    deployed(lrt, "grafana")
    lrt.docker.add_container("cs-loki", project="cs-loki", service="main", networks=[lrt.settings.network.name])
    put(lrt, "loki")
    res = doctor(lrt)
    assert res.status == "fail" and f"cs-loki is not on {OBS}" in res.summary


def test_fails_for_the_isolation_drift(lrt):  # noqa: F811
    deployed(lrt, "loki")
    (loki,) = [c for c in lrt.docker.containers.values() if c.name == "cs-loki"]
    lrt.docker._attach(loki, lrt.settings.network.name, ["loki"])  # a manual `docker network connect`
    res = doctor(lrt)
    assert res.status == "fail" and "isolation drift" in res.summary and "cs redeploy loki" in res.hint


def test_a_domain_exposed_observe_only_app_on_the_cs_network_is_not_drift(lrt):  # noqa: F811
    deployed(lrt, "loki", exposure="domain")
    assert doctor(lrt).status == "ok"


def test_warns_for_a_managed_network_without_a_member(lrt):  # noqa: F811
    stack_net.ensure_app(StubCtx(lrt), lrt.registry.get("loki"))
    res = doctor(lrt)
    assert res.status == "warn" and "no installed app uses it" in res.summary and res.hint == f"docker network rm {OBS}"


def test_warns_for_ipv6_on(lrt):  # noqa: F811
    lrt.docker.network_create(OBS, driver="bridge", enable_ipv6=True, ipam=[], labels=linknet.labels("observe"))
    deployed(lrt, "loki")
    res = doctor(lrt)
    assert res.status == "warn" and "IPv6 on" in res.summary


def test_a_removed_member_does_not_count(lrt):  # noqa: F811
    deployed(lrt, "loki")
    records.mark_removed(lrt.db, "loki")
    lrt.docker.containers.clear()
    assert doctor(lrt).status == "warn"


def test_an_unreachable_daemon_reports_nothing(lrt, monkeypatch):  # noqa: F811
    put(lrt, "loki")

    def down(name):
        raise DockerUnavailable("no daemon")

    monkeypatch.setattr(lrt.docker, "network_inspect", down)
    assert doctor(lrt) is None
