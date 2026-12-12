"""Trawl runs as its image's user, its proxy env uses today's names, and doctor flags a restart loop."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from test_render_vpn import services
from test_vpn_every_app import SHARED, manifest, render

from stackhull.apps import vpn
from stackhull.core.checks import CheckContext, SystemHostProbe
from stackhull.docker.controller import DockerUnavailable
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import drift, records

MITM = {"MITM_ENABLED": "true", "MITM_HOST": "127.0.0.1", "MITM_PORT": "8192", "MITM_CA_DIR": "/data/proxy-ca"}
CS = {"io.stackhull.managed": "true"}


def trawl(group):
    return services(render("trawl", group, exposure="internal"))


# --- (a), (b): the manifest ------------------------------------------------------------------------------


def test_trawl_main_has_no_user_and_the_four_mitm_names():
    svc = trawl({"enabled": False})
    main, env = svc["trawl"], svc["trawl"]["environment"]
    assert "user" not in main and svc["trawl-redis"]["user"] == "911:911"  # only the main runs as the image
    assert {k: env[k] for k in MITM} == MITM
    assert not [k for k in env if k.startswith("MITM_PROXY_")]


def test_trawl_on_the_shared_vpn_keeps_its_mitm_port_and_listener():
    main = trawl(SHARED)["trawl"]
    assert main["network_mode"] == f"container:{vpn.SHARED_CONTAINER}" and "user" not in main
    assert main["environment"]["MITM_PORT"] == "8192" and main["environment"]["MITM_HOST"] == "127.0.0.1"
    assert 8192 in vpn.main_ports(manifest("trawl"), shared=True)
    assert manifest("trawl").containers.main.listens == (8192,)  # never moved


def test_a_root_main_with_a_uid_sidecar_is_not_in_the_ownership_walk():
    """The deploy creates trawl's config dir as root (main runs as the image), so the walk must not judge it."""
    reg = SimpleNamespace(get=lambda a: manifest(a))
    db = SimpleNamespace()
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(records, "installed_apps", lambda _db: ["trawl", "radarr"])
        assert records.app_config_dirs(db, reg) == ["Radarr"]


# --- (c), (d), (e): doctor's apps.restarts ---------------------------------------------------------------


def ctx(docker):
    return CheckContext(settings=None, docker=docker, paths=None, listen_port=8080, host=SystemHostProbe())


def add(docker, name, count, *, app="trawl", status="running", labels=None):
    lab = CS | {"io.stackhull.app": app} if labels is None else labels
    docker.add_container(name, labels=lab, status=status, inspect_extra={"RestartCount": count})


@pytest.mark.parametrize("count", [0, 1, 2])
def test_restarts_below_three_are_ok(count):
    d = FakeDocker()
    add(d, "cs-trawl", count)
    res = drift.check_apps_restarts(ctx(d))
    assert res.status == "ok" and res.data == {"containers": []}


@pytest.mark.parametrize("count", [3, 11])
def test_three_or_more_restarts_warn_and_name_the_app_and_container(count):
    d = FakeDocker()
    add(d, "cs-trawl", count)
    add(d, "cs-radarr", 0, app="radarr")
    res = drift.check_apps_restarts(ctx(d))
    assert res.status == "warn" and res.summary == f"restarting in a loop: trawl (cs-trawl, {count} restarts)"
    assert "cs logs trawl" in res.hint and "health gate" in res.hint
    assert res.data["containers"] == [{"app": "trawl", "container": "cs-trawl", "restart_count": count,
                                       "state": "running"}]  # fmt: skip


def test_a_restarting_container_counts_and_others_do_not():
    d = FakeDocker()
    add(d, "cs-trawl-redis", 4, status="restarting")
    add(d, "cs-sonarr", 9, app="sonarr", status="exited")  # stopped: not looping now
    add(d, "v1-trawl", 30, labels={"io.stackhull.app": "trawl"})  # not managed
    add(d, "someone-else", 30, labels={})
    res = drift.check_apps_restarts(ctx(d))
    assert res.status == "warn" and [r["container"] for r in res.data["containers"]] == ["cs-trawl-redis"]
    assert "trawl (cs-trawl-redis, 4 restarts)" in res.summary and "someone-else" not in res.summary


@pytest.mark.parametrize("method", ["list_containers", "inspect_container"])
def test_docker_unreachable_skips_without_an_exception(method):
    d = FakeDocker()
    add(d, "cs-trawl", 5)
    d.fail_next(method, DockerUnavailable("The Docker daemon is not reachable."))
    res = drift.check_apps_restarts(ctx(d))
    assert res.status == "warn" and res.data == {"skipped": True}


def test_no_docker_reports_nothing_and_the_check_is_registered_for_doctor():
    assert drift.check_apps_restarts(ctx(None)) is None
    from stackhull.core import checks

    reg = checks._REGISTRY[drift.RESTARTS]
    assert reg.phases == frozenset({"doctor"}) and reg.order == checks._REGISTRY[drift.ACTION].order
