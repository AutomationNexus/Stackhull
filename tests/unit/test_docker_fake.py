"""Behaviour of the in-memory FakeDocker."""

import pytest
import yaml

from stackhull.docker.controller import (
    MANAGED_LABEL,
    ComposeResult,
    DockerError,
    ExecResult,
    ProjectName,
    RestartNotObserved,
    UnmanagedRefused,
    V1ProjectRefused,
)
from stackhull.docker.fake import FakeDocker

PIN = "example.com/helper:1@sha256:" + "a" * 64
P = ProjectName("cs-demo")
MANAGED = {MANAGED_LABEL: "true"}


def write_stack(path, services=None, external=("net",)):
    services = services or {"web": {"image": "img:1"}}
    for name, spec in services.items():
        spec.setdefault("container_name", f"cs-demo-{name}")
        spec.setdefault("labels", dict(MANAGED))
        spec.setdefault("networks", list(external) or ["default"])
    doc = {"services": services}
    if external:
        doc["networks"] = {n: {"external": True, "name": n} for n in external}
    (path / "compose.yml").write_text(yaml.safe_dump(doc))


@pytest.fixture
def fake():
    d = FakeDocker()
    d.add_network("net", subnets=["172.30.1.0/24"], labels=MANAGED)
    return d


def started(d, name="cs-demo-web"):
    return d.inspect_container(name)["State"]["StartedAt"]


def test_unchanged_up_keeps_started_at_and_changed_service_recreates(fake, tmp_path):
    write_stack(tmp_path)
    assert fake.compose_up(P, tmp_path).ok
    first, cid = started(fake), fake.inspect_container("cs-demo-web")["Id"]
    assert fake.compose_up(P, tmp_path).ok
    assert started(fake) == first
    write_stack(tmp_path, {"web": {"image": "img:2"}})
    assert fake.compose_up(P, tmp_path).ok
    assert started(fake) != first
    assert fake.inspect_container("cs-demo-web")["Id"] != cid


def test_compose_restart_advances_started_at(fake, tmp_path):
    write_stack(tmp_path)
    fake.compose_up(P, tmp_path)
    before = started(fake)
    assert fake.compose_restart(P, tmp_path, ["web"]).ok
    assert started(fake) != before


def test_missing_external_network_fails_up(fake, tmp_path):
    write_stack(tmp_path, external=("nope",))
    res = fake.compose_up(P, tmp_path)
    assert not res.ok and "external" in res.output_tail[0]
    assert fake.inspect_container("cs-demo-web") is None


def test_down_keeps_external_networks_and_removes_project_networks(fake, tmp_path):
    write_stack(tmp_path, external=())
    fake.compose_up(P, tmp_path)
    assert "cs-demo_default" in fake.networks
    fake.compose_down(P, tmp_path)
    assert fake.inspect_container("cs-demo-web") is None
    assert "cs-demo_default" not in fake.networks
    write_stack(tmp_path)
    fake.compose_up(P, tmp_path)
    fake.compose_down(P, tmp_path)
    assert fake.network_inspect("net") is not None


def test_a_declared_volume_is_made_by_up_and_kept_by_down_until_it_is_removed_by_name(fake, tmp_path):
    """The one named volume StackHull declares (the socket proxy's) outlives ``compose down``, as with Docker."""
    write_stack(tmp_path, external=())
    doc = yaml.safe_load((tmp_path / "compose.yml").read_text())
    doc["volumes"] = {"dockerapi": {"name": "cs-demo-dockerapi"}, "ext": {"external": True, "name": "elsewhere"}}
    (tmp_path / "compose.yml").write_text(yaml.safe_dump(doc))
    fake.compose_up(P, tmp_path)
    assert list(fake.volumes) == ["cs-demo-dockerapi"]  # an external volume is not made
    fake.compose_down(P, tmp_path)
    assert list(fake.volumes) == ["cs-demo-dockerapi"]
    assert fake.volume_remove("cs-demo-dockerapi") is True and fake.volumes == {}
    assert fake.volume_remove("cs-demo-dockerapi") is False  # missing is not an error


def test_volume_remove_rules(fake):
    for name in ("data", "cs-demo", "cs-demo-dockerapi-x", "cs-Demo-dockerapi"):
        fake.volumes[name] = {"Labels": {"com.docker.compose.project": "cs-demo"}}
        with pytest.raises(ValueError):
            fake.volume_remove(name)
        assert name in fake.volumes
    fake.volumes["cs-demo-dockerapi"] = {"Labels": {"com.docker.compose.project": "cs-other"}}
    with pytest.raises(UnmanagedRefused):
        fake.volume_remove("cs-demo-dockerapi")
    assert "cs-demo-dockerapi" in fake.volumes


def test_orphans_are_removed_within_the_project_only(fake, tmp_path):
    fake.add_container("other-web", project="cs-other", labels=MANAGED)
    fake.add_container("cs-demo-old", project="cs-demo", service="old", labels=MANAGED)
    write_stack(tmp_path)
    fake.compose_up(P, tmp_path)
    assert fake.inspect_container("cs-demo-old") is None
    assert fake.inspect_container("other-web") is not None
    assert fake.inspect_container("cs-demo-web") is not None


def test_fake_refuses_v1_project_and_plain_strings(fake, tmp_path):
    with pytest.raises(V1ProjectRefused):
        ProjectName("cognitivesystems")
    with pytest.raises(TypeError):
        fake.compose_up("cs-demo", tmp_path)


def test_name_clash_with_other_project_fails(fake, tmp_path):
    fake.add_container("cs-demo-web", project="cs-other", labels=MANAGED)
    write_stack(tmp_path)
    assert not fake.compose_up(P, tmp_path).ok


def test_compose_ls_sees_unguarded_v1_project(fake):
    fake.add_container("v1-sonarr", project="cognitivesystems")
    assert [p.name for p in fake.compose_ls()] == ["cognitivesystems"]


def test_drop_ipv6_next_network_is_one_shot(fake):
    fake.drop_ipv6_next_network()
    ipam = [{"subnet": "2001:db8:1:1:1::/80"}]
    bad = fake.network_create("a", driver="bridge", enable_ipv6=True, ipam=ipam, labels=MANAGED)
    good = fake.network_create("b", driver="bridge", enable_ipv6=True, ipam=ipam, labels=MANAGED)
    assert bad["EnableIPv6"] is False and good["EnableIPv6"] is True


def test_network_subnets_includes_every_network(fake):
    fake.add_network("other", subnets=["10.20.0.0/24"])
    fake.network_create("cs", driver="bridge", enable_ipv6=True, labels=MANAGED,
                        ipam=[{"subnet": "10.30.0.0/24"}, {"subnet": "2001:db8:1:1:1::/80"}])  # fmt: skip
    assert {"10.20.0.0/24", "10.30.0.0/24", "2001:db8:1:1:1::/80"} <= set(fake.network_subnets())


def test_network_remove_rules(fake):
    fake.add_network("v1net", labels={"com.docker.compose.project": "cognitivesystems"})
    with pytest.raises(UnmanagedRefused):
        fake.network_remove("v1net")
    fake.add_container("c", labels=MANAGED, networks=["net"])
    with pytest.raises(DockerError):
        fake.network_remove("net")
    fake.network_remove("missing")


def test_script_oneshot_and_pin_required(fake):
    fake.script_oneshot(PIN, "v6-ok\n")
    res = fake.run_oneshot(PIN, ["probe"])
    assert (res.exit_code, res.stdout, res.timed_out) == (0, "v6-ok\n", False)
    fake.script_oneshot(PIN, "", timed_out=True)
    assert fake.run_oneshot(PIN, ["probe"]).timed_out
    with pytest.raises(ValueError):
        fake.run_oneshot("img:latest", ["x"])


def test_fail_next_returns_or_raises_once(fake, tmp_path):
    write_stack(tmp_path)
    bad = ComposeResult(False, 1, ("address already in use",), 0.0)
    fake.fail_next("compose_up", bad)
    assert fake.compose_up(P, tmp_path) is bad
    assert fake.compose_up(P, tmp_path).ok
    fake.fail_next("ping", DockerError(500, "boom"))
    with pytest.raises(DockerError):
        fake.ping()
    assert fake.ping()


def test_freeze_restart_raises_not_observed(fake):
    fake.add_container("c", labels=MANAGED)
    fake.freeze_restart("c")
    with pytest.raises(RestartNotObserved):
        fake.restart_container("c")


def test_restart_container_advances_and_actions_need_managed_label(fake):
    fake.add_container("c", labels=MANAGED)
    fake.add_container("v1", labels={})
    res = fake.restart_container("c")
    assert res.started_before != res.started_after
    for action in (fake.start_container, fake.stop_container, fake.restart_container):
        with pytest.raises(UnmanagedRefused):
            action("v1")
    with pytest.raises(UnmanagedRefused):
        fake.exec("v1", ["echo"])


def test_stop_start_update_state(fake):
    fake.add_container("c", labels=MANAGED)
    fake.stop_container("c")
    assert fake.inspect_container("c")["State"]["Status"] == "exited"
    fake.start_container("c")
    assert fake.inspect_container("c")["State"]["Status"] == "running"


def test_inspect_shape_env_and_health(fake):
    fake.add_container("c", labels=MANAGED, env=["K=secretvalue"], networks=["net"])
    fake.set_health("c", "healthy")
    info = fake.inspect_container("c")
    assert "Env" not in info["Config"]
    assert info["State"]["Health"]["Status"] == "healthy"
    nets = info["NetworkSettings"]["Networks"]["net"]
    assert nets["IPAddress"] == "172.30.1.2" and nets["Aliases"] == ["c"]
    assert fake.inspect_container("c", include_env=True)["Config"]["Env"] == ["K=secretvalue"]
    assert fake.inspect_container("missing") is None
    assert fake.network_inspect("net")["Containers"][info["Id"]]["Name"] == "c"


def test_exec_script_and_default(fake):
    fake.add_container("c", labels=MANAGED)
    assert fake.exec("c", ["echo", "ok"]) == ExecResult(0, "ok\n", "")
    fake.script_exec("c", ["hook", "--run"], ExecResult(3, "", "bad"))
    assert fake.exec("c", ["hook", "--run", "x"]).exit_code == 3
    fake.stop_container("c")
    with pytest.raises(DockerError):
        fake.exec("c", ["echo"])


def test_exec_scripted_truncated_round_trips(fake):
    fake.add_container("c", labels=MANAGED)
    fake.script_exec("c", ["big"], ExecResult(0, "x", "", truncated=True))
    assert fake.exec("c", ["big"]).truncated is True
    assert ExecResult(0, "ok\n", "").truncated is False


def test_logs_window_and_tail(fake):
    fake.add_container("c", labels=MANAGED)
    fake.add_log_lines("c", ["a", "b", "c", "d"])
    base = int(fake._now)  # lines are stamped base-3 .. base
    assert fake.logs("c") == ["a", "b", "c", "d"]
    assert fake.logs("c", tail=2) == ["c", "d"]
    assert fake.logs("c", since=base - 2, until=base) == ["b", "c"]


def test_events_default_filter_is_managed(fake):
    fake.add_container("m", labels=MANAGED)
    fake.add_container("u", labels={})
    names = {e["Actor"]["Attributes"]["name"] for e in fake.events()}
    assert names == {"m"}


def test_versions_and_info_knobs(fake):
    assert fake.version().compose == "2.33.1"
    fake.set_versions(compose="2.32.4")
    fake.set_info(security_options=("name=rootless",))
    assert fake.version().compose == "2.32.4"
    assert fake.info().security_options == ("name=rootless",)


def test_calls_record_env_keys_never_values(fake):
    fake.add_container("c", labels=MANAGED)
    fake.exec("c", ["env"], env={"API_TOKEN": "hunter2-value"})
    fake.script_oneshot(PIN, "")
    fake.run_oneshot(PIN, ["x"], env={"OTHER": "s3cret-value"})
    dump = repr(fake.calls)
    assert "hunter2-value" not in dump and "s3cret-value" not in dump
    assert fake.calls[0].method == "exec" and fake.calls[0].args["env"] == ["API_TOKEN"]
    assert fake.calls[-1].args["env"] == ["OTHER"]
