"""How a custom app renders (host network, privileged, host mount, label) and is health-probed."""

from __future__ import annotations

import time
from pathlib import PurePosixPath
from types import SimpleNamespace

import pytest
import yaml
from _custom_helpers import definition

from stackhull.apps import custom
from stackhull.apps.manifest import RunningProbe
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle import health
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, RenderError, render_app

STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = Settings.model_validate({
    "network": {
        "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
        "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
    },
    "edge": {"domain": "example.com"},
})  # fmt: skip


def render(d, exposure="internal", **ctx):
    m = custom.to_manifest(d)
    c = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options={},
        binds=desired_binds(m, {}, exposure, SETTINGS), addresses={}, exposure=exposure, cert="default", **ctx,
    )  # fmt: skip
    doc = yaml.safe_load(render_app(m, c, {}).compose_yaml)
    return next(iter(doc["services"].values()))


def test_a_plain_custom_app_is_labelled_and_on_the_bridge():
    svc = render(definition())
    assert svc["labels"]["io.stackhull.custom"] == "true"
    assert "network_mode" not in svc and "privileged" not in svc and svc["networks"]


def test_host_network_replaces_the_bridge_networks():
    svc = render(definition(network_mode="host"))
    assert svc["network_mode"] == "host" and "networks" not in svc


def test_privileged_and_a_host_mount_are_rendered():
    d = definition(privileged=True, mounts=[{"kind": "host", "source": "/srv/x", "target": "/x"}])
    svc = render(d)
    assert svc["privileged"] is True
    binds = {v["target"]: v for v in svc["volumes"] if v["type"] == "bind"}
    assert binds["/x"]["source"] == "/srv/x" and binds["/x"]["read_only"] is True


def test_a_bundled_app_gets_no_custom_label():
    from test_mount_sources import manifest  # a bundled manifest renders with no label

    m = manifest()
    c = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options={},
        binds=desired_binds(m, {}, "domain", SETTINGS), addresses={}, exposure="domain", cert="default",
    )  # fmt: skip
    svc = yaml.safe_load(render_app(m, c, {}).compose_yaml)["services"]["paperless"]
    assert "io.stackhull.custom" not in svc.get("labels", {})


def test_host_network_with_extra_attachments_is_refused():
    m = custom.to_manifest(definition(network_mode="host"))
    c = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options={},
        binds=[], addresses={}, exposure="internal", cert="default", attachments=("extra",),
    )  # fmt: skip
    with pytest.raises(RenderError):
        render_app(m, c, {})


# --- health ---------------------------------------------------------------------------------------------------


def info(network_mode="bridge", started_ago=None):
    started = ""
    if started_ago is not None:
        started = time.strftime("%Y-%m-%dT%H:%M:%S.0Z", time.gmtime(time.time() - started_ago))
    return {"HostConfig": {"NetworkMode": network_mode}, "State": {"Status": "running", "StartedAt": started},
            "NetworkSettings": {"Networks": {SETTINGS.network.name: {"IPAddress": "172.30.0.9"}}}}  # fmt: skip


def rt_for(inspected):
    return SimpleNamespace(settings=SETTINGS, docker=SimpleNamespace(inspect_container=lambda n: inspected))


def test_a_host_network_container_is_probed_on_loopback():
    assert health._address(rt_for(None), "c", info("host")) == "127.0.0.1"
    assert health._address(rt_for(None), "c", info()) == "172.30.0.9"


def test_the_running_probe_needs_the_container_to_stay_up():
    probe = RunningProbe(container="main", seconds=30)
    young = health._one(rt_for(info(started_ago=5)), "c", probe, {})
    old = health._one(rt_for(info(started_ago=120)), "c", probe, {})
    assert (young.ok, old.ok) == (False, True)
    gone = health._one(rt_for({**info(), "State": {"Status": "exited"}}), "c", probe, {})
    assert gone.ok is False and gone.fatal is True
