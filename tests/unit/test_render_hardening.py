"""Pids limit and no-new-privileges on main containers, sidecars and the docker-api proxy; ordering."""

from __future__ import annotations

import textwrap
from pathlib import Path, PurePosixPath

import yaml
from _custom_helpers import definition

from stackhull.apps import custom, dockerapi
from stackhull.apps.manifest import load_manifest, parse_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = Settings.model_validate({
    "network": {
        "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
        "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
    },
    "edge": {"domain": "example.com"},
})  # fmt: skip
BASE = """
id: demo
name: Demo
group: manage
manifest_version: 1
containers:
  main:
    image: example.com/demo
    runs_as: image
    web_port: 80
    {main}
sidecars:
  db:
    image: example.com/db
    runs_as: image
    {db}
  cache:
    image: example.com/cache
    runs_as: image
    {cache}
exposure: {{ default: internal, allowed: [internal] }}
health: {{ http: {{ container: main, port: 80, path: /, expect: [200] }}, timeout: 120 }}
"""


def services(m, exposure="internal"):
    ctx = RenderContext(settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
                        options={}, binds=desired_binds(m, {}, exposure, SETTINGS), addresses={}, exposure=exposure)  # fmt: skip
    return yaml.safe_load(render_app(m, ctx, {}).compose_yaml)["services"]


def demo(main="", db="", cache=""):
    return services(parse_manifest(textwrap.dedent(BASE).format(main=main, db=db, cache=cache), "demo/app.yml"))


def test_a_main_container_gets_the_defaults():
    main = demo()["demo"]
    assert main["pids_limit"] == 1024 and main["security_opt"] == ["no-new-privileges:true"]
    assert "cap_drop" not in main  # only NNP and pids for a main container


def test_an_opted_out_main_renders_no_nnp_and_no_limit():
    main = demo(main="no_new_privileges: false\n    pids_limit: null\n    hardening_note: smoke failed")["demo"]
    assert "security_opt" not in main and "pids_limit" not in main


def test_each_default_is_opted_out_on_its_own():
    nnp = demo(main="no_new_privileges: false\n    hardening_note: x")["demo"]
    assert "security_opt" not in nnp and nnp["pids_limit"] == 1024
    pids = demo(main="pids_limit: null\n    hardening_note: x")["demo"]
    assert pids["security_opt"] == ["no-new-privileges:true"] and "pids_limit" not in pids


def test_a_custom_integer_renders_as_given():
    assert demo(main="pids_limit: 4096")["demo"]["pids_limit"] == 4096
    assert demo(db="pids_limit: 128")["demo-db"]["pids_limit"] == 128


def test_a_sidecar_gets_the_pids_limit_and_keeps_its_hardened_logic():
    svc = demo()["demo-db"]
    assert svc["pids_limit"] == 1024 and svc["cap_drop"] == ["ALL"] and svc["security_opt"] == ["no-new-privileges:true"]


def test_an_unhardened_sidecar_still_gets_the_pids_limit_only():
    svc = demo(db="hardened: false")["demo-db"]
    assert svc["pids_limit"] == 1024 and "security_opt" not in svc and "cap_drop" not in svc


def test_a_sidecar_pids_opt_out_renders_no_limit():
    assert "pids_limit" not in demo(db="pids_limit: null\n    hardening_note: x")["demo-db"]


def test_the_docker_api_proxy_has_a_pids_limit():
    svcs = services(load_manifest(BUNDLED / "alloy" / "app.yml"))
    proxy = svcs[dockerapi.service("alloy")]
    assert proxy["pids_limit"] == dockerapi.PIDS_LIMIT == 256
    assert proxy["security_opt"] == ["no-new-privileges:true"]


def test_depends_on_waits_for_health_only_for_wait_healthy_sidecars():
    deps = demo(db="wait_healthy: true")["demo"]["depends_on"]
    assert deps == {"demo-db": {"condition": "service_healthy"}, "demo-cache": {"condition": "service_started"}}


def test_depends_on_stays_service_started_by_default():
    deps = demo()["demo"]["depends_on"]
    assert {v["condition"] for v in deps.values()} == {"service_started"}


def test_the_docker_api_proxy_stays_service_started():
    main = services(load_manifest(BUNDLED / "alloy" / "app.yml"))["alloy"]
    assert main["depends_on"][dockerapi.service("alloy")] == {"condition": "service_started"}


def custom_main(**over):
    m = custom.to_manifest(definition(**over))
    return next(iter(services(m).values()))


def test_a_custom_app_gets_the_defaults():
    svc = custom_main()
    assert svc["pids_limit"] == 1024 and svc["security_opt"] == ["no-new-privileges:true"]


def test_a_privileged_custom_app_gets_neither():
    svc = custom_main(privileged=True)
    assert svc["privileged"] is True and "pids_limit" not in svc and "security_opt" not in svc


def test_a_host_network_custom_app_gets_neither():
    svc = custom_main(network_mode="host")
    assert svc["network_mode"] == "host" and "pids_limit" not in svc and "security_opt" not in svc
