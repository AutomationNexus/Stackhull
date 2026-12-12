"""The render of ``docker_api: read`` is the GET-only socket proxy and main's private socket."""

from __future__ import annotations

import yaml
from _render_helpers import FIXTURES, ctx, templates

from stackhull.apps import dockerapi
from stackhull.apps.manifest import parse_manifest
from stackhull.docker.images import helper_image, pin_parts
from stackhull.render.compose import render_app

# The whole of what the proxy forwards for this fixture app, written out here on purpose: a change to the
# builder must change this line too. ``goldenfix`` names no container sub-endpoints, so it gets the base read
# set alone (the regex is per app). ``$$`` is how Compose spells the regex's closing ``$``.
ALLOW = (
    r"^(?:/v[0-9]+\.[0-9]+)?(?:/_ping|/containers/json|/networks)"
    r"(\?[A-Za-z0-9%=&._~:+,-]*)?$$"
)


def manifest(api=True):
    data = yaml.safe_load((FIXTURES / "goldenfix" / "app.yml").read_text(encoding="utf-8"))
    if api:
        data["containers"]["main"]["docker_api"] = "read"
    return parse_manifest(yaml.safe_dump(data), "goldenfix/app.yml")


def render(api=True, **over):
    return render_app(manifest(api), ctx(**over), templates())


def doc(api=True, **over):
    return yaml.safe_load(render(api, **over).compose_yaml)


def test_the_proxy_is_a_project_service_with_the_pinned_helper_image():
    d = doc()
    assert set(d["services"]) == {"goldenfix", "goldenfix-worker", "goldenfix-redis", "goldenfix-dockerapi"}
    p = d["services"]["goldenfix-dockerapi"]
    assert p["container_name"] == "cs-goldenfix-dockerapi"
    assert p["image"] == helper_image("docker-api-proxy")  # the digest pin; never a manifest digest
    assert p["labels"]["io.stackhull.service"] == "goldenfix-dockerapi"
    assert p["labels"]["io.stackhull.app"] == "goldenfix"
    assert p["labels"]["io.stackhull.tag"] == pin_parts("docker-api-proxy")[1] == "1.14.0"
    assert p["labels"]["io.stackhull.rev"] == "1" and p["labels"]["io.stackhull.render-hash"]


def test_the_proxy_is_closed_off():
    p = doc()["services"]["goldenfix-dockerapi"]
    assert p["network_mode"] == "none"
    assert not {"networks", "ports", "extra_hosts", "dns", "hostname"} & set(p)
    assert p["read_only"] is True
    assert p["cap_drop"] == ["ALL"] and "cap_add" not in p
    assert p["security_opt"] == ["no-new-privileges:true"]
    assert p["user"] == "0:0" and p["mem_limit"] == "64m"
    assert p["restart"] == "unless-stopped"
    assert "privileged" not in p and "devices" not in p and "environment" not in p


def test_the_proxy_forwards_get_with_the_exact_allow_regex_and_nothing_else():
    cmd = doc()["services"]["goldenfix-dockerapi"]["command"]
    assert cmd == [
        f"-allowGET={ALLOW}",
        "-proxysocketendpoint=/run/cs-dockerapi/docker.sock",
        "-proxysocketendpointfilemode=438",  # decimal 0666: the volume is private, the image's uid is unknown
        "-watchdoginterval=30",
        "-stoponwatchdog",
    ]
    assert not [a for a in cmd if a.startswith("-allow") and not a.startswith("-allowGET=")]  # no other method
    assert "-allowfrom" not in " ".join(cmd) and "-proxyport" not in " ".join(cmd)  # the unix socket only: no TCP


def test_the_proxy_watches_the_host_socket_and_stops_so_the_restart_policy_can_act():
    p = doc()["services"]["goldenfix-dockerapi"]
    assert "-watchdoginterval=30" in p["command"] and "-stoponwatchdog" in p["command"]
    assert p["restart"] == "unless-stopped"  # the stop is only useful because something starts the proxy again


def test_every_bundled_docker_api_app_gets_the_watchdog_on_its_proxy():
    """A consumer that loses the flags would fail quietly after a Docker engine update (Alloy ships nothing)."""
    from stackhull.apps.registry import Registry
    from stackhull.render.files import load_templates

    consumers = [m for m in Registry.load().all() if dockerapi.enabled(m)]
    assert {m.id for m in consumers} >= {"alloy", "homepage"}
    for m in consumers:
        digests = {k: "sha256:" + "a" * 64 for k in m.all_containers}
        rendered = render_app(m, ctx(digests=digests), load_templates(m.id))
        cmd = yaml.safe_load(rendered.compose_yaml)["services"][dockerapi.service(m.id)]["command"]
        assert f"-watchdoginterval={dockerapi.WATCHDOG_SECONDS}" in cmd and "-stoponwatchdog" in cmd, m.id


def test_the_proxy_never_gains_a_network_a_capability_or_a_writable_host_path():
    """It runs as root, which is only acceptable while everything around it stays closed."""
    p = doc()["services"]["goldenfix-dockerapi"]
    assert p["network_mode"] == "none" and "networks" not in p and "ports" not in p
    assert p["cap_drop"] == ["ALL"] and "cap_add" not in p and "privileged" not in p
    assert p["security_opt"] == ["no-new-privileges:true"] and p["read_only"] is True
    host = [v for v in p["volumes"] if v["type"] == "bind"]
    assert host and all(v["read_only"] is True for v in host)  # every host path is read-only
    assert [v for v in p["volumes"] if v["type"] != "bind"] == [
        {"type": "volume", "source": "dockerapi", "target": "/run/cs-dockerapi"}]  # fmt: skip


def test_the_proxy_holds_the_host_socket_read_only_and_the_private_volume():
    vols = doc()["services"]["goldenfix-dockerapi"]["volumes"]
    sock = next(v for v in vols if v["target"] == "/var/run/docker.sock")
    assert sock["type"] == "bind" and sock["source"] == "/var/run/docker.sock" and sock["read_only"] is True
    run = next(v for v in vols if v["target"] == "/run/cs-dockerapi")
    assert run == {"type": "volume", "source": "dockerapi", "target": "/run/cs-dockerapi"}
    assert len(vols) == 2


def test_the_volume_is_named_per_app():
    assert doc()["volumes"] == {"dockerapi": {"name": "cs-goldenfix-dockerapi"}}


def test_main_gets_the_runtime_mount_and_docker_host_never_the_host_socket():
    main = doc()["services"]["goldenfix"]
    run = [v for v in main["volumes"] if v["target"] == "/run/cs-dockerapi"]
    assert run == [{"type": "volume", "source": "dockerapi", "target": "/run/cs-dockerapi", "read_only": True}]
    assert main["environment"]["DOCKER_HOST"] == "unix:///run/cs-dockerapi/docker.sock"
    assert "docker.sock" not in "".join(str(v.get("source")) for v in main["volumes"])  # no host socket bind
    assert "/var/run/docker.sock" not in yaml.safe_dump(main)
    assert main["depends_on"] == {n: {"condition": "service_started"}
                                  for n in ("goldenfix-worker", "goldenfix-redis", "goldenfix-dockerapi")}  # fmt: skip


def test_no_other_container_sees_the_socket_or_the_proxy():
    s = doc()["services"]
    for name in ("goldenfix-worker", "goldenfix-redis"):
        assert "docker.sock" not in yaml.safe_dump(s[name]) and "cs-dockerapi" not in yaml.safe_dump(s[name])
        assert "DOCKER_HOST" not in (s[name].get("environment") or {})


def test_the_proxy_is_on_no_network():
    d = doc()
    assert list(d["networks"]) == ["stackhull"]  # no network was added
    for name, svc in d["services"].items():
        if name == "goldenfix-dockerapi":
            continue
        assert "goldenfix-dockerapi" not in str(svc.get("networks", {}))  # no alias on any network


def test_an_app_without_docker_api_renders_nothing_extra():
    d = doc(api=False)
    assert set(d["services"]) == {"goldenfix", "goldenfix-worker", "goldenfix-redis"}
    assert "volumes" not in d
    main = d["services"]["goldenfix"]
    assert "DOCKER_HOST" not in main["environment"]
    assert main["depends_on"] == {n: {"condition": "service_started"} for n in ("goldenfix-worker", "goldenfix-redis")}
    assert not [v for v in main["volumes"] if "dockerapi" in str(v.get("source", ""))]
    assert render(api=False).compose_yaml != render().compose_yaml


def test_the_proxy_is_in_the_render_hash_and_its_pin_move_changes_it(monkeypatch):
    from stackhull.docker import images
    from stackhull.docker.images import HelperImage

    before = render().render_hash
    moved = HelperImage("docker-api-proxy", "docker.io/wollomatic/socket-proxy:1.14.1@sha256:" + "c" * 64, "x", "WP-256")
    monkeypatch.setattr(images, "HELPER_IMAGES", {**images.HELPER_IMAGES, "docker-api-proxy": moved})
    assert render().render_hash != before


def test_the_regex_dollar_is_escaped_for_compose():
    text = render().compose_yaml.decode()
    assert dockerapi.ALLOW_GET.endswith("$") and "?$$" in text  # one literal ``$`` after Compose interpolation


def test_an_app_in_the_shared_vpn_namespace_keeps_its_socket_and_the_proxy_stays_off_the_network():
    from _render_helpers import ROOT, settings

    from stackhull.apps import vpn
    from stackhull.lifecycle.alloc import desired_binds

    data = yaml.safe_load((ROOT / "src/stackhull/apps/qbittorrent/app.yml").read_text(encoding="utf-8"))
    data["containers"]["main"]["docker_api"] = "read"
    m = parse_manifest(yaml.safe_dump(data), "qbittorrent/app.yml")
    opts = {"vpn": {"enabled": True}}
    c = ctx(digests=dict.fromkeys(m.all_containers, "sha256:" + "a" * 64), options=opts, exposure="lan",
            binds=desired_binds(m, opts, "lan", settings()), vpn_secrets=frozenset())  # fmt: skip
    d = yaml.safe_load(render_app(m, c, {}).compose_yaml)
    main, proxy = d["services"]["qbittorrent"], d["services"]["qbittorrent-dockerapi"]
    assert main["network_mode"] == f"container:{vpn.SHARED_CONTAINER}" and "networks" not in main
    assert main["environment"]["DOCKER_HOST"] == "unix:///run/cs-dockerapi/docker.sock"
    assert main["depends_on"] == {n: {"condition": "service_started"}
                                  for n in ("qbittorrent-dockerapi", "qbittorrent-exporter")}  # the exporter
    assert any(v["target"] == "/run/cs-dockerapi" and v["read_only"] for v in main["volumes"])
    assert proxy["network_mode"] == "none" and "networks" not in proxy
