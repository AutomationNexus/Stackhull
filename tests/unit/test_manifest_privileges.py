"""WP-29a: ``cap_add``, ``sysctls`` and ``docker_socket`` are schema fields and a registry allowlist (ADR-016, ADR-017).

WP-256 adds ``docker_api: read`` (ADR-091): main only, never with ``docker_socket``, its own allowlist.
"""

from __future__ import annotations

import pytest
import yaml
from test_manifest import bad, main_with, make, ok

from stackhull.apps import registry
from stackhull.apps.registry import Registry


def test_fields_default_to_nothing():
    c = ok(make()).containers.main
    assert c.cap_add == () and c.sysctls == {} and c.docker_socket is False and c.docker_api is None


def test_valid_privileges_parse():
    c = ok(make(containers=main_with(cap_add=["NET_ADMIN"], sysctls={"net.ipv4.ip_forward": "1"},
                                     docker_socket=True))).containers.main
    assert c.cap_add == ("NET_ADMIN",) and c.sysctls == {"net.ipv4.ip_forward": "1"} and c.docker_socket


def test_docker_api_read_parses():
    assert ok(make(containers=main_with(docker_api="read"))).containers.main.docker_api == "read"


@pytest.mark.parametrize("field,value", [
    ("docker_api", "write"), ("docker_api", "rw"), ("docker_api", True), ("docker_api", ["read"]),
    ("cap_add", ["net_admin"]), ("cap_add", ["X"]), ("cap_add", "NET_ADMIN"),
    ("sysctls", {"ip_forward": "1"}), ("sysctls", {"Net.IPv4.x": "1"}), ("sysctls", {"net.ipv4.x": 1}),
    ("docker_socket", "maybe"),
])
def test_bad_shapes_are_refused(field, value):
    with pytest.raises(Exception):  # noqa: B017 - the message differs per field
        ok(make(containers=main_with(**{field: value})))


def write(root, app_id, **main):
    data = make(id=app_id, containers=main_with(**main))
    d = root / app_id
    d.mkdir(parents=True)
    (d / "app.yml").write_text(yaml.safe_dump(data), encoding="utf-8")


@pytest.mark.parametrize("main", [
    {"cap_add": ["NET_ADMIN"]},
    {"sysctls": {"net.ipv4.ip_forward": "1"}},
    {"docker_socket": True},
    {"docker_api": "read"},
])
def test_an_app_outside_the_allowlist_fails_registry_load(tmp_path, main):
    write(tmp_path, "demo", **main)
    with pytest.raises(Exception, match="not allowed"):
        Registry.load(tmp_path)


def test_docker_api_and_docker_socket_never_share_a_container():
    bad(make(containers=main_with(docker_api="read", docker_socket=True)), "mutually exclusive")


def test_docker_api_is_main_only():
    side = {"image": "redis", "runs_as": "image", "docker_api": "read"}
    bad(make(sidecars={"redis": side}), "docker_api")


def test_the_proxys_service_name_is_reserved_against_sidecars():
    bad(make(sidecars={"dockerapi": {"image": "redis", "runs_as": "image"}}), "reserved")


def test_an_allowlisted_app_loads_and_a_namesake_does_not(tmp_path, monkeypatch):
    monkeypatch.setattr(registry, "DOCKER_API_ALLOWED", frozenset({("demo", "main")}))
    write(tmp_path, "demo", docker_api="read")
    assert Registry.load(tmp_path).get("demo").containers.main.docker_api == "read"
    write(tmp_path, "other", docker_api="read")  # only the named (app, container) pair is allowed
    with pytest.raises(Exception, match="other: containers.main.docker_api is not allowed"):
        Registry.load(tmp_path)


def test_watches_apps_defaults_off_and_parses():
    assert ok(make()).watches_apps is False
    assert ok(make(watches_apps=True)).watches_apps is True


def test_watches_apps_is_refused_for_a_bundled_namesake_outside_the_allowlist(tmp_path):
    """WP-272: only the named app may ask Stackhull to run its ``configure`` hook on every install and removal."""
    d = tmp_path / "other"
    d.mkdir()
    (d / "app.yml").write_text(yaml.safe_dump(make(id="other", watches_apps=True)), encoding="utf-8")
    with pytest.raises(Exception, match="other: watches_apps is not allowed"):
        Registry.load(tmp_path)


def test_an_allowlisted_name_loads_with_watches_apps(tmp_path, monkeypatch):
    monkeypatch.setattr(registry, "APP_WATCH_ALLOWED", frozenset({"other"}))
    d = tmp_path / "other"
    d.mkdir()
    (d / "app.yml").write_text(yaml.safe_dump(make(id="other", watches_apps=True)), encoding="utf-8")
    assert Registry.load(tmp_path).get("other").watches_apps is True


def test_watches_apps_is_refused_for_a_custom_app_even_under_an_allowlisted_name(monkeypatch):
    """A custom app that takes the id of an allowed watcher still never rides the allowlist."""
    monkeypatch.setattr(registry, "APP_WATCH_ALLOWED", frozenset({"custom-x"}))
    m = ok(make(id="custom-x", name="custom-x", group="custom", watches_apps=True))
    with pytest.raises(registry.RegistryError, match="custom-x: watches_apps is not allowed"):
        Registry([]).set_custom({m.id: m})


def test_watches_apps_is_refused_for_a_custom_app_named_homepage():
    """The real allowlist names ``homepage``: the custom group is what keeps an operator's app off it."""
    m = ok(make(id="homepage", name="homepage", group="custom", watches_apps=True))
    with pytest.raises(registry.RegistryError, match="homepage: watches_apps is not allowed"):
        Registry([]).set_custom({m.id: m})


def test_sys_module_is_never_accepted(tmp_path):
    write(tmp_path, "wg-easy", cap_add=["NET_ADMIN", "SYS_MODULE"])
    with pytest.raises(Exception, match="SYS_MODULE"):
        Registry.load(tmp_path)


def test_wg_easy_name_does_not_widen_the_values(tmp_path):
    write(tmp_path, "wg-easy", cap_add=["NET_RAW"], sysctls={"net.ipv4.ip_forward": "1", "kernel.x": "1"})
    with pytest.raises(Exception) as exc:
        Registry.load(tmp_path)
    assert "NET_RAW" in str(exc.value) and "kernel.x" in str(exc.value)


def test_only_the_allowlisted_bundled_apps_declare_privileges():
    found = {}
    for m in Registry.load().all():
        for key, c in m.all_containers.items():
            got = tuple(f for f in ("cap_add", "sysctls", "docker_socket", "docker_api") if getattr(c, f))
            if got:
                found[(m.id, key)] = got
    assert found == {
        ("wg-easy", "main"): ("cap_add", "sysctls"),
        ("portainer", "main"): ("docker_socket",),
        ("alloy", "main"): ("docker_api",),  # ADR-091: the first bundled reader of the Docker API (WP-259)
        ("homepage", "main"): ("docker_api",),  # the second, stats only (ADR-091 amendment, WP-272)
    }


def test_none_of_the_infra_apps_declares_vpn_gpu_or_certs():
    reg = Registry.load()
    for app in ("adguard", "wg-easy", "portainer", "heimdall"):
        m = reg.get(app)
        assert "gpu" not in m.capabilities, app
        # adguard reads the certificate for DoT/DoQ since WP-170 (ADR-081), with no handshake port
        assert m.certs is None if app != "adguard" else m.certs.verify_ports == (), app
    for app in ("adguard", "wg-easy"):  # portainer and heimdall take a VPN since ADR-077; these two say why not
        m = reg.get(app)
        assert "vpn" not in m.capabilities and m.vpn_unsupported, app
