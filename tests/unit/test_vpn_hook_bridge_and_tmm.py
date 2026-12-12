"""VPN-aware hook bridge, qBittorrent TMM and live registry settings."""

from __future__ import annotations

from types import SimpleNamespace

from _cli_helpers import CliHost
from _lifecycle_helpers import ProbeDocker

from stackhull.apps.registry import Registry
from stackhull.core.runtime import BootstrapConfig, open_runtime
from stackhull.core.settings import RegistryEntry
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle.hookctx import _bridge


def _rt(daemon):
    return SimpleNamespace(docker=daemon, settings=SimpleNamespace(network=SimpleNamespace(name="cs")))


def test_a_vpn_routed_app_resolves_to_the_shared_gluetun():  # D22: the only gluetun
    d = FakeDocker()
    d.add_network("cs", subnets=["172.20.0.0/24"])
    d.add_container("cs-prowlarr", project="cs-prowlarr", service="main", labels={MANAGED_LABEL: "true"},
                    inspect_extra={"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}})  # no networks of its own
    d.add_container("cs-vpn-gluetun", project="cs-vpn", service="vpn-gluetun", networks=["cs"],
                    labels={MANAGED_LABEL: "true"})  # fmt: skip
    ip = d.inspect_container("cs-vpn-gluetun")["NetworkSettings"]["Networks"]["cs"]["IPAddress"]
    assert _bridge(_rt(d), "prowlarr", 9696)() == f"http://{ip}:9696"


def test_a_host_mode_app_resolves_to_loopback():
    d = FakeDocker()
    d.add_container("cs-web", project="cs-web", service="main", labels={MANAGED_LABEL: "true"},
                    inspect_extra={"HostConfig": {"NetworkMode": "host"}})  # fmt: skip
    assert _bridge(_rt(d), "web", 8080)() == "http://127.0.0.1:8080"


def test_a_vpn_routed_app_with_no_sidecar_still_has_no_address():
    d = FakeDocker()
    d.add_container("cs-web", project="cs-web", service="main", labels={MANAGED_LABEL: "true"})
    try:
        _bridge(_rt(d), "web", 8080)()
    except LookupError as e:
        assert str(e) == "web has no bridge address or web port"
    else:
        raise AssertionError("expected LookupError")


def test_the_runtime_registry_client_sees_a_registry_saved_after_start(state_dir, tmp_path):
    (tmp_path / "apps").mkdir()
    rt = open_runtime(bootstrap=BootstrapConfig(port=8800, state_dir=state_dir.root), docker=ProbeDocker(),
                      registry=Registry.load(tmp_path / "apps"), host=CliHost())  # fmt: skip
    rt.secrets.set("ghcr.pw", "pw-1", kind="registry")
    assert rt.images._settings.registries.entries == []
    entry = RegistryEntry(host="ghcr.io", username="bob", secret="ghcr.pw")
    rt.store.update("registries", {"entries": [entry.model_dump()]}, actor="operator")
    assert [e.host for e in rt.images._settings.registries.entries] == ["ghcr.io"]
