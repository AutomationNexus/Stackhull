"""Golden tests for the Traefik static config and dynamic files (WP-14a)."""

import difflib
import os
from pathlib import Path

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.certs.store import render_tls
from stackhull.core.settings import Settings
from stackhull.render.traefik import AppEdge, render_edge, render_tcp

HERE = Path(__file__).parent
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
FIXTURES = HERE / "fixtures" / "traefik"
EXPECTED = HERE / "traefik"
MODES = {"appsso": "sso", "appown": "app", "appbypass": "sso+bypass", "appinsecure": "sso"}
SETTINGS = {
    "network": {
        "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
        "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
    },
    "edge": {"domain": "example.com"},
}


def render_all() -> dict[str, bytes]:
    apps = [AppEdge(load_manifest(FIXTURES / i / "app.yml"), "domain", m) for i, m in MODES.items()]
    adguard = load_manifest(BUNDLED / "adguard" / "app.yml")  # a fresh install: the mode the manifest gives a new install
    apps.append(AppEdge(adguard, "domain", adguard.install_auth_mode))
    out = render_edge(Settings.model_validate(SETTINGS), apps, ("172.30.0.1", 8800))
    files = {k.removeprefix("dynamic/"): v for k, v in out.files.items()}
    files["_tls.yml"] = render_tls("default", 3)  # WP-15: the store provider, at a fixed version
    return files


def test_traefik_goldens():
    actual = render_all()
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        for old in EXPECTED.glob("*.yml"):
            if not old.name.startswith(("tcp-", "raw-")):  # those belong to their own tests
                old.unlink()
        EXPECTED.mkdir(parents=True, exist_ok=True)
        for name, data in actual.items():
            (EXPECTED / name).write_bytes(data)
        return
    on_disk = {p.name: p.read_bytes() for p in EXPECTED.iterdir()
               if p.is_file() and not p.name.startswith(("tcp-", "raw-"))}  # fmt: skip
    assert sorted(on_disk) == sorted(actual), "golden file set differs"
    for name in sorted(actual):
        if on_disk[name] != actual[name]:
            diff = difflib.unified_diff(
                on_disk[name].decode().splitlines(), actual[name].decode().splitlines(),
                f"traefik/{name}", "actual", lineterm="",
            )
            pytest.fail("\n".join(diff))


RAW_SETTINGS = {**SETTINGS, "edge": {"domain": "example.com", "raw_tcp": True}}
RAW_APP = AppEdge(load_manifest(FIXTURES / "appraw" / "app.yml"), "domain", "app")


def render_raw() -> dict[str, bytes]:
    out = render_edge(Settings.model_validate(RAW_SETTINGS), [RAW_APP], ("172.30.0.1", 8800))
    return {
        "raw-static.yml": out.files["static.yml"],
        "raw-dynamic.yml": render_tcp(Settings.model_validate(RAW_SETTINGS), [RAW_APP]),
    }


def test_a_raw_app_changes_nothing_while_the_setting_is_off():
    apps = [AppEdge(load_manifest(FIXTURES / i / "app.yml"), "domain", m) for i, m in MODES.items()]
    out = render_edge(Settings.model_validate(SETTINGS), [*apps, RAW_APP], ("172.30.0.1", 8800))
    files = {k.removeprefix("dynamic/"): v for k, v in out.files.items()}
    assert files["static.yml"] == (EXPECTED / "static.yml").read_bytes()
    assert render_tcp(Settings.model_validate(SETTINGS), [*apps, RAW_APP]) is None


def test_traefik_raw_goldens():
    actual = render_raw()
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        for name, data in actual.items():
            (EXPECTED / name).write_bytes(data)
        return
    for name, data in actual.items():
        want = (EXPECTED / name).read_bytes()
        if want != data:
            diff = difflib.unified_diff(want.decode().splitlines(), data.decode().splitlines(), name, "actual", lineterm="")
            pytest.fail("\n".join(diff))
