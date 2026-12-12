"""Golden tests for paperless and code-server (WP-30 part b): compose stacks, sidecar aliases and mount roots."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app

HERE = Path(__file__).parent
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


def compose(app: str, options: dict | None = None) -> bytes:
    m = load_manifest(BUNDLED / app / "app.yml")
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1,
        options=options or {}, binds=desired_binds(m, {}, "domain", SETTINGS), addresses={},
        exposure="domain", cert="default",
    )  # fmt: skip
    return render_app(m, ctx, {}).compose_yaml


@pytest.mark.parametrize("app", ["paperless", "code-server"])
def test_golden(app):
    got, want_file = compose(app), HERE / app / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        want_file.parent.mkdir(exist_ok=True)
        want_file.write_bytes(got)
        return
    want = want_file.read_bytes()
    if want != got:
        diff = difflib.unified_diff(want.decode().splitlines(), got.decode().splitlines(), app, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def services(app):
    return yaml.safe_load(compose(app))["services"]


def test_paperless_has_three_sidecars_with_their_aliases():
    svc = services("paperless")
    assert set(svc) == {"paperless", "paperless-gotenberg", "paperless-tika", "paperless-redis"}
    text = compose("paperless").decode()
    for alias in ("paperless-gotenberg", "paperless-tika", "paperless-redis"):
        assert alias in text
    assert svc["paperless-gotenberg"]["labels"]["io.stackhull.tag"] == "8.7.0"
    sides = load_manifest(BUNDLED / "paperless" / "app.yml").sidecars
    assert {k: v.auto_update for k, v in sides.items()} == {"gotenberg": False, "tika": True, "redis": True}


def test_paperless_has_no_shared_redis_leftovers():
    text = compose("paperless").decode()
    for gone in ("PAPERLESS_REDIS_PREFIX", "TZ:", "redis:6379/1", "paperless_gotenberg", "paperless_tika"):
        assert gone not in text
    assert "PAPERLESS_REDIS: redis://paperless-redis:6379" in text
    assert "PAPERLESS_URL: https://paperless.example.com" in text


def test_paperless_media_lives_under_the_config_root():
    sources = {b["target"]: b["source"] for b in services("paperless")["paperless"]["volumes"] if b["type"] == "bind"}
    for sub in ("data", "media", "export", "consume"):
        assert sources[f"/usr/src/paperless/{sub}"] == f"{SETTINGS.paths.config_root}/Paperless/{sub}"


def test_code_server_mounts_nothing_under_the_state_or_install_roots():
    binds = [b["source"] for b in services("code-server")["code-server"]["volumes"] if b["type"] == "bind"]
    assert binds
    for src in binds:
        for root in ("/var/lib/stackhull", "/opt/stackhull"):
            assert not (src == root or src.startswith(root + "/")), src
    assert f"{SETTINGS.paths.config_root}/Code-Server/workspace" in binds
