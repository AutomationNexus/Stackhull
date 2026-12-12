"""Golden tests for the renderer: any change to the output is a reviewed diff."""

import difflib
import hashlib
import os
import shutil
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import (
    AppAddress,
    RenderContext,
    render_app,
    secret_function,
)
from stackhull.render.files import load_templates, render_files

HERE = Path(__file__).parent
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
INFRA = ("adguard", "wg-easy", "portainer", "chrome", "firefox", "betterdesk", "cortendesk", "rustdesk")  # rendered under the domain exposure with their default binds
CASES = {
    "heimdall": "heimdall", "better-ccflare": "better-ccflare", "heimdall-adopted": "heimdall",
    "goldenfix": "goldenfix", "prometheus": "prometheus", "prometheus-domain": "prometheus",
    "grafana": "grafana", "loki": "loki", "alloy": "alloy", "homepage": "homepage", "ntfy": "ntfy", "uptime-kuma": "uptime-kuma",
    # WP-267: the exporter sidecar's networks in both VPN states, main unchanged
    "sonarr": "sonarr", "sonarr-vpn": "sonarr", **{a: a for a in INFRA},
}
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]


def render_case(case: str) -> dict[str, bytes]:
    """Render one fixture case into the byte-for-byte expected file set."""
    fixture = HERE / "fixtures" / case
    data = yaml.safe_load((fixture / "input.yml").read_text(encoding="utf-8"))
    if case == "goldenfix":
        manifest = load_manifest(fixture / "app.yml")
        templates = load_templates("goldenfix", root=HERE / "fixtures")
    else:
        manifest = load_manifest(BUNDLED / CASES[case] / "app.yml")
        templates = load_templates(manifest.id)
    settings = Settings.model_validate(data["settings"])
    infra = {"exposure": "domain", "binds": desired_binds(manifest, {}, "domain", settings)} if case in INFRA else {}
    if "exposure" in data:  # WP-261d: a case rendered under another exposure than internal
        infra["exposure"] = data["exposure"]
    ctx = RenderContext(
        settings=settings,
        state=STATE,
        digests=data["digests"],
        rev=data["rev"],
        adopted_v1=data["adopted_v1"],
        app_names=data.get("app_names", {}),
        app_addresses={k: AppAddress(**v) for k, v in data.get("app_addresses", {}).items()},
        options=data.get("options", {}),
        vpn_secrets=frozenset(data.get("vpn_secrets", ())),
        **infra,
    )
    result = render_app(manifest, ctx, templates)
    placeholder = secret_function(manifest, lambda n: f"<secret:{n}>")
    out = {
        "compose.yml": result.compose_yaml,
        "env.vars": "".join(f"{k}={v}\n" for k, v in sorted(result.env_vars.items())).encode(),
        "render_hash": (result.render_hash + "\n").encode(),
    }
    for rel, content in render_files(result.files, result.file_context, placeholder).items():
        out[f"files/{rel}"] = content
    return out


@pytest.mark.parametrize("case", CASES)
def test_golden(case):
    actual = render_case(case)
    expected_dir = HERE / "expected" / case
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        shutil.rmtree(expected_dir, ignore_errors=True)
        for rel, data in actual.items():
            target = expected_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return
    on_disk = {
        p.relative_to(expected_dir).as_posix(): p.read_bytes()
        for p in expected_dir.rglob("*")
        if p.is_file()
    }
    assert sorted(on_disk) == sorted(actual), "golden file set differs"
    for rel in sorted(actual):
        if on_disk[rel] != actual[rel]:
            diff = difflib.unified_diff(
                on_disk[rel].decode().splitlines(),
                actual[rel].decode().splitlines(),
                f"expected/{case}/{rel}",
                "actual",
                lineterm="",
            )
            pytest.fail("\n".join(diff))


def test_fixture_digests_are_synthetic():
    data = yaml.safe_load((HERE / "fixtures" / "goldenfix" / "input.yml").read_text())
    want = "sha256:" + hashlib.sha256(b"goldenfix-main").hexdigest()
    assert data["digests"]["main"] == want
