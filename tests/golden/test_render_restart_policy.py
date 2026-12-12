"""Golden tests for the restart policy a declared external mount forces (WP-67, ADR-072).

A service that binds a ``required_external`` root renders ``restart: "no"`` so Docker cannot
restore it before the manager has verified the mount; every other service, container and app keeps
``unless-stopped`` byte-identically (the render corpus in ``expected/`` is unchanged, which is the
other half of the proof). Each case renders the same fixture app under a different declaration, so
the diff between the files is exactly the chosen policy.
"""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.render.compose import RenderContext, render_app

HERE = Path(__file__).parent
EXPECTED = HERE / "restart_policy"
FIXTURE = HERE / "fixtures" / "restart_policy"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
NFS = {"policy": "required_external", "identity": {"fstype": "nfs4"}}
OPTIONAL = {"policy": "optional_external", "identity": {"fstype": "nfs4"}}
OVERRIDE = {"mount_sources": {"main:/config": "/mnt/operator-owned/config"}}


def render(declared: dict[str, dict], options: dict | None = None, **paths) -> bytes:
    """Render the fixture app with ``paths.mounts`` declared as given; return the compose bytes."""
    manifest = load_manifest(FIXTURE / "app.yml")
    settings = Settings.model_validate({"network": NETWORK, "paths": {"mounts": declared, **paths}})
    ctx = RenderContext(
        settings=settings, state=STATE, digests={"main": DIGEST, "worker": DIGEST, "plain": DIGEST},
        rev=1, options=options or {},
    )  # fmt: skip
    return render_app(manifest, ctx, {}).compose_yaml


CASES = {
    # every root managed (the default): nothing changes for an install that declares nothing
    "all_managed": lambda: render({}),
    # main binds data_root; the config-only worker and the unmounted sidecar are untouched
    "data_required": lambda: render({"data_root": NFS}),
    # main and worker both bind config_root; the container that binds nothing keeps its policy
    "config_required": lambda: render({"config_root": NFS}),
    # an operator override takes main's config mount out of the managed tree: only worker follows
    "config_required_overridden": lambda: render({"config_root": NFS}, OVERRIDE),
    # optional_external says the path may be absent, so the P8 decision does not cover it
    "optional_external": lambda: render({"data_root": OPTIONAL}),
}


@pytest.mark.parametrize("name", list(CASES))
def test_restart_policy_golden(name):
    actual = CASES[name]()
    target = EXPECTED / f"{name}.compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        EXPECTED.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = difflib.unified_diff(on_disk.decode().splitlines(), actual.decode().splitlines(), name, "actual", lineterm="")
        pytest.fail("\n".join(diff))


def policies(text: bytes) -> dict[str, str]:
    """Map each rendered compose service to its ``restart:`` value (the fixture renders no gluetun)."""
    import yaml

    doc = yaml.safe_load(text)
    return {name: spec["restart"] for name, spec in doc["services"].items()}


def test_exactly_the_declared_bindings_change_and_everything_else_is_identical():
    managed = policies(CASES["all_managed"]())
    assert set(managed.values()) == {"unless-stopped"}
    assert policies(CASES["data_required"]()) == {
        "restartpolicy": "no", "restartpolicy-worker": "unless-stopped",
        "restartpolicy-plain": "unless-stopped",
    }  # fmt: skip
    assert policies(CASES["config_required"]()) == {
        "restartpolicy": "no", "restartpolicy-worker": "no",
        "restartpolicy-plain": "unless-stopped",
    }  # fmt: skip
    assert policies(CASES["config_required_overridden"]()) == {
        "restartpolicy": "unless-stopped", "restartpolicy-worker": "no",
        "restartpolicy-plain": "unless-stopped",
    }  # fmt: skip
    assert policies(CASES["optional_external"]()) == managed


def test_a_required_root_no_container_binds_changes_nothing():
    """The set is the containers' bindings, not the declarations: backup_target is bound by none."""
    declared = render({"backup_target": NFS}, backup_target="/srv/backups")
    assert policies(declared) == policies(CASES["all_managed"]())
    assert declared == render({}, backup_target="/srv/backups")
