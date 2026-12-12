"""Golden tests for custom apps (WP-35a2): the rendered stack of a plain and of a guarded definition."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest

from stackhull.apps import custom
from stackhull.core.db import Database
from stackhull.core.paths import StatePaths
from stackhull.core.secrets import SecretStore
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app
from stackhull.render.stack import write_stack

HERE = Path(__file__).parent
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
SETTINGS = Settings.model_validate({
    "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
    "edge": {"domain": "example.com"},
})  # fmt: skip
SECRET = "test-value-1"
CASES = {
    "custom-basic": {
        "slug": "basic", "image": "example/basic", "tag": "1.2", "web_port": 8080, "exposure": "lan",
        "ports": [{"container": 9000, "host": 19000}],
        "mounts": [{"kind": "config", "target": "/config"}],
        "env": [{"name": "MODE", "value": "fast"}, {"name": "API_KEY", "secret": True, "value": SECRET}],
    },
    "custom-guardrails": {
        "slug": "guarded", "image": "example/guarded", "privileged": True, "cap_add": ["net_admin", "CAP_SYS_TIME"],
        "mounts": [{"kind": "host", "source": "/srv/other", "target": "/other", "read_only": False}],
    },
}


def manifest(case):
    return custom.to_manifest(custom.CustomAppDefinition.model_validate(CASES[case]))


def render(case, exposure=None):
    m = manifest(case)
    exposure = exposure or m.exposure.default
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests=dict.fromkeys(m.all_containers, DIGEST), rev=1, options={},
        binds=desired_binds(m, {}, exposure, SETTINGS), exposure=exposure,
    )  # fmt: skip
    return m, render_app(m, ctx, {})


@pytest.mark.parametrize("case", CASES)
def test_custom_golden(case):
    _, result = render(case)
    actual = {"compose.yml": result.compose_yaml,
              "env.vars": "".join(f"{k}={v}\n" for k, v in sorted(result.env_vars.items())).encode()}  # fmt: skip
    expected = HERE / case
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        expected.mkdir(exist_ok=True)
        for name, data in actual.items():
            (expected / name).write_bytes(data)
        return
    assert sorted(p.name for p in expected.iterdir()) == sorted(actual), "golden file set differs"
    for name, data in actual.items():
        on_disk = (expected / name).read_bytes()
        if on_disk != data:
            diff = difflib.unified_diff(on_disk.decode().splitlines(), data.decode().splitlines(), f"{case}/{name}",
                                        "actual", lineterm="")
            pytest.fail("\n".join(diff))


def test_the_goldens_carry_no_secret_value_and_the_guarded_flags_render():
    text = (HERE / "custom-basic" / "compose.yml").read_text()
    assert SECRET not in text and SECRET not in (HERE / "custom-basic" / "env.vars").read_text()
    assert "API_KEY: ${CS_SECRET__API_KEY:?missing}" in text and "io.stackhull.custom: 'true'" in text
    guarded = (HERE / "custom-guardrails" / "compose.yml").read_text()
    assert "privileged: true" in guarded and "- NET_ADMIN" in guarded and "- SYS_TIME" in guarded
    assert "source: /srv/other" in guarded and "read_only: false" in guarded


def test_a_secret_value_reaches_only_the_env_file(state_dir):
    m, result = render("custom-basic")
    db = Database(state_dir.db)
    db.migrate()
    store = SecretStore(state_dir, db)
    store.set("custom-basic.api_key", SECRET, kind="password", owner_app="custom-basic")
    write_stack(result, m, store, state_dir, files_gid=0)
    root = state_dir.stacks / "custom-basic"
    assert f"CS_SECRET__API_KEY='{SECRET}'" in (root / ".env").read_text()
    assert SECRET not in (root / "compose.yml").read_text()
    db.close()
