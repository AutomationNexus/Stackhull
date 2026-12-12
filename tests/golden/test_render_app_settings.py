"""Golden tests for manifest ``settings`` and ``extra_env`` in the rendered environment (WP-238)."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.render.compose import RenderContext, render_app

HERE = Path(__file__).parent
EXPECTED = HERE / "app_settings"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip


def render(options: dict | None = None):
    m = load_manifest(HERE / "fixtures" / "app_settings" / "app.yml")
    ctx = RenderContext(settings=Settings.model_validate({"network": NETWORK}), state=STATE,
                        digests={"main": "sha256:" + "a" * 64}, rev=1, options=options or {})  # fmt: skip
    return render_app(m, ctx, {})


CASES = {
    "defaults": {},  # strategy and debug use the manifest default; retries and note have none: omitted
    "overridden": {"settings": {"strategy": "round_robin", "retries": 3, "debug": True, "note": "a $b"}},
    "extra": {"extra_env": [{"name": "ZED", "secret": False, "value": "1"}, {"name": "ALPHA_TOKEN", "secret": True}]},
}


@pytest.mark.parametrize("name", list(CASES))
def test_app_settings_golden(name):
    actual = render(CASES[name]).compose_yaml
    target = EXPECTED / f"{name}.compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        EXPECTED.mkdir(exist_ok=True)
        target.write_bytes(actual)
        return
    on_disk = target.read_bytes()
    if on_disk != actual:
        diff = "".join(difflib.unified_diff(on_disk.decode().splitlines(True), actual.decode().splitlines(True)))
        pytest.fail(f"golden {name} differs:\n{diff}")


def test_values_and_secret_references():
    env = {k: v for k, v in __import__("yaml").safe_load(render(CASES["overridden"]).compose_yaml)["services"]["tuned"]["environment"].items()}
    assert env["LB_STRATEGY"] == "round_robin" and env["RETRIES"] == "3" and env["DEBUG_ON"] == "true"
    assert env["NOTE"] == "a $$b"  # compose escaping, as for any env value
    r = render(CASES["extra"])
    assert r.env_vars["CS_SECRET__EXTRA_ENV_ALPHA_TOKEN"] == "tuned.extra_env_alpha_token"
    assert b"ZED" in r.compose_yaml and b"value" not in r.compose_yaml


def test_defaults_omit_an_unset_setting():
    env = __import__("yaml").safe_load(render().compose_yaml)["services"]["tuned"]["environment"]
    assert env["LB_STRATEGY"] == "session" and env["DEBUG_ON"] == "false" and "RETRIES" not in env and "NOTE" not in env
