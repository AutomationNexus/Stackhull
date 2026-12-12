"""No rendered Stalwart output carries the recovery admin variable.

The run-time half (the bootstrap against the fake Docker, logs, activity rows, controller calls) is
``test_the_bootstrap_leaks_neither_the_variable_nor_the_password`` in ``tests/contract/test_stalwart_hooks.py``,
which needs that directory's ``pilot`` fixture.
"""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

import pytest

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
SETTINGS = Settings.model_validate({
    "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
                "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
    "edge": {"domain": "example.com", "tcp_entrypoints": {"smtp": 25, "smtps": 465, "imaps": 993}},
})  # fmt: skip
VAR = "STALWART_RECOVERY_ADMIN"


def renders():
    out = []
    for name in ("app.yml", "app.g1.yml"):
        m = load_manifest(BUNDLED / "stalwart" / name)
        ctx = RenderContext(settings=SETTINGS, state=STATE, digests={"main": "sha256:" + "a" * 64}, rev=1, options={},
                            binds=desired_binds(m, {}, "domain", SETTINGS), addresses={}, exposure="domain",
                            cert="default")  # fmt: skip
        res = render_app(m, ctx, {})
        out.append((name, [res.compose_yaml.decode(), json.dumps(res.env_vars), json.dumps(res.files)]))
    return out


@pytest.mark.parametrize(("name", "texts"), renders())
def test_no_rendered_output_names_the_variable(name, texts):
    assert all(VAR not in t and "RECOVERY" not in t for t in texts), name
