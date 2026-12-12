"""The rendered ``devices`` and ``group_add`` make /dev/dri readable as uid 911 (real Linux + Docker).

Skips on a host without a /dev/dri render node. The device list and groups come from rendering plex with the
facts ``detect_gpu_facts`` finds, so the test proves the renderer's output, not hand-written flags.
"""

from __future__ import annotations

import subprocess
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.gpu import detect_gpu_facts
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app

pytestmark = [pytest.mark.linux, pytest.mark.docker]

BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
DIGEST = "sha256:" + "a" * 64


def test_the_rendered_dri_options_make_the_render_node_readable_as_uid_911(busybox):
    facts = detect_gpu_facts()
    if not facts.dri_render:
        pytest.skip("this host has no /dev/dri render node")
    node = next(n for n in facts.dri_nodes if n.startswith("renderD"))
    m = load_manifest(BUNDLED / "plex" / "app.yml")
    settings = Settings.model_validate({"edge": {"domain": "example.com"}})
    ctx = RenderContext(
        settings=settings, state=StatePaths(PurePosixPath("/var/lib/stackhull")),  # type: ignore[arg-type]
        digests={"main": DIGEST}, rev=1, options={"gpu": "dri"}, exposure="lan", cert="default",
        binds=desired_binds(m, {}, "lan", settings), gpu_gids=facts.dri_gids,
    )  # fmt: skip
    svc = yaml.safe_load(render_app(m, ctx, {}).compose_yaml)["services"]["plex"]
    argv = ["docker", "run", "--rm", "--user", "911:911", "--entrypoint", "sh"]
    for dev in svc["devices"]:
        argv += ["--device", dev]
    for gid in svc.get("group_add", []):
        argv += ["--group-add", gid]
    argv += [busybox, "-c", f"test -r /dev/dri/{node} && test -w /dev/dri/{node}"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=False)
    if not facts.dri_gids:
        pytest.skip("the render node is owned by root only; no group to add (doctor warns)")
    assert done.returncode == 0, done.stderr[-300:]
