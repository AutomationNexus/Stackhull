"""Privileges render only where the allowlist grants them; portainer's pass file is private."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.db import Database
from stackhull.core.secrets import SecretStore
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app
from stackhull.render.files import load_templates
from stackhull.render.stack import write_stack

sys.path.insert(0, str(Path(__file__).parents[1] / "golden"))
from test_render_goldens import BUNDLED, HERE, INFRA, render_case  # noqa: E402


def compose_of(case):
    return yaml.safe_load(render_case(case)["compose.yml"])


def services(case):
    return compose_of(case)["services"].values()


@pytest.mark.parametrize("case", ["heimdall", *INFRA])
def test_cap_add_and_sysctls_only_in_the_wg_easy_golden(case):
    for svc in services(case):
        assert ("cap_add" in svc or "sysctls" in svc) == (case == "wg-easy")
        assert "SYS_MODULE" not in str(svc.get("cap_add", ""))
        assert not svc.get("privileged")


@pytest.mark.parametrize("case", ["heimdall", *INFRA])
def test_docker_sock_only_in_the_portainer_golden(case):
    text = render_case(case)["compose.yml"].decode()
    assert ("docker.sock" in text) == (case == "portainer")


def test_adguard_publishes_no_port():
    for svc in services("adguard"):
        assert "ports" not in svc


def test_heimdall_golden_has_no_privileges():
    text = render_case("heimdall")["compose.yml"].decode()
    for needle in ("cap_add", "sysctls", "docker.sock", "privileged"):
        assert needle not in text


@pytest.mark.linux
def test_portainer_pass_mode_0640_and_credentials_mount_read_only(state_dir):
    data = yaml.safe_load((HERE / "fixtures" / "portainer" / "input.yml").read_text(encoding="utf-8"))
    from stackhull.core.settings import Settings

    manifest = load_manifest(BUNDLED / "portainer" / "app.yml")
    settings = Settings.model_validate(data["settings"])
    ctx = RenderContext(
        settings=settings,
        state=state_dir,
        digests=data["digests"],
        rev=data["rev"],
        adopted_v1=data["adopted_v1"],
        exposure="domain",
        binds=desired_binds(manifest, {}, "domain", settings),
    )
    result = render_app(manifest, ctx, load_templates(manifest.id))
    db = Database(state_dir.db)
    db.migrate()
    try:
        store = SecretStore(state_dir, db)
        store.set("portainer.admin_password", "pw-portainer-0123456789", kind="password")
        write_stack(result, manifest, store, state_dir, files_gid=os.getgid())
    finally:
        db.close()
    pass_file = state_dir.stacks / "portainer" / "files" / "portainer.pass"
    assert stat.S_IMODE(pass_file.stat().st_mode) == 0o640
    assert pass_file.read_text() == "pw-portainer-0123456789"
    compose = yaml.safe_load((state_dir.stacks / "portainer" / "compose.yml").read_text())
    volumes = [v for svc in compose["services"].values() for v in svc.get("volumes", [])]
    (cred,) = [v for v in volumes if isinstance(v, dict) and v.get("target") == "/credentials"]
    assert cred.get("read_only") is True
