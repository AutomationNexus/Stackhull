"""The dry-run proposes ``mount_sources`` and warns when the code-server workspace is the install dir."""

from __future__ import annotations

from pathlib import PurePosixPath

from test_migrate_dryrun import go, section
from v1_fixture import add_app, build_v1

MEDIA, EXPORT, CONSUME = "/usr/src/paperless/media", "/usr/src/paperless/export", "/usr/src/paperless/consume"


BASE = PurePosixPath("/srv/docs")  # POSIX on every host: the validator needs an absolute "/" path


def paperless(fx):
    add_app(
        fx, "Paperless_webserver",
        mounts=tuple((BASE / n, f"/usr/src/paperless/{n}") for n in ("media", "export", "consume")),
    )  # fmt: skip


def entry(rep, app):
    return next(a for a in rep.plan.apps if a["app_id"] == app)


def test_paperless_sources_outside_config_root_are_proposed(tmp_path):
    fx = build_v1(tmp_path)
    paperless(fx)
    rep = go(fx, tmp_path)
    got = entry(rep, "paperless")
    assert got["mount_sources"] == {
        "main:" + MEDIA: str(BASE / "media"),
        "main:" + EXPORT: str(BASE / "export"),
        "main:" + CONSUME: str(BASE / "consume"),
    }
    assert got["mount_sources_refused"] == []
    assert any("keeps its v1 source" in line and "outside StackHull backups" in line for line in section(rep, 3).lines)


def test_apps_with_everything_under_config_root_propose_nothing(tmp_path):
    rep = go(build_v1(tmp_path), tmp_path)
    for a in rep.plan.apps:
        assert a["mount_sources"] == {} and a["mount_sources_refused"] == []


def test_a_code_server_workspace_that_is_the_install_dir_warns_and_proposes_nothing(tmp_path):
    fx = build_v1(tmp_path)
    fx.state["site"]["paths"]["install_root"] = "/srv/v1/install"
    fx.rewrite_state()
    add_app(fx, "Code-Server", mounts=((PurePosixPath("/srv/v1/install"), "/home/workspace"),))
    rep = go(fx, tmp_path)
    got = entry(rep, "code-server")
    assert got["mount_sources"] == {}
    assert got["mount_sources_refused"][0]["key"] == "main:/home/workspace"
    assert any("v1 install or state dir" in w and "will not be mounted" in w for w in section(rep, 3).warnings)


def test_a_workspace_in_the_v1_state_root_is_not_called_the_install_dir(tmp_path):
    fx = build_v1(tmp_path)
    fx.state["site"]["paths"]["state_root"] = "/srv/v1/state"
    fx.rewrite_state()
    add_app(fx, "Code-Server", mounts=((PurePosixPath("/srv/v1/state"), "/home/workspace"),))
    rep = go(fx, tmp_path)
    assert entry(rep, "code-server")["mount_sources"] == {}
    warn = [w for w in section(rep, 3).warnings if "/home/workspace" in w]
    assert warn and "install or state dir" in warn[0] and "is the v1 install dir" not in warn[0]


def test_paperless_and_code_server_external_sources_are_proposed_unrefused(tmp_path):
    """Both adopted external sources survive the shared render validator, so cutover can
    render them (the refusal list is what ``mount_source_problems`` returns)."""
    fx = build_v1(tmp_path)
    paperless(fx)
    add_app(fx, "Code-Server", mounts=((PurePosixPath("/srv/projects"), "/home/workspace"),))
    rep = go(fx, tmp_path)
    want = {
        "paperless": {f"main:/usr/src/paperless/{n}": str(BASE / n) for n in ("media", "export", "consume")},
        "code-server": {"main:/home/workspace": "/srv/projects"},
    }
    for app_id, sources in want.items():
        e = entry(rep, app_id)
        assert e["mount_sources"] == sources and e["mount_sources_refused"] == []


def test_a_code_server_workspace_elsewhere_is_proposed(tmp_path):
    fx = build_v1(tmp_path)
    proj = PurePosixPath("/srv/projects")
    add_app(fx, "Code-Server", mounts=((proj, "/home/workspace"),))
    rep = go(fx, tmp_path)
    assert entry(rep, "code-server")["mount_sources"] == {"main:/home/workspace": str(proj)}
