"""``cs install --take-over-route`` / ``--import`` and ``cs app takeover-undo`` through the real job runner."""

from __future__ import annotations

import io
import tarfile

import pytest
from _cli_helpers import configure
from _lifecycle_helpers import serve

from stackhull.lifecycle import app_import, external_routes, install, records, redeploy

URL = "https://192.0.2.1:8443"


@pytest.fixture
def world(cli, monkeypatch):
    srv, port = serve()
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    monkeypatch.setattr(install, "run_checks", lambda ctx, phase: [])
    rt = cli.build(apps={"web": {"port": port}})
    configure(rt)
    external_routes.create_route(rt, "web", URL, trigger=False)
    yield cli
    srv.shutdown()


def test_install_takes_the_route_over_then_undo_puts_it_back(world, capsys):
    rt = world.rt
    assert world.run("install", "web") == 1  # the refusal names the option
    assert "take_over_route web" in capsys.readouterr().out
    assert world.run("install", "web", "--take-over-route", "web") == 0
    assert external_routes.get_route(rt.db, "web") is None and "web" in records.installed_apps(rt.db)
    assert world.run("app", "takeover-undo", "web") == 2  # not on a terminal: needs --yes
    assert world.run("app", "takeover-undo", "web", "--yes") == 0
    assert external_routes.get_route(rt.db, "web").backend_url == URL
    assert "web" not in records.installed_apps(rt.db)


def test_a_wrong_route_is_refused_by_the_api(world, capsys):
    assert world.run("install", "web", "--take-over-route", "nope") == 2
    assert "not an external route" in capsys.readouterr().err


def test_import_needs_a_tar_file(world, tmp_path, capsys):
    bad = tmp_path / "x.zip"
    bad.write_bytes(b"x")
    assert world.run("install", "web", "--import", str(bad)) == 2
    assert "tar" in capsys.readouterr().err


def test_import_copies_the_tar_into_the_imports_dir(world, tmp_path, monkeypatch):
    src = tmp_path / "d.tar"
    with tarfile.open(src, "w") as tf:
        ti = tarfile.TarInfo("a")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))
    seen = []
    monkeypatch.setattr(app_import, "resolve_file", lambda root, v: seen.append((root, v)) or src)
    world.run("install", "web", "--import", str(src), "--no-wait")
    imports = world.rt.paths.root / "imports"
    [staged] = [f for f in imports.iterdir() if f.name.endswith("-d.tar")]
    assert staged.is_file() and seen[0][1] == staged.name and not list(imports.glob(".*.part"))


def _tar(path):
    with tarfile.open(path, "w") as tf:
        ti = tarfile.TarInfo("a")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))
    return path


def test_the_staged_copy_is_deleted_when_the_api_refuses(world, tmp_path):
    src = _tar(tmp_path / "d.tar")
    assert world.run("install", "web", "--import", str(src), "--take-over-route", "nope", "--no-wait") == 2
    imports = world.rt.paths.root / "imports"
    assert not imports.exists() or list(imports.iterdir()) == []


def test_staging_never_overwrites_an_earlier_copy(world, tmp_path):
    src = _tar(tmp_path / "d.tar")
    world.run("install", "web", "--import", str(src), "--no-wait")
    world.run("install", "web", "--import", str(src), "--no-wait")
    staged = [f for f in (world.rt.paths.root / "imports").iterdir() if f.name.endswith("-d.tar")]
    assert len(staged) == 2 and len({f.name for f in staged}) == 2


def test_staging_refuses_when_the_disk_is_too_full(world, tmp_path, monkeypatch, capsys):
    from collections import namedtuple

    from stackhull.cli.commands import apps as cli_apps

    usage = namedtuple("usage", "total used free")
    monkeypatch.setattr(cli_apps.shutil, "disk_usage", lambda p: usage(100, 100, 1))
    assert world.run("install", "web", "--import", str(_tar(tmp_path / "d.tar")), "--no-wait") == 2
    assert "not enough free disk space" in capsys.readouterr().err
    imports = world.rt.paths.root / "imports"
    assert not imports.exists() or not [f for f in imports.iterdir() if f.name.endswith(".tar")]
