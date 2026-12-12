"""``install.cli_link``: the ``stackhull`` command on an /opt/stackhull install, and ``cs doctor --fix`` for it."""

from __future__ import annotations

import json
import os
import re
import sys

import pytest
from _cli_helpers import CliHost

from stackhull.core import cli_link
from stackhull.core.checks import CheckContext

TARGET = "/opt/stackhull/current/bin/stackhull"
OLD = "/opt/stackhull/current/bin/cs"


@pytest.fixture
def host(tmp_path, monkeypatch):
    """A fake install root whose process runs from /opt/stackhull, with an empty PATH."""
    prefix = tmp_path / "opt/stackhull/venv-1.0.1"
    prefix.mkdir(parents=True)
    (tmp_path / "usr/local/bin").mkdir(parents=True)
    for name in ("cs", "stackhull"):  # every published venv ships both entry points
        exe = tmp_path / "opt/stackhull/current/bin" / name
        exe.parent.mkdir(parents=True, exist_ok=True)
        exe.write_text("#!/bin/sh" + chr(10))
        exe.chmod(0o755)
    monkeypatch.setenv("CS_INSTALL_ROOT", str(tmp_path))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    monkeypatch.setattr(sys, "prefix", str(prefix))
    monkeypatch.setattr(sys, "argv", ["cs"])
    probe = tmp_path / "probe"
    try:
        probe.symlink_to(TARGET)
    except OSError:
        pytest.skip("symlinks unavailable")
    probe.unlink()
    return tmp_path


def ctx():
    return CheckContext(None, None, None, 8800, CliHost())


def link_path(root):
    return root / "usr/local/bin/stackhull"


def test_warns_when_an_opt_install_has_no_command(host):
    res = cli_link.check_cli_link(ctx())
    assert res.id == "install.cli_link" and res.status == "warn"
    assert res.hint == "cs doctor --fix install.cli_link"  # copyable: no backticks, no sudo
    assert re.match(r"^cs [a-z]", res.hint)


def test_nothing_to_report_on_a_dev_or_pip_install(host, monkeypatch):
    monkeypatch.setattr(sys, "prefix", str(host / "venv"))
    assert cli_link.check_cli_link(ctx()) is None


def test_ok_when_the_link_exists_even_off_the_process_path(host):
    link_path(host).symlink_to(TARGET)
    assert cli_link.check_cli_link(ctx()).status == "ok"  # PATH lacks usr/local/bin: the standard dirs count


def test_ok_when_a_foreign_command_provides_it(host):
    link_path(host).write_text("#!/bin/sh\n")
    link_path(host).chmod(0o755)
    assert cli_link.check_cli_link(ctx()).status == "ok"


def test_the_fix_creates_the_link_and_is_idempotent(host):
    assert "linked" in cli_link.fix_cli_link(euid=0)
    assert os.readlink(link_path(host)) == TARGET
    assert cli_link.fix_cli_link(euid=0) == "already linked"
    assert cli_link.check_cli_link(ctx()).status == "ok"


def test_the_fix_leaves_a_foreign_file_or_link_alone(host):
    link_path(host).write_text("mine")
    with pytest.raises(RuntimeError):
        cli_link.fix_cli_link(euid=0)
    assert link_path(host).read_text() == "mine"
    link_path(host).unlink()
    link_path(host).symlink_to("/somewhere/else")
    with pytest.raises(RuntimeError):
        cli_link.fix_cli_link(euid=0)
    assert os.readlink(link_path(host)) == "/somewhere/else"


def test_the_fix_leaves_a_command_elsewhere_on_the_path_alone(host, monkeypatch):
    other = host / "other"
    other.mkdir()
    exe = other / "stackhull"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setenv("PATH", str(other))
    if not os.access(exe, os.X_OK):
        pytest.skip("no exec bit on this filesystem")
    with pytest.raises(RuntimeError):
        cli_link.fix_cli_link(euid=0)
    assert not link_path(host).is_symlink()


def test_the_fix_refuses_without_root(host):
    with pytest.raises(PermissionError):
        cli_link.fix_cli_link(euid=1000)
    assert not link_path(host).is_symlink()


def test_cs_doctor_fix_wires_through_the_cli(cli, host, capsys):
    cli.build()
    assert cli.run("doctor", "--fix", "install.cli_link", "--yes") == 0
    assert os.readlink(link_path(host)) == TARGET
    capsys.readouterr()
    assert cli.run("doctor", "--fix", "install.cli_link", "--yes") == 0
    assert "nothing to fix" in capsys.readouterr().out
    cli.run("doctor", "--json")
    checks = {c["id"]: c for c in json.loads(capsys.readouterr().out)["checks"]}
    assert checks["install.cli_link"]["status"] == "ok"


def test_cs_doctor_fix_as_non_root_is_refused_cleanly(cli, host, capsys):
    cli.build(host=CliHost(uid=1000))
    assert cli.run("doctor", "--fix", "install.cli_link", "--yes") == 1
    assert "run as root" in capsys.readouterr().err
    assert not link_path(host).is_symlink()


# ---------------------------------------------------------------- broken entries, races, the target-host shape


def test_a_dangling_link_is_broken_not_a_provider(host):
    link_path(host).symlink_to("/nonexistent/elsewhere")
    res = cli_link.check_cli_link(ctx())
    assert res.status == "warn" and str(link_path(host)) in res.summary
    assert "by hand" in res.hint and str(link_path(host)) in res.hint


def test_a_directory_is_broken_not_a_provider(host):
    link_path(host).mkdir()
    res = cli_link.check_cli_link(ctx())
    assert res.status == "warn" and "by hand" in res.hint
    with pytest.raises(RuntimeError):
        cli_link.fix_cli_link(euid=0)
    assert link_path(host).is_dir()


def test_a_non_executable_file_is_broken_not_a_provider(host):
    link_path(host).write_text("x")
    link_path(host).chmod(0o644)
    res = cli_link.check_cli_link(ctx())
    assert res.status == "warn" and "by hand" in res.hint


def test_our_link_is_broken_when_the_install_is_gone(host):
    link_path(host).symlink_to(TARGET)
    (host / "opt/stackhull/current/bin/stackhull").unlink()
    assert cli_link.check_cli_link(ctx()).status == "warn"


def test_a_link_that_appears_between_the_check_and_the_symlink_is_not_clobbered(host, monkeypatch):
    real = os.symlink

    def racing(src, dst, *a, **k):
        real("/somewhere/else", dst)  # the other writer wins the race
        return real(src, dst, *a, **k)  # ours raises FileExistsError

    monkeypatch.setattr(os, "symlink", racing)
    with pytest.raises(RuntimeError, match="left alone"):
        cli_link.fix_cli_link(euid=0)
    assert os.readlink(link_path(host)) == "/somewhere/else"


def test_a_foreign_stackhull_new_survives_the_fix(host):
    foreign = host / "usr/local/bin/stackhull.new"
    foreign.write_text("not ours")
    assert "linked" in cli_link.fix_cli_link(euid=0)
    assert foreign.read_text() == "not ours"


def test_a_missing_bin_dir_is_made_0755_despite_a_strict_umask(host):
    (host / "usr/local/bin").rmdir()
    old = os.umask(0o077)
    try:
        assert "linked" in cli_link.fix_cli_link(euid=0)
    finally:
        os.umask(old)
    assert (host / "usr/local/bin").stat().st_mode & 0o777 == 0o755


def test_a_permission_error_names_the_path(host, monkeypatch):
    def deny(*a, **k):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(os, "symlink", deny)
    with pytest.raises(PermissionError, match=r"permission denied creating .*stackhull; run as root"):
        cli_link.fix_cli_link(euid=0)


def test_the_target_host_shape_still_gets_the_link(host, tmp_path):
    """cs and cognitivesystems already link to the install; stackhull is missing: the fix creates it."""
    for name in ("cs", "cognitivesystems"):
        (host / "usr/local/bin" / name).symlink_to(TARGET)
    assert cli_link.check_cli_link(ctx()).status == "warn"
    assert "linked" in cli_link.fix_cli_link(euid=0)
    assert os.readlink(link_path(host)) == TARGET
    assert cli_link.check_cli_link(ctx()).status == "ok"


def test_cli_link_repair_points_at_the_long_command(host):
    """Both command links an earlier install made point at the other entry point: the fix re-points them."""
    cs_link = host / "usr/local/bin/cs"
    for link in (cs_link, link_path(host)):
        link.symlink_to(OLD)
    res = cli_link.check_cli_link(ctx())
    assert res.status == "warn" and OLD in res.summary and res.hint == "cs doctor --fix install.cli_link"
    out = cli_link.fix_cli_link(euid=0)
    assert "re-pointed" in out and out.endswith("already linked")
    assert os.readlink(cs_link) == TARGET and os.readlink(link_path(host)) == TARGET
    assert cli_link.check_cli_link(ctx()).status == "ok"
    assert cli_link.fix_cli_link(euid=0) == "already linked"
    assert not [p.name for p in (host / "usr/local/bin").iterdir() if p.name.startswith(".")]  # no temp link left


def test_the_predecessor_command_link_is_repointed_too(host):
    """An adopted host links the predecessor's command name to this install; it follows the same rules."""
    alias = host / "usr/local/bin/cognitivesystems"
    alias.symlink_to(OLD)
    assert str(alias) in cli_link.check_cli_link(ctx()).summary
    assert cli_link.repoint_links() == [str(alias)] and os.readlink(alias) == TARGET
    alias.unlink()
    alias.symlink_to("/opt/cognitivesystems/current/bin/cs")  # the predecessor's own install: not ours
    assert cli_link.repoint_links() == [] and os.readlink(alias) == "/opt/cognitivesystems/current/bin/cs"


def test_a_link_to_the_earlier_entry_point_still_counts_as_working(host):
    link_path(host).symlink_to(OLD)
    assert cli_link._usable(link_path(host))
    (host / "opt/stackhull/current/bin/cs").unlink()
    assert not cli_link._usable(link_path(host))


def test_repointing_leaves_foreign_links_alone(host):
    cs_link = host / "usr/local/bin/cs"
    cs_link.symlink_to("/usr/bin/somebody-elses-cs")
    link_path(host).symlink_to("/opt/stackhull/venv-1.0.2/bin/cs")  # a pinned venv is the operator's choice
    assert cli_link.repoint_links() == []
    assert os.readlink(cs_link) == "/usr/bin/somebody-elses-cs"
    assert os.readlink(link_path(host)) == "/opt/stackhull/venv-1.0.2/bin/cs"
