"""The OS and state-directory doctor checks."""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest
from _cli_helpers import CliHost

from stackhull.core import checks, hostchecks
from stackhull.core.checks import CheckContext
from stackhull.core.secrets import VerifyReport

SYSTEMD = ("test", "-d", "/run/systemd/system")


def ctx(host=None, paths=None, secrets=None, pgid=911):
    settings = SimpleNamespace(media=SimpleNamespace(pgid=pgid))
    return CheckContext(settings, None, paths, 8800, host or CliHost(), secrets)


def test_registered_ids_and_phases():
    reg = checks._REGISTRY
    phases = {i: set(reg[i].phases) for i in
              ("os.systemd", "os.arch", "os.root", "os.kernel", "state.perms", "state.secrets")}  # fmt: skip
    assert phases["os.systemd"] == phases["os.arch"] == {"setup", "doctor"}
    assert phases["os.root"] == {"setup", "install", "doctor"}
    assert phases["os.kernel"] == phases["state.perms"] == phases["state.secrets"] == {"doctor"}


def test_systemd_ok_and_fail():
    assert hostchecks.check_systemd(ctx()).status == "ok"
    res = hostchecks.check_systemd(ctx(CliHost(runs={SYSTEMD: (1, "")})))
    assert (res.status, res.summary) == ("fail", "systemd is required")
    assert hostchecks.check_systemd(ctx(SimpleNamespace(run=lambda argv: None))).status == "fail"


@pytest.mark.parametrize("machine,arch", [("x86_64", "amd64"), ("amd64", "amd64"),
                                           ("aarch64", "arm64"), ("arm64", "arm64")])  # fmt: skip
def test_arch_maps_supported_machines(machine, arch):
    res = hostchecks.check_arch(ctx(CliHost(runs={("uname", "-m"): (0, machine + "\n")})))
    assert (res.status, res.data["arch"]) == ("ok", arch)


def test_arch_refuses_armv7l_with_the_support_text():
    res = hostchecks.check_arch(ctx(CliHost(runs={("uname", "-m"): (0, "armv7l\n")})))
    assert res.status == "fail"
    assert res.summary == "CPU architecture armv7l is not supported. Supported: amd64, arm64."


def test_root_ok_and_fail():
    assert hostchecks.check_root(ctx(CliHost(uid=0))).status == "ok"
    res = hostchecks.check_root(ctx(CliHost(uid=1000)))
    assert (res.status, res.summary) == ("fail", "Run as root (sudo).")


def test_kernel_is_reported_only():
    res = hostchecks.check_kernel(ctx())
    assert (res.status, res.data["release"]) == ("ok", "6.1.0")
    res = hostchecks.check_kernel(ctx(CliHost(runs={("uname", "-r"): (1, "")})))
    assert (res.status, res.data["release"]) == ("ok", None)


def test_secrets_ok_lists_names_only_on_fail():
    store = SimpleNamespace(verify=lambda: VerifyReport([], []))
    assert hostchecks.check_secrets(ctx(secrets=store)).status == "ok"
    store = SimpleNamespace(verify=lambda: VerifyReport(["stray"], ["lost"]))
    res = hostchecks.check_secrets(ctx(secrets=store))
    assert res.status == "fail"
    assert "stray" in res.summary and "lost" in res.summary
    assert hostchecks.check_secrets(ctx()).status == "warn"


# -- state.perms (real modes: Linux only) -----------------------------------------------------

linux = pytest.mark.linux


def put(path, mode, text="x", *, directory=False):
    if directory:
        path.mkdir(parents=True, exist_ok=True)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    os.chmod(path, mode)
    return path


@pytest.fixture
def tree(state_dir, monkeypatch):
    """A clean state tree owned by the test user (standing in for root)."""
    monkeypatch.setattr(hostchecks, "_ACME_UID", os.geteuid())
    put(state_dir.db, 0o600)
    put(state_dir.root / "local-token", 0o600)
    put(state_dir.secrets / "s1", 0o600)
    put(state_dir.stacks / "web" / "compose.yml", 0o600)
    os.chmod(state_dir.stacks / "web", 0o700)
    put(state_dir.jobs / "1.log", 0o600)
    host = CliHost(uid=os.geteuid())
    return SimpleNamespace(paths=state_dir, ctx=ctx(host, state_dir, pgid=os.getgid()))


def bad_paths(res):
    return {b["path"]: b for b in res.data["bad"]}


@linux
def test_perms_clean_tree_is_ok(tree):
    res = hostchecks.check_perms(tree.ctx)
    assert res.status == "ok", res.summary


@linux
def test_perms_flags_a_world_readable_db_and_a_wide_state_dir(tree):
    os.chmod(tree.paths.db, 0o644)
    os.chmod(tree.paths.root, 0o755)
    res = hostchecks.check_perms(tree.ctx)
    bad = bad_paths(res)
    assert res.status == "fail"
    assert bad["cs.db"]["mode"] == "0644" and bad["cs.db"]["expected"] == "0600"
    assert bad["."]["mode"] == "0755" and bad["."]["expected"] == "0700"
    assert "cs.db is 0644, expected 0600" in res.summary


@linux
def test_perms_flags_a_stray_symlink_and_never_follows_it(tree, tmp_path):
    outside = tmp_path / "outside"
    put(outside / "wide", 0o666)
    (tree.paths.stacks / "web" / "link").symlink_to(outside)
    res = hostchecks.check_perms(tree.ctx)
    assert bad_paths(res)["stacks/web/link"]["mode"] == "symlink"
    assert not any("wide" in p for p in bad_paths(res))


@linux
def test_perms_accepts_the_three_s2_exceptions(tree):
    root = tree.paths.root
    files = root / "stacks" / "web" / "files"
    put(files, 0o750, directory=True)
    put(files / "app.conf", 0o640)
    put(files / "ext_webhooks.sh", 0o750)
    cert = root / "certs" / "main"
    put(root / "certs", 0o750, directory=True)
    put(cert, 0o750, directory=True)
    put(cert / "v1", 0o750, directory=True)
    put(cert / "v1" / "privkey.pem", 0o640)
    (cert / "current").symlink_to("v1")
    put(root / "acme", 0o700, directory=True)
    put(root / "acme" / "webroot", 0o755, directory=True)
    put(root / "acme" / "webroot" / "token", 0o644)
    put(root / "acme" / "lego" / "accounts", 0o700, directory=True)
    put(root / "acme" / "lego" / "accounts" / "account.json", 0o600)
    os.chmod(root / "acme" / "lego", 0o700)
    res = hostchecks.check_perms(tree.ctx)
    assert res.status == "ok", res.summary


@linux
def test_perms_holds_an_update_snapshot_s_files_copy_to_the_files_rule(tree):
    root = tree.paths.root
    stack = root / "snapshots" / "web" / "7" / "stack"
    for d in (root / "snapshots", root / "snapshots" / "web", stack.parent, stack):
        put(d, 0o700, directory=True)
    put(stack / "compose.yml", 0o600)
    put(stack / "files", 0o750, directory=True)
    put(stack / "files" / "app.conf", 0o640)
    put(stack / "files" / "ext_webhooks.sh", 0o750)
    assert hostchecks.check_perms(tree.ctx).status == "ok"
    os.chmod(stack / "files" / "app.conf", 0o644)
    assert "snapshots/web/7/stack/files/app.conf" in bad_paths(hostchecks.check_perms(tree.ctx))


@linux
def test_perms_holds_a_net_segment_snapshot_to_the_files_rule(tree):
    """The migration's own copy (snapshots/_netseg/<app>/) keeps the stack's files/ modes (found by the gate)."""
    root = tree.paths.root
    snap = root / "snapshots" / "_netseg" / "web"
    for d in (root / "snapshots", root / "snapshots" / "_netseg", snap):
        put(d, 0o700, directory=True)
    put(snap / "compose.yml", 0o600)
    put(snap / "files", 0o750, directory=True)
    put(snap / "files" / "dashboards", 0o750, directory=True)
    put(snap / "files" / "dashboards" / "cs.yml", 0o640)
    assert hostchecks.check_perms(tree.ctx).status == "ok"
    os.chmod(snap / "files" / "dashboards" / "cs.yml", 0o644)
    os.chmod(snap / "compose.yml", 0o644)  # outside files/: still the strict rule
    bad = bad_paths(hostchecks.check_perms(tree.ctx))
    assert "snapshots/_netseg/web/files/dashboards/cs.yml" in bad
    assert "snapshots/_netseg/web/compose.yml" in bad


@linux
def test_perms_wants_lego_s_tree_owned_by_65534_and_names_the_owner(tree, monkeypatch):
    root = tree.paths.root
    put(root / "acme", 0o700, directory=True)
    put(root / "acme" / "lego" / "accounts", 0o700, directory=True)
    os.chmod(root / "acme" / "lego", 0o700)
    monkeypatch.setattr(hostchecks, "_ACME_UID", os.geteuid() + 1)  # the tree is the test user's, not lego's
    res = hostchecks.check_perms(tree.ctx)
    bad = bad_paths(res)
    uid, gid = os.geteuid(), os.lstat(root / "acme" / "lego").st_gid
    assert set(bad) == {"acme/lego", "acme/lego/accounts"}
    assert bad["acme/lego"]["mode"] == f"0700 {uid}:{gid}" and bad["acme/lego"]["expected"] == f"0700 {uid + 1}:*"
    assert "acme" not in bad  # acme/ itself stays root's


@linux
def test_perms_holds_a_dns_run_s_token_dir_to_lego_s_owner(tree, monkeypatch):
    """Seen on a real host: a doctor run while lego held acme/run/<job>/ reported it as wrong."""
    root = tree.paths.root
    put(root / "acme", 0o700, directory=True)
    put(root / "acme" / "run", 0o700, directory=True)
    put(root / "acme" / "run" / "8", 0o700, directory=True)
    put(root / "acme" / "run" / "8" / "cf_token", 0o400)
    monkeypatch.setattr(hostchecks, "_ACME_UID", os.geteuid())
    assert hostchecks.check_perms(tree.ctx).status == "ok"
    monkeypatch.setattr(hostchecks, "_ACME_UID", os.geteuid() + 1)  # now the tree is not lego's
    assert set(bad_paths(hostchecks.check_perms(tree.ctx))) == {"acme/run/8", "acme/run/8/cf_token"}


@linux
def test_perms_holds_a_kept_pre_restore_copy_to_the_moved_parts_rules(tree):
    """Seen on a real host: the copy a manager restore keeps failed the doctor on certs/ and files/."""
    name = ".pre-restore-20261017T132828Z"
    pre = tree.paths.root / name
    put(pre, 0o700, directory=True)
    put(pre / "cs.db", 0o600)
    cert = pre / "certs" / "default"
    put(pre / "certs", 0o750, directory=True)
    put(cert / "v5", 0o750, directory=True)
    os.chmod(cert, 0o750)
    put(cert / "v5" / "privkey.pem", 0o640)
    (cert / "current").symlink_to("v5")
    files = pre / "stacks" / "web" / "files"
    put(files, 0o750, directory=True)
    os.chmod(pre / "stacks", 0o700)
    os.chmod(pre / "stacks" / "web", 0o700)
    put(files / "app.conf", 0o640)
    res = hostchecks.check_perms(tree.ctx)
    assert res.status == "ok", res.summary
    os.chmod(pre, 0o750)
    os.chmod(pre / "cs.db", 0o644)
    (pre / "stray").symlink_to("cs.db")
    assert set(bad_paths(hostchecks.check_perms(tree.ctx))) == {name, f"{name}/cs.db", f"{name}/stray"}


@linux
def test_perms_exceptions_are_still_checked(tree):
    root = tree.paths.root
    put(root / "stacks" / "web" / "files", 0o750, directory=True)
    put(root / "stacks" / "web" / "files" / "app.conf", 0o644)
    put(root / "certs" / "main" / "v1" / "privkey.pem", 0o600)
    bad = bad_paths(hostchecks.check_perms(tree.ctx))
    assert set(bad) >= {"stacks/web/files/app.conf", "certs/main/v1/privkey.pem", "certs"}
    wrong_group = hostchecks.check_perms(ctx(tree.ctx.host, tree.paths, pgid=os.getgid() + 1))
    assert "stacks/web/files" in bad_paths(wrong_group)


@linux
def test_perms_fails_when_the_state_dir_is_missing(tmp_path):
    res = hostchecks.check_perms(ctx(CliHost(), SimpleNamespace(root=tmp_path / "nope")))
    assert res.status == "fail"


@pytest.mark.parametrize(
    ("implementation", "version", "status", "floor"),
    [
        ("cpython", (3, 12, 10), "warn", "3.12.11"),
        ("cpython", (3, 12, 11), "ok", "3.12.11"),
        ("cpython", (3, 12, 13), "ok", "3.12.11"),
        ("cpython", (3, 13, 3), "warn", "3.13.4"),
        ("cpython", (3, 13, 4), "ok", "3.13.4"),
        ("cpython", (3, 14, 0), "ok", "3.14.0"),
        ("cpython", (3, 11, 13), "warn", "3.12.11"),
        ("pypy", (3, 12, 11), "warn", "3.12.11"),
    ],
)  # fmt: skip
def test_python_version_ok_and_warn_rows(implementation, version, status, floor):
    res = hostchecks.python_result(implementation, version)  # a fake version tuple, not the running interpreter
    assert (res.id, res.status, res.data["floor"]) == ("python.version", status, floor)
    if status == "warn":
        assert "tarfile extraction fixes" in res.summary and "restore extracts archives as root" in res.hint
    else:
        assert res.summary == f"CPython {'.'.join(map(str, version))}"


def test_python_version_is_a_doctor_row_for_the_running_interpreter():
    assert set(checks._REGISTRY["python.version"].phases) == {"doctor"}
    res = hostchecks.check_python(ctx())
    assert res.id == "python.version" and res.data["version"] == f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
