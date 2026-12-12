"""The read-only guards."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from stackhull.docker.fake import FakeDocker
from stackhull.migrate import readonly
from stackhull.migrate.readonly import (
    ReadOnlyDocker,
    ReadOnlyViolation,
    ReadRefused,
    dryrun_tempdir,
    private_copy,
    read_file,
    run_readonly,
)

ALLOWED = [
    ["systemctl", "cat", "cognitivesystems-update.service"],
    ["systemctl", "show", "x.service", "--property=ActiveState,UnitFileState"],
    ["systemctl", "list-units", "--all", "--plain", "--no-legend", "cognitivesystems*"],
    [
        "systemctl",
        "list-timers",
        "--all",
        "--plain",
        "--no-legend",
        "cognitivesystems*",
    ],
    ["systemctl", "list-unit-files", "--plain", "--no-legend", "cognitivesystems*"],
    ["ss", "-Htlnp"],
    ["iptables", "-S"],
    ["ip6tables", "-S"],
    ["nft", "list", "ruleset"],
]
REJECTED = [
    ["systemctl", "stop", "x.service"],
    ["systemctl", "disable", "x.service"],
    ["systemctl", "cat", "x;rm"],
    ["docker", "ps"],
    ["docker", "compose", "down"],
    ["iptables", "-A", "INPUT", "-j", "DROP"],
    ["iptables", "-S", "-t", "nat"],
    ["nft", "flush", "ruleset"],
    ["ss", "-K"],
    ["systemctl", "cat", "--root=/tmp/x"],
    ["systemctl", "cat", "-H", "host.example.com"],
    ["systemctl", "cat x.service"],
    ["iptables -S"],
    ["systemctl", "cat", ""],
    [],
]


@pytest.mark.parametrize(
    "name",
    [
        "start_container",
        "stop_container",
        "restart_container",
        "remove_container",
        "network_create",
        "network_remove",
        "run_oneshot",
        "exec",
        "compose_up",
        "compose_down",
    ],
)
def test_readonly_docker_blocks_everything_else(name):
    with pytest.raises(ReadOnlyViolation):
        getattr(ReadOnlyDocker(FakeDocker()), name)


def test_readonly_docker_reads_and_refuses_env():
    fake = FakeDocker()
    fake.add_container("A", env=["K=V"])
    ro = ReadOnlyDocker(fake)
    assert ro.inspect_container("A")["Name"] == "/A"
    assert ro.inspect_image("nope") is None
    (
        ro.ping(),
        ro.version(),
        ro.info(),
        ro.list_containers({}, True),
        ro.network_inspect("n"),
    )
    with pytest.raises(ReadOnlyViolation):
        ro.inspect_container("A", include_env=True)
    assert {c.method for c in fake.calls} <= readonly.READ_METHODS


@pytest.mark.parametrize("argv", ALLOWED)
def test_run_readonly_accepts_allowlist(argv, monkeypatch):
    seen = []
    monkeypatch.setattr(
        readonly.subprocess,
        "run",
        lambda a, **kw: (
            seen.append((a, kw)) or type("R", (), {"returncode": 0, "stdout": "ok"})()
        ),
    )
    assert run_readonly(argv) == (0, "ok")
    assert seen[0][1]["timeout"] == 10 and "shell" not in seen[0][1]
    assert set(seen[0][1]["env"]) == {"PATH", "LC_ALL"}


@pytest.mark.parametrize("argv", REJECTED)
def test_run_readonly_rejects_the_rest(argv, monkeypatch):
    monkeypatch.setattr(readonly.subprocess, "run", lambda *a, **k: pytest.fail("ran"))
    with pytest.raises(ReadOnlyViolation):
        run_readonly(argv)


def test_run_readonly_missing_binary_is_none(monkeypatch):
    def boom(*a, **k):
        raise FileNotFoundError

    monkeypatch.setattr(readonly.subprocess, "run", boom)
    assert run_readonly(["ss", "-Htlnp"]) is None


def test_read_file_refusals(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"hello")
    assert read_file(f) == b"hello"
    with pytest.raises(ReadRefused):
        read_file(f, max_bytes=3)
    with pytest.raises(ReadRefused):
        read_file(tmp_path)
    link = tmp_path / "ln"
    try:
        os.symlink(f, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(ReadRefused):
        read_file(link)


@pytest.mark.skipif(sys.platform == "win32", reason="posix modes")
def test_tempdir_is_private_and_removed(tmp_path):
    db = tmp_path / "x.db"
    db.write_bytes(b"db")
    Path(f"{db}-wal").write_bytes(b"wal")
    with dryrun_tempdir() as tmp:
        assert oct(tmp.stat().st_mode & 0o777) == "0o700"
        copy = private_copy(db, tmp)
        assert copy.parent.parent == tmp and copy.read_bytes() == b"db"
        assert Path(f"{copy}-wal").read_bytes() == b"wal"
    assert not tmp.exists()


def test_private_copy_keeps_same_named_dbs_apart(tmp_path):
    a, b = tmp_path / "a" / "config.db", tmp_path / "b" / "config.db"
    for db, body in ((a, b"A"), (b, b"B")):
        db.parent.mkdir()
        db.write_bytes(body)
    Path(f"{a}-wal").write_bytes(b"A-wal")
    with dryrun_tempdir() as tmp:
        ca, cb = private_copy(a, tmp), private_copy(b, tmp)
        assert ca != cb
        assert (ca.read_bytes(), cb.read_bytes()) == (b"A", b"B")
        assert Path(f"{ca}-wal").read_bytes() == b"A-wal"
        assert not Path(f"{cb}-wal").exists()


def test_private_copy_skips_oversized_and_missing(tmp_path, monkeypatch):
    big = tmp_path / "big.db"
    big.write_bytes(b"12345")
    monkeypatch.setattr(readonly, "MAX_DB_BYTES", 3)
    with dryrun_tempdir() as tmp:
        assert private_copy(big, tmp) is None
        assert private_copy(tmp_path / "missing.db", tmp) is None
        assert list(tmp.iterdir()) == []
