"""The sftpgo path-continuity probe (OQ-4) and its dry-run section 3 blocker."""

from __future__ import annotations

import pytest
from test_migrate_dryrun import codes, go, section
from v1_fixture import add_app, build_v1, make_db

from stackhull.migrate.v1_probes import sftpgo_paths, sftpgo_result

D = "/srv/storage/data"


@pytest.mark.parametrize("path,want", [
    ("/homeserver/data", "ok"),
    ("/homeserver/data/media/u1", "ok"),
    ("/homeserver//data/./x", "ok"),
    ("/homeserver/other", "fail"),
    ("/homeserver/database", "fail"),
    ("/homeserver/data/../secret", "fail"),
    ("/shared/x", "fail"),
    ("relative/path", "fail"),
])
def test_only_paths_under_homeserver_data_resolve(path, want):
    assert sftpgo_result(path, D, D) == want


def test_a_moved_data_root_fails_every_path():
    assert sftpgo_result("/homeserver/data/x", D, "/mnt/other/data") == "fail"
    assert sftpgo_result("/homeserver/data/x", D + "/", D) == "ok"
    assert sftpgo_result("/homeserver/data/x", None, None) == "ok"


def _db(dirpath, users=(), folders=()):
    stmts = [("CREATE TABLE users (username TEXT, home_dir TEXT)", ()),
             ("CREATE TABLE folders (name TEXT, path TEXT)", ())]
    stmts += [("INSERT INTO users VALUES (?, ?)", u) for u in users]
    stmts += [("INSERT INTO folders VALUES (?, ?)", f) for f in folders]
    make_db(dirpath / "sftpgo.db", stmts)


def test_paths_come_from_users_and_folders(tmp_path):
    _db(tmp_path, [("alice", "/homeserver/data/a"), ("empty", "")], [("docs", "/homeserver/data/docs")])
    (tmp_path / "tmp").mkdir()
    assert sftpgo_paths([tmp_path], tmp_path / "tmp") == ["/homeserver/data/a", "/homeserver/data/docs"]


def test_an_unreadable_store_is_none(tmp_path):
    (tmp_path / "tmp").mkdir()
    assert sftpgo_paths([tmp_path], tmp_path / "tmp") is None
    (tmp_path / "sftpgo.db").write_bytes(b"not a database")
    assert sftpgo_paths([tmp_path], tmp_path / "tmp") is None


def _v1(tmp_path, users, *, home=None):
    fx = build_v1(tmp_path)
    cfg = fx.config_root / "SFTPGo"
    cfg.mkdir(parents=True, exist_ok=True)
    _db(cfg, users)
    add_app(fx, "SFTPGo", mounts=((cfg, "/var/lib/sftpgo"), (home or fx.data_root.parent, "/homeserver")))
    return fx


def test_dry_run_passes_a_user_under_homeserver_data(tmp_path):
    rep = go(_v1(tmp_path, [("alice", "/homeserver/data/alice")]), tmp_path)
    assert "path_continuity" not in codes(rep)


def test_dry_run_blocks_a_user_outside_homeserver_data(tmp_path):
    rep = go(_v1(tmp_path, [("bob", "/homeserver/other/bob")]), tmp_path)
    blockers = [b for b in rep.blockers if b["code"] == "path_continuity"]
    assert blockers and "sftpgo: /homeserver/other/bob" in blockers[0]["message"]
    assert "under /homeserver/data" in blockers[0]["hint"]
    assert any(r["result"] == "fail" for r in section(rep, 3).data["path_continuity"]["sftpgo"]) if \
        "path_continuity" in section(rep, 3).data else True


def test_dry_run_blocks_when_data_root_is_not_v1s(tmp_path):
    fx = _v1(tmp_path, [("alice", "/homeserver/data/alice")], home=tmp_path / "elsewhere")
    (tmp_path / "elsewhere").mkdir()
    assert "path_continuity" in codes(go(fx, tmp_path))
