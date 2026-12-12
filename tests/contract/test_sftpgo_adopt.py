"""Sftpgo's ``adopt`` hook refuses stored paths that would stop resolving (OQ-4); it never writes."""

from __future__ import annotations

import sqlite3

import pytest
from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App


def make_db(env, users=(), folders=(), *, schema=True):
    path = env.dir("sftpgo") / "sftpgo.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    if schema:
        conn.execute("CREATE TABLE users (username TEXT, home_dir TEXT)")
        conn.execute("CREATE TABLE folders (name TEXT, path TEXT)")
        conn.executemany("INSERT INTO users VALUES (?, ?)", users)
        conn.executemany("INSERT INTO folders VALUES (?, ?)", folders)
    else:
        conn.execute("CREATE TABLE other (x TEXT)")
    conn.commit()
    conn.close()
    return path


def adopt(env, source=None):
    if source is None:
        source = str(env.rt.settings.paths.data_root).rsplit("/", 1)[0] if "/" in str(
            env.rt.settings.paths.data_root) else None
    mounts = [{"Destination": "/homeserver", "Source": source}] if source else []
    v1 = V1App("SFTPGo", "/old", {"Mounts": mounts}, "sha256:0")
    return hookctx.run_phase(LinkCtx(env.rt), "sftpgo", "adopt", v1, mode="adopt")


def test_paths_under_homeserver_data_pass_and_notes_are_returned(pilot):
    env = pilot("sftpgo")
    make_db(env, [("alice", "/homeserver/data/alice")], [("docs", "/homeserver/data/docs/")])
    res = adopt(env)
    assert res.ok and len(res.value.notes) == 2 and not res.value.checklist


@pytest.mark.parametrize("bad", ["/homeserver/other", "/shared/x", "/homeserver/data/../x", "relative"])
def test_a_path_outside_the_data_mount_fails_with_the_hint(pilot, bad):
    env = pilot("sftpgo")
    make_db(env, [("bob", bad)])
    res = adopt(env)
    assert not res.ok and "bob" in res.message and "under /homeserver/data" in res.message


def test_a_bad_virtual_folder_fails_too(pilot):
    env = pilot("sftpgo")
    make_db(env, [("alice", "/homeserver/data/a")], [("media", "/homeserver/media")])
    assert not adopt(env).ok


def test_a_moved_data_root_fails(pilot):
    env = pilot("sftpgo")
    make_db(env, [("alice", "/homeserver/data/a")])
    res = adopt(env, "/srv/elsewhere")
    assert not res.ok and "data_root" in res.message


def test_an_unreadable_store_fails_closed(pilot):
    env = pilot("sftpgo")
    assert not adopt(env).ok  # no database
    make_db(env, schema=False)
    assert not adopt(env).ok  # no tables


def test_adopt_changes_nothing(pilot):
    env = pilot("sftpgo")
    path = make_db(env, [("alice", "/homeserver/data/a")])
    before = path.read_bytes()
    adopt(env)
    assert path.read_bytes() == before and sorted(p.name for p in path.parent.iterdir()) == ["sftpgo.db"]
