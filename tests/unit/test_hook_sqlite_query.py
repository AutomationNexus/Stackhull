"""``ctx.files.sqlite_query`` against a live WAL database, and ``write(..., executable=True)``."""

from __future__ import annotations

import sqlite3
import sys

import pytest
from _hook_helpers import make_ctx

from stackhull.lifecycle.hookctx import Files
from stackhull.lifecycle.hooks import ScopeError

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX modes")


@pytest.fixture
def env(tmp_path):
    stack, cfg = tmp_path / "stack", tmp_path / "cfg"
    stack.mkdir()
    cfg.mkdir()
    ctx, _ = make_ctx()
    ctx.files = Files(ctx, {"stack": stack, "config": cfg}, {"run.sh": "#!/bin/sh\n"}, {"app": {"name": "Demo"}}, 911, 911)
    return ctx, stack, cfg


def test_a_row_that_lives_only_in_the_wal_is_read_and_the_source_is_untouched(env):
    ctx, _, cfg = env
    db = cfg / "config.db"
    con = sqlite3.connect(db)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE config (key_path TEXT, raw_value TEXT)")
    con.commit()
    con.execute("INSERT INTO config VALUES ('system.api', 'k-in-wal')")
    con.commit()  # still in config.db-wal: the app has the file open
    try:
        assert (cfg / "config.db-wal").stat().st_size > 0
        before = [(p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in sorted(cfg.iterdir())]
        rows = ctx.files.sqlite_query("config", "config.db", "SELECT raw_value FROM config WHERE key_path = ?", ("system.api",))
        assert rows == [("k-in-wal",)]
        assert [(p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in sorted(cfg.iterdir())] == before
    finally:
        con.close()


@pytest.mark.parametrize("sql", ["INSERT INTO config VALUES ('a', 'b')", "UPDATE config SET raw_value = 'x'",
                                 "SELECT 1; SELECT 2", "ATTACH DATABASE 'x' AS y", "PRAGMA user_version = 4"])
def test_anything_but_a_single_select_is_refused(env, sql):
    ctx, _, cfg = env
    sqlite3.connect(cfg / "config.db").close()
    with pytest.raises(ScopeError):
        ctx.files.sqlite_query("config", "config.db", sql)


@linux
def test_an_executable_stack_file_is_0750_and_a_config_one_is_refused(env):
    ctx, stack, _ = env
    assert ctx.files.write("stack", "run.sh", "#!/bin/sh\nexit 0\n", executable=True) is True
    assert (stack / "run.sh").stat().st_mode & 0o777 == 0o750
    with pytest.raises(ScopeError):
        ctx.files.write("config", "run.sh", "x", executable=True)
    with pytest.raises(ScopeError):
        ctx.files.write("stack", "s.env", "x", executable=True, secret=True)


def test_reread_writes_are_not_restart_worthy(env):
    ctx, _, _ = env
    ctx.files.write("stack", "a", "1", reread=True)
    ctx.files.write("stack", "b", "1")
    assert (ctx.files.changed, ctx.files.quiet) == (2, 1)
    assert ctx.files.render("stack", "run.sh", "run.sh.j2", executable=True, reread=True) is True
    assert (ctx.files.changed, ctx.files.quiet) == (3, 2)
