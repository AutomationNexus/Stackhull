"""``ctx.files`` is confined to the stack ``files/`` dir and the config dir."""

from __future__ import annotations

import os
import stat
import sys

import pytest
from _hook_helpers import make_ctx

from stackhull.lifecycle.hookctx import HOOK_FILES, Files
from stackhull.lifecycle.hooks import ScopeError
from stackhull.render.files import RenderError

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs the dir_fd walk")


@pytest.fixture
def env(tmp_path):
    stack, cfg = tmp_path / "stacks" / "demo" / "files", tmp_path / "cfg"
    stack.mkdir(parents=True)
    cfg.mkdir()
    ctx, spy = make_ctx()
    tmpl = {"demo.conf": "port={{ port }}\nname={{ app.name }}\n"}
    ctx.files = Files(ctx, {"stack": stack, "config": cfg}, tmpl, {"app": {"name": "Demo"}}, 911, 911)
    return ctx, spy, stack, cfg


@pytest.mark.parametrize("root", ["stack", "config"])
@pytest.mark.parametrize("rel", ["../x", "a/../../x", "/etc/passwd", "a\0b", "", "a//b", "..", "C:\\x"])
def test_paths_confined_to_own_dirs(env, root, rel):
    ctx, spy, _, _ = env
    with pytest.raises(ScopeError):
        ctx.files.write(root, rel, b"x")
    with pytest.raises(ScopeError):
        ctx.files.read(root, rel)
    assert spy.rows[-1][0] == "hook.scope_violation"


def test_an_unknown_root_is_refused(env):
    ctx, *_ = env
    with pytest.raises(ScopeError):
        ctx.files.write("data", "x", b"1")


def test_write_read_and_nested_dirs(env):
    ctx, _, stack, cfg = env
    assert ctx.files.write("config", "qB/qB.conf", "a=1\n") is True
    assert (cfg / "qB" / "qB.conf").read_bytes() == b"a=1\n"
    assert ctx.files.read("config", "qB/qB.conf") == b"a=1\n"
    assert ctx.files.exists("config", "qB/qB.conf") and not ctx.files.exists("config", "nope")
    assert ctx.files.read("stack", "nope") is None


def test_equal_bytes_is_not_a_change(env):
    ctx, _, _, cfg = env
    assert ctx.files.write("config", "a.conf", b"x") is True
    before = (cfg / "a.conf").stat().st_mtime_ns
    assert ctx.files.write("config", "a.conf", b"x") is False
    assert (cfg / "a.conf").stat().st_mtime_ns == before
    assert ctx.files.changed == 1
    assert ctx.files.write("config", "a.conf", b"y") is True
    assert ctx.files.changed == 2 and ctx.writes == 2


def test_a_write_is_refused_in_read_only_modes(env):
    ctx, *_ = env
    ctx.mode = "adopt"
    with pytest.raises(ScopeError):
        ctx.files.write("config", "a", b"1")
    assert ctx.files.read("config", "a") is None  # reads still work


def test_render_uses_the_sandbox(env):
    ctx, _, _, cfg = env
    assert ctx.files.render("config", "demo.conf", "demo.conf.j2", port=80) is True
    assert (cfg / "demo.conf").read_text() == "port=80\nname=Demo\n"
    with pytest.raises(RenderError):
        ctx.files.render("config", "x", "demo.conf.j2")  # port is undefined
    ctx.files._templates["evil"] = "{{ ''.__class__.__mro__ }}"
    with pytest.raises(RenderError):
        ctx.files.render("config", "x", "evil")
    with pytest.raises(LookupError):
        ctx.files.render("config", "x", "missing.j2")


@linux
def test_symlinked_dir_and_file_are_refused(env, tmp_path):
    ctx, spy, stack, cfg = env
    outside = tmp_path / "outside"
    outside.mkdir()
    (cfg / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ScopeError):
        ctx.files.write("config", "link/x", b"1")
    with pytest.raises(ScopeError):
        ctx.files.read("config", "link/x")
    assert not (outside / "x").exists()
    (outside / "secret").write_bytes(b"s")
    (stack / "file").symlink_to(outside / "secret")
    with pytest.raises(ScopeError):
        ctx.files.read("stack", "file")
    with pytest.raises(ScopeError):
        ctx.files.write("stack", "file", b"overwritten")
    assert (outside / "secret").read_bytes() == b"s"
    assert spy.rows[-1][0] == "hook.scope_violation"


@linux
def test_a_fifo_or_directory_is_refused_without_blocking(env):
    ctx, spy, stack, cfg = env
    os.mkfifo(cfg / "pipe")
    (cfg / "dir").mkdir()
    for rel in ("pipe", "dir"):
        with pytest.raises(ScopeError):
            ctx.files.read("config", rel)
    with pytest.raises(ScopeError):
        ctx.files.write("config", "pipe", b"1")
    assert stat.S_ISFIFO(os.lstat(cfg / "pipe").st_mode)
    assert spy.rows[-1][0] == "hook.scope_violation"


@linux
def test_modes_as_specified(env):
    ctx, _, stack, cfg = env
    ctx.files.write("config", "d/a.conf", b"1")
    ctx.files.write("config", "d/s.conf", b"2", secret=True)
    ctx.files.write("stack", "d/run.conf", b"3")
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    assert mode(cfg / "d" / "a.conf") == 0o664 and mode(cfg / "d") == 0o775
    assert mode(cfg / "d" / "s.conf") == 0o640
    assert mode(stack / "d" / "run.conf") == 0o640 and mode(stack / "d") == 0o750
    if os.geteuid() == 0:
        assert (cfg / "d" / "a.conf").stat().st_uid == 911
        assert (cfg / "d" / "s.conf").stat().st_uid == 0
        assert (stack / "d" / "run.conf").stat().st_gid == 911


def test_sqlite_query_reads_a_private_copy(env):
    import sqlite3

    ctx, _, _, cfg = env
    con = sqlite3.connect(cfg / "app.db")
    con.execute("CREATE TABLE t (k TEXT, v INTEGER)")
    con.execute("INSERT INTO t VALUES ('a', 1), ('b', 2)")
    con.commit()
    con.close()
    assert ctx.files.sqlite_query("config", "app.db", "SELECT k, v FROM t WHERE v > ?", (1,)) == [("b", 2)]
    for bad in ("DELETE FROM t", "SELECT 1; DROP TABLE t", "PRAGMA user_version=3"):
        with pytest.raises(ScopeError):
            ctx.files.sqlite_query("config", "app.db", bad)
    with pytest.raises(FileNotFoundError):
        ctx.files.sqlite_query("config", "missing.db", "SELECT 1")
    con = sqlite3.connect(cfg / "app.db")
    assert con.execute("SELECT count(*) FROM t").fetchone() == (2,)  # the original is untouched
    con.close()


def test_a_failed_sqlite_select_raises_the_hook_error_not_sqlite3(env):
    """Hooks never import sqlite3; ``sqlite_query`` raises the contract's ``SqliteQueryError`` instead."""
    import sqlite3

    from stackhull.lifecycle.hooks import SqliteQueryError

    ctx, _, _, cfg = env
    sqlite3.connect(cfg / "app.db").close()
    with pytest.raises(SqliteQueryError, match="no such table"):
        ctx.files.sqlite_query("config", "app.db", "SELECT k FROM t")


def test_sqlite_query_is_allowed_in_check_mode(env):
    import sqlite3

    ctx, _, _, cfg = env
    sqlite3.connect(cfg / "x.db").close()
    ctx.mode = "check"
    assert ctx.files.sqlite_query("config", "x.db", "SELECT 1") == [(1,)]


def test_stack_writes_are_listed_so_a_render_keeps_them(env):
    ctx, _, stack, _ = env
    ctx.files.write("stack", "hook/run.sh", b"1")
    ctx.files.write("stack", "hook/run.sh", b"1")  # unchanged: still listed once
    ctx.files.write("config", "c.conf", b"1")
    assert (stack.parent / HOOK_FILES).read_text() == "hook/run.sh\n"


def test_a_rerender_keeps_hook_written_stack_files_and_still_prunes_the_rest(env):
    from stackhull.render.stack import _write_files

    ctx, _, stack, _ = env
    _write_files(stack, {"demo.conf": b"1", "old.conf": b"2"}, 0)
    ctx.files.write("stack", "hook/run.conf", b"hooked")
    _write_files(stack, {"demo.conf": b"1"}, 0)  # the next render no longer lists old.conf
    assert (stack / "hook" / "run.conf").read_bytes() == b"hooked"
    assert (stack / "demo.conf").exists() and not (stack / "old.conf").exists()


def test_a_rerender_does_not_undo_a_hook_rewrite_of_a_rendered_file(env):
    from stackhull.render.stack import _write_files

    ctx, _, stack, _ = env
    _write_files(stack, {"run.sh": b"default\n"}, 0)  # the template's default render lands first
    ctx.files.write("stack", "run.sh", b"hooked\n")
    assert _write_files(stack, {"run.sh": b"default\n"}, 0) is False  # nothing to do: the hook owns the file
    assert (stack / "run.sh").read_bytes() == b"hooked\n"


def test_the_source_root_is_read_only(env, tmp_path):
    ctx, spy, stack, cfg = env
    retained = tmp_path / "old"
    (retained / "server").mkdir(parents=True)
    (retained / "server" / "id").write_bytes(b"k")
    ctx.files = Files(ctx, {"stack": stack, "config": cfg, "source": retained}, {}, {}, 911, 911)
    assert ctx.files.read("source", "server/id") == b"k"
    assert ctx.files.listdir("source", "server") == ["id"] and ctx.files.exists("source", "server/id")
    for call in (
        lambda: ctx.files.write("source", "server/id", b"x"),
        lambda: ctx.files.write("source", "new", b"x"),
        lambda: ctx.files.remove("source", "server/id"),
    ):
        with pytest.raises(ScopeError, match="read-only"):
            call()
    assert (retained / "server" / "id").read_bytes() == b"k" and not (retained / "new").exists()


def test_source_is_refused_when_no_retained_dir_is_given(env):
    ctx, *_ = env
    with pytest.raises(ScopeError):
        ctx.files.read("source", "x")


@linux
def test_a_config_file_mode_is_0660_not_0664_and_an_older_wider_file_is_reset(env):
    """``write(mode=)`` for a config file holding a credential; equal bytes still fix the mode."""
    ctx, *_ , cfg = env
    ini = cfg / "d" / "sab.ini"
    ctx.files.write("config", "d/sab.ini", b"password = x\n", mode=0o660)
    assert stat.S_IMODE(ini.stat().st_mode) == 0o660
    os.chmod(ini, 0o664)  # an install made before the fix
    assert ctx.files.write("config", "d/sab.ini", b"password = x\n", mode=0o660) is True
    assert stat.S_IMODE(ini.stat().st_mode) == 0o660 and ini.read_bytes() == b"password = x\n"
    assert ctx.files.write("config", "d/sab.ini", b"password = x\n", mode=0o660) is False  # then a no-op


@pytest.mark.parametrize("root,mode", [("config", 0o664), ("config", 0o604), ("config", 0o2660), ("stack", 0o660)])
def test_a_mode_outside_the_safe_list_is_refused(env, root, mode):
    ctx, spy, *_ = env
    with pytest.raises(ScopeError):
        ctx.files.write(root, "x.conf", b"1", mode=mode)
    assert spy.rows[-1][0] == "hook.scope_violation"
