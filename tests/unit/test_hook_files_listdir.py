"""``ctx.files.listdir`` is confined to the same two roots as ``read``."""

from __future__ import annotations

import sys

import pytest
from _hook_helpers import make_ctx

from stackhull.lifecycle.hookctx import Files
from stackhull.lifecycle.hooks import ScopeError

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs the dir_fd walk")


@pytest.fixture
def env(tmp_path):
    stack, cfg = tmp_path / "stack", tmp_path / "cfg"
    stack.mkdir()
    cfg.mkdir()
    ctx, spy = make_ctx(mode="adopt")
    ctx.files = Files(ctx, {"stack": stack, "config": cfg}, {}, {}, 911, 911)
    return ctx, spy, stack, cfg


def test_lists_sorted_names_and_works_in_a_read_only_mode(env):
    ctx, _, _, cfg = env
    (cfg / "d").mkdir()
    for n in ("b.sql", "a.sql", "c.txt"):
        (cfg / "d" / n).write_text("x")
    assert ctx.files.listdir("config", "d") == ["a.sql", "b.sql", "c.txt"]


def test_a_missing_directory_or_a_file_is_none(env):
    ctx, _, _, cfg = env
    (cfg / "f").write_text("x")
    assert ctx.files.listdir("config", "nope") is None
    assert ctx.files.listdir("config", "f") is None


@pytest.mark.parametrize("rel", ["..", "../x", "/etc", "a/../..", "a\0b", "", "a\\b"])
def test_paths_outside_the_root_are_refused(env, rel):
    ctx, spy, _, _ = env
    with pytest.raises(ScopeError):
        ctx.files.listdir("config", rel)
    assert spy.rows[-1][0] == "hook.scope_violation"


def test_an_unknown_root_is_refused(env):
    ctx, *_ = env
    with pytest.raises(ScopeError):
        ctx.files.listdir("data", "x")


@linux
def test_a_symlinked_directory_is_refused(env, tmp_path):
    ctx, _, _, cfg = env
    out = tmp_path / "out"
    out.mkdir()
    (out / "secret").write_text("x")
    (cfg / "link").symlink_to(out, target_is_directory=True)
    with pytest.raises(ScopeError):
        ctx.files.listdir("config", "link")
