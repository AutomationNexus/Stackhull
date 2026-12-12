"""``ctx.files.remove`` is confined like ``write`` and keeps ``.hook-files`` honest."""

from __future__ import annotations

import sys

import pytest
from _hook_helpers import make_ctx

from stackhull.lifecycle.hookctx import HOOK_FILES, Files
from stackhull.lifecycle.hooks import ScopeError

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs the dir_fd walk")


def _env(tmp_path, mode="install"):
    stack, cfg = tmp_path / "stacks" / "demo" / "files", tmp_path / "cfg"
    stack.mkdir(parents=True)
    cfg.mkdir()
    ctx, spy = make_ctx(mode=mode)
    ctx.files = Files(ctx, {"stack": stack, "config": cfg}, {}, {}, 911, 911)
    return ctx, spy, stack, cfg


@pytest.fixture
def env(tmp_path):
    return _env(tmp_path)


@pytest.mark.parametrize("rel", ["../x", "a/../../x", "/etc/passwd", "a\0b", "", "a//b", "..", "C:\\x"])
def test_paths_are_confined(env, rel):
    ctx, spy, _, _ = env
    with pytest.raises(ScopeError):
        ctx.files.remove("config", rel)
    assert spy.rows[-1][0] == "hook.scope_violation"


def test_an_unknown_root_is_refused(env):
    ctx, *_ = env
    with pytest.raises(ScopeError):
        ctx.files.remove("data", "x")


def test_removes_a_file_and_counts_the_change(env):
    ctx, _, _, cfg = env
    (cfg / "d").mkdir()
    (cfg / "d" / "f.json").write_text("{}")
    assert ctx.files.remove("config", "d/f.json") is True
    assert not (cfg / "d" / "f.json").exists()
    assert ctx.files.changed == 1


def test_an_absent_file_is_false_and_not_a_change(env):
    ctx, *_ = env
    assert ctx.files.remove("config", "nope.json") is False
    assert ctx.files.remove("config", "no/dir/nope.json") is False
    assert ctx.files.changed == 0


@pytest.mark.parametrize("mode", ["adopt", "check"])
def test_refused_in_a_read_only_mode(tmp_path, mode):
    ctx, _, _, cfg = _env(tmp_path, mode)
    (cfg / "f").write_text("1")
    with pytest.raises(ScopeError):
        ctx.files.remove("config", "f")
    assert (cfg / "f").exists()


def test_a_removed_stack_file_leaves_the_hook_files_list(env):
    ctx, _, stack, _ = env
    ctx.files.write("stack", "a.sh", b"1")
    ctx.files.write("stack", "b.sh", b"1")
    assert ctx.files.remove("stack", "a.sh") is True
    assert (stack.parent / HOOK_FILES).read_text() == "b.sh\n"
    assert ctx.files.remove("stack", "b.sh") is True
    assert (stack.parent / HOOK_FILES).read_text() == ""


def test_a_config_removal_leaves_the_stack_list_alone(env):
    ctx, _, stack, cfg = env
    ctx.files.write("stack", "a.sh", b"1")
    ctx.files.write("config", "a.sh", b"1")
    ctx.files.remove("config", "a.sh")
    assert (stack.parent / HOOK_FILES).read_text() == "a.sh\n"


@linux
def test_a_symlink_is_refused_not_followed(env, tmp_path):
    ctx, _, _, cfg = env
    outside = tmp_path / "outside"
    outside.write_text("keep")
    (cfg / "link").symlink_to(outside)
    with pytest.raises(ScopeError):
        ctx.files.remove("config", "link")
    assert outside.read_text() == "keep"
    (cfg / "dirlink").symlink_to(tmp_path)
    with pytest.raises(ScopeError):
        ctx.files.remove("config", "dirlink/outside")
    assert outside.exists()


@linux
def test_a_directory_is_not_removed(env):
    ctx, _, _, cfg = env
    (cfg / "d").mkdir()
    with pytest.raises(ScopeError):
        ctx.files.remove("config", "d")
