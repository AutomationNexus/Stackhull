"""``run_pass`` chowns each per-app root itself, never ``data_root`` or a symlink."""

from __future__ import annotations

import gzip
import json
import os
import sys

import pytest
from _cutover_helpers import build_world

from stackhull.migrate import dryrun
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s07a_ownership as s7a
from stackhull.storage import ownership

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd and lchown")
REAL_APPLY = ownership.apply


def lines(run_dir):
    """Return the change list's rows."""
    path = run_dir / s7a.CHANGE_LIST
    if not path.exists():
        return []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(x) for x in fh]


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    """A cutover world with the real ``ownership.apply`` and a recording ``os.chown`` (tests are not root)."""
    x = build_world(life, tmp_path, monkeypatch)
    monkeypatch.setattr(ownership, "apply", REAL_APPLY)
    x.chowned = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid, *, dir_fd=None, follow_symlinks=True: x.chowned.append((path, dir_fd, follow_symlinks)))
    return x


def test_a_root_owned_mount_root_is_chowned_and_listed(world, tmp_path):
    root = tmp_path / "cfg" / "CrossSeed" / "config"
    root.mkdir(parents=True)
    (root / "config.js").write_text("x", encoding="utf-8")
    s7a.run_pass(world.env, "crossseed:7a", [root])
    assert (str(root), None, False) in world.chowned
    assert ("config.js", ) == tuple(p for p, fd, _ in world.chowned if fd is not None)
    rows = lines(world.led.run_dir)
    assert {"root": str(root), "path": ".", "uid": os.getuid(), "gid": os.getgid()} in rows
    assert world.led.data["ownership"]["crossseed:7a"]["changed"] == 2


def test_a_symlinked_root_is_never_followed(world, tmp_path):
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "f").write_text("x", encoding="utf-8")
    link = tmp_path / "linkroot"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(StepError, match="ownership_root"):
        s7a.run_pass(world.env, "alpha:7a", [link])
    assert world.chowned == []


def test_a_second_pass_changes_nothing(world, tmp_path, monkeypatch):
    root = tmp_path / "appcfg"
    (root / "sub").mkdir(parents=True)
    s7a.run_pass(world.env, "alpha:7a", [root])
    first = len(lines(world.led.run_dir))
    assert first == 2
    monkeypatch.setattr(s7a, "TARGET_OWNER", (os.getuid(), os.getgid()))  # the tree as the first pass left it
    world.chowned.clear()
    s7a.run_pass(world.env, "alpha:topup", [root])
    assert world.chowned == [] and len(lines(world.led.run_dir)) == first
    assert world.led.data["ownership"]["alpha:topup"]["changed"] == 0


def test_data_root_and_config_root_keep_their_top_dir(world, tmp_path):
    data, cfg = tmp_path / "data", tmp_path / "cfgroot"
    (data / "media").mkdir(parents=True)
    cfg.mkdir()
    world.env.plan["settings"]["config_root"] = str(cfg)
    s7a.STEP.do(world.env)
    s7a.run_pass(world.env, "7b", [data, cfg])
    assert all(not (fd is None and p in (str(data), str(cfg))) for p, fd, _ in world.chowned)
    assert {r["path"] for r in lines(world.led.run_dir)} == {"media"}


def test_the_scan_counts_the_root_only_when_asked(tmp_path):
    root = tmp_path / "r"
    (root / "a").mkdir(parents=True)
    plain = ownership.scan([root], 911, 911)
    top = ownership.scan([root], 911, 911, include_root=True)
    assert (plain.entries, plain.wrong) == (1, 1)
    assert (top.entries, top.wrong) == (2, 2) and str(root) in top.roots[0].samples


def test_the_dry_run_counts_a_mounted_config_dir_as_apply_chowns_it(tmp_path):
    top, data = tmp_path / "CrossSeed", tmp_path / "data"
    (top / "x").mkdir(parents=True)
    data.mkdir()
    probes = dryrun.Probes()
    rows = dryrun.owner_scan([("data", data, False), ("crossseed", top, True)], probes)
    assert [(r["label"], r["entries"], r["wrong"]) for r in rows] == [("data", 0, 0), ("crossseed", 2, 2)]
    applied = REAL_APPLY([top], 911, 911, checkpoint_dir=tmp_path / "ck", chown=lambda *a, **k: None, include_root=True)
    assert applied.changed == rows[1]["wrong"]
