"""Step 7a, the change list and the ``on_change`` hook."""

from __future__ import annotations

import gzip
import json
import os
import stat
import sys
from types import SimpleNamespace

import pytest
from _cutover_helpers import build_world

from stackhull.core.jobs import JobCancelled
from stackhull.migrate import cutover
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s07a_ownership as s7a
from stackhull.storage import ownership

posix = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux dir_fd and modes")


def lines(run_dir):
    with gzip.open(run_dir / s7a.CHANGE_LIST, "rt", encoding="utf-8") as fh:
        return [json.loads(x) for x in fh]


def walk_values(node):
    """Yield every dict key and every scalar value in a parsed ledger."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k
            yield from walk_values(v)
    elif isinstance(node, (list, tuple, set)):
        for v in node:
            yield from walk_values(v)
    else:
        yield node


def changing(paths, old=(0, 0)):
    """A fake ``apply`` that reports every ``paths`` entry through ``on_change``."""

    def apply(roots, uid, gid, *, on_change=None, **kw):
        for p in paths:
            on_change(os.path.join(str(roots[0]), p), *old)
        return SimpleNamespace(seen=len(paths) + 2, changed=len(paths), vanished=0, skipped_mounts=1)

    return apply


def test_7a_runs_before_cutover_while_v1_runs(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()
    seen = []
    real_stop = x.docker.v1_stop
    x.docker.v1_stop = lambda n, **k: seen.append(("stop", n)) or real_stop(n, **k)
    monkeypatch.setattr(ownership, "apply", lambda roots, *a, **k: seen.append(("chown", x.docker.containers["Alpha"].status, str(roots[0]))) or changing([])(roots, *a, **k))
    s7a.STEP.do(x.env)
    cutover.cutover(x.env, x.app)
    assert seen[0] == ("chown", "running", str(tmp_path / "data"))
    assert seen.index(("stop", "Alpha")) > 0
    assert x.led.data["ownership"]["data_root:7a"]["roots"] == 1
    assert "alpha:7a" in x.led.data["ownership"] and "alpha:topup" in x.led.data["ownership"]


def test_topup_runs_after_the_v1_stop(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    for verb in ("v1_stop", "v1_remove"):
        real = getattr(x.docker, verb)
        monkeypatch.setattr(x.docker, verb, lambda n, _r=real, _v=verb, **k: x.events.append((_v, n)) or _r(n, **k))
    cutover.cutover(x.env, x.app)
    marks = [e for e in x.events if e[0] in ("pass", "v1_stop", "v1_remove")]
    assert marks == [("pass", "alpha:7a"), ("v1_stop", "Alpha"), ("pass", "alpha:topup"), ("v1_remove", "Alpha")]


def test_change_list_written_counts_in_ledger(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setattr(ownership, "apply", changing(["a", os.path.join("zz_secret_dir", "zz_leaf")], old=(1000, 1001)))
    s7a.STEP.do(x.env)
    rows = lines(x.led.run_dir)
    assert [(r["path"], r["uid"], r["gid"]) for r in rows] == [("a", 1000, 1001), (os.path.join("zz_secret_dir", "zz_leaf"), 1000, 1001)]
    assert {r["root"] for r in rows} == {str(data)}
    entry = x.led.data["ownership"]["data_root:7a"]
    assert entry == {"roots": 1, "seen": 4, "changed": 2, "vanished": 0, "skipped_mounts": 1}
    leaves = list(walk_values(x.led.data))  # every key and value of the parsed ledger
    assert not [v for v in leaves if isinstance(v, str) and ("zz_secret_dir" in v or "zz_leaf" in v)]
    assert 1001 not in leaves  # the old gid stays in the change list only
    if sys.platform.startswith("linux"):
        assert stat.S_IMODE((x.led.run_dir / s7a.CHANGE_LIST).stat().st_mode) == 0o600


def test_passes_append_to_one_change_list(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()
    monkeypatch.setattr(ownership, "apply", changing(["a"]))
    s7a.run_pass(x.env, "one", [tmp_path / "data"])
    s7a.run_pass(x.env, "two", [tmp_path / "data", tmp_path / "data", tmp_path / "missing"])
    assert len(lines(x.led.run_dir)) == 2
    assert x.led.data["ownership"]["two"]["roots"] == 1  # duplicate and missing roots dropped


def test_7a_cancel_and_resume(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()

    def cancelled(roots, *a, **k):
        raise ownership.OwnershipCancelled

    monkeypatch.setattr(ownership, "apply", cancelled)
    x.ctx.steps.append("stop")
    x.ctx.cancel_on = "stop"
    with pytest.raises(JobCancelled):
        s7a.STEP.do(x.env)
    x.ctx.cancel_on = None
    monkeypatch.setattr(ownership, "apply", changing(["a"]))
    s7a.STEP.do(x.env)
    assert x.led.data["ownership"]["data_root:7a"]["changed"] == 1


def test_cancel_token_reflects_check_cancel(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    tok = s7a._Token(x.ctx)
    assert tok.cancelled is False
    x.ctx.steps.append("stop")
    x.ctx.cancel_on = "stop"
    assert tok.cancelled is True


def test_root_squash_stops_the_step_with_a_hint(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    (tmp_path / "data").mkdir()

    def squash(roots, *a, **k):
        raise ownership.RootSquashError("squashed")

    monkeypatch.setattr(ownership, "apply", squash)
    with pytest.raises(StepError) as e:
        s7a.STEP.do(x.env)
    assert e.value.code == "root_squash"
    assert ownership.SQUASH_HINT in x.ctx.lines


def test_no_data_root_in_the_plan_is_logged(life, tmp_path, monkeypatch):
    x = build_world(life, tmp_path, monkeypatch)
    x.env.plan["settings"].pop("data_root")
    s7a.STEP.do(x.env)
    assert any("no data_root" in line for line in x.ctx.lines)


@posix
def test_on_change_fires_once_per_chowned_entry_with_the_old_owner(tmp_path):
    from test_ownership import Fake

    root = tmp_path / "root"
    (root / "d").mkdir(parents=True)
    (root / "d" / "f").write_text("x")
    fake, got = Fake(), []
    own_wrong = ownership._wrong
    ownership._wrong = fake.wrong
    try:
        ownership.apply([root], 4242, 4243, checkpoint_dir=tmp_path / "ck", chown=fake,
                        on_change=lambda p, u, g: got.append((os.path.relpath(p, root), u, g)))  # fmt: skip
    finally:
        ownership._wrong = own_wrong
    assert sorted(g[0] for g in got) == sorted(os.path.relpath(p, root) for p in fake.calls)
    assert all(g[1:] == (os.getuid(), os.getgid()) for g in got)
