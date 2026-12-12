"""WP-233a: the generation-upgrade provider conformance recorder.

Every registered provider gets a harness here (invariant 9) and each harness is held to the framework's safety
invariants through the real ``app.generation_upgrade`` job: 1 operator only and never queued by automation,
2 a pinned snapshot before the first stop or write, 4 an exact rollback before the cutover and a restore only
after it, 5 the generation row flips only at the cutover and is cleared on every rollback, 6 the from-generation
manifest blocks ``update.apply`` at the provider's bound.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

# the Stalwart fake controller (tests/unit is on sys.path via the contract conftest)
from test_stalwart_upgrade_job import Ctx, bundled, env  # noqa: F401  (fixtures)

from stackhull.apps import generation_upgrade as gu
from stackhull.apps import generations
from stackhull.apps.generation_upgrade import UpgradeRefused
from stackhull.apps.generation_upgrade import job as gjob
from stackhull.apps.stalwart_upgrade import steps
from stackhull.core.db import now_iso
from stackhull.updates import versions

SRC = Path(__file__).parents[2] / "src" / "stackhull"


def _run(box, action="upgrade", actor="operator"):
    """Queue one job row with ``actor`` and run the framework job on it; return (ctx, error)."""
    params = {"app": "stalwart", "to_generation": 1, "action": action}
    with box.rt.db.transaction() as conn:
        job_id = conn.execute(
            "INSERT INTO jobs(kind, app_id, params_json, status, created_at, started_at, actor, log_path) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (gu.KIND, "stalwart", json.dumps(params), "running", now_iso(), now_iso(), actor, "/logs/x.log"),
        ).lastrowid
    ctx = Ctx(box.rt)
    ctx.job_id = job_id
    try:
        gjob._job(ctx, params)
    except BaseException as exc:  # returned to the test
        return ctx, exc
    return ctx, None


def _stalwart(box):
    """The Stalwart harness: how to drive it and where its recorded calls are."""
    return SimpleNamespace(
        run=lambda **kw: _run(box, **kw),
        calls=lambda: [c[0] for c in box.calls],
        gen_at=lambda: [(c[0], c[2]) for c in box.calls if len(c) == 3 and c[1] == "stalwart"],
        fault_before_cutover=lambda: box.faults.__setitem__("dump", RuntimeError("boom before the cutover")),
        fault_after_cutover=lambda: setattr(box, "problems", ["accounts: 1 on 1.x, 2 on 0.15"]),
        tree=lambda: steps.tree_hash(box.live, content=True),
        tidy=lambda: shutil.rmtree(box.live / "g1", ignore_errors=True),
        snapshot="snapshot", stops=("stop", "redeploy", "start"), restore="restore",
    )  # fmt: skip


HARNESSES = {("stalwart", 0): _stalwart}


@pytest.fixture
def harness(env):  # noqa: F811 - the Stalwart fixture
    return HARNESSES[("stalwart", 0)](env), env


def test_every_registered_provider_has_a_harness_invariant_9():
    shipped = {(p.app, p.from_generation) for p in gu.providers()}
    assert shipped == set(HARNESSES) == {("stalwart", 0)}


def test_every_provider_tells_the_operator_what_it_keeps_loses_and_warns_about():
    for p in gu.providers():
        assert p.keeps and p.loses and p.rollback_warning.strip(), p.app
        assert all(n.strip() for n in (*p.keeps, *p.loses, *p.notes)), p.app
        assert not p.notes_url or gu.valid_url(p.notes_url), p.app


@pytest.mark.parametrize("url", ["http://example.com/x", "https://example.com/a b", "https://", "ftp://example.com",
                                 "https://example.com/" + "a" * 200])
def test_a_provider_refuses_a_bad_notes_url(url):
    from dataclasses import replace

    base = gu.providers()[0]
    with pytest.raises(ValueError, match="notes_url"):
        replace(base, notes_url=url)
    assert replace(base, notes_url="https://example.com/notes").notes_url == "https://example.com/notes"


# -- invariant 1: manual only -------------------------------------------------------------------------------


_NAMES = re.compile(r"\b(gu|su|generation_upgrade|stalwart_upgrade)\.KIND\b|['\"]app\.generation_upgrade['\"]"
                    r"|import KIND\b")  # fmt: skip


def test_only_an_api_router_submits_the_kind_invariant_1():
    submitters, scheduled = [], []
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if not _NAMES.search(text):
            continue
        rel = path.relative_to(SRC).as_posix()
        if re.search(r"\.submit\(\s*(gu\.|su\.)?KIND\b", text) and "generation_upgrade" in text:
            submitters.append(rel)
        if "scheduler.register" in text:
            scheduled.append(rel)
    assert submitters == ["api/routers/generation_upgrade.py"] and scheduled == []  # the stalwart aliases share it
    for where in ("updates", "dns", "certs", "backups", "lifecycle", "migrate", "net", "notify"):
        assert not any(_NAMES.search(p.read_text(encoding="utf-8")) for p in (SRC / where).rglob("*.py")), where
    assert not _NAMES.search((SRC / "api" / "routers" / "self_update.py").read_text(encoding="utf-8"))


@pytest.mark.parametrize("actor", ["scheduler", "system"])
@pytest.mark.parametrize("action", list(gu.ACTIONS))
def test_a_non_operator_job_is_refused_before_anything_runs_invariant_1(harness, actor, action):
    h, box = harness
    _ctx, exc = h.run(action=action, actor=actor)
    assert isinstance(exc, UpgradeRefused) and exc.code == "not_operator"
    assert h.calls() == [] and box.rt.docker.calls == []


# -- invariants 2 and 5 on the happy path ----------------------------------------------------------------------


def test_the_snapshot_comes_first_and_the_generation_flips_only_at_the_cutover_invariants_2_5(harness):
    h, box = harness
    ctx, exc = h.run()
    assert exc is None, "\n".join(ctx.lines)
    seq = h.calls()
    assert seq[0] == h.snapshot and box.calls[0][2] is True  # pinned
    assert all(seq.index(h.snapshot) < i for i, c in enumerate(seq) if c in h.stops)
    gens = h.gen_at()
    assert [g for c, g in gens if c != "redeploy"] == [0] * (len(gens) - 1)  # 0 until the cutover
    assert gens[-1] == ("redeploy", 1) and generations.installed_generation(box.rt.db, "stalwart") == 1


# -- invariants 4 and 5 on both rollbacks ----------------------------------------------------------------------


def test_a_fault_before_the_cutover_rolls_back_exactly_invariants_4_5(harness):
    h, box = harness
    before = h.tree()
    h.fault_before_cutover()
    _ctx, exc = h.run()
    assert exc is not None and h.restore not in h.calls()
    h.tidy()
    assert h.tree() == before
    assert generations.installed_generation(box.rt.db, "stalwart") == 0 and not generations._has_row(box.rt.db, "stalwart")


def test_a_fault_after_the_cutover_restores_and_clears_the_generation_invariants_4_5(harness):
    h, box = harness
    h.fault_after_cutover()
    ctx, exc = h.run()
    assert exc is not None and h.restore in h.calls()
    assert generations.installed_generation(box.rt.db, "stalwart") == 0 and not generations._has_row(box.rt.db, "stalwart")
    assert "lost" in "\n".join(ctx.lines)


def test_an_operator_rollback_after_done_restores_and_clears_the_generation_invariants_4_5(harness):
    h, box = harness
    assert h.run()[1] is None
    box.calls.clear()
    ctx, exc = h.run(action="rollback")
    assert exc is None, "\n".join(ctx.lines)
    assert h.restore in h.calls() and not generations._has_row(box.rt.db, "stalwart")


# -- invariant 6: the from-generation manifest blocks update.apply at the bound --------------------------------


@pytest.mark.parametrize("key", sorted(HARNESSES))
def test_the_from_generation_manifest_blocks_updates_at_the_provider_bound_invariant_6(bundled, key):  # noqa: F811
    p = gu.provider_for(*key)
    frm = bundled.get_generation(p.app, p.from_generation)
    to = bundled.get_generation(p.app, p.to_generation)
    main = frm.containers.main
    assert main.update is not None
    assert p.update_blocks in [b.from_below for b in main.update.blocks]
    bound = versions.parse_bound(p.update_blocks, main.update.scheme)
    assert versions.parse(main.tag, main.update.scheme, main.update.series).key < bound.key  # the from-gen is below it
    to_main = to.containers.main
    assert versions.parse(to_main.tag, main.update.scheme, main.update.series).key >= bound.key  # the to-gen is past it
