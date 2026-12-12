"""Callers that read an INSTALLED app's manifest follow its recorded generation.

A host on Stalwart generation 1 must not be judged by the generation-0 manifest: its owner list, its update
blocks and its update source come from ``app.g1.yml``.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from stackhull.apps.generations import set_generation
from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.lifecycle import records
from stackhull.updates import apply, check
from stackhull.updates import policy as update_policy
from stackhull.updates import versions


@pytest.fixture
def rt(state_dir):
    db = Database(state_dir.db)
    db.migrate()
    records.upsert_app(db, "stalwart", options={}, exposure="lan", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    yield SimpleNamespace(db=db, registry=Registry.load())
    db.close()


def test_app_config_dirs_follows_the_installed_generation(rt):
    assert records.app_config_dirs(rt.db, rt.registry) == ["Stalwart"]  # generation 0 runs as a uid
    set_generation(rt.db, "stalwart", 1)
    assert records.app_config_dirs(rt.db, rt.registry) == []  # generation 1 runs as the image's own user


def blocked(rt, offer):
    """Run the update step's block check on a bare ``_Update`` bound to ``rt``."""
    upd = apply._Update.__new__(apply._Update)
    upd.rt = rt
    upd.m = apply.manifest_for(rt, "stalwart")
    refusals = []
    upd._refuse = lambda kind, msg: refusals.append(kind)
    spec = upd.m.all_containers["main"].update
    cur, target = (versions.parse(t, spec.scheme, spec.series) for t in ("v0.15.5", offer))
    upd._check_blocks("main", offer, cur, target)
    return bool(refusals)


def test_the_update_blocks_are_the_installed_generations(rt):
    assert blocked(rt, "v0.16.0")  # generation 0: a one-way migration sits at 0.16.0
    set_generation(rt.db, "stalwart", 1)
    assert not blocked(rt, "v0.16.0")  # generation 1 blocks at 2.0.0 instead


def test_update_source_and_policy_read_the_installed_generation(rt):
    ref = {"repo": "x/y", "tag": "t", "v1": True}
    assert update_policy.update_source(rt, "stalwart", "main", ref) == ("stalwartlabs/stalwart", "v0.15.5")
    set_generation(rt.db, "stalwart", 1)
    assert update_policy.update_source(rt, "stalwart", "main", ref) == ("stalwartlabs/stalwart", "v1.2.4")


def test_the_floating_tag_check_reads_the_installed_generation(rt):
    set_generation(rt.db, "stalwart", 1)
    assert apply.manifest_for(rt, "stalwart").containers.main.tag == "v1.2.4"
    assert check.manifest_for(rt, "stalwart").containers.main.tag == "v1.2.4"
    assert apply.floating_tag(rt, "stalwart", "main", "latest")
    assert not apply.floating_tag(rt, "stalwart", "main", "v1.2.4")
