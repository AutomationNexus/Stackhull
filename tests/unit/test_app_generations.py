"""App generations, migration 2050, the registry's choice and the update block."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from stackhull.apps import generations
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core.db import Database
from stackhull.core.runtime import Runtime
from stackhull.core.settings import Settings, SettingsStore
from stackhull.lifecycle import records
from stackhull.updates import apply, versions

from test_registry import write


@pytest.fixture(scope="module")
def bundled():
    return Registry.load()


class Rt:
    """Runtime-shaped: ``db``, ``registry`` and live ``settings``."""

    def __init__(self, db, registry):
        self.db, self.registry, self._store = db, registry, SettingsStore(db)

    @property
    def settings(self) -> Settings:
        return self._store.load()


@pytest.fixture
def rt(state_dir, bundled):
    db = Database(state_dir.db)
    db.migrate()
    yield Rt(db, bundled)
    db.close()


def install(rt):
    records.upsert_app(rt.db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(rt.db, "stalwart", 1)


def test_migration_2050_adds_the_table_on_an_existing_db(state_dir):
    db = Database(state_dir.db)
    applied = db.migrate()
    assert 2050 in applied
    cols = [r["name"] for r in db.connection().execute("PRAGMA table_info(app_generations)")]
    assert cols == ["app_id", "generation", "changed_at", "job_id"]
    assert db.migrate() == []  # forward-only, idempotent
    db.close()


def test_no_row_means_generation_zero_and_the_row_round_trips(rt):
    assert generations.installed_generation(rt.db, "stalwart") == 0
    generations.set_generation(rt.db, "stalwart", 1, job_id="j1")
    assert generations.installed_generation(rt.db, "stalwart") == 1
    generations.set_generation(rt.db, "stalwart", 0)
    row = rt.db.connection().execute("SELECT * FROM app_generations").fetchone()
    assert (row["generation"], row["job_id"]) == (0, None)


def test_stalwart_ships_generations_zero_and_one(bundled):
    assert bundled.generations_of("stalwart") == (0, 1)
    g0, g1 = bundled.get_generation("stalwart", 0), bundled.get_generation("stalwart", 1)
    assert (g0.generation, g0.containers.main.tag) == (0, "v0.15.5")
    assert (g1.generation, g1.containers.main.tag) == (1, "v1.2.4")
    assert bundled.get("stalwart") is g0  # every existing caller keeps seeing generation 0
    assert bundled.generations_of("plex") == (0,)
    with pytest.raises(RegistryError):
        bundled.get_generation("stalwart", 2)


def test_an_installed_host_with_no_row_stays_on_generation_zero(rt):
    install(rt)
    assert rt.registry.get_generation("stalwart", 0) is generations.manifest_for(rt, "stalwart")
    assert generations.manifest_for(rt, "stalwart").generation == 0  # nothing moves an installed host with no row


def test_the_registry_picks_g1_only_with_a_row(rt):
    install(rt)
    generations.set_generation(rt.db, "stalwart", 1)
    assert generations.manifest_for(rt, "stalwart").generation == 1
    generations.set_generation(rt.db, "stalwart", 7)  # a generation this build does not ship falls back to 0
    assert generations.manifest_for(rt, "stalwart").generation == 0


def test_a_fresh_install_always_takes_g1_with_no_setting(rt):
    assert generations.manifest_for(rt, "stalwart").generation == 1
    assert generations.fresh_generation(rt.registry, "stalwart") == 1
    assert generations.fresh_generation(rt.registry, "plex") == 0  # an app that ships one generation has only 0


def test_an_app_without_a_later_generation_is_unaffected(rt):
    assert generations.manifest_for(rt, "plex") is rt.registry.get("plex")


def test_runtime_exposes_the_lookup(rt):
    assert Runtime.manifest_for(rt, "stalwart").generation == 1  # the method only forwards to the lookup


def test_g1_never_touches_the_015_paths(bundled):
    g1 = bundled.get_generation("stalwart", 1).containers.main
    sources = [(m.kind, getattr(m, "subpath", None), m.target) for m in g1.mounts]
    assert ("config", "g1/etc", "/etc/stalwart") in sources and ("config", "g1/data", "/var/lib/stalwart") in sources
    assert not any(t == "/opt/stalwart" for _k, _s, t in sources)
    assert g1.runs_as == "image"


def test_update_apply_refuses_to_cross_generations_and_shows_the_new_reason(bundled):
    g0 = bundled.get("stalwart").containers.main
    (block,) = g0.update.blocks
    assert "cs app upgrade stalwart" in block.reason
    stub = SimpleNamespace(m=bundled.get("stalwart"), manual=True, ctx=SimpleNamespace(log=lambda *_: None))
    refusals = []

    def refuse(cls, msg):
        refusals.append((cls, msg))
        raise RuntimeError(cls)

    stub._refuse = refuse
    cur = versions.parse("v0.15.5", g0.update.scheme, g0.update.series)
    target = versions.parse("v1.1.1", g0.update.scheme, g0.update.series)
    with pytest.raises(RuntimeError):
        apply._Update._check_blocks(stub, "main", "v1.1.1", cur, target)
    assert refusals[0][0] == "blocked" and "cs app upgrade stalwart" in refusals[0][1]
    near = versions.parse("v0.15.6", g0.update.scheme, g0.update.series)
    apply._Update._check_blocks(stub, "main", "v0.15.6", cur, near)  # a patch inside generation 0 is fine


def test_update_apply_refuses_only_2_0_0_on_generation_1(bundled):
    """The 1.2.0 block is gone (StackHull now runs the role-permission step); 2.0.0 is still refused."""
    g1 = bundled.get_generation("stalwart", 1)
    spec = g1.containers.main.update
    assert [b.from_below for b in spec.blocks] == ["2.0.0"]
    stub = SimpleNamespace(m=g1, manual=True, ctx=SimpleNamespace(log=lambda *_: None))
    refusals = []

    def refuse(cls, msg):
        refusals.append((cls, msg))
        raise RuntimeError(cls)

    stub._refuse = refuse

    def parse(tag):
        return versions.parse(tag, spec.scheme, spec.series)

    def refused(running, offer):
        refusals.clear()
        try:
            apply._Update._check_blocks(stub, "main", offer, parse(running), parse(offer))
        except RuntimeError:
            return refusals[0]
        return None

    for running in ("v1.1.1", "v1.2.0", "v1.2.3"):
        cls, msg = refused(running, "v2.0.0")
        assert cls == "blocked" and "reviewed upgrade path" in msg, running
    for offer in ("v1.1.2", "v1.2.0", "v1.2.3", "v1.2.4"):
        assert refused("v1.1.1", offer) is None, offer
    assert refused("v1.2.3", "v1.2.4") is None


def test_a_generation_file_must_agree_with_its_name(tmp_path):
    write(tmp_path, "web")
    d = tmp_path / "web"
    (d / "app.g1.yml").write_text((d / "app.yml").read_text() + "generation: 2\n")
    with pytest.raises(RegistryError, match="generation must be 1"):
        Registry.load(tmp_path)
    (d / "app.g1.yml").write_text((d / "app.yml").read_text() + "generation: 1\n")
    reg = Registry.load(tmp_path)
    assert reg.generations_of("web") == (0, 1)
    (d / "app.yml").write_text((d / "app.yml").read_text() + "generation: 1\n")
    with pytest.raises(RegistryError, match="generation must be 0"):
        Registry.load(tmp_path)
