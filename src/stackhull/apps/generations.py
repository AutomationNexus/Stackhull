"""Which generation of an app's manifest a host runs (migration 2050).

An app may ship ``app.g<N>.yml`` next to ``app.yml`` (generation 0). A host with no ``app_generations`` row runs
generation 0, so an installed host never moves on its own; a later generation is chosen by a job that writes the
row, or by a fresh install, which always takes the newest shipped generation (amended 2026-11-22, every app).
"""

from __future__ import annotations

import sqlite3
from typing import Any

from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import Registry
from stackhull.core.db import Database, now_iso
from stackhull.lifecycle import records

def _no_schema(exc: BaseException) -> bool:
    """Tell a fake db (no ``connection``) or one older than migration 2050; any other db error re-raises."""
    return isinstance(exc, AttributeError) or (
        isinstance(exc, sqlite3.OperationalError) and "no such table" in str(exc)
    )


def installed_generation(db: Database, app_id: str) -> int:
    """Return the recorded generation; no row means 0 (so does no usable db, or a db older than migration 2050)."""
    try:
        row = db.connection().execute("SELECT generation FROM app_generations WHERE app_id = ?", (app_id,)).fetchone()
    except (AttributeError, sqlite3.OperationalError) as exc:
        if not _no_schema(exc):
            raise
        return 0
    return int(row["generation"]) if row else 0


def _shipped(registry: Any, app_id: str) -> list[int]:
    """Return the generations the registry ships; a registry without the notion ships only generation 0."""
    fn = getattr(registry, "generations_of", None)
    return list(fn(app_id)) if fn else [0]


def _has_row(db: Any, app_id: str) -> bool:
    try:
        return bool(db.connection().execute("SELECT 1 FROM app_generations WHERE app_id = ?", (app_id,)).fetchone())
    except (AttributeError, sqlite3.OperationalError) as exc:
        if not _no_schema(exc):
            raise
        return False


def set_generation(db: Database, app_id: str, generation: int, *, job_id: str | None = None) -> None:
    """Record the generation an app now runs."""
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO app_generations(app_id, generation, changed_at, job_id) VALUES (?,?,?,?) "
            "ON CONFLICT(app_id) DO UPDATE SET generation=excluded.generation, "
            "changed_at=excluded.changed_at, job_id=excluded.job_id",
            (app_id, generation, now_iso(), job_id),
        )


def fresh_generation(registry: Registry, app_id: str) -> int:
    """Return the generation a fresh install takes: the newest one the registry ships for the app."""
    return max(registry.generations_of(app_id))


def clear_generation(db: Database, app_id: str) -> None:
    """Delete the recorded generation (no row means generation 0 for an installed app, the fresh-install pick if not)."""
    with db.transaction() as conn:
        conn.execute("DELETE FROM app_generations WHERE app_id = ?", (app_id,))


def pin_fresh_generation(rt: Any, app_id: str) -> bool:
    """Record the generation a fresh install takes, once: a later change of the setting never moves it.

    Nothing is written for an app that ships one generation, for an installed app, when a row exists already, or
    when generation 0 is chosen. Returns True only when this call wrote the row (a failed install may clear it).
    """
    registry: Registry = rt.registry
    if len(registry.generations_of(app_id)) == 1:
        return False
    rec = records.get_app(rt.db, app_id)
    if rec is not None and rec.installed:
        return False
    if rt.db.connection().execute("SELECT 1 FROM app_generations WHERE app_id = ?", (app_id,)).fetchone():
        return False
    if n := fresh_generation(registry, app_id):
        set_generation(rt.db, app_id, n)
        return True
    return False


def generation_for(rt: Any, app_id: str) -> int:
    """Return the generation ``app_id`` runs here: the recorded one, else (never installed) the fresh-install pick.

    An installed app with no row is generation 0, whatever the fresh-install pick. The pending pick of a fresh install is
    counted, so a hook and the manifest agree before the install is marked done.
    """
    registry: Registry = rt.registry
    if len(_shipped(registry, app_id)) < 2:
        return 0
    try:
        rec = records.get_app(rt.db, app_id)
    except (AttributeError, sqlite3.OperationalError) as exc:
        if not _no_schema(exc):
            raise
        return 0  # no usable db (a fake, or one older than the schema): generation 0
    if rec is not None and rec.installed:
        return installed_generation(rt.db, app_id)
    if _has_row(rt.db, app_id):
        return installed_generation(rt.db, app_id)
    return fresh_generation(registry, app_id)


def installed_manifest(db: Database, registry: Registry, app_id: str) -> AppManifest:
    """Return the manifest of an INSTALLED app: its recorded generation (no row is 0), else generation 0."""
    n = installed_generation(db, app_id)
    return registry.get_generation(app_id, n) if n and n in _shipped(registry, app_id) else registry.get(app_id)


def manifest_for(rt: Any, app_id: str) -> AppManifest:
    """Return the manifest ``app_id`` runs here (see ``generation_for``).

    A recorded generation the registry no longer ships falls back to 0 rather than failing every caller.
    """
    registry: Registry = rt.registry
    n = generation_for(rt, app_id)
    return registry.get_generation(app_id, n) if n and n in _shipped(registry, app_id) else registry.get(app_id)
