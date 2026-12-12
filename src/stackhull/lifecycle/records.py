"""Reads and writes of the ``apps``, ``deployments`` and ``deployment_files`` tables (ARCH section 4)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from stackhull.apps.registry import Registry
from stackhull.core.db import Database, now_iso
from stackhull.lifecycle.ownership import media_owned
from stackhull.storage.ownership import set_app_dirs_provider


@dataclass(frozen=True)
class AppRecord:
    """One ``apps`` row."""

    id: str
    installed: bool
    manifest_version_installed: int | None
    options: dict[str, Any]
    exposure: str
    auth_mode: str
    auto_update: bool
    # WP-323a: an internal app that keeps the host ports it published before ports followed the exposure (D49, D52)
    publish_legacy: bool = False
    # Phase 4: pinned, notify, safe or manual; ``None`` derives safe/notify from ``auto_update``.
    update_profile: str | None = None


@dataclass(frozen=True)
class DeploymentRecord:
    """One ``deployments`` row."""

    id: int
    app_id: str
    rev: int
    image_refs: dict[str, Any]
    render_hash: str
    status: str


@dataclass(frozen=True)
class FileRecord:
    """One ``deployment_files`` row: a stack file's digest, size and permission bits at harvest."""

    path: str
    sha256: str
    size: int
    mode: int


def replace_deployment_files(db: Database, deployment_id: int, files: Sequence[FileRecord]) -> None:
    """Replace the deployment's per-file baseline in one transaction (an empty sequence clears it)."""
    stamp = now_iso()
    with db.transaction() as conn:
        conn.execute("DELETE FROM deployment_files WHERE deployment_id = ?", (deployment_id,))
        conn.executemany(
            "INSERT INTO deployment_files(deployment_id, path, sha256, size, mode, recorded_at)"
            " VALUES (?,?,?,?,?,?)",
            [(deployment_id, f.path, f.sha256, f.size, f.mode, stamp) for f in files],
        )


def deployment_files(db: Database, deployment_id: int) -> list[FileRecord] | None:
    """Return the deployment's baseline; ``None`` when none was recorded (a deployment from before ADR-099)."""
    rows = db.connection().execute(
        "SELECT path, sha256, size, mode FROM deployment_files WHERE deployment_id = ? ORDER BY path",
        (deployment_id,),
    ).fetchall()
    return [FileRecord(r["path"], r["sha256"], r["size"], r["mode"]) for r in rows] or None


def _app(r: sqlite3.Row) -> AppRecord:
    return AppRecord(
        r["id"], bool(r["installed"]), r["manifest_version_installed"],
        json.loads(r["options_json"]), r["exposure"], r["auth_mode"], bool(r["auto_update"]),
        bool(r["publish_legacy"]), r["update_profile"],
    )  # fmt: skip


def _deployment(r: sqlite3.Row) -> DeploymentRecord:
    return DeploymentRecord(
        r["id"], r["app_id"], r["rev"], json.loads(r["image_refs_json"]),
        r["render_hash"], r["status"],
    )  # fmt: skip


PRIVATE_OPTIONS = ("pcd_state",)  # written by jobs only; no options route accepts them


def get_app(db: Database, app_id: str) -> AppRecord | None:
    """Return the app row, or ``None`` when it was never set up."""
    r = db.connection().execute("SELECT * FROM apps WHERE id = ?", (app_id,)).fetchone()
    return _app(r) if r else None


def installed_apps(db: Database) -> list[str]:
    """Sorted ids of the installed apps."""
    rows = db.connection().execute("SELECT id FROM apps WHERE installed = 1 ORDER BY id")
    return [r["id"] for r in rows]


def upsert_app(
    db: Database, app_id: str, *, options: dict[str, Any], exposure: str, auth_mode: str
) -> None:
    """Create the row, or update options, exposure and auth mode (``installed`` is untouched)."""
    now = now_iso()
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO apps(id, options_json, exposure, auth_mode, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "options_json = excluded.options_json, exposure = excluded.exposure, "
            "auth_mode = excluded.auth_mode, updated_at = excluded.updated_at",
            (app_id, json.dumps(options, sort_keys=True), exposure, auth_mode, now, now),
        )


def set_auto_update(db: Database, app_id: str, value: bool) -> None:
    """Write ``apps.auto_update`` (the install default, or the operator's toggle).

    The stored profile moves with it (safe when on, notify when off), so the two never disagree.
    """
    with db.transaction() as conn:
        conn.execute("UPDATE apps SET auto_update = ?, update_profile = ?, updated_at = ? WHERE id = ?",
                     (int(value), "safe" if value else "notify", now_iso(), app_id))  # fmt: skip


def set_update_profile(db: Database, app_id: str, profile: str) -> None:
    """Write ``apps.update_profile`` and keep ``auto_update`` in step: only ``safe`` turns the schedule on."""
    with db.transaction() as conn:
        conn.execute("UPDATE apps SET update_profile = ?, auto_update = ?, updated_at = ? WHERE id = ?",
                     (profile, int(profile == "safe"), now_iso(), app_id))  # fmt: skip


def set_publish_legacy(db: Database, app_id: str, value: bool) -> None:
    """Write ``apps.publish_legacy``: the grandfather flag of an internal app's host ports (WP-323a, D49).

    A first install clears it before it allocates; ``app.close_ports`` clears it and redeploys; a move clears it,
    so publishing follows the new exposure.
    """
    with db.transaction() as conn:
        conn.execute("UPDATE apps SET publish_legacy = ?, updated_at = ? WHERE id = ?",
                     (int(value), now_iso(), app_id))  # fmt: skip


DESIRED_STATES = ("running", "stopped")
_WANTS_RUNNING = ("SELECT id FROM apps WHERE installed = 1 AND desired_state = 'running' "
                  "ORDER BY id")  # fmt: skip


def set_desired_state(db: Database, app_id: str, value: str) -> None:
    """Write ``apps.desired_state``: the operator's startup intent (ADR-072), never a panel field.

    Written *before* the attempt it describes, so a crash mid-start or mid-stop still leaves the
    intent the operator asked for: ``running`` lets the reconcile retry, ``stopped`` means no path
    may ever start the app again.
    """
    if value not in DESIRED_STATES:
        raise ValueError(f"invalid desired_state {value!r}")
    with db.transaction() as conn:
        conn.execute("UPDATE apps SET desired_state = ?, updated_at = ? WHERE id = ?",
                     (value, now_iso(), app_id))  # fmt: skip


def running_apps(db: Database) -> list[str]:
    """Sorted ids of the installed apps whose recorded intent is exactly ``running``.

    Fail-closed: a missing column (a database that predates migration ``0670``) or any damaged
    value yields no app at all, so it can never cause an autonomous start (R60).
    """
    try:
        rows = db.connection().execute(_WANTS_RUNNING).fetchall()
    except sqlite3.Error:
        return []
    return [r["id"] for r in rows]


def wants_running(db: Database, app_id: str) -> bool:
    """Return whether ``app_id`` is installed and recorded as ``running``; anything else is False."""
    try:
        row = db.connection().execute(
            "SELECT installed, desired_state FROM apps WHERE id = ?", (app_id,)
        ).fetchone()
    except sqlite3.Error:
        return False
    return bool(row) and bool(row["installed"]) and row["desired_state"] == "running"


def _set_installed(conn: sqlite3.Connection, app_id: str, installed: int, version: int | None):
    cur = conn.execute(
        "UPDATE apps SET installed = ?, manifest_version_installed = ?, updated_at = ? "
        "WHERE id = ?",
        (installed, version, now_iso(), app_id),
    )
    if cur.rowcount != 1:
        raise KeyError(f"unknown app {app_id!r}")


def drop_option(db: Database, app_id: str, key: str) -> None:
    """Remove one key from the app's stored options (a no-op when the row or the key is absent)."""
    rec = get_app(db, app_id)
    if rec is not None and key in rec.options:
        upsert_app(db, app_id, options={k: v for k, v in rec.options.items() if k != key},
                   exposure=rec.exposure, auth_mode=rec.auth_mode)  # fmt: skip


def mark_installed(db: Database, app_id: str, manifest_version: int) -> None:
    """Record the app as installed at ``manifest_version``."""
    with db.transaction() as conn:
        _set_installed(conn, app_id, 1, manifest_version)


def mark_removed(db: Database, app_id: str) -> None:
    """Clear ``installed``; the active deployment becomes ``superseded``. The row is kept.

    The config-root mount choice (ADR-084) dies with the install: a later reinstall must opt in again.
    """
    with db.transaction() as conn:
        _set_installed(conn, app_id, 0, None)
        conn.execute(
            "UPDATE deployments SET status = 'superseded' WHERE app_id = ? AND status = 'active'",
            (app_id,),
        )
    drop_option(db, app_id, "workspace_configs")


def next_rev(db: Database, app_id: str) -> int:
    """Return the next free ``rev`` (revs are never reused, failed ones included)."""
    r = db.connection().execute(
        "SELECT COALESCE(MAX(rev), 0) + 1 AS n FROM deployments WHERE app_id = ?", (app_id,)
    ).fetchone()
    return int(r["n"])


def insert_deployment(
    db: Database, app_id: str, *, rev: int | None = None, status: str = "pending",
    image_refs: dict[str, Any], render_hash: str,
) -> int:  # fmt: skip
    """Insert a deployment (default ``pending``, next ``rev``) and return its id."""
    with db.transaction() as conn:
        cur = conn.execute(
            "INSERT INTO deployments(app_id, rev, image_refs_json, render_hash, status, "
            "created_at) VALUES (?,?,?,?,?,?)",
            (
                app_id, next_rev(db, app_id) if rev is None else rev,
                json.dumps(image_refs, sort_keys=True), render_hash, status, now_iso(),
            ),
        )  # fmt: skip
        return int(cur.lastrowid)


def activate(db: Database, deployment_id: int) -> None:
    """Make a deployment ``active`` and supersede the previous active one, atomically."""
    with db.transaction() as conn:
        row = conn.execute(
            "SELECT app_id FROM deployments WHERE id = ?", (deployment_id,)
        ).fetchone()
        if row is None:
            raise KeyError(f"unknown deployment {deployment_id}")
        conn.execute(
            "UPDATE deployments SET status = 'superseded' "
            "WHERE app_id = ? AND status = 'active' AND id != ?",
            (row["app_id"], deployment_id),
        )
        conn.execute("UPDATE deployments SET status = 'active' WHERE id = ?", (deployment_id,))


def fail(db: Database, deployment_id: int) -> None:
    """Mark a deployment ``failed``; the previous active one is left alone."""
    with db.transaction() as conn:
        conn.execute("UPDATE deployments SET status = 'failed' WHERE id = ?", (deployment_id,))


def set_snapshot(db: Database, deployment_id: int, path: str | None) -> None:
    """Point a deployment at its update snapshot dir (``None`` once pruned)."""
    with db.transaction() as conn:
        conn.execute("UPDATE deployments SET snapshot_path = ? WHERE id = ?", (path, deployment_id))


def mark_rolled_back(db: Database, deployment_id: int) -> None:
    """Mark an update attempt ``rolled_back``; the previous deployment stays ``active``."""
    with db.transaction() as conn:
        conn.execute("UPDATE deployments SET status = 'rolled_back' WHERE id = ?", (deployment_id,))


def active_deployment(db: Database, app_id: str) -> DeploymentRecord | None:
    """Return the app active deployment, if any."""
    r = db.connection().execute(
        "SELECT * FROM deployments WHERE app_id = ? AND status = 'active'", (app_id,)
    ).fetchone()
    return _deployment(r) if r else None


def app_config_dirs(db: Database, registry: Registry) -> list[str]:
    """Config dir names of installed apps whose main container runs as ``puid:pgid`` (WP-07's provider).

    The main container decides, as it does for the dir's owner at deploy (``redeploy``): a root app with a
    ``uid`` sidecar (trawl, WP-99) writes its config as root, so it is not walked; nor is a main container
    with an explicit ``owner`` (Stalwart generation 1, WP-278: ``ownership.media_owned``). Part b binds the
    arguments and passes the result to ``set_app_dirs_provider``.
    """
    from stackhull.apps.generations import installed_manifest  # generations imports records

    dirs = []
    for app_id in installed_apps(db):
        try:
            m = installed_manifest(db, registry, app_id)  # the recorded generation's main container (D32)
        except ValueError:  # an installed row for a manifest this build no longer ships
            continue
        if media_owned(m):  # the deploy owner rule (WP-278): an explicit owner is never walked
            dirs.append(m.name)
    return sorted(dirs)


def register_providers(db: Database, registry: Registry) -> None:
    """Bind ``app_config_dirs`` to WP-07's ownership provider (WP-09's ``open_runtime`` calls it)."""
    set_app_dirs_provider(lambda: app_config_dirs(db, registry))
