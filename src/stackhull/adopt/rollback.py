"""``cs adopt --rollback``: put the predecessor install back exactly as it was (WP-3).

Probe-driven like the apply: renames are undone only when the target paths hold the adoption's
content, the snapshot's database replaces the one the new service touched, and cs.toml is
restored byte-for-byte from the snapshot. The predecessor unit is started again; Stackhull's
unit and /opt/stackhull stay installed but disabled.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from stackhull.adopt import snapshot
from stackhull.adopt.apply import (
    AdoptError,
    Context,
    _link,
    install_from_ledger,
    is_skeleton,
    make_context,
)
from stackhull.adopt.detect import Layout, read_db
from stackhull.adopt.ledger import ROOT, Ledger
from stackhull.core.systemd import Systemd, SystemdError

_SIDE_FILES = ("cs.db-wal", "cs.db-shm", "cs.db-journal")


def _restore_state(ctx: Context) -> None:
    target, source = ctx.layout.target_state, ctx.install.state
    if source.exists() and (not target.exists() or is_skeleton(target)):
        return  # never renamed (the target is only the --no-start skeleton), or already rolled back
    if source.exists():
        raise AdoptError(
            f"both {source} and {target} hold data; the adoption state is ambiguous — inspect both by hand"
        )
    if not target.exists():
        raise AdoptError(f"neither {source} nor {target} exists; there is nothing to restore")
    if not snapshot.complete(ctx.run_dir):
        raise AdoptError(
            f"{target} exists and the snapshot in {ctx.run_dir} is incomplete; refusing to roll "
            "back without a consistent database. Restore it by hand from your own backup"
        )
    ctx.out(f"restoring {target}/cs.db from the snapshot")
    for side in _SIDE_FILES:
        (target / side).unlink(missing_ok=True)
    snapshot.restore_db(ctx.run_dir, target / "cs.db")
    os.rename(target, source)


def _restore_etc(ctx: Context) -> None:
    target, source = ctx.layout.target_etc, ctx.layout.etc
    if source.exists():
        return  # the config never moved (the target still holds the --no-start copy), or is back
    if target.exists():
        os.rename(target, source)
    if snapshot.complete(ctx.run_dir):
        snapshot.restore_etc(ctx.run_dir, source)  # cs.toml byte-for-byte as it was
    elif not source.is_dir():
        raise AdoptError(f"neither {source} nor {target} exists and the snapshot is incomplete")
    prep = ctx.run_dir / "prep-etc"
    if prep.is_dir() and not target.exists():
        shutil.copytree(prep, target, symlinks=True)  # re-arm the --no-start install for a retry
        ctx.out(f"restored the preparatory config at {target}")


def _restore_service(ctx: Context) -> None:
    if not ctx.layout.unit.is_file():
        raise AdoptError(f"the predecessor unit {ctx.layout.unit} is gone; reinstall the predecessor")
    ctx.systemd.enable(ctx.layout.unit_name, now=True)
    if not ctx.health(ctx.install.port):
        raise AdoptError(
            f"the predecessor service did not answer on port {ctx.install.port}; "
            f"check `journalctl -u {ctx.layout.unit_name}`"
        )


def _verify(ctx: Context) -> None:
    try:
        _schema, apps = read_db(ctx.install.state / "cs.db")
    except sqlite3.Error as exc:
        raise AdoptError(f"cannot read the restored database ({type(exc).__name__})") from exc
    want = tuple(ctx.ledger.data["source"].get("apps") or ())
    if tuple(apps) != want:
        raise AdoptError(
            f"the restored database lists {len(apps)} apps, the predecessor listed {len(want)}; "
            "the snapshot may predate an install — inspect `cs apps`"
        )
    ctx.out(f"verified: {len(apps)} apps in the restored database")


def rollback(
    *, layout: Layout = Layout(), root: Path | str = ROOT, systemd: Systemd | None = None,
    health: Callable[[int], bool] | None = None, out: Callable[[str], None] | None = None,
    docker: Any = None,
) -> Ledger:  # fmt: skip
    """Undo the newest (running or applied) adoption run."""
    led = Ledger.newest(root)
    if led is None:
        raise AdoptError("no adoption run found on this host")
    if led.state not in ("running", "applied"):
        raise AdoptError(f"the newest adoption run is {led.state}; nothing to roll back")
    ctx = make_context(layout=layout, install=install_from_ledger(led), ledger=led,
                       systemd=systemd, docker=docker, health=health, out=out)  # fmt: skip
    target_unit = layout.target_unit.name
    with suppress(SystemdError):
        if ctx.systemd.is_active(target_unit):
            ctx.systemd.stop(target_unit)
    with suppress(SystemdError):
        ctx.systemd.disable(target_unit)
    try:
        _restore_state(ctx)
        _restore_etc(ctx)
        _restore_service(ctx)
        _verify(ctx)
    except AdoptError:
        raise
    except Exception as exc:
        raise AdoptError(f"rollback stopped: {type(exc).__name__}; inspect {led.run_dir}") from exc
    _link(layout.bin_cs, str(layout.exec_path))
    if layout.alias.is_symlink():
        _link(layout.alias, str(layout.exec_path))
    for rec in led.data["steps"].values():
        if rec.get("state") in ("running", "done", "failed"):
            rec["state"], rec["error"] = "reverted", None
    led.set_state("rolled_back")
    ctx.out("rolled back: the predecessor is serving again; Stackhull stays installed but disabled")
    return led
