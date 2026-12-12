"""Step 7a, the first ownership pass.

This step chowns ``data_root`` to 911:911 while v1 still runs as root, so there is no downtime. The
per-app passes (config dir plus ``mount_sources`` paths and the config top dir itself; then the
top-up after the v1 stop) run
inside step 5 through ``run_pass``, which step 7b reuses. Every chowned entry is streamed into
``<run>/ownership-paths.jsonl.gz`` (0600) with its previous owner for a manual revert; the ledger
keeps counts only. There is no undo: 911:911 files work under v1's root containers.
"""

from __future__ import annotations

import gzip
import json
import os
from collections.abc import Iterable
from pathlib import Path

from stackhull.core.jobs import JobCancelled
from stackhull.migrate.apply import Env, Step, StepError
from stackhull.migrate.dryrun import TARGET_OWNER, operator_tops
from stackhull.storage import ownership

CHANGE_LIST = "ownership-paths.jsonl.gz"


class _Token:
    """Adapt the job's ``check_cancel`` to the ownership walker's cancel token."""

    def __init__(self, ctx) -> None:
        self.ctx = ctx

    @property
    def cancelled(self) -> bool:
        try:
            self.ctx.check_cancel()
        except JobCancelled:
            return True
        return False


def run_pass(env: Env, label: str, roots: Iterable[Path | str], tops: Iterable[Path | str] = ()) -> None:
    """Chown the existing ``roots`` to 911:911, append the change list and record counts under ``label``.

    A per-app root (a config dir or ``mount_sources`` path) is chowned itself too, with its old
    owner listed as path ``"."``; ``data_root`` and ``config_root`` keep their top dir.
    Each of ``tops`` (an app's config top dir, ``dryrun.pass_roots``) is chowned itself only, listed
    the same way.
    """
    uid, gid = TARGET_OWNER
    found = [(Path(r), True) for r in dict.fromkeys(map(str, roots)) if Path(r).is_dir()]
    found += [(Path(t), False) for t in dict.fromkeys(map(str, tops)) if Path(t).is_dir()]
    keep = operator_tops(env.plan.get("settings") or {})
    seen = changed = vanished = skipped = 0
    fd = os.open(env.ledger.run_dir / CHANGE_LIST, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "ab") as raw, gzip.GzipFile(fileobj=raw, mode="ab") as out:
        for root, walk in found:
            def note(path: str, old_uid: int, old_gid: int, root: Path = root) -> None:
                rel = os.path.relpath(path, root)
                line = {"root": str(root), "path": rel, "uid": old_uid, "gid": old_gid}
                out.write(json.dumps(line).encode() + b"\n")

            try:
                rep = ownership.apply(
                    [root], uid, gid, cancel=_Token(env.ctx), checkpoint_dir=env.ledger.run_dir / "ownership",
                    on_change=note, include_root=os.path.normpath(str(root)) not in keep, walk=walk,
                )  # fmt: skip
            except ownership.OwnershipCancelled:
                env.ctx.check_cancel()
                raise
            except ownership.PathEscapeError as exc:
                env.ctx.log(f"ownership {label}: {exc}")
                raise StepError("ownership_root") from None
            except ownership.RootSquashError:
                env.ctx.log(ownership.SQUASH_HINT)
                raise StepError("root_squash") from None
            seen, changed, vanished, skipped = (
                seen + rep.seen, changed + rep.changed, vanished + rep.vanished, skipped + rep.skipped_mounts,
            )  # fmt: skip
    env.ledger.data["ownership"][label] = {
        "roots": len(found), "seen": seen, "changed": changed, "vanished": vanished, "skipped_mounts": skipped,
    }  # fmt: skip
    env.ledger.save()
    env.ctx.log(f"ownership {label}: {changed} changed of {seen} entries in {len(found)} roots")


def do(env: Env) -> None:
    """Run the long ``data_root`` pass."""
    data_root = (env.plan.get("settings") or {}).get("data_root")
    if data_root:
        run_pass(env, "data_root:7a", [data_root])
    else:
        env.ctx.log("ownership: the plan has no data_root")


STEP = Step("s7a", "ownership pass over the data root", do)
