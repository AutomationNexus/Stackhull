"""The update transaction (ARCH section 15, D21, ADR-010): pull, snapshot, recreate, gate, roll back.

One ``update.apply`` job per app, under ``network`` + ``app:<id>`` (the render re-allocates the
app's ports, as a redeploy does). Nothing changes before the pull has succeeded; from ``compose
up`` on the job is not cancellable, so a rollback always completes. The ``pending`` deployment row
is the crash journal that ``recover_interrupted`` reads after a restart.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from stackhull.apps.generations import manifest_for
from stackhull.backups import restore, run
from stackhull.core import activity, safecopy
from stackhull.core.atomic import atomic_write
from stackhull.core.db import now_iso
from stackhull.core.jobs import JobCancelled, JobContext, register_kind
from stackhull.core.paths import ensure_dir
from stackhull.core.redaction import redact
from stackhull.core.scheduler import Daily
from stackhull.core.settings import parse_window
from stackhull.docker.controller import ProjectName
from stackhull.docker.images import HELPER_IMAGES
from stackhull.docker.registry_client import RegistryError, write_docker_config
from stackhull.lifecycle import alloc, records, redeploy, stack_net, stackfiles, vpn_listeners
from stackhull.lifecycle import pcd_check
from stackhull.lifecycle.health import HealthGateFailed, container_name, health_gate, namespace_gone
from stackhull.lifecycle.hookctx import run_phase
from stackhull.lifecycle.order import start_order
from stackhull.links import reconcile
from stackhull.notify import emit
from stackhull.updates import check, series, versions
from stackhull.updates.policy import above_ceiling, effective_auto_update, follows_release, update_source

log = logging.getLogger(__name__)

KIND = "update.apply"
ROLLBACK = "update.rollback"
KEEP = 3  # newest snapshot dirs kept per app, plus the rollback source if older
QUARANTINE_BASE = 15  # minutes; doubles per failure
QUARANTINE_MAX = 24 * 60
SOURCES = ("applied", "rollback_failed")  # snapshot outcomes a rollback may always use
# an update the manager died in (``interrupted``), or died in while putting the old version back (``rolling_back``):
# a rollback source, and the Needs attention item, only while ``_still_open`` holds
OPEN = ("interrupted", "rolling_back")
# job kinds whose success since an interruption settles it: the app was redeployed or rolled back. A backup
# restore is not here: it puts back the config only, never the stack on disk or the images.
SETTLES = ("app.redeploy", ROLLBACK)


def _now() -> datetime:
    return datetime.now(UTC)  # tests replace this clock


class UpdateFailed(Exception):  # the job's failure message, shown to the operator
    """The update did not apply; the message is safe to show. ``resync``: the config changed back."""

    def __init__(self, message: str, *, resync: bool = False) -> None:
        super().__init__(message)
        self.resync = resync


class Refused(UpdateFailed):  # the job's failure message
    """A version move the rules forbid (WP-208); nothing changed.

    ``error_class``, like a ``RegistryError``'s: ``downgrade_refused`` (lower than the running version), ``blocked`` (at or past a manifest block),
    ``major_requires_allow`` (a manual major apply without ``allow_major``), ``untested_requires_allow`` (a manual
    move above the tested ceiling without ``allow_untested``, WP-349) or ``unverified_version`` (a manual
    move of an unidentified floating tag onto the pin's track without ``allow_major``: it may be a downgrade).
    """

    def __init__(self, error_class: str, message: str) -> None:
        super().__init__(f"{error_class}: {message}")
        self.error_class = error_class


def major_reason(tag: str) -> str:
    """Return the note of a scheduled run that leaves a major offer for a manual apply."""
    return f"major_requires_allow: {tag} is a major update; apply it by hand"


def untested_reason(tag: str, ceiling: str | None = None) -> str:
    """Return the note of a scheduled run that leaves a release above the tested ceiling for a manual apply."""
    tested = f" ({ceiling})" if ceiling else ""
    return f"untested_requires_allow: {tag} is above the version Stackhull has tested{tested}; apply it by hand"


def held_reason(tag: str) -> str:
    """Return the note of a scheduled run that leaves a held offer alone."""
    return f"held: {tag} is held; only a manual apply takes it"


def note_skip(rt: Any, app_id: str, key: str, tag: str | None, reason: str, actor: str, job: int | None = None) -> None:
    """Write an ``update.skipped`` row unless the container's latest note is the same tag and reason.

    Only this container's rows count (an app-wide ``update.applied`` resets it).
    """
    for r in rt.db.connection().execute(
        "SELECT action, detail_json FROM activity WHERE target = ? AND action IN ('update.skipped', 'update.applied')"
        " ORDER BY id DESC", (app_id,)):  # fmt: skip
        if r["action"] == "update.applied":
            break
        d = json.loads(r["detail_json"])
        if d.get("container") == key:
            if d.get("reason") == reason and d.get("tag") == tag:
                return
            break
    activity.record(rt.db, actor=actor, action="update.skipped", target=app_id,
                    detail={"job": job, "container": key, "tag": tag, "reason": reason})  # fmt: skip


class _Skip(Exception):
    """A scheduled run leaves one container's version offer alone (stale, blocked, a downgrade)."""


class _Step(Exception):
    """A failure with an error class (``pull``, ``snapshot``, ``render``, ``recreate``, ``health``)."""

    def __init__(self, cls: str, message: str) -> None:
        super().__init__(message)
        self.cls = cls


def _copy_tree(src: Path, dst: Path) -> None:
    """Copy a tree keeping modes, mtimes and (where permitted) owners; symlinks stay links."""
    shutil.copytree(src, dst, symlinks=True)
    if os.name != "posix":
        return
    for root, dirs, files in os.walk(src):
        for name in (".", *dirs, *files):
            s = Path(root) / name
            with contextlib.suppress(OSError):
                st = s.lstat()
                os.lchown(dst / s.relative_to(src), st.st_uid, st.st_gid)


def _read(snap: Path) -> dict[str, Any]:
    return json.loads((snap / "snapshot.json").read_text(encoding="utf-8"))


def _set_outcome(snap: Path, outcome: str, **extra: Any) -> None:
    atomic_write(snap / "snapshot.json", json.dumps({**_read(snap), **extra, "outcome": outcome}, indent=1).encode())


class _Update:
    """State of one app's transaction."""

    def __init__(self, ctx: JobContext, app_id: str, manual: bool, actor: str, allow_major: bool = False,
                 allow_untested: bool = False, versions_only: bool = False) -> None:
        self.ctx, self.rt, self.id, self.manual, self.actor = ctx, ctx.runtime, app_id, manual, actor
        self.allow_major = manual and allow_major  # a major is never applied by the schedule
        self.allow_untested = manual and allow_untested  # nor a release above the tested ceiling (WP-349)
        self.versions_only = versions_only  # ``--all --safe``: a safe version offer only, never a digest-only move
        self.untested: dict[str, dict[str, str]] = {}  # key -> the acknowledged move above the ceiling
        self.tags: dict[str, tuple[str, str]] = {}  # key -> old tag, new tag (a version update, WP-208)
        self.m = manifest_for(self.rt, app_id)  # the installed generation's pins and blocks (D32)
        self.app = records.get_app(self.rt.db, app_id)
        self.active = records.active_deployment(self.rt.db, app_id)
        self.stack = self.rt.paths.stacks / app_id
        self.snap = self.rt.paths.root / "snapshots" / app_id / str(ctx.job_id)
        self.sel: dict[str, tuple[str, str, str, str]] = {}  # key -> repo, tag, old digest, new digest
        self.started = False
        self.until: datetime | None = None  # a scheduled run starts nothing after the window closes

    # -- bookkeeping

    def _emit(self, event: str, **fields: Any) -> None:
        self.ctx.emitted.add(event)
        try:
            emit(event, job_id=self.ctx.job_id, app=self.id, **fields)
        except Exception:
            log.exception("%s sink failed", event)

    def _done(self, action: str, **detail: Any) -> None:
        activity.record(self.rt.db, actor=self.actor, action=action, target=self.id,
                        detail={"job": self.ctx.job_id, **detail})  # fmt: skip

    def _note_skip(self, key: str, tag: str | None, reason: str) -> None:
        """Record a scheduled run's skipped version move, so the Updates page can show it (WP-209, N8)."""
        note_skip(self.rt, self.id, key, tag, reason, self.actor, self.ctx.job_id)

    def _digests(self) -> dict[str, dict[str, str]]:
        return {k: {"old": o, "new": n} for k, (_r, _t, o, n) in self.sel.items()}

    def _tag_detail(self) -> dict[str, Any]:
        """Return the activity detail of a version update (only when a tag moved: older entries keep their shape)."""
        return {"tags": {k: {"old": o, "new": n} for k, (o, n) in self.tags.items()}} if self.tags else {}

    def _mark(self, result: str) -> None:
        with self.rt.db.transaction() as conn:
            for key in self.sel:
                conn.execute("UPDATE updates SET last_result = ? WHERE app_id = ? AND container = ?",
                             (result, self.id, key))  # fmt: skip

    def _quarantine(self) -> None:
        """Back the app off after a scheduled failure: 15 min doubling, capped at 24 h."""
        if self.manual:
            return
        db = self.rt.db.connection()
        row = db.execute("SELECT MAX(fail_count) AS n FROM updates WHERE app_id = ?", (self.id,)).fetchone()
        n = int(row["n"] or 0) + 1
        until = _now() + timedelta(minutes=min(QUARANTINE_MAX, QUARANTINE_BASE * 2 ** min(n - 1, 12)))
        with self.rt.db.transaction() as conn:
            conn.execute("UPDATE updates SET fail_count = ?, quarantined_until = ? WHERE app_id = ?",
                         (n, until.isoformat(timespec="seconds").replace("+00:00", "Z"), self.id))  # fmt: skip

    def _quarantined(self) -> str | None:
        rows = self.rt.db.connection().execute(
            "SELECT MAX(quarantined_until) AS q FROM updates WHERE app_id = ?", (self.id,)).fetchone()
        q = rows["q"]
        return q if q and datetime.fromisoformat(q) > _now() else None

    # -- steps 0 and 1

    def _select(self) -> tuple[dict[str, tuple[str, str, str, str]], list[str]]:
        """Return the containers to update and the failed registry checks (each also kept as the row's result)."""
        client, limited, sel, failed = check.make_client(self.rt), set(), {}, []
        rows = {r["container"]: r for r in self.rt.db.connection().execute(
            "SELECT container, tag, current_digest, held_digest, available_tag, skipped_tag, held_tag, untested_tag"
            " FROM updates WHERE app_id = ?",
            (self.id,))}  # fmt: skip
        held = {k: r["held_digest"] for k, r in rows.items()}
        for key, ref in self.active.image_refs.items():
            spec = self.m.all_containers.get(key)
            if spec is not None and spec.follows is not None:
                continue  # WP-271: it moves with the container it follows, in the pass after this loop
            (repo, tag), pinned = update_source(self.rt, self.id, key, ref), ref["digest"]  # WP-116: v1 repo -> manifest
            if follows_release(f"{repo}:{tag}"):  # S15: helper images are never updated here
                continue
            self._key, self._offer = key, None  # for the activity notes of this container
            try:
                to = self._version_target(key, tag, pinned, rows.get(key))
            except _Skip as skip:  # a scheduled run: the version move waits; its running tag's digest still applies
                self.ctx.log(f"{key}: version update skipped ({skip})")
                self._note_skip(key, (rows.get(key) or {"available_tag": None})["available_tag"], str(skip))
                to = None
            if to is None and self.versions_only:
                continue  # --all --safe never moves an image on its digest alone
            if to is not None:
                r = check.head(client, self.id, key, repo, to, pinned, limited)  # the digest, just before the pull
                if r.result.startswith("error:"):
                    failed.append(f"{key}: registry check of {to} failed ({r.result})")
                    self.ctx.log(failed[-1])
                    continue
                digest = r.available_digest or pinned  # the same image under a newer tag still moves the label
                if self.manual or digest != held.get(key):  # a digest rolled back by hand: only a manual update
                    sel[key], self.tags[key] = (repo, to, pinned, digest), (tag, to)
                    continue
                self.ctx.log(f"{key}: {to} was rolled back by hand; only a manual update applies it")
            r = check.head(client, self.id, key, repo, tag, pinned, limited)
            if r.result.startswith("error:"):
                failed.append(f"{key}: registry check failed ({r.result})")
                self.ctx.log(failed[-1])
                with self.rt.db.transaction() as conn:  # the badge stays: only the check's result changes
                    conn.execute("UPDATE updates SET last_result = ? WHERE app_id = ? AND container = ?",
                                 (r.result, self.id, key))  # fmt: skip
            if r.result != "available":
                continue
            if not self.manual and r.available_digest == held.get(key):  # the operator rolled this one back
                self.ctx.log(f"{key}: {r.available_digest} was rolled back by hand; only a manual update applies it")
                continue
            if floating_tag(self.rt, self.id, key, tag):  # R5: `latest` on a new digest may be a new major
                if not self.manual:
                    self.ctx.log(f"{key}: {tag} has a new digest; a floating tag moves only through its version "
                                 "offer or a manual update")  # fmt: skip
                    continue
                found = self._floating_digest_ok(client, key, repo, tag, pinned, r.available_digest, rows.get(key),
                                                 limited)  # fmt: skip
                sel[key], self.tags[key] = (repo, found, pinned, r.available_digest), (tag, found)  # labelled
                continue
            if self.manual or effective_auto_update(self.rt, self.id, key):
                sel[key] = (repo, tag, pinned, r.available_digest)
        self._follow(sel, failed, client, limited, held)
        return sel, failed

    def _follow(self, sel: dict[str, tuple[str, str, str, str]], failed: list[str], client: Any,
                limited: set[str], held: dict[str, Any]) -> None:  # fmt: skip
        """Select each ``follows`` sidecar at the tag its container is moving to (WP-271).

        Immich's machine-learning image must run the server's release. It is pulled and recreated in the same
        transaction, so a failed update rolls both back together and they never drift. Only a container that
        actually moves is followed; its own offer is never used. The follower's own series and blocks are still
        honoured: a release they refuse drops the pair rather than force it.
        """
        for key, ref in self.active.image_refs.items():
            spec = self.m.all_containers.get(key)
            if spec is None or spec.follows is None or spec.follows not in sel:
                continue
            (repo, _tag), pinned = update_source(self.rt, self.id, key, ref), ref["digest"]
            tag = sel[spec.follows][1]  # the tag the followed container will run after this update
            if not self._follower_allows(key, tag):
                self._drop(sel, spec.follows)  # the pair never drifts: neither moves this run
                continue
            r = check.head(client, self.id, key, repo, tag, pinned, limited)
            if r.result.startswith("error:"):
                failed.append(f"{key}: registry check of {tag} failed ({r.result})")
                self.ctx.log(failed[-1])
                self._drop(sel, spec.follows)  # the pair never drifts: neither moves this run
                continue
            digest = r.available_digest or pinned
            if r.result != "available" and tag == ref["tag"]:
                continue  # the followed container only had a digest change, and this image did not
            if not self.manual and digest == held.get(key):
                self.ctx.log(f"{key}: {digest} was rolled back by hand; only a manual update applies it")
                self._drop(sel, spec.follows)
                continue
            sel[key] = (repo, tag, pinned, digest)
            if tag != ref["tag"]:
                self.tags[key] = (ref["tag"], tag)

    def _follower_allows(self, key: str, tag: str) -> bool:
        """Whether the follower's own ``series`` and ``blocks`` accept ``tag``; report and return ``False`` if not.

        The registry pin already proves the two tags are one release (manifest validation), so a refusal here is a
        policy the follower declared for releases after its pin. Nothing is forced: the followed container stays too.
        """
        u = self.m.all_containers[key].update
        target = versions.parse(tag, u.scheme, u.series)
        if target is None:
            self.ctx.log(f"{key}: {tag} is outside its series; it and the container it follows stay this run")
            return False
        for block in u.blocks:
            bound = versions.parse_bound(block.from_below, u.scheme)
            if bound and bound.key <= target.key:
                self.ctx.log(f"{key}: {tag} is at or past {block.from_below} ({block.reason}); it and the container "
                             "it follows stay this run")  # fmt: skip
                return False
        return True

    def _drop(self, sel: dict[str, tuple[str, str, str, str]], key: str) -> None:
        """Take a container and every container that follows it out of this run (WP-271).

        Dropping only ``key`` would apply a follower alone when a second follower fails, which is the drift this
        feature exists to prevent; a follower dropped on its own takes the container it follows with it.
        """
        victims = [key] + sorted(k for k, spec in self.m.all_containers.items() if spec.follows == key)
        for victim in victims:
            if sel.pop(victim, None) is None:
                continue
            self.tags.pop(victim, None)
            if victim == key:
                self.ctx.log(f"{key}: not moved this run; every container that follows it moves in the same "
                             "transaction")  # fmt: skip
            else:
                self.ctx.log(f"{victim}: not moved this run; it follows {key}")

    def _floating_digest_ok(self, client: Any, key: str, repo: str, tag: str, pinned: str, new: str, row: Any,
                            limited: set[str]) -> str:  # fmt: skip
        """Return the release a floating tag's new digest is, refusing unless it is a known release short of a block.

        The new digest is matched to a release the way the check identifies a running one (``series.head_order``,
        at most 5 ``HEAD``s). The floor is the running release (the check's digest match, the row's ``tag``); when
        that is unknown, the pin. A release below the floor is a downgrade (refused); above it, no block may lie
        between the floor and it, and a major needs ``allow_major``.
        """
        u = self.m.all_containers[key].update
        pin = versions.parse(self.m.all_containers[key].tag, u.scheme, u.series)
        try:
            listing = client.list_tags(repo).tags
        except RegistryError:
            listing = []
        found = None
        for v in series.head_order(listing, pin, u) if pin else []:
            h = check.head(client, self.id, key, repo, v.tag, new, limited)
            if h.result == "up_to_date":
                found = v
                break
            if h.result == "error:rate_limited":
                break
        if found is None:
            self._refuse("unidentified", f"{key}: the new {tag} digest matches no release in the series; "
                                         "apply its version offer instead")  # fmt: skip
        cur = None
        if row and row["tag"] != tag and row["current_digest"] == pinned:
            cur = versions.parse(row["tag"] or "", u.scheme, u.series)
        if found.key < (cur or pin).key:
            running = f"the running {cur.tag}" if cur else f"the pin {pin.tag} (the running {tag} is unidentified)"
            self._refuse("downgrade_refused", f"{key}: the new {tag} digest is {found.tag}, older than {running}")
        cur = cur or pin
        if found.key == cur.key:
            return found.tag
        self._check_blocks(key, f"{tag} ({found.tag})", cur, found)
        self._check_ceiling(key, tag, f"{tag} ({found.tag})", cur, found,
                            major=versions.bump(cur, found, u.bump) == "major")  # fmt: skip
        if versions.bump(cur, found, u.bump) == "major" and not self.allow_major:
            self._refuse("major_requires_allow", f"{key}: the new {tag} digest is {found.tag}, a major update; "
                                                 "apply it with allow_major")  # fmt: skip
        return found.tag

    def _refuse(self, error_class: str, message: str) -> None:
        """Refuse the whole manual job; a scheduled run only skips the container (``_Skip``)."""
        if not self.manual:
            raise _Skip(f"{error_class}: {message}")
        self.ctx.log(f"refused ({error_class}): {message}")
        self._done("update.refused", error=error_class, message=message,
                   container=getattr(self, "_key", None), tag=getattr(self, "_offer", None))  # fmt: skip
        raise Refused(error_class, message)

    def _version_target(self, key: str, running: str, pinned: str, row: Any) -> str | None:
        """Return the newer tag to move ``key`` to, or ``None`` for the digest check of its running tag (WP-208).

        Only a container whose manifest has an ``update:`` block and whose row holds an offer. A skipped offer is
        never applied; a held one (rolled back by hand) only by hand, and a rollback that clears ``available_tag``
        leaves ``held_tag`` as the offer a manual job takes; a major only by hand with ``allow_major``; a schedule
        needs the auto-update toggle and applies patch and minor only. A target below the running version,
        at or past a block, or a major without ``allow_major`` refuses a manual job; a scheduled run skips the
        container's version move (``_Skip``). A running tag outside the series (``latest``) counts as the release
        its digest matched (the row's ``tag``, ``series._track``); unmatched, its move onto the catalog pin's track
        is applied by hand only.
        """
        spec = self.m.all_containers.get(key)
        u, offer = (spec.update if spec else None), (row["available_tag"] if row else None)
        if u is None:
            return None
        if not offer and self.manual and row is not None and row["held_tag"]:
            offer = row["held_tag"]  # R3: a manual apply re-takes the version rolled back from, before any check

        cur = versions.parse(running, u.scheme, u.series)
        if cur is None and row and row["tag"] != running and row["current_digest"] == pinned:
            cur = versions.parse(row["tag"] or "", u.scheme, u.series)  # the floating tag's release, by digest
        if self.allow_untested and row and row["untested_tag"]:  # WP-349: the acknowledged move to the untested release
            top = versions.parse(row["untested_tag"], u.scheme, u.series)
            low = versions.parse(offer, u.scheme, u.series) if offer else None
            # only a release strictly above what runs (a stale offer a floating move passed is never adopted)
            if top is not None and (low is None or top.key > low.key) and (cur is None or top.key > cur.key):
                offer = row["untested_tag"]
        if not offer:
            return None
        self._offer = offer
        if offer == row["skipped_tag"] or (offer == row["held_tag"] and not self.manual):
            self.ctx.log(f"{key}: {offer} is {'skipped' if offer == row['skipped_tag'] else 'held'}; not applied")
            if offer != row["skipped_tag"]:
                self._note_skip(key, offer, held_reason(offer))
            return None
        target, pin = versions.parse(offer, u.scheme, u.series), versions.parse(spec.tag, u.scheme, u.series)
        if cur is None:
            return self._track_target(key, running, offer, target, pin)
        if target is None:
            self.ctx.log(f"{key}: {offer} is outside the series; not applied")
            return None
        if target.key < cur.key:
            self._refuse("downgrade_refused", f"{key}: {offer} is older than the running {running}")
        if target.key == cur.key:
            return None
        self._check_blocks(key, offer, cur, target)
        self._check_ceiling(key, running, offer, cur, target,
                            major=versions.bump(cur, target, u.bump) == "major")  # fmt: skip
        if versions.bump(cur, target, u.bump) == "major":
            if not self.manual:
                self.ctx.log(f"{key}: {offer} is a major update; only a manual apply with allow_major applies it")
                self._note_skip(key, offer, major_reason(offer))
                return None
            if not self.allow_major:
                self._refuse("major_requires_allow", f"{key}: {offer} is a major update; apply it with allow_major")
        elif not self.manual and not effective_auto_update(self.rt, self.id, key):
            return None
        return offer

    def _track_target(self, key: str, running: str, offer: str, target: Any, pin: Any) -> str | None:
        """Move an unidentified floating tag onto the catalog pin's track: by hand only, never past a block or below it."""
        if target is None or pin is None or target.key < pin.key:
            self.ctx.log(f"{key}: {offer} is not on the catalog pin's track for the running {running}; not applied")
            return None
        self._check_blocks(key, offer, pin, target)
        u = self.m.all_containers[key].update
        self._check_ceiling(key, running, offer, pin, target, major=versions.bump(pin, target, u.bump) == "major")
        if not self.manual:
            self.ctx.log(f"{key}: the running {running} matched no release; only a manual apply moves it to {offer}")
            return None
        u = self.m.all_containers[key].update
        if versions.bump(pin, target, u.bump) == "major" and not self.allow_major:
            self._refuse("major_requires_allow", f"{key}: {offer} is a major above the pin; apply it with allow_major")
        if not self.allow_major:  # WP-205 R1: no floor is known, so the move may be a downgrade; confirm it
            self._refuse("unverified_version", f"{key}: the running {running} could not be identified, so {offer} "
                                               "may be older than what runs now; apply it with allow_major")  # fmt: skip
        return offer

    def _check_blocks(self, key: str, offer: str, cur: Any, target: Any) -> None:
        u = self.m.all_containers[key].update
        for block in u.blocks:
            bound = versions.parse_bound(block.from_below, u.scheme)
            if bound and cur.key < bound.key <= target.key:
                self._refuse("blocked", f"{key}: {offer} is at or past {block.from_below} ({block.reason})")

    def _check_ceiling(self, key: str, running: str, offer: str, cur: Any, target: Any, *, major: bool) -> None:
        """Refuse a move above the container's tested ceiling unless acknowledged (WP-349); run after ``_check_blocks``.

        A target at or below ``cur`` is never judged (a host above the ceiling is not refused for where it is).
        A manual job needs ``allow_untested`` (and ``allow_major`` for a major, both named); a schedule skips.
        An acknowledged move is recorded for the ``update.applied`` detail.
        """
        u = self.m.all_containers[key].update
        ceiling = series.ceiling_of(u)
        if ceiling is None or target.key <= cur.key or versions.within_ceiling(target, ceiling):
            return
        if not self.manual:
            self._refuse("untested_requires_allow", untested_reason(offer, u.ceiling).split(": ", 1)[1])
        if not self.allow_untested:
            need = "allow_untested and allow_major" if major and not self.allow_major else "allow_untested"
            self._refuse("untested_requires_allow", f"{key}: {offer} is above the version Stackhull has "
                                                    f"tested ({u.ceiling}); apply it with {need}")  # fmt: skip
        self.untested[key] = {"container": key, "from": running, "to": offer, "ceiling": u.ceiling or ""}

    def _pull(self) -> None:
        write_docker_config(self.rt.settings, self.rt.secrets, self.rt.paths)
        for key, (repo, _tag, _old, new) in self.sel.items():
            self.ctx.step(f"pull {key}")
            res = self.rt.docker.pull_image(f"{repo}@{new}", on_line=self.ctx.log)
            if not res.ok:
                raise _Step("pull", f"pulling {key} failed: {redact(' '.join(res.output_tail[-1:]))}")

    # -- step 2: snapshot

    def _snapshot(self) -> None:
        ensure_dir(self.rt.paths.root / "snapshots")
        ensure_dir(self.snap.parent)
        ensure_dir(self.snap)
        _copy_tree(self.stack, self.snap / "stack")
        base, manifest, present = run._app_base(self.rt, self.id)
        config = None
        if present:
            res = run._archive_app(self.ctx, self.rt, self.id, self.snap, base, manifest, [], None)
            os.replace(res.path, self.snap / "config.tar.gz")
            os.chmod(self.snap / "config.tar.gz", 0o600)
            (self.snap / "apps").rmdir()
            config = {"sha256": res.sha256, "excludes": run.app_excludes(self.rt, self.id, base, manifest)}
        atomic_write(self.snap / "snapshot.json", json.dumps({
            "job_id": self.ctx.job_id, "source_rev": self.active.rev, "render_hash": self.active.render_hash,
            "image_refs": self.active.image_refs, "outcome": "pending", "config": config,
            "created_at": now_iso(),
        }, indent=1).encode())  # fmt: skip

    # -- step 3: render

    def _render(self) -> None:
        from stackhull.lifecycle import shared_vpn  # shared_vpn imports redeploy

        if shared_vpn.member_pending(self.rt, self.id):  # only the app's own job runs reconcile (ADR-074)
            raise _Step("render", f"redeploy {self.id} first: its shared-VPN change is pending")
        try:
            plan = alloc.allocate_app(self.rt, self.m, self.app.options, self.app.exposure)
        except alloc.AllocationError as exc:
            raise _Step("render", str(exc)) from None
        _sw, dep_id = redeploy._prepare(self.ctx, self.m, self.app, self.active, plan,
                                        {k: v[3] for k, v in self.sel.items()},
                                        tags=self._render_tags())  # fmt: skip
        self.dep_id = dep_id
        records.set_snapshot(self.rt.db, dep_id, str(self.snap))

    def _render_tags(self) -> dict[str, str]:
        """Return the tag each selected container with an ``update:`` block was pulled under (WP-208).

        A version update names its new tag; a digest update keeps the running tag, which can differ from the
        manifest's pin after an earlier version update. A container without an ``update:`` block is not named, so
        its ref keeps today's rule (the manifest's tag).
        """
        specs = self.m.all_containers
        return {k: v[1] for k, v in self.sel.items() if k in specs and specs[k].update is not None}

    def _put_stack(self) -> None:
        """Replace ``stacks/<app>/`` with the snapshot copy."""
        tmp = self.stack.with_name(f".cs-roll-{self.id}-{self.ctx.job_id}")
        shutil.rmtree(tmp, ignore_errors=True)
        _copy_tree(self.snap / "stack", tmp)
        shutil.rmtree(self.stack, ignore_errors=True)
        os.rename(tmp, self.stack)

    def _undo_pre(self) -> None:
        """Undo a failure or cancel before ``compose up``: stack bytes back, snapshot gone, row failed."""
        if (self.snap / "stack").is_dir():
            with contextlib.suppress(Exception):
                self._put_stack()
        shutil.rmtree(self.snap, ignore_errors=True)
        with self.rt.db.transaction() as conn:
            conn.execute("UPDATE deployments SET status = 'failed', snapshot_path = NULL "
                         "WHERE app_id = ? AND status = 'pending'", (self.id,))  # fmt: skip

    # -- steps 4 to 6

    def _recreate(self, ctx: Any, refs: dict[str, str], *, pull_never: bool, gate_hook: bool = True) -> None:
        """``up -d``, then prove each container was recreated onto ``refs[key]`` (RISKS R10).

        ``refs`` holds the ``repo@digest`` the stack on disk names: the rollback's repo is the
        snapshot's, which differs from the manifest's after a catalog change of image.
        The app's own ``health`` hook is part of the gate (``gate_hook``); a rollback skips it, since the
        previous digest is what the operator is falling back to and the hook may be what failed.
        """
        rt = self.rt
        listening = vpn_listeners.snapshot(rt, self.id) if gate_hook else None  # R66: a new image, a new listener
        before = {}
        for key in refs:
            info = rt.docker.inspect_container(container_name(self.id, key)) or {}
            before[key] = (info.get("Id"), (info.get("State") or {}).get("StartedAt", ""))
        ctx.step("up")
        self.started = True
        kw = {"pull_never": True} if pull_never else {}
        if namespace_gone(rt, self.id):  # an unchanged stopped member only "starts", which Docker refuses (WP-177)
            ctx.log(f"{self.id} was created on a cs-vpn-gluetun that is gone; recreating it onto the current one")
            res = rt.docker.compose_recreate(ProjectName.for_app(self.id), self.stack, [self.id], on_line=ctx.log)
            if not res.ok:
                raise _Step("recreate", "compose recreate failed: " + redact(" ".join(res.output_tail[-2:])))
        res = rt.docker.compose_up(ProjectName.for_app(self.id), self.stack, on_line=ctx.log, **kw)
        if not res.ok:
            raise _Step("recreate", "compose up failed: " + redact(" ".join(res.output_tail[-2:])))
        stack_net.reapply_app(rt, self.id)  # the recreate dropped the live joins (D50); best effort
        for key, ref in refs.items():
            name = container_name(self.id, key)
            info = rt.docker.inspect_container(name)
            if info is None:
                raise _Step("recreate", f"{name} does not exist after up")
            moved = info["Id"] != before[key][0] or info["State"].get("StartedAt", "") > before[key][1]
            image = rt.docker.inspect_image(ref)
            if not moved:
                raise _Step("recreate", f"{name} was not recreated")
            if info["Config"].get("Image") != ref or image is None or info.get("Image") != image.id:
                raise _Step("recreate", f"{name} is not running {ref}")
        ctx.step("health gate")
        timeout = max(self.m.health.timeout, rt.settings.updates.health_timeout or 0)
        try:
            health_gate(ctx, self.m, timeout=timeout)
        except HealthGateFailed as exc:
            raise _Step("health", str(exc)) from None
        if gate_hook and (res := run_phase(ctx, self.id, "health", mode="check")).status in ("failed", "timeout"):
            raise _Step("health", f"health hook {res.status}: {res.message}")
        if found := vpn_listeners.verify(rt, self.id, listening):
            raise _Step("health", vpn_listeners.message(self.id, found))

    # -- step 7

    def _success(self) -> None:
        with self.rt.db.transaction() as conn:
            records.activate(self.rt.db, self.dep_id)
            for key, (_r, _t, _old, new) in self.sel.items():
                conn.execute("UPDATE updates SET current_digest = ?, available_digest = NULL, held_digest = NULL, "
                             "last_result = 'up_to_date' WHERE app_id = ? AND container = ?",
                             (new, self.id, key))  # fmt: skip
            for key, (_old_tag, tag) in self.tags.items():  # the offer is applied: the row now checks the new tag
                conn.execute("UPDATE updates SET tag = ?, available_tag = NULL, available_version = NULL, bump = NULL, "
                             "held_tag = ? WHERE app_id = ? AND container = ?",
                             (tag, self._kept_hold(conn, key, tag), self.id, key))  # fmt: skip
                self._clear_untested(conn, key, tag)
            conn.execute("UPDATE updates SET fail_count = 0, quarantined_until = NULL WHERE app_id = ?",
                         (self.id,))  # fmt: skip
        for key, d in self._digests().items():
            self._emit("update_applied", container=key, old=d["old"], new=d["new"])
        acked = [d for k, d in self.untested.items() if k in self.tags]
        self._done("update.applied", digests=self._digests(), **self._tag_detail(),
                   **({"untested": acked} if acked else {}))  # fmt: skip
        _set_outcome(self.snap, "applied")
        prune_snapshots(self.rt, self.id, self.ctx.job_id)

    def _clear_untested(self, conn: Any, key: str, tag: str) -> None:
        """Clear the untested offer once the applied ``tag`` is at or above it (it is no longer news, WP-349)."""
        row = conn.execute("SELECT untested_tag FROM updates WHERE app_id = ? AND container = ?",
                           (self.id, key)).fetchone()
        u = self.m.all_containers[key].update
        if not row or not row["untested_tag"] or u is None:
            return
        done = versions.parse(tag, u.scheme, u.series)
        kept = versions.parse(row["untested_tag"], u.scheme, u.series)
        if row["untested_tag"] == tag or (done is not None and kept is not None and done.key >= kept.key):
            conn.execute("UPDATE updates SET untested_tag = NULL, untested_version = NULL, untested_bump = NULL, "
                         "untested_since = NULL WHERE app_id = ? AND container = ?", (self.id, key))

    def _kept_hold(self, conn: Any, key: str, tag: str) -> str | None:
        """Return the ``held_tag`` that survives applying ``tag``: a hold above it stays, one at or below it is moot."""
        row = conn.execute("SELECT held_tag FROM updates WHERE app_id = ? AND container = ?", (self.id, key)).fetchone()
        held, u = (row["held_tag"] if row else None), self.m.all_containers[key].update
        if not held or held == tag or u is None:
            return None
        h, t = versions.parse(held, u.scheme, u.series), versions.parse(tag, u.scheme, u.series)
        return held if h and t and h.key > t.key else None

    # -- step 8

    def _put_config(self) -> None:
        """Restore ``config.tar.gz`` through WP-23's staging and swap; excluded live paths are carried."""
        cfg = _read(self.snap).get("config")
        if cfg is None:
            return
        live, name = run._app_base(self.rt, self.id)[0], self.m.name
        mount = live.is_dir() and os.path.ismount(live)
        where = live if mount else live.parent
        stage = where / f".cs-restore-{name}-{self.ctx.job_id}"
        pre = where / f".cs-pre-restore-{name}-{self.ctx.job_id}"
        lchown = restore.lchown_fn()
        shutil.rmtree(stage, ignore_errors=True)
        try:
            restore.extract(self.snap / "config.tar.gz", stage, lchown)
            if live.is_dir():
                st = os.stat(live)
                os.chmod(stage, safecopy.low_mode(st.st_mode))  # a setgid bit is EPERM in the unit (WP-113)
                if lchown:
                    lchown(str(stage), st.st_uid, st.st_gid)
                restore.carry_over(live, stage, restore.carried_paths(live, cfg["excludes"]), lchown)
            restore.swap(live, stage, pre, mount)
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise
        shutil.rmtree(pre, ignore_errors=True)

    def _put_images(self, ctx: Any) -> None:
        for key, ref in _read(self.snap)["image_refs"].items():
            full = f"{ref['repo']}@{ref['digest']}"
            if self.rt.docker.inspect_image(full) is None:
                ctx.log(f"rollback_image_missing: {key} {full} is not on disk; pulling exactly that digest")
                if not self.rt.docker.pull_image(full, on_line=ctx.log).ok:
                    raise _Step("rollback", f"the previous image of {key} could not be pulled")

    def _mark_rolling_back(self, ctx: Any) -> None:
        """Mark the snapshot ``rolling_back`` before anything is put back.

        A manager death from here on leaves a stack that may already be back on its recorded render while the config
        and the containers are not: the mark keeps the snapshot a rollback source and the Needs attention item open
        until a restore finishes. A mark that cannot be written is logged and the restore goes on.
        """
        try:
            _set_outcome(self.snap, "rolling_back", rolling_back_job=self.ctx.job_id)
        except (OSError, ValueError) as exc:
            ctx.log(f"could not mark the snapshot of {self.id} as rolling back ({type(exc).__name__})")

    def _rollback(self, ctx: Any, failure: _Step) -> None:
        rt, snap = self.rt, _read(self.snap)
        ctx.log(f"update of {self.id} failed ({failure.cls}): {failure}; rolling back")
        if failure.cls != "health":  # the health gate already logged the container's tail
            restore.log_tail(rt, self.id, ctx)
        old = {k: f"{r['repo']}@{r['digest']}" for k, r in snap["image_refs"].items() if k in self.sel}
        self._mark_rolling_back(ctx)
        try:
            rt.docker.compose_stop(ProjectName.for_app(self.id), self.stack, on_line=ctx.log)
            self._put_stack()
            if snap["render_hash"] not in (self.stack / "compose.yml").read_text(encoding="utf-8"):
                raise _Step("rollback", "the restored stack does not match its recorded render hash")
            self._put_config()
            self._put_images(ctx)
            self._recreate(ctx, old, pull_never=True, gate_hook=False)
        except Exception as exc:  # reported as rollback_failed below
            ctx.log(f"rollback failed ({type(exc).__name__}): {redact(str(exc))}")
            records.fail(rt.db, self.dep_id)
            self._mark(f"error:{failure.cls}")
            _set_outcome(self.snap, "rollback_failed")
            self._quarantine()
            self._emit("update_failed", error="rollback", reason=failure.cls)
            self._done("update.rollback_failed", reason=failure.cls)
            prune_snapshots(rt, self.id, ctx.job_id)
            raise UpdateFailed(f"the rollback of {self.id} failed; run `cs update {self.id} --rollback` "
                               "after fixing the cause") from None
        records.mark_rolled_back(rt.db, self.dep_id)
        self._mark(f"error:{failure.cls}")
        _set_outcome(self.snap, "rolled_back")
        self._quarantine()
        self._emit("update_rolled_back", reason=failure.cls, digests=self._digests())
        self._done("update.rolled_back", reason=failure.cls, digests=self._digests(), **self._tag_detail())
        prune_snapshots(rt, self.id, ctx.job_id)
        raise UpdateFailed(f"update of {self.id} failed ({failure.cls}) and was rolled back", resync=True)

    def _fail_early(self, step: _Step) -> None:
        self._quarantine()
        self._emit("update_failed", error=step.cls, message=redact(str(step)))
        self._done("update.failed", error=step.cls)
        raise UpdateFailed(f"update of {self.id} failed ({step.cls}): {redact(str(step))}")

    # -- the transaction

    def run(self) -> bool:
        """Run the transaction; return True when something was applied."""
        ctx = self.ctx
        if self.app is None or not self.app.installed or self.active is None:
            raise UpdateFailed(f"{self.id} is not installed")
        if not self.manual and self.until is not None and _now() >= self.until:
            ctx.log(f"the update window closed; {self.id} was not started")
            return False
        if not self.manual and (q := self._quarantined()):
            ctx.log(f"{self.id} is quarantined until {q}; skipped")
            return False
        try:  # R59/WP-66: before the pull, the snapshot and the recreate, so no journal entry exists
            redeploy.require_app_mounts(ctx, self.id, m=self.m, app=self.app)
        except redeploy.LifecycleError as exc:
            self._fail_early(_Step("mount", str(exc)))
        ctx.step("check the registry")
        self.sel, failed = self._select()
        if failed and self.manual:  # WP-109: an unreachable registry is never "up to date"; not quarantined
            self._fail_early(_Step("registry", "; ".join(failed)))
        if not self.sel:
            ctx.log(f"{self.id}: nothing to apply; the registry check failed" if failed else f"{self.id} is up to date")
            return False
        try:
            ctx.step("pull")
            self._pull()
        except _Step as step:
            self._fail_early(step)
        phase = "snapshot"
        try:
            ctx.step("snapshot")
            self._snapshot()
            phase = "render"
            ctx.step("render")
            self._render()
            ctx.check_cancel()
        except JobCancelled:
            self._undo_pre()
            raise
        except Exception as exc:
            self._undo_pre()
            self._fail_early(exc if isinstance(exc, _Step) else _Step(phase, f"{type(exc).__name__}: {exc}"))
        nc = restore.Committed(ctx)  # from `up` on nothing cancels
        try:
            new = {k: f"{self.m.all_containers[k].image}@{v[3]}" for k, v in self.sel.items()}  # as rendered
            self._recreate(nc, new, pull_never=False)
        except _Step as step:
            self._rollback(nc, step)
        self._success()
        self._post_update()
        stackfiles.harvest(self.rt, self.id, self.dep_id, ctx=self.ctx)
        return True

    def _post_update(self) -> None:
        """Run the app's ``post_update(ctx, previous)`` hook (WP-348a) once the update is committed.

        ``previous`` maps each container whose tag moved to the tag it ran before ({} for a digest-only update).
        A failure is recorded and reported, never a reason to roll back an update that already passed its health gate.
        """
        try:
            previous = {key: old for key, (old, _new) in self.tags.items()}
            res = run_phase(self.ctx, self.id, "post_update", previous, mode="update")
            if res.status in ("failed", "timeout"):
                self.ctx.log(f"{self.id} post_update hook {res.status}: {redact(res.message)}")
                self._done("update.post_update_failed", status=res.status, message=redact(res.message))
        except Exception as exc:  # nothing here may undo or fail an update that already committed
            msg = redact(f"{type(exc).__name__}: {exc}")
            try:
                self.ctx.log(f"{self.id} post_update hook failed: {msg}")
                self._done("update.post_update_failed", status="failed", message=msg)
            except Exception:  # the log or the db is what failed: the update still stands
                pass


def _update_locks(app_id: str) -> list[str]:
    """Return an update's scopes: ``network`` before the app, as an update may reallocate a port (ARCH section 9)."""
    return ["network", f"app:{app_id}"]


def _job(ctx: JobContext, p: dict[str, Any]) -> None:
    rt, app_id = ctx.runtime, p["app"]
    err: UpdateFailed | None = None
    changed = False
    with ctx.locked(*_update_locks(app_id)):
        upd = _Update(ctx, app_id, bool(p.get("manual")), p.get("actor", "system"), bool(p.get("allow_major")),
                       bool(p.get("allow_untested")), bool(p.get("versions_only")))
        if p.get("until"):
            upd.until = datetime.fromisoformat(p["until"])
        try:
            changed = upd.run()
        except UpdateFailed as exc:
            err = exc
    if changed or (err and err.resync):  # after the lock is released, as its own job (LINKS rule 10)
        try:
            reconcile.request_sync(rt, {"app": app_id}, actor="system")
        except Exception:
            log.exception("link sync after the update of %s was not queued", app_id)
    if changed or err:
        pcd_check.request(rt, app_id, actor="system")
    if err:
        raise err


def in_progress(rt: Any, app_id: str) -> bool:
    """Return True while an update or rollback job of ``app_id`` runs (WP-148, RISKS R30).

    A superset of the lost-write window (snapshot to verdict): the run also covers the pull, which is
    not observable from the jobs table. A queued job has not started and does not count.
    """
    return rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE app_id = ? AND kind IN (?, ?) AND status = 'running' LIMIT 1",
        (app_id, KIND, ROLLBACK),
    ).fetchone() is not None


def apply_update(rt: Any, app_id: str, *, actor: str, manual: bool, allow_major: bool = False,
                 allow_untested: bool = False) -> int:
    """Queue one app's update (``manual`` ignores toggles and quarantine) and return the job id.

    ``allow_major`` lets a manual update move to a major version (WP-208); a schedule never does. ``allow_untested``
    likewise lets it move above the tested ceiling (WP-349); a known break (``blocks``) is never applied.
    """
    extra = {"allow_major": True} if manual and allow_major else {}
    if manual and allow_untested:
        extra["allow_untested"] = True
    return rt.runner.submit(KIND, {"app": app_id, "manual": manual, "actor": actor, **extra},
                            app_id=app_id, actor=actor)  # fmt: skip


def prune_snapshots(rt: Any, app_id: str, current: int) -> None:
    """Keep the newest ``KEEP`` dirs plus the rollback source and ``current``; null the pruned paths.

    The rollback source is the one ``source_snapshot`` picks (``_restore_source``), so an interrupted update's
    snapshot is kept only while it is still open, and the older source a rollback would otherwise use is kept.
    """
    dirs = _snapshot_dirs(rt, app_id)
    keep = {d.name for d in dirs[:KEEP]} | {str(current)}
    if (found := _restore_source(rt, app_id)) is not None:
        keep.add(found[0].name)
    for d in dirs:
        if d.name not in keep:
            shutil.rmtree(d, ignore_errors=True)
            with rt.db.transaction() as conn:
                conn.execute("UPDATE deployments SET snapshot_path = NULL WHERE snapshot_path = ?", (str(d),))


def protected_image_refs(rt: Any) -> set[str]:
    """``repo@sha256`` refs image cleanup must keep: active, newest superseded, pending, helpers.

    While a migration is not finalized, every v1 image digest of its ledger is kept too: a rollback
    restores v1 with ``--pull never``.
    """
    from stackhull.migrate.ledger import migration_protected_refs  # inside: migrate imports updates

    refs = {h.ref for h in HELPER_IMAGES.values()} | migration_protected_refs(rt.paths.root)
    seen: set[str] = set()
    rows = rt.db.connection().execute(
        "SELECT app_id, status, image_refs_json FROM deployments "
        "WHERE status IN ('active','pending','superseded') ORDER BY app_id, rev DESC").fetchall()
    for r in rows:
        if r["status"] == "superseded":
            if r["app_id"] in seen:
                continue
            seen.add(r["app_id"])
        refs |= {f"{v['repo']}@{v['digest']}" for v in json.loads(r["image_refs_json"]).values()}
    return refs


def _job_snapshot(rt: Any, app_id: str, job_id: int | None) -> Path | None:
    """Return the still-``pending`` snapshot dir the update job ``job_id`` wrote, or ``None``.

    Used when the deployment row never got its ``snapshot_path`` (the manager died between the render and
    recording it): the dir is found by the job id it is named after, and only when its own record agrees.
    """
    if job_id is None:
        return None
    snap = rt.paths.root / "snapshots" / app_id / str(job_id)
    try:
        data = _read(snap)
    except (OSError, ValueError):
        return None
    return snap if data.get("job_id") == job_id and data.get("outcome") == "pending" else None


def recover_interrupted(rt: Any) -> None:
    """Startup hook: a ``pending`` row left by an interrupted update becomes ``failed`` and is reported.

    Nothing resumes and nothing is restored here. A ``pending`` snapshot is marked ``interrupted``; one the update's
    own rollback had marked ``rolling_back`` keeps that mark. Either is a rollback source while it is still open
    (``_still_open``): the operator restores the previous version with ``update --rollback`` (or the panel), and the
    attention list says so until then. An interruption during the pull left no row, so there is nothing to report.
    A mark that cannot be written is logged as an error and named in the activity row; the snapshot then stays
    ``pending`` under an interrupted job, which ``_outcome`` reads as ``interrupted`` all the same.
    """
    db = rt.db.connection()
    for r in db.execute("SELECT id, app_id, snapshot_path FROM deployments WHERE status = 'pending'").fetchall():
        job = db.execute("SELECT id FROM jobs WHERE kind = ? AND app_id = ? AND status = 'interrupted' "
                         "ORDER BY id DESC LIMIT 1", (KIND, r["app_id"])).fetchone()  # fmt: skip
        job_id = job["id"] if job else None
        snap = Path(r["snapshot_path"]) if r["snapshot_path"] else _job_snapshot(rt, r["app_id"], job_id)
        unmarked = None
        if snap is not None:  # before the row is failed: a crash between the two leaves it pending and retried
            try:
                if _read(snap).get("outcome") == "pending":
                    _set_outcome(snap, "interrupted")
            except (OSError, ValueError, AttributeError) as exc:
                unmarked = type(exc).__name__
                log.error("could not mark the interrupted snapshot of %s: %s", r["app_id"], exc)
        records.fail(rt.db, r["id"])
        activity.record(rt.db, actor="system", action="update.interrupted", target=r["app_id"],
                        detail={"job": job_id, "deployment": r["id"],
                                **({"snapshot_not_marked": unmarked} if unmarked else {})})  # fmt: skip
        try:
            emit("update_failed", job_id=job_id, app=r["app_id"], error="interrupted")
        except Exception:
            log.exception("update_failed sink failed")


class NothingToRollBack(Exception):  # the 409 answer's message
    """No snapshot of this app is a rollback source (``_restore_source``)."""


def _snapshot_dirs(rt: Any, app_id: str) -> list[Path]:
    """Return the app's snapshot dirs, newest job first."""
    root = rt.paths.root / "snapshots" / app_id
    return sorted((d for d in root.iterdir() if d.name.isdigit()), key=lambda d: int(d.name), reverse=True) \
        if root.is_dir() else []  # fmt: skip


def _outcome(conn: Any, data: dict[str, Any]) -> str | None:
    """Return a snapshot's outcome; a ``pending`` one whose update job was interrupted reads as ``interrupted``.

    That is the snapshot the startup hook could not mark (or a death before the deployment row existed): the job is
    over, so nothing will ever finish it.
    """
    outcome = data.get("outcome")
    if outcome == "pending" and isinstance(data.get("job_id"), int):
        row = conn.execute("SELECT status FROM jobs WHERE id = ? AND kind = ?", (data["job_id"], KIND)).fetchone()
        if row is not None and row["status"] == "interrupted":
            return "interrupted"
    return outcome


def _stack_compose(rt: Any, app_id: str) -> str | None:
    """Return the text of the app's ``compose.yml`` on disk, or ``None``; the dir is found by listing ``stacks``."""
    root = rt.paths.stacks
    try:
        for d in root.iterdir():
            if d.name == app_id:
                return (d / "compose.yml").read_text(encoding="utf-8")
    except OSError:
        pass
    return None


def _settled_since(conn: Any, app_id: str, job_id: int) -> bool:
    """Return True when a redeploy or a rollback of ``app_id`` succeeded after job ``job_id``.

    Read from the ``job.<kind>.end`` activity rows, which are never pruned (the jobs table is).
    """
    sql = ("SELECT detail_json FROM activity WHERE target = ? AND action IN ("  # nosec B608 - placeholders only
           + ",".join("?" * len(SETTLES)) + ")")
    for r in conn.execute(sql, (app_id, *(f"job.{k}.end" for k in SETTLES))):
        try:
            detail = json.loads(r["detail_json"])
        except (TypeError, ValueError):
            continue
        if isinstance(detail, dict) and detail.get("status") == "succeeded" \
                and isinstance(detail.get("job_id"), int) and detail["job_id"] > job_id:  # fmt: skip
            return True
    return False


def _still_open(rt: Any, app_id: str, data: dict[str, Any], outcome: str, active_rev: int | None) -> bool:
    """Return True while an ``interrupted`` or ``rolling_back`` snapshot is still the app's restore point.

    This is the one rule for both. It holds while all of these hold, and never again once one fails:

    * the app's active deployment is still the one the update started from (``source_rev``): a later deployment
      (an applied update, a redeploy onto a new render, a rollback that swapped rows) means the app runs that one;
    * no redeploy or rollback of the app succeeded since the update died, or since its rollback started
      (``rolling_back_job``). A backup restore does not count: it puts back the config only;
    * for ``interrupted`` only: the stack on disk is not back on its recorded render. A redeploy that reused the
      active deployment, or a death before the new stack was written, leaves it there. ``rolling_back`` skips this
      check: the update's own rollback puts the stack back first, and the config and containers after it.

    ``source_snapshot``, ``prune_snapshots`` and ``interrupted_restore_point`` all go through ``_restore_source``,
    so the rollback, the cleanup and the Needs attention item never disagree.
    """
    if active_rev is None or data.get("source_rev") != active_rev:
        return False
    since = data.get("rolling_back_job") if outcome == "rolling_back" else None
    since = since if isinstance(since, int) else data.get("job_id")
    if not isinstance(since, int) or _settled_since(rt.db.connection(), app_id, since):
        return False
    if outcome == "rolling_back":
        return True
    render, text = data.get("render_hash"), _stack_compose(rt, app_id)
    return not (render and text is not None and render in text)


def _restore_source(rt: Any, app_id: str) -> tuple[Path, dict[str, Any]] | None:
    """Return the newest snapshot a rollback may restore and its record (``outcome`` as ``_outcome`` reads it).

    ``applied`` and ``rollback_failed`` always qualify, as before; ``interrupted`` and ``rolling_back`` only while
    ``_still_open``. A closed one is skipped, so the walk falls through to the older source exactly as it would
    have without it.
    """
    conn = rt.db.connection()
    active = conn.execute("SELECT rev FROM deployments WHERE app_id = ? AND status = 'active'",
                          (app_id,)).fetchone()  # fmt: skip
    active_rev = active["rev"] if active is not None else None
    for d in _snapshot_dirs(rt, app_id):
        try:
            data = _read(d)
            outcome = _outcome(conn, data)
        except (OSError, ValueError, TypeError, AttributeError):
            continue
        if outcome in SOURCES or (outcome in OPEN and _still_open(rt, app_id, data, outcome, active_rev)):
            return d, {**data, "outcome": outcome}
    return None


def source_snapshot(rt: Any, app_id: str) -> Path | None:
    """Return the newest snapshot dir a rollback may restore, or ``None`` (``_restore_source``)."""
    found = _restore_source(rt, app_id)
    return found[0] if found is not None else None


def interrupted_restore_point(rt: Any, app_id: str) -> dict[str, Any] | None:
    """Return the record of an interrupted update the operator has not restored yet, or ``None``.

    That is the rollback source itself (``_restore_source``) when it is an open ``interrupted`` or ``rolling_back``
    snapshot, so the item names exactly what ``--rollback`` would restore. Nothing is reported while an update or a
    rollback of the app is queued or running (its own outcome decides).
    """
    busy = rt.db.connection().execute(
        "SELECT 1 FROM jobs WHERE kind IN (?, ?) AND app_id = ? AND status IN ('queued','running') LIMIT 1",
        (KIND, ROLLBACK, app_id)).fetchone()  # fmt: skip
    if busy is not None:
        return None
    found = _restore_source(rt, app_id)
    return found[1] if found is not None and found[1]["outcome"] in OPEN else None


def _refs(images: dict[str, Any]) -> dict[str, str]:
    return {k: f"{r['repo']}@{r['digest']}" for k, r in images.items()}


class _Rollback(_Update):
    """``update.rollback``: step 8's stop, stack, config, images and recreate against the newest source."""

    def __init__(self, ctx: JobContext, app_id: str, actor: str) -> None:
        super().__init__(ctx, app_id, True, actor)
        found = _restore_source(self.rt, app_id)
        if found is None:
            raise UpdateFailed(f"nothing to roll back to for {app_id}")
        self.snap, self.data = found

    def run(self) -> bool:
        """Restore the snapshot and swap the deployment statuses; the snapshot becomes ``restored``.

        An open ``interrupted`` or ``rolling_back`` snapshot's ``source_rev`` is the deployment still active (the
        update never committed), so nothing is swapped and no digest is held: only the stack, config and containers
        come back in line with the database. It is marked ``rolling_back`` before the app is stopped, so a manager
        death part way leaves it the rollback source and the Needs attention item open.
        """
        ctx, rt, snap = self.ctx, self.rt, self.data
        if self.app is None or not self.app.installed or self.active is None:
            raise UpdateFailed(f"{self.id} is not installed")
        row = rt.db.connection().execute("SELECT id FROM deployments WHERE app_id = ? AND rev = ?",
                                         (self.id, snap["source_rev"])).fetchone()  # fmt: skip
        if row is None:
            raise UpdateFailed(f"the deployment {snap['source_rev']} of {self.id} no longer exists")
        nc = restore.Committed(ctx)  # nothing cancels a rollback
        if snap["outcome"] in OPEN:
            self._mark_rolling_back(nc)
        try:
            nc.step("stop")
            rt.docker.compose_stop(ProjectName.for_app(self.id), self.stack, on_line=ctx.log)
            nc.step("restore the stack and config")
            self._put_stack()
            if snap["render_hash"] not in (self.stack / "compose.yml").read_text(encoding="utf-8"):
                raise _Step("rollback", "the restored stack does not match its recorded render hash")
            self._put_config()
            self._put_images(nc)
            self._recreate(nc, _refs(snap["image_refs"]), pull_never=True, gate_hook=False)
        except Exception as exc:  # reported as one failure below
            ctx.log(f"rollback failed ({type(exc).__name__}): {redact(str(exc))}")
            restore.log_tail(rt, self.id, ctx)
            self._emit("update_failed", error="rollback", reason="manual")
            self._done("update.rollback_failed")
            raise UpdateFailed(f"the rollback of {self.id} failed; fix the cause and run "
                               f"`cs update {self.id} --rollback` again") from None
        now, was = snap["image_refs"], self.active.image_refs
        with rt.db.transaction() as conn:
            if row["id"] != self.active.id:
                conn.execute("UPDATE deployments SET status = 'rolled_back' WHERE id = ?", (self.active.id,))
                conn.execute("UPDATE deployments SET status = 'active' WHERE id = ?", (row["id"],))
            for key, r in now.items():  # the restored digest, and the one rolled off: held from scheduled updates
                if key in was and was[key]["digest"] != r["digest"]:
                    off = was[key]["digest"]
                    conn.execute("UPDATE updates SET current_digest = ?, available_digest = ?, held_digest = ?, "
                                 "last_result = 'available' WHERE app_id = ? AND container = ?",
                                 (r["digest"], off, off, self.id, key))  # fmt: skip
                if key in was and r.get("tag") and was[key].get("tag") != r["tag"]:  # a version update rolled back
                    conn.execute("UPDATE updates SET tag = ?, held_tag = ?, available_tag = NULL, "
                                 "available_version = NULL, bump = NULL WHERE app_id = ? AND container = ?",
                                 (r["tag"], was[key]["tag"], self.id, key))  # fmt: skip
        _set_outcome(self.snap, "restored")
        self._done("update.restored", source=snap["job_id"], rev=snap["source_rev"])
        prune_snapshots(rt, self.id, ctx.job_id)
        return True


def _rollback_job(ctx: JobContext, p: dict[str, Any]) -> None:
    rt, app_id = ctx.runtime, p["app"]
    with ctx.locked(f"app:{app_id}"):  # no render, so no `network`
        _Rollback(ctx, app_id, p.get("actor", "operator")).run()
    try:  # after the lock is released, as its own job: the config changed back
        reconcile.request_sync(rt, {"app": app_id}, actor="system")
    except Exception:
        log.exception("link sync after the rollback of %s was not queued", app_id)


def rollback_preview(rt: Any, app_id: str) -> dict[str, Any]:
    """Describe what ``rollback_to_previous`` would restore; changes nothing."""
    found, active = _restore_source(rt, app_id), records.active_deployment(rt.db, app_id)
    if found is None or active is None:
        raise NothingToRollBack(f"nothing to roll back to for {app_id}")
    snap = found[1]
    age = (_now() - datetime.fromisoformat(snap["created_at"])).total_seconds()
    warnings = ["config changes made since the snapshot are lost"]
    if snap["outcome"] in OPEN:  # the recorded digests are the old ones; the containers may not be
        warnings.append(f"update job {snap['job_id']} was interrupted before it finished; the containers may run "
                        "the new images even where the current digest shows the old one")  # fmt: skip
    return {"app": app_id, "snapshot_job": snap["job_id"], "source_rev": snap["source_rev"],
            "created_at": snap["created_at"], "age_seconds": max(0, int(age)),
            "current": {k: r["digest"] for k, r in active.image_refs.items()},
            "restored": {k: r["digest"] for k, r in snap["image_refs"].items()},
            "warnings": warnings}  # fmt: skip


def rollback_to_previous(rt: Any, app_id: str, *, dry_run: bool = False,
                         actor: str = "operator") -> int | dict[str, Any]:
    """Preview (``dry_run``) or queue ``update.rollback``; raises ``NothingToRollBack`` without a source."""
    preview = rollback_preview(rt, app_id)
    if dry_run:
        return preview
    return rt.runner.submit(ROLLBACK, {"app": app_id, "actor": actor}, app_id=app_id, actor=actor)


# -- the window, apply-all and the scheduler entry


def window_end(text: str | None, now: datetime) -> datetime | None:
    """Return when the window now open ends (``now`` host-local), or ``None`` outside it."""
    start, end = parse_window(text)
    t = now.time().replace(tzinfo=None)
    if start < end:
        inside, day = start <= t < end, now.date()
    else:  # wraps past midnight
        inside = t >= start or t < end
        day = now.date() + timedelta(days=1) if t >= start else now.date()
    return datetime.combine(day, end, tzinfo=now.tzinfo) if inside else None


def floating_tag(rt: Any, app_id: str, key: str, tag: str) -> bool:
    """Return True for a container with an ``update:`` block running a tag outside its series (``latest``, WP-208 R5)."""
    try:
        u = manifest_for(rt, app_id).all_containers[key].update
    except (ValueError, KeyError, AttributeError):
        return False
    return u is not None and versions.parse(tag, u.scheme, u.series) is None


def _active_ref(rt: Any, app_id: str, key: str) -> dict[str, Any] | None:
    dep = records.active_deployment(rt.db, app_id)
    return dep.image_refs.get(key) if dep else None


def auto_offer(rt: Any, r: Any) -> bool:
    """Return True when the schedule would apply this ``updates`` row's offer (toggles aside).

    A version offer applies when it is a patch, minor or track and not held. Otherwise a digest move
    applies unless it was rolled back from, or the container runs a floating tag (R5, judged by the
    deployed ref's tag: ``updates.tag`` is overwritten with the identified release).
    """
    if (r["available_tag"] and r["available_tag"] != r["held_tag"] and r["bump"] in ("patch", "minor", "track")
            and not above_ceiling(rt, r["app_id"], r["container"], r["available_tag"])):  # a row stored before the ceiling
        return True
    if r["available_digest"] is None or r["available_digest"] == r["held_digest"]:
        return False
    ref = _active_ref(rt, r["app_id"], r["container"])
    return not (ref and floating_tag(rt, r["app_id"], r["container"], update_source(rt, r["app_id"],
                                                                                   r["container"], ref)[1]))


def note_unqueued(rt: Any, actor: str) -> None:
    """Note, per container, the major and held version offers the schedule never queues (N8); no job is queued."""
    rows = rt.db.connection().execute(
        "SELECT app_id, container, available_tag, held_tag, bump FROM updates WHERE available_tag IS NOT NULL"
        " AND (bump = 'major' OR available_tag = held_tag)").fetchall()  # fmt: skip
    installed = set(records.installed_apps(rt.db))
    for r in rows:
        if r["app_id"] in installed and effective_auto_update(rt, r["app_id"], r["container"]):
            reason = held_reason(r["available_tag"]) if r["available_tag"] == r["held_tag"] \
                else major_reason(r["available_tag"])  # fmt: skip
            note_skip(rt, r["app_id"], r["container"], r["available_tag"], reason, actor)


GATED_SQL = ("SELECT app_id, container, available_tag, held_tag, bump FROM updates WHERE available_tag IS NOT NULL"
             " AND available_tag IS NOT skipped_tag AND (bump IN ('major', 'track_manual') OR available_tag = held_tag)"
             " ORDER BY app_id, container")  # fmt: skip


UNTESTED_SQL = "SELECT app_id, container, untested_tag FROM updates WHERE untested_tag IS NOT NULL"


def gated_offers(rt: Any) -> list[dict[str, str]]:
    """Return the installed apps' version offers an "update all" never applies (WP-214), no job queued.

    ``reason``: ``major`` (needs ``allow_major``), ``unverified`` (``track_manual``: the running version is unknown,
    needs ``allow_major``), ``held`` (only a manual apply takes it) or ``untested`` (above the tested ceiling:
    needs ``allow_untested``, WP-349; the validated offer of the same container stays an ordinary one).
    """
    installed = set(records.installed_apps(rt.db))
    out = []
    for r in rt.db.connection().execute(GATED_SQL).fetchall():
        if r["app_id"] not in installed:
            continue
        reason = {"major": "major", "track_manual": "unverified"}.get(r["bump"] or "", "held")
        out.append({"app": r["app_id"], "container": r["container"], "tag": r["available_tag"], "reason": reason})
    for r in rt.db.connection().execute(UNTESTED_SQL).fetchall():
        if r["app_id"] in installed and above_ceiling(rt, r["app_id"], r["container"], r["untested_tag"]):
            out.append({"app": r["app_id"], "container": r["container"], "tag": r["untested_tag"],
                        "reason": "untested"})  # fmt: skip
    return sorted(out, key=lambda o: (o["app"], o["container"]))


def _candidates(rt: Any) -> list[str]:
    """Installed apps with a stored available digest on an effective-on container, providers first.

    A digest the operator rolled back from (``held_digest``) is not a candidate. An app whose update is
    already queued or running is not queued again: the window start and a scheduled check can both fire.
    """
    db, installed = rt.db.connection(), set(records.installed_apps(rt.db))
    busy = {r["app_id"] for r in db.execute(
        "SELECT app_id FROM jobs WHERE kind = ? AND status IN ('queued','running')", (KIND,))}  # fmt: skip
    rows = db.execute("SELECT app_id, container, tag, available_digest, held_digest, available_tag, held_tag, bump "
                      "FROM updates WHERE (available_digest IS NOT NULL AND available_digest IS NOT held_digest) OR "
                      "(available_tag IS NOT NULL AND available_tag IS NOT held_tag AND bump IN ('patch', 'minor', "
                      "'track'))").fetchall()  # fmt: skip
    due = lambda r: auto_offer(rt, r)  # noqa: E731
    ids = {r["app_id"] for r in rows if r["app_id"] in installed - busy and due(r)
           and effective_auto_update(rt, r["app_id"], r["container"])}  # fmt: skip
    return start_order(rt.registry, ids, installed) if ids else []


def apply_all(rt: Any, *, actor: str, until: datetime | None = None) -> list[int]:
    """Queue one ``update.apply`` per candidate app in ARCH section 8 order; toggles, holds and quarantine apply.

    The runner takes the jobs in order and every update holds ``network``, so they run one at a time.
    """
    extra = {"until": until.isoformat()} if until else {}
    return [rt.runner.submit(KIND, {"app": a, "manual": False, "actor": actor, **extra}, app_id=a, actor=actor)
            for a in _candidates(rt)]  # fmt: skip


def safe_plan(rt: Any) -> list[dict[str, Any]]:
    """Return the safe version offers "apply all safe" would queue: patch/minor/track, at or below the ceiling.

    The same predicate the schedule uses (``auto_offer``), on apps whose effective toggle is on, so a preview and
    the run never disagree. Pinned and manual apps stay out; a digest-only move is not a safe version offer.
    """
    installed = set(records.installed_apps(rt.db))
    rows = rt.db.connection().execute(
        "SELECT * FROM updates WHERE available_tag IS NOT NULL AND available_tag IS NOT skipped_tag"
        " AND bump IN ('patch', 'minor', 'track') ORDER BY app_id, container").fetchall()  # fmt: skip
    return [{"app": r["app_id"], "container": r["container"], "image": r["image"], "current": r["tag"],
             "target": r["available_tag"], "version": r["available_version"], "bump": r["bump"]}
            for r in rows if r["app_id"] in installed and auto_offer(rt, r)
            and effective_auto_update(rt, r["app_id"], r["container"])]  # fmt: skip


def apply_safe_all(rt: Any, *, actor: str, until: datetime | None = None) -> list[int]:
    """Queue ``update.apply`` (``versions_only``) for every app with a safe version offer; the jobs run in order."""
    extra = {"until": until.isoformat()} if until else {}
    apps = {r["app"] for r in safe_plan(rt)}
    installed = set(records.installed_apps(rt.db))
    return [rt.runner.submit(KIND, {"app": a, "manual": False, "actor": actor, "versions_only": True, **extra},
                             app_id=a, actor=actor)
            for a in start_order(rt.registry, apps, installed)]  # fmt: skip


def auto_apply_tick(rt: Any) -> list[int]:
    """Queue the scheduled updates when the window is open; each job refuses to start after it closes.

    Held while a migration is not finalized: no app may move off its v1 digest, its rollback target.
    """
    from stackhull.migrate.ledger import is_unfinalized  # inside: migrate imports updates

    if is_unfinalized(rt.paths.root):
        activity.record(rt.db, actor="scheduler", action="update.held", target=None,
                        detail={"reason": "migration not finalized"})  # fmt: skip
        return []
    end = window_end(rt.settings.updates.window, _now().astimezone())
    if end is None:
        return []
    note_unqueued(rt, "scheduler")  # the schedule only: a manual "update all" notes nothing
    return apply_all(rt, actor="scheduler", until=end)


def window_trigger(settings: Any) -> Daily:
    """Return the ``updates.auto_apply`` trigger: the window start, host-local."""
    return Daily(parse_window(settings.updates.window)[0].strftime("%H:%M"))


def register_schedule(scheduler: Any) -> None:
    """Schedule the auto-apply at the window start; a scheduled check ending inside it triggers it too."""
    scheduler.register("updates.auto_apply", window_trigger, lambda rt: (auto_apply_tick(rt) or [None])[0])


register_kind(KIND, _job, locks=lambda params, rt: [])
register_kind(ROLLBACK, _rollback_job, locks=lambda params, rt: [])
