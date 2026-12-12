"""A migrated host keeps its mount contract (ADR-073, WP-70, RISKS R63).

The dry-run *proposes* a declaration for each v1 root and each app config bind the mount table shows
on a dedicated mount (identity: fstype and source). Only what the operator confirms in the ``--mounts``
answers file goes into the plan; step 2 writes it before any app is registered. Nothing is inferred
from a path string, and no guard unit is discovered: the operator names each one, the dry-run reports
its ``ActiveState`` and cutover refuses to create a new container while one is active. This module
never stops, disables or edits a unit; it prints the command for the operator to run.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
from pathlib import Path
from typing import Any, NoReturn

import yaml
from pydantic import ValidationError

from stackhull.core.mountinfo import (
    MountIdentity,
    MountRequirement,
    MountTable,
    app_mount_key,
    find_mount,
    observe,
    read_table,
)
from stackhull.core.redaction import MASK, redact
from stackhull.migrate.readonly import read_file
from stackhull.render.compose import config_mount_source

MAX_ANSWERS_BYTES = 64 * 1024
_UNIT = re.compile(r"^[A-Za-z0-9@:._-]{1,240}\.(service|timer|mount|automount|path|socket|target)$")
_OFF = frozenset({"inactive", "failed"})
LEGACY = "no declarations — legacy restart path"


class AnswersError(ValueError):
    """The ``--mounts`` answers file is unreadable or malformed."""


def load_answers(path: str | Path) -> dict[str, Any]:
    """Parse the answers file: ``mounts`` (key -> ``{}`` or ``{sentinel: <dir>}``) and ``foreign_guards``.

    Unknown keys are refused, so a typo can never silently confirm nothing.
    """
    try:
        data = yaml.safe_load(read_file(path, MAX_ANSWERS_BYTES).decode("utf-8")) or {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise AnswersError(f"cannot read the mount answers: {type(exc).__name__}") from None
    if not isinstance(data, dict) or set(data) - {"mounts", "foreign_guards"}:
        raise AnswersError("the mount answers take only 'mounts' and 'foreign_guards'")
    mounts, guards = data.get("mounts") or {}, data.get("foreign_guards") or []
    if not isinstance(mounts, dict) or not isinstance(guards, list):
        raise AnswersError("'mounts' must be a mapping and 'foreign_guards' a list")
    for key, ans in mounts.items():
        if ans is not None and (not isinstance(ans, dict) or set(ans) - {"sentinel"}):
            raise AnswersError(f"mounts.{key}: only 'sentinel' may be set")
    for unit in guards:
        if not isinstance(unit, str) or not _UNIT.match(unit) or unit.startswith("cognitivesystems"):
            raise AnswersError(f"foreign_guards: {unit!r} is not a foreign systemd unit name")
    return {"mounts": {str(k): dict(v or {}) for k, v in mounts.items()}, "foreign_guards": list(dict.fromkeys(guards))}


def _table(proc: Path) -> MountTable:
    def read(_path: str) -> str | None:
        try:
            return read_file(proc / "self" / "mountinfo").decode("utf-8", "replace")
        except OSError:
            return None

    return read_table(read)


def _dedicated(table: MountTable, path: str, *, besides: str | None = None) -> dict[str, Any] | None:
    rec = find_mount(table.records, path)
    if rec is None or rec.mount_point in ("/", besides):
        return None
    return {"path": path, "policy": "required_external", "identity": {"fstype": rec.fstype, "source": rec.source}}


def propose(ctx: Any, table: MountTable, sources: Any) -> dict[str, dict[str, Any]]:
    """Propose a declaration for each root and app config bind on its own mount (never from a path prefix)."""
    out: dict[str, dict[str, Any]] = {}
    roots = {"config_root": ctx.config_root, "data_root": ctx.data_root}
    for key, root in roots.items():
        if root and (found := _dedicated(table, Path(root).as_posix())):
            out[key] = found
    if not ctx.config_root:
        return out
    config_root = Path(ctx.config_root).as_posix()
    root_rec = find_mount(table.records, config_root)
    for row in ctx.rows:
        man = ctx.manifest(row["app"]) if row["kind"] == "app" else None
        overrides = ctx.cached(f"mount_sources:{row['name']}", lambda r=row: sources(ctx, r))[0] if man else {}
        for mount in man.containers.main.mounts if man else ():
            if mount.kind != "config":
                continue
            path = config_mount_source(man, "main", mount, config_root, overrides)
            found = _dedicated(table, Path(path).as_posix(), besides=root_rec.mount_point if root_rec else None)
            if found:
                out[app_mount_key(man.id, "main", mount.target)] = found
    return out


def guard_state(run: Any, unit: str) -> str:
    """Return a unit's ``ActiveState`` through the read-only runner; ``unknown`` when it cannot be read."""
    res = run(["systemctl", "show", unit, "--property=ActiveState"])
    found = re.search(r"^ActiveState=(\S+)", res[1], re.M) if res and res[0] == 0 else None
    return found[1] if found else "unknown"


def disable_hint(units: list[str]) -> str:
    """Return the exact command the operator runs; the manager never runs it."""
    return "systemctl disable --now " + " ".join(units)


def section(ctx: Any, s: Any, plan: Any, answers: dict[str, Any] | None, sources: Any) -> None:
    """Dry-run report lines and ``plan.mounts``: proposals, confirmed declarations, guard states."""
    table = _table(ctx.env.proc)
    proposals = propose(ctx, table, sources) if table.available else {}
    answers = answers or {"mounts": {}, "foreign_guards": []}
    for key, prop in proposals.items():
        ident = prop["identity"]
        s.lines.append(f"mount proposal: {key} {prop['path']} ({ident['fstype']} {ident['source']})")
    confirmed: dict[str, dict[str, Any]] = {}
    for key, ans in answers["mounts"].items():
        if key not in proposals:
            ctx.blocker(3, "mount_answer_unknown", f"{key}: confirmed, but not a proposed declaration",
                        "confirm only keys the dry-run proposes; it proposes a path only on its own mount")  # fmt: skip
            continue
        decl = {k: v for k, v in proposals[key].items() if k != "path"} | ans
        try:
            req = MountRequirement(policy=decl["policy"], identity=MountIdentity(**decl["identity"]), sentinel=decl.get("sentinel"))
        except ValidationError:
            ctx.blocker(3, "mount_answer_invalid", f"{key}: the confirmed declaration is invalid",
                        "the sentinel must be a relative directory inside the mount, without '..'")  # fmt: skip
            continue
        seen = observe(proposals[key]["path"], req, table, resolve=False)
        if not seen.ok:
            ctx.blocker(3, "mount_answer_mismatch", f"{key}: {seen.detail}", "mount it (with its sentinel) and re-run the dry-run")
            continue
        confirmed[key] = {"path": proposals[key]["path"], **req.model_dump(mode="json", exclude_none=True)}
        s.lines.append(f"mount declared: {key} required_external" + (f", sentinel {req.sentinel}" if req.sentinel else ""))
    if not confirmed:
        s.lines.append(LEGACY)
    states = {u: guard_state(ctx.env.run, u) for u in answers["foreign_guards"]}
    for unit, state in states.items():
        s.lines.append(f"foreign guard {unit}: ActiveState={state}")
    if on := [u for u, st in states.items() if st not in _OFF]:
        s.warnings.append(f"cutover blocks while a foreign guard is active; run: {disable_hint(on)}")
    plan.mounts = {"declarations": confirmed, "foreign_guards": list(states)}
    if table.available and table.truncated:
        s.warnings.append(TRUNCATED_WARNING)
    elif table.available:  # WP-169: what step 0 re-checks first, before it measures or writes anything
        plan.mounts["roots"] = observed_roots(ctx, s, table, lambda: _table(ctx.env.proc))


# -- WP-169: the v1 roots' covering mounts, recorded by the dry-run and re-checked first by step 0

ROOT_KEYS = ("config_root", "data_root")
AUTOFS = "autofs"
STAT_TIMEOUT = 15.0  # seconds; a stat on a hard NFS mount whose server is down never returns
ROOT_FIX = ("mount it as it was at the dry-run and re-run --apply, "
            "or roll back and run the dry-run again")  # fmt: skip
INCOMPARABLE = "the dry-run report cannot be compared; roll back and re-run the dry-run"
NO_ANSWER = "does not answer (a hard NFS mount whose server is down?)"
TRUNCATED_WARNING = ("the mount table was cut short, so the v1 roots' mounts are not recorded "
                     "and step 0 cannot re-check them")  # fmt: skip
_FIELDS: dict[str, type] = {"path": str, "resolved": str, "mount_point": str, "fstype": str,
                            "source_digest": str, "exists": bool}  # fmt: skip
_TEXT = ("path", "resolved", "mount_point", "fstype")  # the stored values a redaction could have masked
# a network or fuse source names the export; a local block device name is not stable across a reboot
_SOURCE_TYPES = ("nfs", "cifs", "smb", "fuse", "9p", "virtiofs", "glusterfs", "ceph")
_realpath, _stat = os.path.realpath, os.stat  # seams: tests inject a slow or failing stat


def source_digest(source: str) -> str:
    """Return the first 16 hex characters of the source's sha256: comparable, never redacted, never echoed."""
    return hashlib.sha256(source.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def probe_dir(path: str) -> tuple[str, str]:
    """Resolve ``path`` and stat it on a daemon thread; return ``(state, resolved)``.

    ``state`` is ``dir``, ``missing`` (not a directory, or any ``OSError``) or ``timeout`` (no answer
    within :data:`STAT_TIMEOUT`; the blocked thread is left behind, never the caller). ``resolved`` is
    the realpath, or ``path`` itself when it could not be resolved. A stat also triggers an idle
    systemd automount, which is why callers re-read the table after one on ``autofs``.
    """
    box: list[tuple[str, str]] = []

    def work() -> None:
        real = path
        try:
            real = Path(_realpath(path)).as_posix()
            box.append(("dir" if stat.S_ISDIR(_stat(real).st_mode) else "missing", real))
        except Exception:  # any failure to stat reads as missing, never as a hang
            box.append(("missing", real))

    worker = threading.Thread(target=work, name="cs-migrate-root-probe", daemon=True)
    worker.start()
    worker.join(STAT_TIMEOUT)
    return box[0] if box else ("timeout", path)


def observed_roots(ctx: Any, s: Any, table: MountTable, reread: Any) -> dict[str, dict[str, Any]]:
    """Record the mount covering each set v1 root, the root filesystem included (WP-169).

    Per root: resolve and stat it (:func:`probe_dir`), then look its resolved path up in the table; on
    ``autofs`` the stat has just triggered the automount, so the table is read again first. A root that
    does not answer is recorded as missing, with a warning.
    """
    out: dict[str, dict[str, Any]] = {}
    for key, root in (("config_root", ctx.config_root), ("data_root", ctx.data_root)):
        if not root:
            continue
        path = Path(root).as_posix()
        state, resolved = probe_dir(path)
        if state == "timeout":
            s.warnings.append(f"{key} {path} {NO_ANSWER}; recorded as missing, so step 0 checks only its mount")
        rec = find_mount(table.records, resolved)
        if rec is not None and rec.fstype == AUTOFS and (fresh := reread()).available and not fresh.truncated:
            table, rec = fresh, find_mount(fresh.records, resolved)
        if rec is not None and any(redact(v) != v for v in (path, resolved, rec.mount_point, rec.fstype)):
            s.warnings.append(f"{key}: its path reads like a secret to the report redaction, so step 0 "
                              "cannot re-check its mount")  # fmt: skip
        elif rec is not None:
            out[key] = {"path": path, "resolved": resolved, "mount_point": rec.mount_point, "fstype": rec.fstype,
                        "source_digest": source_digest(rec.source), "exists": state == "dir"}  # fmt: skip
    return out


def declarations(plan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return the confirmed declarations as ``paths.mounts`` rows (the report-only ``path`` dropped)."""
    decl = (plan.get("mounts") or {}).get("declarations") or {}
    return {k: {f: v for f, v in d.items() if f != "path"} for k, d in decl.items()}


def _where(rec: Any) -> str:
    """Name a mount by point and type only: a source can carry a host name, never options (WP-169)."""
    return f"{rec.mount_point} ({rec.fstype})" if rec is not None else "no mount"


def _malformed(key: Any, seen: Any) -> str | None:
    """Say what is wrong with one stored roots entry, or ``None`` when it is well formed."""
    if key not in ROOT_KEYS:
        return "not a v1 root key"
    if not isinstance(seen, dict):
        return "not a mapping"
    for name, kind in _FIELDS.items():
        value = seen.get(name)
        if not isinstance(value, kind) or (kind is str and not value):
            return f"{name} is missing or not a {kind.__name__}"
    return None


def _differs(seen: dict[str, Any], live: Any) -> bool:
    """Compare point and type; the source too only for a network or fuse mount, whose source names the export.

    A local device name (``/``, or a dedicated disk) can change across a reboot, so it is not compared.
    """
    if live is None:
        return True
    if seen["mount_point"] == "/" or not seen["fstype"].startswith(_SOURCE_TYPES):
        return (live.mount_point, live.fstype) != (seen["mount_point"], seen["fstype"])
    return (live.mount_point, live.fstype, source_digest(live.source)) != (
        seen["mount_point"], seen["fstype"], seen["source_digest"])  # fmt: skip


def require_roots_unchanged(env: Any) -> None:
    """Refuse step 0 when a v1 root is no longer on the mount the dry-run saw (WP-169).

    Step 0 calls this first, before it measures, probes, backs up or snapshots anything: an export
    that dropped after the dry-run would otherwise leave the write probes and the ownership pass
    quietly finding nothing, or the cutover writing into an empty stub directory on the root
    filesystem. The order is: check the stored entries; read the table (through the same
    ``HostEnv.proc`` seam as the dry-run) and compare each root's covering mount, stat-triggering an
    ``autofs`` mount and reading the table again; only then stat a root the dry-run saw as a
    directory, on a daemon thread with a timeout, and compare its resolved path. A plan without
    ``roots`` (an older report, or a dry-run whose table was unreadable or cut short) is not
    checked. Read-only: nothing is mounted, created or changed.
    """
    from stackhull.migrate.apply import StepError  # lazy: apply's step modules import cutover

    roots = (env.plan.get("mounts") or {}).get("roots")
    if not roots:
        return
    proc = Path(getattr(env.host, "proc", None) or "/proc")

    def refuse(line: str, why: str) -> NoReturn:
        env.ctx.log(line)
        raise StepError("root_mount_changed", why)

    def live_table() -> MountTable:
        table = _table(proc)
        if not table.available:
            refuse(f"the mount table is unavailable, so the v1 roots cannot be checked: {ROOT_FIX}",
                   f"the mount table is unavailable; {ROOT_FIX}")  # fmt: skip
        if table.truncated:
            refuse(f"the mount table was cut short, so the v1 roots cannot be checked: {ROOT_FIX}",
                   f"the mount table was cut short; {ROOT_FIX}")  # fmt: skip
        return table

    if not isinstance(roots, dict):
        refuse(f"the dry-run report's v1 roots are malformed: {INCOMPARABLE}", INCOMPARABLE)
    for key, seen in roots.items():
        if bad := _malformed(key, seen):
            refuse(f"the dry-run report's roots entry {str(key)[:40]!r} is malformed ({bad}): {INCOMPARABLE}",
                   INCOMPARABLE)  # fmt: skip
        if any(MASK in seen[name] for name in _TEXT):
            refuse(f"{key}: a recorded path was masked when the report was stored: {INCOMPARABLE}", INCOMPARABLE)
    table = live_table()
    probed: dict[str, tuple[str, str]] = {}
    for key, seen in sorted(roots.items()):
        path, before = seen["path"], f"{seen['mount_point']} ({seen['fstype']})"
        live = find_mount(table.records, seen["resolved"])
        if live is not None and live.fstype == AUTOFS:  # the stat triggers the automount; then read again
            probed[key] = probe_dir(path)
            table = live_table()
            live = find_mount(table.records, seen["resolved"])
        if _differs(seen, live):
            same = live is not None and (live.mount_point, live.fstype) == (seen["mount_point"], seen["fstype"])
            now = f"{_where(live)}, from another source" if same else _where(live)
            refuse(f"{key} {path} was on {before} at the dry-run, now on {now}: {ROOT_FIX}",
                   f"{key} is not on the mount the dry-run saw; {ROOT_FIX}")  # fmt: skip
        if not seen["exists"] and key not in probed:
            continue
        state, resolved = probed.get(key) or probe_dir(path)
        if state == "timeout":
            refuse(f"{key} {path} {NO_ANSWER}: {ROOT_FIX}", f"{key} {NO_ANSWER}; {ROOT_FIX}")
        if seen["exists"] and state != "dir":
            refuse(f"{key} {path} was a directory on {before} at the dry-run and is gone now: {ROOT_FIX}",
                   f"{key} is gone; {ROOT_FIX}")  # fmt: skip
        if state == "dir" and resolved != seen["resolved"]:
            refuse(f"{key} {path} resolved to {seen['resolved']} at the dry-run, now to {resolved}: {ROOT_FIX}",
                   f"{key} resolves to another directory; {ROOT_FIX}")  # fmt: skip


def require_guards_off(env: Any) -> None:
    """Refuse the first new container while a named foreign guard is active (ADR-073 iv); never touches it."""
    from stackhull.migrate.apply import StepError  # lazy: apply's step modules import cutover

    units = (env.plan.get("mounts") or {}).get("foreign_guards") or []
    on = [u for u in units if guard_state(env.host.run, u) not in _OFF]
    if on:
        hint = disable_hint(on)
        env.ctx.log(f"foreign mount guard still active: {', '.join(on)}; run `{hint}` and re-run --apply")
        env.ledger.add_checklist(f"run `{hint}` before the cutover")
        raise StepError("foreign_guard_active", hint)
