"""Storage preflight checks, registered with the shared runner (WP-07, R8, R13, R23)."""

from __future__ import annotations

import errno
import os
import posixpath
import secrets
import shutil
import stat
from typing import Any

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.mountinfo import find_mount, observe, parse_mounts, read_table
from stackhull.storage import ownership
from stackhull.storage.layout import (
    DIR_MODE,
    REQUIRED,
    TOP_DIRS,
    declared_mounts,
    mount_problem,
)

GIB = 1 << 30
MIB = 1 << 20
_DATA_WARN, _DATA_FAIL, _DATA_PCT = 10 * GIB, 1 * GIB, 5.0
_OTHER_WARN, _OTHER_FAIL = 2 * GIB, 200 * MIB
_TRANSCODE_WARN_PCT, _TRANSCODE_CRIT_PCT = 75.0, 90.0
_TRANSCODE = ("Plex", "transcode")  # ADR-019: the config subpath Plex mounts at /transcode
_MOUNT_HINT = (
    "mount the declared filesystem at the path in the message, or change the declaration in "
    "Settings -> Storage; Stackhull never creates or mounts it"
)
_FS_OK = {"ext4", "xfs", "btrfs", "zfs", "nfs", "nfs4"}
_FS_WARN = {
    "cifs": "ownership and hardlink semantics depend on the server's mount options",
    "smb3": "ownership and hardlink semantics depend on the server's mount options",
    "tmpfs": "data is lost on reboot",
}
_ONE_FILESYSTEM_HINT = "keep data_root on one filesystem, mounted once"
_EXPORT = (
    "the export squashes root; allow root for this host on the server, "
    "or pre-own the tree as 911:911 there"
)


def _free(path: str) -> tuple[int, int]:
    """Return ``(free, total)`` bytes for the filesystem holding ``path`` (a test seam)."""
    usage = shutil.disk_usage(path)
    return usage.free, usage.total


def _real(path: str) -> str:
    return os.path.realpath(path)


def _dev(path: str) -> int:
    return os.stat(path).st_dev


def _chown(path: str, uid: int, gid: int) -> None:
    os.chown(path, uid, gid, follow_symlinks=False)


def _roots(ctx: CheckContext) -> dict[str, str]:
    roots = {"config_root": ctx.settings.paths.config_root, "data_root": ctx.settings.paths.data_root}
    if ctx.paths is not None:
        roots["state_dir"] = str(ctx.paths.root)
    return roots


def _nearest(path: str) -> str:
    probe = path
    while not os.path.lexists(probe) and os.path.dirname(probe) != probe:
        probe = os.path.dirname(probe)
    return probe


def _inside(inner: str, outer: str) -> bool:
    try:
        return os.path.commonpath([inner, outer]) == outer
    except ValueError:
        return False


def _worst(results: dict[str, str]) -> str:
    return "fail" if "fail" in results.values() else "warn" if "warn" in results.values() else "ok"


def check_roots(ctx: CheckContext) -> CheckResult:
    """``storage.roots``: the roots exist (or can be created), are writable and do not nest."""
    cid, facts, problems, notes = "storage.roots", {}, [], []
    for label, path in _roots(ctx).items():
        real = _real(path)
        probe = real if os.path.lexists(real) else _nearest(real)
        exists = probe == real
        ok = os.path.isdir(probe) and os.access(probe, os.W_OK)
        facts[label] = {"path": real, "exists": exists, "checked": probe, "writable": ok}
        if not ok:
            problems.append(f"{label} ({probe}) is not a writable directory")
        elif not exists:
            notes.append(f"{label} is missing; nearest existing ancestor {probe} is writable")
    names = list(facts)
    for a in names:
        for b in names:
            if a != b and _inside(facts[a]["path"], facts[b]["path"]):
                problems.append(f"{a} must not be inside {b}")
    if problems:
        return CheckResult(cid, "fail", "; ".join(problems),
                           "fix the paths in Settings -> Storage", {"roots": facts})  # fmt: skip
    return CheckResult(cid, "ok", "; ".join(notes) or "storage roots exist and are writable",
                       data={"roots": facts})  # fmt: skip


def check_free_space(ctx: CheckContext) -> CheckResult:
    """``storage.free_space``: free bytes per root against fixed thresholds."""
    cid, facts, levels = "storage.free_space", {}, {}
    for label, path in _roots(ctx).items():
        probe = _nearest(_real(path))
        free, total = _free(probe)
        facts[label] = {"checked": probe, "free": free, "total": total}
        if label == "data_root":
            pct = 100.0 * free / total if total else 100.0
            level = ("fail" if free < _DATA_FAIL
                     else "warn" if free < _DATA_WARN or pct < _DATA_PCT else "ok")  # fmt: skip
        else:
            level = "fail" if free < _OTHER_FAIL else "warn" if free < _OTHER_WARN else "ok"
        levels[label] = level
    status = _worst(levels)
    low = ", ".join(k for k, v in levels.items() if v != "ok")
    summary = "enough free space" if status == "ok" else f"low free space on {low}"
    return CheckResult(cid, status, summary, None if status == "ok" else "free up space",  # type: ignore[arg-type]
                       {"roots": facts})  # fmt: skip


def mount_for(path: str, mounts: str) -> tuple[str, str] | None:
    """Return ``(mount point, fstype)`` of the longest mount-point prefix of ``path``.

    Parsing and matching live in ``core.mountinfo`` (WP-64); the ``/proc/mounts`` format carries no
    mount id, parent id or major:minor, so only the point and type are available here.
    """
    found = find_mount(parse_mounts(mounts), path)
    return (found.mount_point, found.fstype) if found else None


def _fstype(ctx: CheckContext, path: str) -> str | None:
    text = ctx.host.read_text("/proc/mounts")
    found = mount_for(_real(path), text) if text else None
    return found[1] if found else None


def check_fs_type(ctx: CheckContext) -> CheckResult:
    """``storage.fs_type``: informational; the hardlink test is the real proof."""
    cid = "storage.fs_type"
    if ctx.host.read_text("/proc/mounts") is None:
        return CheckResult(cid, "warn", "cannot read /proc/mounts", data={"skipped": True})
    facts, notes = {}, []
    for label in ("config_root", "data_root"):
        fstype = _fstype(ctx, _roots(ctx)[label])
        facts[label] = fstype
        if fstype is None:
            notes.append(f"{label}: unknown filesystem")
        elif fstype in _FS_WARN:
            notes.append(f"{label} is {fstype}: {_FS_WARN[fstype]}")
        elif fstype.startswith("fuse"):
            notes.append(f"{label} is {fstype}: hardlinks and ownership depend on the FUSE driver")
        elif fstype not in _FS_OK:
            notes.append(f"{label} is {fstype}, which is untested")
    if notes:
        return CheckResult(cid, "warn", "; ".join(notes), data={"fs_type": facts})
    return CheckResult(cid, "ok", ", ".join(f"{k} {v}" for k, v in facts.items()),
                       data={"fs_type": facts})  # fmt: skip


def _tree(ctx: CheckContext) -> dict[str, str] | None:
    """Return the three layout top dirs, or ``None`` while any is missing."""
    data = _real(ctx.settings.paths.data_root)
    tree = {name: os.path.join(data, name) for name in TOP_DIRS}
    return tree if all(os.path.isdir(p) for p in tree.values()) else None


def _skipped(cid: str) -> CheckResult:
    return CheckResult(cid, "warn", "skipped: the data layout does not exist yet", "run cs setup",
                       {"skipped": True})  # fmt: skip


def check_same_device(ctx: CheckContext) -> CheckResult:
    """``storage.same_device``: ``torrents/``, ``media/`` and ``cross-seeds/`` share a device."""
    cid = "storage.same_device"
    if (tree := _tree(ctx)) is None:
        return _skipped(cid)
    devs = {name: _dev(path) for name, path in tree.items()}
    if len(set(devs.values())) > 1:
        return CheckResult(cid, "fail", "torrents/, media/ and cross-seeds/ are on different devices",
                           f"hardlink imports would silently become copies; {_ONE_FILESYSTEM_HINT}",
                           {"st_dev": devs})  # fmt: skip
    return CheckResult(cid, "ok", "one shared device", data={"st_dev": devs})


def check_hardlink(ctx: CheckContext) -> CheckResult:
    """``storage.hardlink``: a real link from ``torrents/`` into ``media/`` and ``cross-seeds/``."""
    cid = "storage.hardlink"
    if (tree := _tree(ctx)) is None:
        return _skipped(cid)
    name = f".cs-linktest-{secrets.token_hex(8)}"
    src = os.path.join(tree["torrents"], name)
    links = [os.path.join(tree["media"], name), os.path.join(tree["cross-seeds"], name)]
    try:
        os.close(os.open(src, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        for dst in links:
            os.link(src, dst)
        st = [os.lstat(p) for p in (src, *links)]
        if len({s.st_ino for s in st}) != 1 or st[0].st_nlink != 3:
            return CheckResult(cid, "fail", "links did not share one inode",
                               _ONE_FILESYSTEM_HINT, {"nlink": st[0].st_nlink})  # fmt: skip
    except OSError as exc:
        if exc.errno == errno.EXDEV:
            return CheckResult(cid, "fail", "torrents/ and media/ are on different mounts",
                               _ONE_FILESYSTEM_HINT, {"errno": "EXDEV"})  # fmt: skip
        label = errno.errorcode.get(exc.errno or 0, "OSError")
        return CheckResult(cid, "fail", f"hardlink test failed: {label}",
                           "check that the tree is writable", {"errno": label})  # fmt: skip
    finally:
        for p in (src, *links):
            try:
                os.unlink(p)
            except OSError:
                pass
    return CheckResult(cid, "ok", "hardlinks work across torrents/, media/ and cross-seeds/",
                       data={"nlink": 3})  # fmt: skip


def check_root_squash(ctx: CheckContext) -> CheckResult:
    """``storage.root_squash``: root can chown a test file to ``puid:pgid`` on each root."""
    cid = "storage.root_squash"
    if ctx.host.geteuid() != 0:
        return CheckResult(cid, "warn", "not running as root; cannot test chown",
                           "run as root to test", {"skipped": True})  # fmt: skip
    media, facts = ctx.settings.media, {}
    for label in ("config_root", "data_root"):
        root = _real(_roots(ctx)[label])
        if not os.path.isdir(root):
            continue
        probe = os.path.join(root, f".cs-chowntest-{secrets.token_hex(8)}")
        try:
            os.close(os.open(probe, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            try:
                _chown(probe, media.puid, media.pgid)
                st = os.lstat(probe)
                squashed = (st.st_uid, st.st_gid) != (media.puid, media.pgid)
            except OSError as exc:
                if exc.errno != errno.EPERM:
                    raise
                squashed = True
        except OSError as exc:
            code = errno.errorcode.get(exc.errno or 0, "OSError")
            return CheckResult(cid, "fail", f"chown test failed on {label}: {code}",
                               data={"root": root, "errno": code})  # fmt: skip
        finally:
            try:
                os.unlink(probe)
            except OSError:
                pass
        facts[label] = {"path": root, "squashed": squashed}
        if squashed:
            nfs = (_fstype(ctx, root) or "").startswith("nfs")
            hint = _EXPORT if nfs else "the filesystem does not let root change file owners"
            return CheckResult(cid, "fail", f"root cannot chown files on {label}", hint,
                               {"roots": facts})  # fmt: skip
    return CheckResult(cid, "ok", "root can chown on every root", data={"roots": facts})


def check_layout(ctx: CheckContext) -> CheckResult:
    """``storage.layout``: the expected directories exist as ``puid:pgid`` ``0775``."""
    cid, media = "storage.layout", ctx.settings.media
    data = _real(ctx.settings.paths.data_root)
    expected = [os.path.join(data, t) for t in TOP_DIRS]
    expected += [os.path.join(data, "torrents", c) for c in media.categories]
    expected += [os.path.join(data, "media", x) for x in media.libraries]
    missing = [p for p in expected if not os.path.isdir(p)]
    wrong = []
    for p in expected:
        if p in missing:
            continue
        st = os.stat(p)
        if (st.st_uid, st.st_gid) != (media.puid, media.pgid) or stat.S_IMODE(st.st_mode) != DIR_MODE:
            wrong.append({"path": p, "uid": st.st_uid, "gid": st.st_gid,
                          "mode": stat.S_IMODE(st.st_mode)})  # fmt: skip
    if missing:
        return CheckResult(cid, "warn", f"{len(missing)} layout directories are missing", "run cs setup",
                           {"skipped": len(missing) == len(expected), "missing": missing})  # fmt: skip
    if wrong:
        return CheckResult(cid, "warn", _wrong_summary(wrong, media), _wrong_hint(wrong, media),
                           {"wrong": wrong})  # fmt: skip
    return CheckResult(cid, "ok", f"layout is {media.puid}:{media.pgid} 0775",
                       data={"checked": len(expected)})  # fmt: skip


def _wrong_owner(w: dict[str, Any], media: Any) -> bool:
    return (w["uid"], w["gid"]) != (media.puid, media.pgid)


def _wrong_summary(wrong: list[dict[str, Any]], media: Any) -> str:
    owner = sum(_wrong_owner(w, media) for w in wrong)
    if not owner:
        return f"{len(wrong)} layout directories are not mode 0775 (their {media.puid}:{media.pgid} owner is right)"
    return f"{len(wrong)} layout directories have the wrong owner or mode ({owner} with another owner)"


def _wrong_hint(wrong: list[dict[str, Any]], media: Any) -> str:
    """Name the action that clears each kind of mismatch; the ownership fix never changes a mode (WP-167).

    Each entry is classed on its own: a wrong owner needs the ownership fix, a mode below ``0775`` is raised by
    Re-create layout (once the owner is right), and a mode with extra bits is only ever fixed by hand.
    """
    owner = any(_wrong_owner(w, media) for w in wrong)
    low = any(w["mode"] != DIR_MODE and not w["mode"] & ~DIR_MODE for w in wrong)
    parts = []
    if owner:
        parts.append(f"run the ownership fix for the {media.puid}:{media.pgid} owner")
    if low:
        raise_ = "Re-create layout (Settings, Storage) or cs setup raises the mode to 0775"
        parts.append(f"then {raise_}" if owner else raise_)
    if any(w["mode"] & ~DIR_MODE for w in wrong):
        parts.append("a mode with bits beyond 0775 is never narrowed for you: chmod 0775 it by hand")
    return "; ".join(parts)


def check_ownership(ctx: CheckContext) -> CheckResult:
    """``storage.ownership``: a bounded sample count of wrong-owner entries."""
    cid, media = "storage.ownership", ctx.settings.media
    if not hasattr(os, "O_DIRECTORY"):
        return CheckResult(cid, "warn", "ownership scan needs Linux", data={"skipped": True})
    roots = ownership.resolve_roots(ctx.settings, ownership.app_dirs())
    report = ownership.scan(roots, media.puid, media.pgid, budget=ownership.Budget())
    per_root = {r.root: {"entries": r.entries, "wrong": r.wrong, "samples": r.samples}
                for r in report.roots}  # fmt: skip
    data: dict[str, Any] = {"roots": per_root, "truncated": report.truncated}
    if report.wrong:
        more = " (partial: the scan budget ran out)" if report.truncated else ""
        return CheckResult(cid, "warn", f"{report.wrong} entries have the wrong owner{more}",
                           "run the ownership fix", data)  # fmt: skip
    return CheckResult(cid, "ok", f"{report.entries} entries checked, all owned correctly", data=data)


def check_mountpoint(ctx: CheckContext) -> CheckResult:
    """``storage.mountpoint``: every declared mount is present and identity-matching (ADR-071).

    Mount-table identity only: a declared path is never stat-ed, realpath-ed or read, so an absent
    or dead external filesystem cannot hang the check or be mistaken for a mounted one. A
    ``required_external`` mount that is absent, of the wrong filesystem type, at the wrong
    source/root, or unverifiable (the mount table itself could not be read) is a FAIL; an
    ``optional_external`` one that is unavailable is a warning, never a blocker.
    """
    cid = "storage.mountpoint"
    declared = declared_mounts(ctx.settings.paths)
    if not declared:
        return CheckResult(cid, "ok", "no external mount is declared", data={"declared": {}})
    table = read_table(ctx.host.read_text)
    facts: dict[str, dict[str, Any]] = {}
    hard, soft = [], []
    for item in declared:
        observation = observe(item.path, item.requirement, table, resolve=False)
        facts[item.key] = {
            "path": item.path, "policy": item.requirement.policy,
            "state": str(observation.state), "detail": observation.detail,
        }  # fmt: skip
        if observation.ok:
            continue
        message = mount_problem(item, observation)
        (hard if item.requirement.policy == REQUIRED else soft).append(message)
    if hard:
        return CheckResult(cid, "fail", "; ".join(hard), _MOUNT_HINT, {"declared": facts})
    if soft:
        return CheckResult(cid, "warn", "; ".join(soft), _MOUNT_HINT, {"declared": facts})
    return CheckResult(cid, "ok", f"{len(facts)} declared mount(s) match the mount table",
                       data={"declared": facts})  # fmt: skip


def _same_mount(a: Any, b: Any) -> bool:
    """Say whether two mount records are the same filesystem (major:minor, else mount point)."""
    if a is None or b is None:
        return False
    if a.major_minor and b.major_minor:
        return a.major_minor == b.major_minor
    return a.mount_point == b.mount_point


def check_transcode_capacity(ctx: CheckContext) -> CheckResult:
    """``storage.transcode_capacity``: read-only capacity of the Plex transcode filesystem.

    The effective source is ``<config_root>/Plex/transcode`` (ADR-019). The check reports whether
    it shares the config or the data filesystem, warns at 75 % used and says ``critical`` at 90 %.
    It is advisory: the status is never ``fail`` and nothing is created, deleted or moved.

    Sharing comes from the mount table only. The single usage read (the same ``_free`` seam
    ``storage.free_space`` uses) is skipped while any declared external mount is unmatched, so a
    dead external path is never probed; ``df -h <path>`` is the documented manual verification.
    """
    cid = "storage.transcode_capacity"
    paths = ctx.settings.paths
    config, data = str(paths.config_root), str(paths.data_root)
    transcode = posixpath.join(config, *_TRANSCODE)
    table = read_table(ctx.host.read_text)
    if not table.available:
        return CheckResult(cid, "warn", "the mount table is unavailable; the Plex transcode "
                           "filesystem is unverified", f"verify with `df -h {transcode}`",
                           {"skipped": True})  # fmt: skip
    unavailable = [
        d.key for d in declared_mounts(paths)
        if not observe(d.path, d.requirement, table, resolve=False).ok
    ]  # fmt: skip
    if unavailable:
        return CheckResult(cid, "warn", "skipped: a declared external mount is not available, so "
                           f"the Plex transcode filesystem is unverified; verify with `df -h {transcode}`",
                           data={"skipped": True, "unavailable": unavailable})  # fmt: skip
    transcode_mount = find_mount(table.records, transcode)
    shared_with = [
        name for name, path in (("config_root", config), ("data_root", data))
        if _same_mount(transcode_mount, find_mount(table.records, path))
    ]  # fmt: skip
    layout = "shared" if shared_with else "separate"
    where = (f"shares the {' and '.join(shared_with)} filesystem" if shared_with
             else "is on a filesystem separate from config_root and data_root")  # fmt: skip
    installed = os.path.isdir(posixpath.join(config, _TRANSCODE[0]))
    subject = ("the Plex transcode directory" if installed
               else "the default Plex transcode directory (Plex is not installed)")
    probe = _nearest(transcode)
    try:
        free, total = _free(probe)
    except OSError as exc:
        code = errno.errorcode.get(exc.errno or 0, "OSError")
        return CheckResult(cid, "warn", f"could not measure the Plex transcode filesystem ({code})",
                           f"verify with `df -h {transcode}`", {"layout": layout, "probe": probe})  # fmt: skip
    used_pct = 100.0 * (total - free) / total if total else 0.0
    facts = {"layout": layout, "shared_with": shared_with, "probe": probe, "free": free,
             "total": total, "used_pct": round(used_pct, 1)}  # fmt: skip
    if used_pct >= _TRANSCODE_CRIT_PCT:
        return CheckResult(cid, "warn", f"critical: {subject} {where}, "
                           f"{used_pct:.0f}% full", "free space on that filesystem or move the "
                           "transcode scratch; this check never deletes anything",
                           {**facts, "level": "critical"})  # fmt: skip
    if used_pct >= _TRANSCODE_WARN_PCT:
        return CheckResult(cid, "warn", f"{subject} {where}, "
                           f"{used_pct:.0f}% full", "free space on that filesystem before "
                           "transcoding large files", {**facts, "level": "warn"})  # fmt: skip
    return CheckResult(cid, "ok", f"{subject} {where}, {used_pct:.0f}% full",
                       data={**facts, "level": "ok"})  # fmt: skip


_ALL = ["setup", "install", "doctor"]
register_check("storage.mountpoint", check_mountpoint, order=50, phases=_ALL)
register_check("storage.roots", check_roots, order=50, phases=_ALL)
register_check("storage.free_space", check_free_space, order=51, phases=_ALL)
register_check("storage.fs_type", check_fs_type, order=52, phases=["doctor"])
register_check("storage.same_device", check_same_device, order=53, phases=_ALL)
register_check("storage.hardlink", check_hardlink, order=54, phases=_ALL)
register_check("storage.root_squash", check_root_squash, order=55, phases=["doctor"])
register_check("storage.layout", check_layout, order=56, phases=["doctor"])
register_check("storage.ownership", check_ownership, order=57, phases=["doctor"])
register_check("storage.transcode_capacity", check_transcode_capacity, order=58, phases=["doctor"])
