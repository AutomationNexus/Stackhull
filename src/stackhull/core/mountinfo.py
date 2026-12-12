"""The one bounded mount-table reader, the mount declaration and the mount observation.

Every "what filesystem is this path on" question resolves through this module: the parser, the
longest path-boundary match, the :class:`MountRequirement` declaration and the explicit
four-state :class:`MountObservation`. Callers keep their own filesystem-type policy (which types
count as "remote"), so moving them onto the shared parser never changes their answer.

The parser is bounded (:data:`MAX_TABLE_BYTES`, :data:`MAX_RECORDS`), reads through an injectable
seam, never shells out (``findmnt`` stays out of production paths) and skips malformed or truncated
lines instead of failing the read. This module observes only; it never creates, mounts or formats
anything.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

MOUNTINFO = "/proc/self/mountinfo"
MOUNTS = "/proc/mounts"
MAX_TABLE_BYTES = 1 << 20  # 1 MiB of table text; a real table is a few hundred KiB at most
MAX_RECORDS = 4096  # a real host has well under a thousand mounts; the cap keeps the read bounded

_OCTAL = re.compile(r"\\([0-7]{3})")
_MAJOR_MINOR = re.compile(r"^\d{1,7}:\d{1,7}$")

MountPolicy = Literal["managed", "required_external", "optional_external"]
POLICIES: tuple[MountPolicy, ...] = ("managed", "required_external", "optional_external")
EXTERNAL_POLICIES: frozenset[str] = frozenset({"required_external", "optional_external"})


class MountState(StrEnum):
    """What the mount table says about a declared path; never a bare bool."""

    MATCHED = "matched"  # a mount covers the path and every declared identity field matches
    MISMATCH = "mismatch"  # a mount covers the path, but its identity differs
    ABSENT = "absent"  # no dedicated mount covers the path (the root filesystem is not one)
    UNAVAILABLE = "unavailable"  # the mount table itself could not be read


def unescape(text: str) -> str:
    r"""Undo the kernel's octal escapes (``\040`` space, ``\011`` tab, ``\012`` newline)."""
    return _OCTAL.sub(lambda m: chr(int(m.group(1), 8)), text)


def _point(text: str) -> str | None:
    """Normalize a mount point: trailing slashes removed, a bare root left as ``/``.

    The kernel always emits absolute points, but a caller's seam may hand over a platform path
    (the tests build ``C:/...`` records on Windows), so this only normalizes and never rejects.
    """
    if not text:
        return None
    return text.rstrip("/") or "/"


@dataclass(frozen=True)
class MountRecord:
    """One mount-table row, normalized; ``None`` fields are facts the source format lacks."""

    mount_point: str
    fstype: str
    source: str
    root: str = "/"
    mount_id: int | None = None
    parent_id: int | None = None
    major_minor: str | None = None
    mount_options: tuple[str, ...] = ()
    super_options: tuple[str, ...] = ()


@dataclass(frozen=True)
class MountTable:
    """A parsed table: ``available`` is false when the source could not be read."""

    records: tuple[MountRecord, ...] = ()
    available: bool = True
    truncated: bool = False


def _mountinfo_line(line: str) -> MountRecord | None:
    """Parse one ``/proc/self/mountinfo`` line, or return ``None`` when it is malformed."""
    left, sep, right = line.partition(" - ")
    fields, tail = left.split(), right.split()
    if not sep or len(fields) < 6 or len(tail) < 2:
        return None
    try:
        mount_id, parent_id = int(fields[0]), int(fields[1])
    except ValueError:
        return None
    if not _MAJOR_MINOR.match(fields[2]):
        return None
    root, point = _point(unescape(fields[3])), _point(unescape(fields[4]))
    if root is None or point is None:
        return None
    return MountRecord(
        mount_point=point,
        fstype=tail[0],
        source=unescape(tail[1]),
        root=root,
        mount_id=mount_id,
        parent_id=parent_id,
        major_minor=fields[2],
        mount_options=tuple(fields[5].split(",")) if fields[5] else (),
        super_options=tuple(tail[2].split(",")) if len(tail) > 2 and tail[2] else (),
    )


def _mounts_line(line: str) -> MountRecord | None:
    """Parse one ``/proc/mounts`` line (``source mount-point fstype options dump pass``)."""
    fields = line.split()
    if len(fields) < 3:
        return None
    point = _point(unescape(fields[1]))
    if point is None:
        return None
    return MountRecord(
        mount_point=point,
        fstype=unescape(fields[2]),
        source=unescape(fields[0]),
        mount_options=tuple(fields[3].split(",")) if len(fields) > 3 and fields[3] else (),
    )


def _collect(text: str,
             parse_line: Callable[[str], MountRecord | None],
             ) -> tuple[tuple[MountRecord, ...], bool]:  # fmt: skip
    """Parse bounded text into records; return them plus whether a bound cut the input short."""
    raw, truncated = text.encode("utf-8", "surrogatepass"), False
    if len(raw) > MAX_TABLE_BYTES:
        text, truncated = raw[:MAX_TABLE_BYTES].decode("utf-8", "replace"), True
        text = text.rpartition("\n")[0]  # a cut last line is not parseable data
    records: list[MountRecord] = []
    for line in text.splitlines():
        if len(records) >= MAX_RECORDS:
            truncated = True
            break
        record = parse_line(line)
        if record is not None:
            records.append(record)
    return tuple(records), truncated


def parse_mountinfo(text: str) -> tuple[MountRecord, ...]:
    """Parse ``/proc/self/mountinfo`` text; malformed and truncated lines are skipped, never fatal."""
    return _collect(text, _mountinfo_line)[0]


def parse_mounts(text: str) -> tuple[MountRecord, ...]:
    """Parse ``/proc/mounts`` text (no mount ids, parent ids or major:minor in that format)."""
    return _collect(text, _mounts_line)[0]


def read_table(read_text: Callable[[str], str | None],
               path: str = MOUNTINFO) -> MountTable:  # fmt: skip
    """Read ``path`` through the caller's seam and parse it; unreadable means ``available=False``."""
    text = read_text(path)
    if text is None:
        return MountTable(records=(), available=False)
    records, truncated = _collect(text, _mountinfo_line)
    return MountTable(records=records, available=True, truncated=truncated)


def _covers(mount_point: str, path: str) -> bool:
    """Say whether ``mount_point`` covers ``path`` on a path boundary (``/a/disk`` not ``/a/disks``)."""
    return mount_point == "/" or path == mount_point or path.startswith(mount_point + "/")


def find_mount(records: Iterable[MountRecord], path: str) -> MountRecord | None:
    """Return the record with the longest mount point covering ``path``, or ``None``.

    Matching is on path boundaries and the root mount covers everything, so a path outside every
    other mount falls back to ``/``. A later row wins a tie: an overmount is the visible one.
    """
    target = path.rstrip("/") or "/"
    best: MountRecord | None = None
    for record in records:
        if _covers(record.mount_point, target) and (
            best is None or len(record.mount_point) >= len(best.mount_point)
        ):
            best = record
    return best


def resolve_target(path: str, *,
                   exists: Callable[[str], bool] | None = None,
                   realpath: Callable[[str], str] | None = None,
                   ) -> tuple[str, bool]:  # fmt: skip
    """Return ``(path to consult, exists)``: the realpath when it exists, else its nearest ancestor.

    The second element is false when the requested path itself does not exist, so the caller can
    tell "this mount is here" from "the nearest existing ancestor is on the right filesystem".
    """
    probe = Path((realpath or os.path.realpath)(path)).as_posix()
    real = probe
    while True:
        if (exists or os.path.exists)(probe):
            return probe, probe == real
        parent = posixpath.dirname(probe)
        if parent == probe:
            return probe, False
        probe = parent


class _Declaration(BaseModel):
    """A frozen declaration: unknown keys are refused, so a typo cannot silently declare nothing."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class MountIdentity(_Declaration):
    """The identity a declared mount must have; every field that is set must match exactly.

    ``root`` is the mount root (the subdirectory a bind mount exposes), not the path on the host.
    """

    fstype: str | None = None
    source: str | None = None
    root: str | None = None
    major_minor: str | None = None

    @field_validator("fstype", "source")
    @classmethod
    def _text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("must not be empty")
        if len(value) > 255:
            raise ValueError("must be at most 255 characters")
        return value

    @field_validator("root")
    @classmethod
    def _root(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value.startswith("/"):
            raise ValueError("must be an absolute POSIX path")
        return _point(value)

    @field_validator("major_minor")
    @classmethod
    def _device(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _MAJOR_MINOR.match(value):
            raise ValueError("must look like <major>:<minor>")
        return value

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if all(getattr(self, name) is None
               for name in ("fstype", "source", "root", "major_minor")):  # fmt: skip
            raise ValueError("a mount identity needs at least one of fstype, source, root, major_minor")
        return self


class MountRequirement(_Declaration):
    """What a declared path needs from the mount table.

    ``managed`` (the default) is a path StackHull creates and owns: it carries no identity,
    so a legacy declaration without a policy keeps today's behaviour. ``required_external`` must be
    present and identity-matching; ``optional_external`` may be absent and an identity is optional.
    """

    policy: MountPolicy = "managed"
    identity: MountIdentity | None = None
    sentinel: str | None = None  # a relative directory that must exist inside the mount

    @field_validator("sentinel")
    @classmethod
    def _sentinel(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip("/")
        if not value or len(value) > 255 or "\0" in value or "\\" in value:
            raise ValueError("must be a non-empty relative POSIX path of at most 255 characters")
        if value.startswith("/") or re.match(r"^[A-Za-z]:", value):
            raise ValueError("must be relative to the declared path")
        if any(part in ("", ".", "..") for part in value.split("/")):
            raise ValueError("must not contain empty, '.' or '..' segments")
        return value

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.policy == "managed" and (self.identity is not None or self.sentinel is not None):
            raise ValueError(
                "a managed path has no declared identity; use required_external or optional_external"
            )
        if self.policy == "required_external" and self.identity is None:
            raise ValueError(
                "required_external needs an identity: fstype, source, root or major_minor"
            )
        return self


def identity_mismatches(record: MountRecord, identity: MountIdentity | None) -> tuple[str, ...]:
    """Return the declared identity fields the record does not match (empty means a match)."""
    if identity is None:
        return ()
    pairs = (
        ("fstype", identity.fstype, record.fstype),
        ("source", identity.source, record.source),
        ("root", identity.root, record.root),
        ("major_minor", identity.major_minor, record.major_minor),
    )
    return tuple(name for name, wanted, found in pairs if wanted is not None and wanted != found)


@dataclass(frozen=True)
class MountObservation:
    """The outcome of asking the mount table about one declared path.

    ``target`` is what was actually looked up, ``exists`` says whether the path itself is there
    (false means the nearest existing ancestor was consulted) and ``mount`` is the covering record
    when the table could be read.
    """

    path: str
    policy: str
    state: MountState
    target: str
    exists: bool | None = None
    mount: MountRecord | None = None
    mismatches: tuple[str, ...] = field(default_factory=tuple)
    sentinel_missing: str | None = None

    @property
    def ok(self) -> bool:
        """True only for :attr:`MountState.MATCHED`; the state itself stays the answer."""
        return self.state is MountState.MATCHED

    @property
    def detail(self) -> str:
        """A short operator-facing summary; it never echoes a mount source."""
        if self.state is MountState.MATCHED:
            return "mounted and identity matches"
        if self.state is MountState.MISMATCH:
            return "mounted but identity differs: " + ", ".join(self.mismatches)
        if self.sentinel_missing:
            return f"mounted but the sentinel directory {self.sentinel_missing!r} is missing"
        if self.state is MountState.ABSENT:
            return "no declared mount covers this path"
        return "the mount table is unavailable"


def observe(path: str, requirement: MountRequirement, table: MountTable, *,
            resolve: bool = True,
            exists: Callable[[str], bool] | None = None,
            realpath: Callable[[str], str] | None = None,
            ) -> MountObservation:  # fmt: skip
    """Compare a declared path with the mount table and return an explicit state.

    The covering mount is the longest path-boundary match, with ``/`` as the fallback. For an
    external policy, a path covered only by the root mount is *absent*: the root filesystem is not
    the dedicated mount the declaration is about. ``resolve=False`` skips the filesystem lookups
    for callers that must stay bounded and inject their own answer.
    """
    if resolve:
        target, present = resolve_target(path, exists=exists, realpath=realpath)
    else:
        target, present = path.rstrip("/") or "/", None
    if not table.available:
        return MountObservation(path, requirement.policy, MountState.UNAVAILABLE, target, present)
    record = find_mount(table.records, target)
    if record is None or (
        requirement.policy in EXTERNAL_POLICIES and record.mount_point == "/" and target != "/"
    ):
        return MountObservation(path, requirement.policy, MountState.ABSENT, target, present, record)
    mismatches = identity_mismatches(record, requirement.identity)
    state = MountState.MISMATCH if mismatches else MountState.MATCHED
    if state is MountState.MATCHED and requirement.sentinel and not sentinel_present(path, requirement.sentinel):
        return MountObservation(path, requirement.policy, MountState.ABSENT, target, present, record,
                                sentinel_missing=requirement.sentinel)  # fmt: skip
    return MountObservation(path, requirement.policy, state, target, present, record, mismatches)


def sentinel_present(root: str, sentinel: str) -> bool:
    """Return whether ``sentinel`` is a directory strictly inside ``root`` once symlinks resolve.

    Only asked after the table shows the identity-matched mount, so the stat lands on the mounted
    filesystem. A symlink that leaves the root, or any error, reads as missing: fail closed.
    """
    try:
        base = os.path.realpath(root)
        probe = os.path.realpath(os.path.join(root, sentinel))
        return probe != base and os.path.commonpath([base, probe]) == base and os.path.isdir(probe)
    except (OSError, ValueError):
        return False


APP_KEY = re.compile(r"^app:([a-z][a-z0-9]*(?:-[a-z0-9]+)*):([a-z][a-z0-9]*):(/[A-Za-z0-9._/-]*[A-Za-z0-9._-])$")


def app_mount_key(app_id: str, container: str, target: str) -> str:
    """Return the ``paths.mounts`` key that declares one app bind: ``app:<id>:<key>:<target>``."""
    return f"app:{app_id}:{container}:{target}"


def split_app_key(key: str) -> tuple[str, str, str] | None:
    """Return ``(app id, container key, target)`` for an app-mount key, else ``None``."""
    found = APP_KEY.match(key)
    if not found or any(part in ("", ".", "..") for part in found[3].split("/")[1:]):
        return None
    return found[1], found[2], found[3]
