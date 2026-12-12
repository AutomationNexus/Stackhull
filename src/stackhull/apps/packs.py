"""Operator-supplied app packs (SECURITY S20): extra app definitions on top of the bundled set.

A pack is a directory with a ``pack.yml`` and an ``apps/`` subtree of ``app.yml`` manifests, each
optionally shipping ``hooks.py`` and ``files/``. A pack hook runs as root, so a pack loads only while
its whole tree matches the sha256 recorded in ``.trusted.json`` when it was trusted; any change makes
it untrusted again until the operator runs ``cs pack trust``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import tempfile
import time
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from stackhull import __version__
from stackhull.apps import custom
from stackhull.apps.fixtures import _chain, _tree
from stackhull.apps.manifest import ID_RE, AppManifest, ManifestError, parse_manifest
from stackhull.apps.registry import Registry, RegistryError
from stackhull.core import locks
from stackhull.core.atomic import atomic_write
from stackhull.core.checks import CheckContext, CheckResult, register_check

log = logging.getLogger(__name__)

PACK_FILE = "pack.yml"
APPS = "apps"
TRUST = ".trusted.json"
ID = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
MAX_BYTES = 64 * 1024 * 1024
READ_CHUNK = 1 << 16  # bytes copied from an archive member at a time; the cap is checked as each chunk lands
_GEN_FILE = re.compile(r"app\.g[1-9]\d*\.yml")
_VERSION = re.compile(r"^\d+(?:\.\d+)*$")
_ZIP_FILE_TYPE = 0o170000
_ZIP_SYMLINK = 0o120000
STAGE = ".stage-"  # root/.stage-<id>-<hex>: a replacement being copied and checked (never loaded)
REPLACED = ".replaced-"  # root/.replaced-<id>-<hex>: the old tree, set aside while a replacement swaps in
SUFFIX_HEX = 8  # the random hex suffix of a .stage-/.replaced- directory
LOCK = "packs"  # core.locks: serializes every change to the packs on disk
LOCK_WAIT_S = 120.0


class PackError(ValueError):
    """An app pack is invalid, unsafe or cannot be installed; ``problems`` lists every reason."""

    def __init__(self, problems: str | Iterable[str]) -> None:
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


class PackInUse(PackError):
    """A pack cannot be removed because apps from it are installed; ``apps`` names them."""

    def __init__(self, pack_id: str, apps: Iterable[str]) -> None:
        self.apps = sorted(apps)
        super().__init__(f"cannot remove {pack_id}: its apps are installed: {', '.join(self.apps)}; "
                         "remove them first (cs remove <app>)")


class PackManifest(BaseModel):
    """The validated ``pack.yml`` of one app pack (unknown keys and mutation are refused)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    name: str = ""
    version: str
    description: str = ""
    min_manager: str | None = None
    apps: list[str] = Field(min_length=1)

    @field_validator("id")
    @classmethod
    def _pack_id(cls, v: str) -> str:
        if not ID.fullmatch(v) or v == "custom":
            raise ValueError(f"invalid pack id {v!r}")
        return v

    @field_validator("version")
    @classmethod
    def _version(cls, v: str) -> str:
        if not v or any(c.isspace() for c in v):
            raise ValueError(f"invalid version {v!r}: it must be non-empty with no spaces")
        return v

    @field_validator("apps")
    @classmethod
    def _apps(cls, v: list[str]) -> list[str]:
        if len(set(v)) != len(v):
            raise ValueError("apps must not repeat an app id")
        for app_id in v:
            if not ID.fullmatch(app_id) or app_id == "custom":
                raise ValueError(f"invalid app id {app_id!r}")
        return v


@dataclass(frozen=True)
class PackInfo:
    """One loaded app pack: its manifest facts, tree digest and directory."""

    id: str
    name: str
    version: str
    description: str
    apps: tuple[str, ...]
    sha256: str
    path: str
    min_manager: str | None = None


@dataclass(frozen=True)
class PackState:
    """What the loader found. ``dir`` is ``None`` while the packs directory does not exist."""

    dir: str | None = None
    packs: tuple[PackInfo, ...] = ()
    problems: tuple[str, ...] = ()
    manifests: dict[str, AppManifest] = field(default_factory=dict)
    dirs: dict[str, Path] = field(default_factory=dict)


def _format_error(src: Path, error: dict[str, Any]) -> str:
    """Render one pydantic error as ``<file>: <field>: <message>``."""
    where = ".".join(str(part) for part in error["loc"])
    message = error["msg"].removeprefix("Value error, ")
    return f"{src}: {where}: {message}" if where else f"{src}: {message}"


def _parse_pack_manifest(pack_dir: Path) -> tuple[PackManifest | None, list[str]]:
    """Parse ``<pack>/pack.yml``; return the model or the problems that refused it."""
    src = pack_dir / PACK_FILE
    try:
        text = src.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return None, [f"{src}: cannot read: {type(exc).__name__}"]
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return None, [f"{src}: invalid YAML: {exc}"]
    if not isinstance(data, dict):
        return None, [f"{src}: {PACK_FILE} must be a mapping"]
    try:
        return PackManifest.model_validate(data), []
    except ValidationError as exc:
        return None, [_format_error(src, error) for error in exc.errors()]


def _version_tuple(text: str) -> tuple[int, ...] | None:
    """Return a dotted numeric version as an int tuple, or ``None`` when it is not one."""
    if not _VERSION.fullmatch(text):
        return None
    return tuple(int(part) for part in text.split("."))


def _min_manager_problem(manifest: PackManifest) -> str | None:
    """Return why ``min_manager`` excludes this manager, or ``None``."""
    if manifest.min_manager is None:
        return None
    needed = _version_tuple(manifest.min_manager)
    if needed is None:
        return f"min_manager {manifest.min_manager!r} must be a dotted numeric version such as 1.2.0"
    have = _version_tuple(__version__)
    if have is None:
        return f"cannot compare min_manager {manifest.min_manager!r} with the manager version {__version__!r}"
    if needed > have:
        return f"min_manager {manifest.min_manager!r} needs a newer manager (this is {__version__})"
    return None


def pack_digest(base: Path) -> str:
    """Return the sha256 of a pack tree: sorted relative paths, ``__pycache__`` skipped, no symlinks."""
    base = Path(base)
    if not base.is_dir():
        raise PackError(f"{base}: not a directory")
    entries: list[tuple[str, Path, bool]] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for name in dirnames:
            path = Path(dirpath) / name
            rel = path.relative_to(base).as_posix()
            if path.is_symlink():
                raise PackError(f"{rel}: a symlink is not allowed in an app pack")
            entries.append((rel, path, True))
        for name in filenames:
            if name == "__pycache__":
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(base).as_posix()
            if path.is_symlink():
                raise PackError(f"{rel}: a symlink is not allowed in an app pack")
            if not path.is_file():
                raise PackError(f"{rel}: only regular files are allowed in an app pack")
            entries.append((rel, path, False))
    digest = hashlib.sha256()
    for rel, path, is_dir in sorted(entries, key=lambda entry: entry[0]):
        digest.update((b"D" if is_dir else b"F") + rel.encode("utf-8") + b"\0")
        if not is_dir:
            digest.update(path.read_bytes())
    return digest.hexdigest()


def read_trust(root: Path) -> dict[str, str]:
    """Return the recorded pack digests; a missing or unreadable file means nothing is trusted."""
    try:
        data = json.loads((Path(root) / TRUST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {key: value for key, value in data.items() if isinstance(key, str) and isinstance(value, str)}


def write_trust(root: Path, trust: Mapping[str, str]) -> None:
    """Record ``trust`` (pack id -> sha256) at ``root/.trusted.json`` with mode 0600."""
    payload = json.dumps(dict(trust), indent=2, sort_keys=True) + "\n"
    atomic_write(Path(root) / TRUST, payload.encode("utf-8"), 0o600)


def _subdirs(path: Path) -> list[Path]:
    """Return the visible subdirectories of ``path`` (dot/underscore names and ``__pycache__`` skipped)."""
    try:
        return sorted(
            (p for p in path.iterdir()
             if p.is_dir() and p.name != "__pycache__" and not p.name.startswith((".", "_"))),
            key=lambda p: p.name,
        )
    except OSError:
        return []


def _validate_apps(
    pack_dir: Path, manifest: PackManifest, reserved_ids: set[str], claimed_ids: set[str],
) -> tuple[dict[str, AppManifest], list[str]]:  # fmt: skip
    """Validate the packed ``apps/`` tree; return the manifests and every problem found."""
    apps_dir = pack_dir / APPS
    if not apps_dir.is_dir():
        return {}, [f"{pack_dir}: {APPS}/ is missing"]
    declared = list(manifest.apps)
    declared_set = set(declared)
    problems = [
        f"{path}: app {path.name!r} is not declared in {PACK_FILE}"
        for path in _subdirs(apps_dir) if path.name not in declared_set
    ]
    apps: dict[str, AppManifest] = {}
    for app_id in declared:
        app_dir = apps_dir / app_id
        if not app_dir.is_dir():
            problems.append(f"{app_dir}: {APPS}/{app_id}/app.yml is missing")
            continue
        try:
            generations = [path.name for path in app_dir.iterdir() if _GEN_FILE.fullmatch(path.name)]
        except OSError as exc:
            problems.append(f"{app_dir}: cannot be read: {type(exc).__name__}")
            continue
        if generations:
            problems.append(f"{app_dir}: app packs do not support generations yet")
            continue
        app_yml = app_dir / "app.yml"
        if not app_yml.is_file():
            problems.append(f"{app_dir}: app.yml is missing")
            continue
        warnings: list[str] = []
        try:
            app_manifest = parse_manifest(app_yml.read_text(encoding="utf-8"),
                                          f"{manifest.id}/{app_id}/app.yml", warnings=warnings)  # fmt: skip
        except ManifestError as exc:
            problems.extend(f"{app_dir}: {error}" for error in exc.errors)
            continue
        except (OSError, UnicodeDecodeError) as exc:
            problems.append(f"{app_dir}: cannot read app.yml: {type(exc).__name__}")
            continue
        for warning in warnings:  # kept loaded: the app may already be installed and linked
            log.warning("%s/%s/app.yml: %s", manifest.id, app_id, warning)
        if app_manifest.group == "custom":
            problems.append(f"{app_dir}: group custom is reserved for operator-defined apps")
        elif app_manifest.id != app_id:
            problems.append(f"{app_dir}: id {app_manifest.id!r} must equal its directory name")
        elif app_id in reserved_ids:
            problems.append(f"{app_dir}: id {app_id!r} is already a bundled or fixture app")
        elif app_id in claimed_ids:
            problems.append(f"{app_dir}: id {app_id!r} is already provided by another app pack")
        else:
            apps[app_id] = app_manifest
    return apps, problems


@dataclass(frozen=True)
class TreeCheck:
    """What ``validate_tree`` found: ``info`` and ``manifests`` are set only when ``problems`` is empty."""

    info: PackInfo | None
    manifest: PackManifest | None
    manifests: dict[str, AppManifest]
    problems: tuple[str, ...]


def validate_tree(
    pack_dir: Path, *, pack_id: str, expected_digest: str | None, root_uid: int, top: Path,
    reserved_ids: set[str], claimed_ids: set[str], mismatch: str | None = None,
) -> TreeCheck:  # fmt: skip
    """Check one pack tree the way the loader does: ownership and modes, ``pack.yml``, id, ``min_manager``, digest, apps.

    ``pack_id`` is the id the manifest must carry (the directory name for an installed pack); the tree's digest must
    equal ``expected_digest`` (``mismatch`` is the problem reported when it does not). The first failing step ends the
    check, as at load.
    """
    def refused(*problems: str) -> TreeCheck:
        return TreeCheck(None, None, {}, problems)

    if why := _chain(pack_dir, root_uid, top):
        return refused(f"{pack_dir}: refused, {why}")
    if why := _tree(pack_dir, root_uid):
        return refused(f"{pack_dir}: refused, {why}")
    manifest, parse_problems = _parse_pack_manifest(pack_dir)
    if manifest is None:
        return refused(*parse_problems)
    if manifest.id != pack_id:
        return refused(f"{pack_dir}: pack id {manifest.id!r} must equal its directory name")
    if why := _min_manager_problem(manifest):
        return refused(f"{pack_dir}: {why}")
    try:
        digest = pack_digest(pack_dir)
    except (PackError, OSError) as exc:
        details = exc.problems if isinstance(exc, PackError) else [type(exc).__name__]
        return refused(*(f"{pack_dir}: {problem}" for problem in details))
    if expected_digest != digest:
        return refused(mismatch or f"{pack_dir}: its contents do not match the expected sha256")
    apps, app_problems = _validate_apps(pack_dir, manifest, reserved_ids, claimed_ids)
    if app_problems:
        return refused(*app_problems)
    info = PackInfo(pack_id, manifest.name, manifest.version, manifest.description,
                    tuple(manifest.apps), digest, str(pack_dir), manifest.min_manager)  # fmt: skip
    return TreeCheck(info, manifest, apps, ())


def _leftovers(root: Path) -> list[Path]:
    """Return the staging and set-aside directories an interrupted ``replace`` left under ``root``."""
    try:
        return sorted((p for p in root.iterdir() if p.name.startswith((STAGE, REPLACED))), key=lambda p: p.name)
    except OSError:
        return []


def _leftover_problem(path: Path) -> str:
    if path.name.startswith(STAGE):
        return f"{path}: left over from an interrupted pack replace (never loaded); it is safe to delete"
    return (f"{path}: the old tree set aside by an interrupted pack replace (never loaded); run the replace again "
            "(cs pack add <path> --replace), which restores or deletes it")  # fmt: skip


def load_packs(
    root: Path, *, bundled_ids: set[str], root_uid: int | None = None, top: Path | None = None,
) -> PackState:  # fmt: skip
    """Load and verify every trusted pack under ``root``; a refused pack is skipped, others still load.

    Directories an interrupted ``replace`` left behind (``.stage-*``, ``.replaced-*``) never load; each is a problem.
    """
    root = Path(root)
    if root_uid is None:
        root_uid = os.getuid() if hasattr(os, "getuid") else 0
    top = root if top is None else Path(top)
    if not root.exists():
        return PackState()
    if not root.is_dir():
        return PackState(str(root), problems=(f"{root}: not a directory",))
    trust = read_trust(root)
    infos: list[PackInfo] = []
    manifests: dict[str, AppManifest] = {}
    dirs: dict[str, Path] = {}
    problems: list[str] = []
    claimed: set[str] = set()
    for pack_dir in _subdirs(root):
        pack_id = pack_dir.name
        found = validate_tree(
            pack_dir, pack_id=pack_id, expected_digest=trust.get(pack_id), root_uid=root_uid, top=top,
            reserved_ids=bundled_ids, claimed_ids=claimed,
            mismatch=f"{pack_id}: not trusted (its contents changed or it was never trusted); "
                     f"run: cs pack trust {pack_id}",
        )  # fmt: skip
        if found.info is None:
            problems.extend(found.problems)
            continue
        infos.append(found.info)
        manifests.update(found.manifests)
        dirs.update({app_id: pack_dir / APPS / app_id for app_id in found.manifests})
        claimed.update(found.manifests)
    problems.extend(_leftover_problem(path) for path in _leftovers(root))
    return PackState(str(root), tuple(infos), tuple(problems), manifests, dirs)


def apply_packs(registry: Registry, state: PackState) -> tuple[Registry, PackState]:
    """Add the loaded pack apps to ``registry``; an inconsistent set loads nothing and says why."""
    if not state.manifests:
        return registry, state
    try:
        return registry.with_packs(state.manifests, state.dirs), state
    except RegistryError as exc:
        why = f"{state.dir}: refused, {'; '.join(exc.errors)}"
        return registry, PackState(state.dir, problems=(*state.problems, why))


def check_packs(ctx: CheckContext) -> CheckResult | None:
    """Report loaded packs; nothing while the packs dir is unset or empty and there is no problem."""
    state = ctx.packs
    if state is None or state.dir is None:
        return None
    data = {"dir": state.dir, "packs": [pack.id for pack in state.packs], "problems": list(state.problems)}
    if state.problems:
        return CheckResult("apps.packs", "fail", f"app packs refused: {'; '.join(state.problems)}",
                           "Run: cs pack list", data)  # fmt: skip
    if state.packs:
        loaded = ", ".join(f"{pack.id} {pack.version}" for pack in state.packs)
        return CheckResult("apps.packs", "ok", f"app packs loaded: {loaded}", None, data)
    return None


register_check("apps.packs", check_packs, order=71, phases=["doctor"])


def _archive_symlink(info: zipfile.ZipInfo) -> bool:
    """Return True when a zip member records itself as a symlink."""
    return (info.external_attr >> 16) & _ZIP_FILE_TYPE == _ZIP_SYMLINK


def unpack(path: Path, into: Path) -> Path:
    """Return a pack directory: ``path`` itself, or a safely extracted ``.whl``/``.zip`` under ``into``."""
    path, into = Path(path), Path(into)
    if path.is_dir():
        return path
    if not path.is_file():
        raise PackError(f"{path}: not a directory or a .whl/.zip archive")
    if path.suffix.lower() not in (".whl", ".zip"):
        raise PackError(f"{path}: unsupported archive (expected .whl or .zip)")
    into.mkdir(parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="pack-", dir=into))
    root = dest.resolve()
    total = 0
    try:
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                name = info.filename
                if not name or "\0" in name:
                    raise PackError(f"{path}: invalid archive member {name!r}")
                if name.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", name):
                    raise PackError(f"{name}: absolute paths are not allowed in an app pack archive")
                if _archive_symlink(info):
                    raise PackError(f"{name}: symlinks are not allowed in an app pack archive")
                target = (dest / name).resolve()
                if not target.is_relative_to(root):
                    raise PackError(f"{name}: path escapes the extraction directory")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if total + info.file_size > MAX_BYTES:
                    raise PackError(f"{path}: archive is larger than {MAX_BYTES} bytes")
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as member, target.open("wb") as out:
                    while chunk := member.read(READ_CHUNK):
                        total += len(chunk)
                        if total > MAX_BYTES:
                            raise PackError(f"{path}: archive is larger than {MAX_BYTES} bytes")
                        out.write(chunk)
    except (zipfile.BadZipFile, OSError) as exc:
        shutil.rmtree(dest, ignore_errors=True)
        raise PackError(f"{path}: cannot extract: {type(exc).__name__}") from None
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    entries = list(dest.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        return entries[0]
    return dest


def _check_source_tree(src: Path) -> None:
    """Refuse symlinks and non-regular files in ``src`` and ``src`` larger than ``MAX_BYTES``."""
    if src.is_symlink() or not src.is_dir():
        raise PackError(f"{src}: not a directory")
    total = 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames[:] = sorted(name for name in dirnames if name != "__pycache__")
        for name in dirnames:
            path = Path(dirpath) / name
            if path.is_symlink():
                raise PackError(f"{path}: a symlink is not allowed in an app pack")
        for name in filenames:
            if name == "__pycache__":
                continue
            path = Path(dirpath) / name
            if path.is_symlink():
                raise PackError(f"{path}: a symlink is not allowed in an app pack")
            if not path.is_file():
                raise PackError(f"{path}: only regular files are allowed in an app pack")
            total += path.stat().st_size
            if total > MAX_BYTES:
                raise PackError(f"{src}: app pack is larger than {MAX_BYTES} bytes")


def _normalize_modes(base: Path) -> None:
    """Set every directory under ``base`` to 0700 and every file to 0600: the state dir's modes (doctor ``state.perms``)."""
    for dirpath, _dirnames, filenames in os.walk(base):
        os.chmod(dirpath, 0o700)
        for name in filenames:
            os.chmod(Path(dirpath) / name, 0o600)


def _copy(src: Path, dest: Path) -> None:
    """Copy a pack source tree into the new directory ``dest`` (no ``__pycache__``) with the state dir's modes.

    ``dest`` is created first and exclusively, so an existing directory is never written into (or removed by a
    caller's cleanup); a failed copy removes what it wrote, and any I/O failure is a ``PackError``.
    """
    try:
        dest.mkdir()
    except FileExistsError:
        raise PackError(f"{dest}: already exists; remove it first (--replace)") from None
    except OSError as exc:
        raise PackError(f"{dest}: cannot create it ({exc.strerror or type(exc).__name__})") from None
    try:
        shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__"), dirs_exist_ok=True)
        _normalize_modes(dest)
    except BaseException as exc:
        shutil.rmtree(dest, ignore_errors=True)
        if isinstance(exc, OSError):  # shutil.Error is an OSError
            why = getattr(exc, "strerror", None) or type(exc).__name__
            raise PackError(f"{dest}: cannot copy the pack there ({why})") from None
        raise


def _confirmed(src: Path, digest: str, expected_digest: str | None) -> None:
    """Refuse a source whose digest is not the one the operator confirmed (it changed after it was shown)."""
    if expected_digest is not None and digest != expected_digest:
        raise PackError(f"{src}: the pack changed after its sha256 was shown (now {digest}); nothing was changed, "
                        "review it and run the command again")  # fmt: skip


def _reserved_prefix(manifest: PackManifest, grandfathered: Iterable[str]) -> list[str]:
    """Return the problems for app ids that start with the operator custom-app prefix and are not already installed."""
    kept = set(grandfathered)
    return [f"{manifest.id}: app id {app_id!r} starts with {custom.PREFIX!r}, which is reserved for operator-defined apps"
            for app_id in manifest.apps if app_id.startswith(custom.PREFIX) and app_id not in kept]


def _source(
    src: Path, reserved_ids: set[str], claimed_ids: set[str], grandfathered: Iterable[str] = (),
) -> tuple[PackManifest, str]:  # fmt: skip
    """Check a pack source tree (shape, size, manifest, ``min_manager``, apps); return its manifest and digest.

    Used only when a pack is installed or replaced (never when one is loaded), so the ``custom-`` id prefix is
    refused for new ids here while a pack already installed with such an id keeps loading.
    """
    _check_source_tree(src)
    manifest, parse_problems = _parse_pack_manifest(src)
    if manifest is None:
        raise PackError(parse_problems)
    if why := _min_manager_problem(manifest):
        raise PackError(f"{src}: {why}")
    _apps, app_problems = _validate_apps(src, manifest, reserved_ids, claimed_ids)
    app_problems = [*app_problems, *_reserved_prefix(manifest, grandfathered)]
    if app_problems:
        raise PackError(app_problems)
    try:
        digest = pack_digest(src)
    except OSError as exc:
        raise PackError(f"{src}: cannot read: {type(exc).__name__}") from None
    return manifest, digest


def claimed_by_others(root: Path, pack_id: str, *, reserved_ids: set[str], root_uid: int | None = None) -> set[str]:
    """Return the app ids the loaded packs other than ``pack_id`` provide (a new pack may not reuse one)."""
    state = load_packs(root, bundled_ids=reserved_ids, root_uid=root_uid)
    return {app_id for info in state.packs if info.id != pack_id for app_id in info.apps}


def install(
    src: Path, root: Path, *, reserved_ids: set[str], root_uid: int | None = None,
    claimed_ids: set[str] | None = None, expected_digest: str | None = None,
) -> tuple[PackManifest, str, Path]:  # fmt: skip
    """Validate, copy and trust one app pack; return ``(manifest, digest, destination)``.

    The source tree is checked for symlinks, non-regular files and size only: the operator may keep it
    in a home directory, so no parent-ownership walk runs there (``root_uid`` is accepted for parity).
    ``claimed_ids`` are the app ids other packs already provide; ``None`` reads them from the loaded packs.
    ``expected_digest`` is the sha256 the operator confirmed: a source that no longer has it is refused.
    """
    src, root = Path(src), Path(root)
    if claimed_ids is None:
        claimed_ids = set()
        if root.is_dir():
            manifest_id = getattr(_parse_pack_manifest(src)[0], "id", "")
            claimed_ids = claimed_by_others(root, manifest_id, reserved_ids=reserved_ids, root_uid=root_uid)
    early = _parse_pack_manifest(src)[0]
    if early is not None and ID.fullmatch(early.id) and root.is_dir():
        recover(root, early.id)
        early_dest = root / early.id
        if early_dest.exists() or early_dest.is_symlink():  # say so before any other complaint about the source
            raise PackError(f"{early_dest}: already exists; remove it first (--replace)")
    manifest, digest = _source(src, reserved_ids, claimed_ids)
    _confirmed(src, digest, expected_digest)
    if root.is_dir():
        recover(root, manifest.id)
    dest = root / manifest.id
    if dest.exists() or dest.is_symlink():
        raise PackError(f"{dest}: already exists; remove it first (--replace)")
    root.mkdir(parents=True, exist_ok=True)
    _copy(src, dest)
    try:
        if pack_digest(dest) != digest:
            raise PackError(f"{dest}: the copied tree does not match the source")
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    trust = read_trust(root)
    trust[manifest.id] = digest
    write_trust(root, trust)
    return manifest, digest, dest


def remove_pack(root: Path, pack_id: str) -> PackInfo:
    """Remove a pack's directory, its trust entry and its own replace leftovers; return what was removed.

    This takes no locks: outside ``remove()`` (which holds ``packs`` and the pack's ``app:*`` locks) it must not be
    used on a live host.

    A ``.replaced-<id>-*`` tree an interrupted replace left would otherwise be restored by the next ``add``.
    """
    if not ID.fullmatch(pack_id):
        raise PackError(f"{pack_id!r}: invalid pack id")
    root = Path(root)
    target = root / pack_id
    resolved_root = root.resolve()
    resolved = target.resolve()
    if (target.is_symlink() or not target.is_dir()
            or not resolved.is_relative_to(resolved_root) or resolved == resolved_root):  # fmt: skip
        raise PackError(f"{target}: not a pack directory inside {root}")
    manifest, parse_problems = _parse_pack_manifest(target)
    if manifest is None:
        raise PackError(parse_problems)
    if manifest.id != pack_id:
        raise PackError(f"{target}: pack id {manifest.id!r} must equal its directory name")
    try:
        digest = pack_digest(target)
    except (PackError, OSError):
        digest = ""
    for stale in _leftovers_of(root, REPLACED, pack_id) + _leftovers_of(root, STAGE, pack_id):
        shutil.rmtree(stale, ignore_errors=True)  # first: a crash after the pack went must leave nothing to restore
    shutil.rmtree(target)
    trust = read_trust(root)
    if trust.pop(pack_id, None) is not None:
        write_trust(root, trust)
    return PackInfo(pack_id, manifest.name, manifest.version, manifest.description,
                    tuple(manifest.apps), digest, str(target), manifest.min_manager)  # fmt: skip


def remove[T](
    root: Path, pack_id: str, *, installed: Callable[[], Iterable[str]], paths: Any = None,
    owner: str = "pack.remove", lock_timeout: float = LOCK_WAIT_S, also: Iterable[str] = (),
    after: Callable[[PackInfo], T] | None = None,
) -> PackInfo | T:  # fmt: skip
    """Remove a pack while holding ``packs`` and every ``app:<id>`` of it, so no install job can race the removal.

    Lock order follows ``core.locks`` (``packs`` before ``app:*``, the apps sorted). The pack's apps come from its
    ``pack.yml``, or from its ``apps/<id>`` directories when that does not parse. ``installed()`` is read under the
    locks; an installed app of the pack (``PackInUse``) refuses the removal. Nothing is changed on any refusal.
    ``also`` adds app ids (the loaded registry's view) to the locked and checked set. ``after`` is called with the
    removed ``PackInfo`` while the locks are still held (a live registry reload belongs there) and its result is
    returned; without it the ``PackInfo`` is. One deadline covers every lock wait.
    """
    if not ID.fullmatch(pack_id):
        raise PackError(f"{pack_id!r}: invalid pack id")
    root = Path(root)
    deadline = time.monotonic() + lock_timeout
    busy = ("another app pack change or a job on one of its apps is running; "
            "nothing was changed, try again")  # fmt: skip
    try:
        with locks.acquire(LOCK, timeout=lock_timeout, owner=owner, paths=paths):
            # found by listing ``root``, not built from the (caller-supplied) id
            target = next((p for p in _subdirs(root) if p.name == pack_id), None)
            manifest = _parse_pack_manifest(target)[0] if target is not None else None
            apps = set(manifest.apps) if manifest else _app_dirs(target) if target is not None else set()
            apps |= set(also)
            wait = max(0.0, deadline - time.monotonic())
            with locks.acquire(*[f"app:{a}" for a in sorted(apps)], timeout=wait, owner=owner, paths=paths):
                if stuck := apps & set(installed()):
                    raise PackInUse(pack_id, stuck)
                gone = remove_pack(root, pack_id)
                return gone if after is None else after(gone)
    except locks.LockBusy:
        raise PackError(busy) from None


def _leftovers_of(root: Path, prefix: str, pack_id: str) -> list[Path]:
    """Return ``pack_id``'s own leftovers of one kind, named exactly ``<prefix><pack_id>-<8 hex>``.

    ``prefix`` is ``STAGE`` or ``REPLACED``. A prefix test is not enough: ``.replaced-foo-`` also starts ``.replaced-foo-bar-ab12cd34``, pack ``foo-bar``'s
    only good copy. The random suffix has a fixed width, so the id is everything before it and is compared whole.
    """
    pattern = re.compile(rf"{re.escape(prefix)}(?P<id>.+)-[0-9a-f]{{{SUFFIX_HEX}}}")
    return [p for p in _leftovers(root) if (m := pattern.fullmatch(p.name)) is not None and m["id"] == pack_id]


def _suffix() -> str:
    return secrets.token_hex(SUFFIX_HEX // 2)


def _aside(root: Path, pack_id: str) -> list[Path]:
    return _leftovers_of(root, REPLACED, pack_id)


def recover(root: Path, pack_id: str) -> Path | None:
    """Undo an interrupted ``replace`` of ``pack_id``: restore the set-aside old tree when the pack dir is missing.

    Returns the restored path, or ``None`` when there was nothing to restore. Two or more set-aside trees and no
    pack dir is ambiguous: ``PackError`` names them, nothing moves.
    """
    root = Path(root)
    dest = root / pack_id
    if dest.exists() or dest.is_symlink():
        return None
    asides = _aside(root, pack_id)
    if not asides:
        return None
    if len(asides) > 1:
        raise PackError(f"{dest} is missing and several old trees were set aside ({', '.join(p.name for p in asides)}); "
                        f"rename the right one to {dest} by hand")  # fmt: skip
    os.rename(asides[0], dest)
    return dest


@dataclass(frozen=True)
class Replaced:
    """What ``replace`` did: the old and new manifest facts, the new digest and the pack's installed apps."""

    old: PackManifest | None
    new: PackManifest
    digest: str
    path: Path
    installed: tuple[str, ...]


def _old_manifest(root: Path, pack_id: str) -> PackManifest | None:
    dest = root / pack_id
    if not dest.is_dir():
        return None
    manifest, _problems = _parse_pack_manifest(dest)
    return manifest


def _app_dirs(pack_dir: Path) -> set[str]:
    """Return the app ids a pack tree could provide by its ``apps/<id>`` directories (its manifest may not parse)."""
    try:
        return {p.name for p in (pack_dir / APPS).iterdir() if p.is_dir() and ID_RE.match(p.name)}
    except OSError:
        return set()


def _vanishing(old_apps: Iterable[str], new: PackManifest, installed: set[str]) -> list[str]:
    return sorted((set(old_apps) & installed) - set(new.apps))


def replace(
    src: Path, root: Path, *, reserved_ids: set[str], installed: Callable[[], Iterable[str]],
    registry: Registry | None = None, root_uid: int | None = None, paths: Any = None,
    lock_timeout: float = LOCK_WAIT_S, owner: str = "pack.replace", expected_digest: str | None = None,
) -> Replaced:  # fmt: skip
    """Upgrade (or first install) the pack in ``src`` in place, while its apps may be installed.

    Refused only when an installed app of the old pack is not in the new one; when the old ``pack.yml`` does not
    parse, the old pack's apps are its ``apps/<id>`` directories. ``expected_digest`` is the sha256 the operator
    confirmed: a source that no longer has it is refused. The new tree is staged in ``root/.stage-<id>-<hex>``
    and checked exactly as the loader will (ownership, modes, digest equal to the source's, apps, no app id
    another pack provides) and the whole pack set is checked against ``registry``. Then, holding ``packs`` and
    every ``app:<id>`` of the pack (so running jobs finish first), the old tree is renamed aside, the stage
    renamed in and the new digest trusted (``_swap``): a failure before the trust file is replaced renames back
    in reverse, leaving the old tree under its still-recorded digest; a failure after it rolls forward to the
    new, trusted tree. The set-aside tree is deleted last. The live registry is not changed.
    """
    src, root = Path(src), Path(root)
    if root_uid is None:
        root_uid = os.getuid() if hasattr(os, "getuid") else 0
    root.mkdir(parents=True, exist_ok=True)
    busy = None
    try:
        with locks.acquire(LOCK, timeout=lock_timeout, owner=owner, paths=paths):
            return _replace_locked(src, root, reserved_ids=reserved_ids, installed=installed, registry=registry,
                                   root_uid=root_uid, paths=paths, lock_timeout=lock_timeout, owner=owner,
                                   expected_digest=expected_digest)  # fmt: skip
    except locks.LockBusy as exc:
        busy = exc.name
    raise PackError(f"{busy} is held by a running job or another pack change; nothing was changed, try again later")


def _replace_locked(
    src: Path, root: Path, *, reserved_ids: set[str], installed: Callable[[], Iterable[str]],
    registry: Registry | None, root_uid: int, paths: Any, lock_timeout: float, owner: str,
    expected_digest: str | None,
) -> Replaced:  # fmt: skip
    pre = _parse_pack_manifest(src)[0]
    pack_id = pre.id if pre is not None else ""
    if pack_id and ID.fullmatch(pack_id):
        recover(root, pack_id)
    state = load_packs(root, bundled_ids=reserved_ids, root_uid=root_uid)
    claimed = {a for info in state.packs if info.id != pack_id for a in info.apps}
    old = _old_manifest(root, pack_id) if pack_id else None
    loaded_old = next((info for info in state.packs if info.id == pack_id), None)
    old_apps = set(old.apps if old else ()) | set(loaded_old.apps if loaded_old else ())
    if old is None and pack_id:  # an old tree whose pack.yml does not parse: any app it could provide counts
        old_apps |= _app_dirs(root / pack_id)
    new, digest = _source(src, reserved_ids, claimed, grandfathered=old_apps)  # ids the old version has stay legal
    if new.id != pack_id:
        raise PackError(f"{src}: the pack id changed while it was being read; nothing was changed")
    _confirmed(src, digest, expected_digest)
    if stuck := _vanishing(old_apps, new, set(installed())):
        raise PackError(f"cannot replace {pack_id}: the new pack no longer provides installed apps: "
                        f"{', '.join(stuck)}; cs remove <app> first")  # fmt: skip
    for stale in _leftovers_of(root, STAGE, pack_id):
        shutil.rmtree(stale, ignore_errors=True)
    stage = root / f"{STAGE}{pack_id}-{_suffix()}"
    try:
        _copy(src, stage)
        found = validate_tree(stage, pack_id=pack_id, expected_digest=digest, root_uid=root_uid, top=root,
                              reserved_ids=reserved_ids, claimed_ids=claimed,
                              mismatch=f"{stage}: the copied tree does not match the source")  # fmt: skip
        if found.info is None:
            raise PackError(list(found.problems))
        if registry is not None:
            others = {app_id: m for app_id, m in state.manifests.items() if app_id not in old_apps}
            try:
                registry.check_packs({**others, **found.manifests})
            except RegistryError as exc:
                raise PackError([f"{pack_id}: the app registry refuses the new pack: {e}" for e in exc.errors]) from None
        app_locks = [f"app:{a}" for a in sorted(old_apps | set(new.apps))]
        with locks.acquire(*app_locks, timeout=lock_timeout, owner=owner, paths=paths):
            have = set(installed())  # an install may have finished while we waited for its app lock
            if stuck := _vanishing(old_apps, new, have):
                raise PackError(f"cannot replace {pack_id}: the new pack no longer provides installed apps: "
                                f"{', '.join(stuck)}; cs remove <app> first")  # fmt: skip
            dest, aside = _swap(root, pack_id, stage, digest)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    if aside is not None:
        shutil.rmtree(aside, ignore_errors=True)
    for stale in _aside(root, pack_id):  # older leftovers: the pack dir is in place and trusted now
        shutil.rmtree(stale, ignore_errors=True)
    return Replaced(old, new, digest, dest, tuple(sorted(have & set(new.apps))))


def _swap(root: Path, pack_id: str, stage: Path, digest: str) -> tuple[Path, Path | None]:
    """Rename the old tree aside, the stage in, and trust ``digest``; return ``(dest, aside or None)``.

    A failure before the trust file was replaced renames back in reverse: the old tree stands under its old,
    still-recorded digest (an ``OSError`` becomes a ``PackError``). A failure after it landed (``atomic_write``
    still fsyncs the directory after its rename, and that can raise) rolls forward instead: the new tree is in
    place under its own trusted digest, a consistent pack checked in full under the locks. Renaming back there
    would leave the old tree under the new digest, which the loader refuses, and restoring the old trust entry
    would need another trust write right after one failed; rolling forward needs no write at all. An ``Exception``
    then counts as success; an interrupt (``KeyboardInterrupt``) still propagates, and the set-aside tree is
    deleted by the next replace of the pack.
    """
    dest = root / pack_id
    aside = root / f"{REPLACED}{pack_id}-{_suffix()}"
    moved_old = moved_new = False
    try:
        if dest.exists() or dest.is_symlink():
            os.rename(dest, aside)
            moved_old = True
        os.rename(stage, dest)
        moved_new = True
        trust = read_trust(root)
        trust[pack_id] = digest
        write_trust(root, trust)
    except BaseException as exc:
        if moved_new and _trusted(root, pack_id, digest):  # the trust write landed: roll forward
            if isinstance(exc, Exception):
                return dest, aside if moved_old else None
            raise
        try:
            if moved_new:
                os.rename(dest, stage)
            if moved_old:
                os.rename(aside, dest)
        except OSError as undo:
            raise PackError(f"{pack_id}: the replace failed and could not be undone ({type(undo).__name__}); "
                            f"the old tree is at {aside}: run the replace again to restore it") from None
        if isinstance(exc, OSError):
            raise PackError(f"{pack_id}: the replace failed ({exc.strerror or exc}); the old pack is back in place; "
                            "if `cs pack list` refuses it, run the replace again") from None  # fmt: skip
        raise
    return dest, aside if moved_old else None


def _trusted(root: Path, pack_id: str, digest: str) -> bool:
    """Whether the trust file already records ``digest`` for ``pack_id``; a read that fails counts as no."""
    try:
        return read_trust(root).get(pack_id) == digest
    except Exception:  # only decides roll forward or back; a failure must not skip the undo
        return False
