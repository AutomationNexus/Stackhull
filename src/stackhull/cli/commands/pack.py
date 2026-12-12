"""``cs pack``: add, list, trust and remove an app pack (in this process, over the state dir).

A pack is a directory, or a wheel/zip of one, holding ``pack.yml`` and ``apps/<id>/app.yml`` (docs/app-packs.md).
``add`` shows the id, version and content hash and asks the operator to type the id before copying the pack into
``<state>/packs`` and recording the hash in ``.trusted.json``; ``trust`` records the new hash after a pack's
contents changed. Every change lands on disk only: the service loads packs at start, so each ends with the
restart hint, or restarts the service itself with ``--restart``. Nothing here touches Docker or the network.

``add --replace`` upgrades a pack in place, also while its apps are installed (``packs.replace``): it is refused
only when the new pack drops an installed app. Afterwards it reports, per installed app, whether the new
definition leaves a redeploy pending (or that it cannot tell, when the new definition does not render), and
where the pack pins a tag of the same image below the running one (the running tag is kept: a redeploy never
moves a tag and an update never downgrades). Both ``add`` paths install only the tree whose sha256 the operator
was shown. Until the service restarts it still runs the old definitions while jobs read the new tree from disk,
so without ``--restart`` the command says not to run jobs for the pack's apps before restarting.
"""

from __future__ import annotations

import argparse
import contextlib
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from stackhull.apps import custom, packs
from stackhull.apps.registry import RegistryError
from stackhull.cli.commands import _common
from stackhull.cli.output import clean, say, say_json, warn
from stackhull.core import locks, naming
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core.unit import UNIT_NAME
from stackhull.lifecycle import options, records
from stackhull.lifecycle.redeploy import _same_repo  # the rule a redeploy keeps a tag by
from stackhull.updates import versions

RESTART = "Restart the service to load it: systemctl restart stackhull"
AFTER_RESTART = "health probe, update policy and hooks take effect after the restart"
MIXED = ("until stackhull restarts, do not run app jobs for this pack's apps; "
         "run `systemctl restart stackhull` (or re-run with --restart) now")  # fmt: skip
ARCHIVES = (".whl", ".zip")


def _reserved(rt: Any) -> set[str]:
    """Every id the pack may not shadow: everything the live registry holds except another pack's apps."""
    return {m.id for m in rt.registry.all() if rt.registry.source_of(m.id) != "pack"}


def _installed(rt: Any) -> set[str]:
    return set(records.installed_apps(rt.db))


def _manifest_of(base: Path) -> packs.PackManifest:
    """Read and validate ``base/pack.yml``; a failure is a ``PackError`` naming the field."""
    path = base / "pack.yml"
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise packs.PackError([f"{path}: cannot read it ({exc.strerror or type(exc).__name__})"]) from None
    except (UnicodeDecodeError, yaml.YAMLError):
        raise packs.PackError([f"{path}: not valid YAML"]) from None
    try:
        return packs.PackManifest.model_validate(doc)
    except ValidationError as exc:
        lines = [f"{path}: invalid pack manifest"]
        lines += [f"  {'.'.join(str(x) for x in e['loc']) or '(manifest)'}: {e['msg']}" for e in exc.errors()]
        raise packs.PackError(lines) from None


def _pack_dir(root: Path, pack_id: str) -> Path:
    """Return ``root/<id>`` or raise ``PackError``; the id shape rules out a path traversal."""
    if not packs.ID.fullmatch(pack_id or ""):
        raise packs.PackError([f"{pack_id!r}: not a pack id"])
    base = root / pack_id
    if not base.is_dir() or not (base / "pack.yml").is_file():
        raise packs.PackError([f"no pack {pack_id!r} in {root}"])
    return base


@contextlib.contextmanager
def _locked(rt: Any, owner: str) -> Iterator[None]:
    """Hold the ``packs`` lock (``core.locks``) for one change on disk; ``PackError`` when it stays busy."""
    try:
        with locks.acquire(packs.LOCK, timeout=packs.LOCK_WAIT_S, owner=owner, paths=rt.paths):
            yield
    except locks.LockBusy:
        raise packs.PackError("another app pack change is running; nothing was changed, try again") from None


def _problems(exc: packs.PackError) -> None:
    """Print each problem on its own line (the PackError contract)."""
    for problem in exc.problems or [str(exc)]:
        warn(problem)


def _typed(pack_id: str, verb: str, a: Any) -> int | None:
    """Ask for the id on a terminal; ``--yes`` skips. Return an exit code when it was not confirmed."""
    if a.yes:
        return None
    if not _common.interactive():
        warn(f"{verb} {pack_id} needs --yes when not run from a terminal")
        return 2
    try:
        given = input(clean(f"Type {pack_id} to {verb} it: ")).strip()
    except EOFError:
        given = ""
    if given != pack_id:
        warn("cancelled; nothing was changed")
        return _common.DECLINED
    return None


def _add(rt: Any, a: Any) -> int:
    """``cs pack add PATH [--replace] [--yes]``."""
    src = Path(a.path)
    if not src.exists():
        warn(f"{a.path}: no such file or directory")
        return 2
    if not src.is_dir() and src.suffix.lower() not in ARCHIVES:
        warn(f"{a.path}: a pack is a directory or a .whl/.zip archive")
        return 2
    with contextlib.ExitStack() as stack:
        base = src
        if not src.is_dir():  # a wheel/zip extracts under a throwaway temp dir, never next to the file
            tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="cs-pack-"))
            try:
                base = packs.unpack(src, Path(tmp))
            except packs.PackError as exc:
                _problems(exc)
                return 1
        try:
            manifest = _manifest_of(base)
            digest = packs.pack_digest(base)
        except packs.PackError as exc:
            _problems(exc)
            return 1
        say(f"pack {manifest.id} {manifest.version}: {manifest.name}")
        say(f"apps: {', '.join(manifest.apps) or '-'}")
        say(f"sha256 {digest}")
        if manifest.description:
            say(manifest.description)
        if not a.yes:
            if not _common.interactive():
                warn(f"add {manifest.id} needs --yes when not run from a terminal")
                return 2
            try:
                given = input(clean(f"Type {manifest.id} to add and trust this pack: ")).strip()
            except EOFError:
                given = ""
            if given != manifest.id:
                warn("cancelled; nothing was changed")
                return _common.DECLINED
        root = rt.paths.packs
        if a.replace:
            try:
                done = packs.replace(base, root, reserved_ids=_reserved(rt), installed=lambda: _installed(rt),
                                     registry=rt.registry, paths=rt.paths, owner="cli.pack_replace",
                                     expected_digest=digest)  # fmt: skip
            except packs.PackError as exc:
                _problems(exc)
                return 1
        else:
            try:
                with _locked(rt, "cli.pack_add"):
                    installed, digest, path = packs.install(base, root, reserved_ids=_reserved(rt),
                                                            expected_digest=digest)  # fmt: skip
            except packs.PackError as exc:
                _problems(exc)
                return 1
    if not a.replace:
        say(f"{installed.id} {installed.version} installed at {path} (sha256 {digest})")
        say(f"apps: {', '.join(installed.apps) or '-'}")
        return _finish(a, replaced=False, mixed=False)
    say(f"{done.new.id} {done.old.version if done.old else '(none)'} -> {done.new.version}")
    say(f"installed at {done.path} (sha256 {done.digest})")
    say(f"apps: {', '.join(done.new.apps) or '-'}")
    if _reload(rt) and done.installed:
        for app_id in done.installed:
            _report(rt, app_id)
    return _finish(a, replaced=True, mixed=bool(done.installed))


def _reload(rt: Any) -> bool:
    """Load the packs again and swap them into this command's registry, so the report reads the new definitions."""
    try:
        state = packs.load_packs(rt.paths.packs, bundled_ids=_reserved(rt))
        rt.registry.set_packs(state.manifests, state.dirs)
        custom.refresh(rt)  # a custom app a pack was shadowing comes back
    except (RegistryError, packs.PackError) as exc:
        problems = getattr(exc, "errors", None) or getattr(exc, "problems", None) or [str(exc)]
        warn(f"the new pack is on disk, but this command could not load it ({'; '.join(map(str, problems))}); "
             "the service loads it at its restart")  # fmt: skip
        return False
    rt.packs = state
    return True


def _report(rt: Any, app_id: str) -> None:
    """Say whether the installed ``app_id`` is pending a redeploy under the new definition, and any tag kept."""
    try:
        m = rt.registry.get(app_id)
        reason, error = options.pending_verdict(rt, m)
    except Exception:  # a report line only; a redeploy after the restart has the final word
        say(f"{app_id}: cannot tell whether a redeploy is pending; `{naming.cmd('redeploy', app_id)}` after the restart shows why")
        return
    if error is not None:
        say(f"{app_id}: cannot tell whether a redeploy is pending (the new definition does not render: {error}); "
            f"`{naming.cmd('redeploy', app_id)}` after the restart shows the render error")  # fmt: skip
    elif reason is None:
        say(f"{app_id}: no redeploy pending")
    else:
        say(f"{app_id}: redeploy pending: {reason} - `{naming.cmd('redeploy', app_id)}` after the restart")
    active = records.active_deployment(rt.db, app_id)
    refs = active.image_refs if active is not None else {}
    for key, spec in m.all_containers.items():
        ref, u = refs.get(key) or {}, spec.update
        running = str(ref.get("tag") or "")
        if u is None or ref.get("v1") or not running or running == spec.tag:
            continue
        if not _same_repo(ref.get("repo"), spec.image):  # as redeploy._pin_or_running: tags of two repos don't compare
            continue
        pin, now = versions.parse(spec.tag, u.scheme, u.series), versions.parse(running, u.scheme, u.series)
        if pin is None or now is None:
            continue
        if pin.key < now.key:
            say(f"{app_id}/{key}: the pack pins {spec.tag}, below the running {running}; the running tag is kept")
        elif pin.key > now.key:
            say(f"{app_id}/{key}: the pack pins {spec.tag}, above the running {running}; it is offered as an update")


def _finish(a: Any, *, replaced: bool, mixed: bool) -> int:
    """Restart the service with ``--restart``, else print how to; ``1`` when the restart failed.

    ``mixed``: installed apps stayed across a replace, so the running service holds their old definitions
    while the new files are on disk until it restarts.
    """
    if getattr(a, "restart", False):
        try:
            Systemd().restart(UNIT_NAME)
        except (SystemdError, OSError, subprocess.SubprocessError) as exc:
            warn(f"the pack is installed, but the restart failed ({exc}); {RESTART}")
            if mixed:
                warn(MIXED)
            return 1
        say(f"restarted {UNIT_NAME}: the service loaded the pack")
        return 0
    say(RESTART)
    if replaced:
        say(AFTER_RESTART)
    if mixed:
        warn(MIXED)
    return 0


def _list(rt: Any, a: Any) -> int:
    """``cs pack list [--json]``: what is on disk, loaded or refused, plus every problem."""
    state = packs.load_packs(rt.paths.packs, bundled_ids=_reserved(rt))
    rows = [{"id": p.id, "name": p.name, "version": p.version, "description": p.description,
             "apps": list(p.apps), "sha256": p.sha256, "path": str(p.path),
             "min_manager": p.min_manager, "trusted": True} for p in state.packs]  # fmt: skip
    if a.json:
        say_json({"packs": rows, "problems": list(state.problems)})
        return 0
    for p in state.packs:
        say(f"{p.id} {p.version} ({p.sha256[:12]}) apps: {', '.join(p.apps) or '-'}")
    for problem in state.problems:
        warn(problem)
    return 0


def _trust(rt: Any, a: Any) -> int:
    """``cs pack trust ID [--yes]``: show the pack's current hash and record it."""
    root = rt.paths.packs
    try:
        base = _pack_dir(root, a.pack)
        digest = packs.pack_digest(base)
    except packs.PackError as exc:
        _problems(exc)
        return 1
    say(f"{a.pack}: sha256 {digest}")
    confirmed = _typed(a.pack, "trust", a)
    if confirmed is not None:
        return confirmed
    try:
        with _locked(rt, "cli.pack_trust"):
            trust = packs.read_trust(root)
            trust[a.pack] = digest
            packs.write_trust(root, trust)
    except packs.PackError as exc:
        _problems(exc)
        return 1
    say(f"{a.pack} trusted")
    say(RESTART)
    return 0


def _remove(rt: Any, a: Any) -> int:
    """``cs pack remove ID [--yes]``: refused while any app from the pack is installed."""
    root = rt.paths.packs
    try:
        base = _pack_dir(root, a.pack)
        manifest = _manifest_of(base)
    except packs.PackError as exc:
        _problems(exc)
        return 1
    stuck = sorted(set(manifest.apps) & _installed(rt))
    if stuck:
        warn(f"cannot remove {a.pack}: its apps are installed: {', '.join(stuck)}; "
             f"remove them first ({naming.cmd('remove', '<app>')})")  # fmt: skip
        return 1
    confirmed = _typed(a.pack, "remove", a)
    if confirmed is not None:
        return confirmed
    try:
        gone = packs.remove(root, a.pack, installed=lambda: _installed(rt), paths=rt.paths, owner="cli.pack_remove",
                            lock_timeout=packs.LOCK_WAIT_S)
    except packs.PackError as exc:
        _problems(exc)
        return 1
    say(f"{gone.id} {gone.version} removed")
    say(RESTART)
    return 0


VERBS = {"add": _add, "list": _list, "trust": _trust, "remove": _remove}


def pack_cmd(rt: Any, a: Any) -> int:
    """``cs pack <verb>``."""
    return VERBS[a.action](rt, a)


def register(sub: argparse._SubParsersAction) -> None:
    """Add ``cs pack`` and its verbs."""
    s = sub.add_parser("pack", help="app packs: add, list, trust and remove")
    act = s.add_subparsers(dest="action", required=True)
    add = act.add_parser("add", help="validate a pack, show its hash, confirm, install and trust it")
    add.add_argument("path", metavar="PATH", help="the pack directory, or a .whl/.zip archive of one")
    add.add_argument("--replace", action="store_true",
                     help="upgrade an installed pack in place, also while its apps are installed (re-trusts its new hash)")
    add.add_argument("--restart", action="store_true", help="restart the service afterwards, so it loads the pack now")
    add.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    act.add_parser("list", help="the packs on disk, loaded or refused, with their problems").add_argument(
        "--json", action="store_true")
    t = act.add_parser("trust", help="record a pack's current hash after you reviewed what changed")
    t.add_argument("pack", metavar="ID", help="the pack's id")
    t.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    r = act.add_parser("remove", help="remove a pack; refused while any of its apps is installed")
    r.add_argument("pack", metavar="ID", help="the pack's id")
    r.add_argument("--yes", action="store_true", help="do not ask for confirmation")


HANDLERS = {"pack": pack_cmd}
