"""Doctor check ``install.cli_link`` and its fix: the ``stackhull`` command on PATH for an /opt/stackhull install.

Notes
-----
install.sh points ``/usr/local/bin/cs`` at ``/opt/stackhull/current/bin/stackhull``, and adds
``/usr/local/bin/stackhull`` with the same target unless something else already provides that name. An earlier
install linked either name to another entry point of the same venv (``current/bin/cs``); such a link is ours, and
the fix (and the service, when it starts) points it, and the link an adopted host carries under the predecessor's
command name, at the current target. The fix never replaces a link that points anywhere else. A host installed before that rule changed can lack the link; ``cs doctor --fix install.cli_link``
adds it with the same guard: a foreign file or link is never replaced. The link goes through ``current``, so it
survives self-updates. The service's own PATH may lack ``/usr/local/bin``, so the check also looks in the standard
directories, not only the process PATH. ``CS_INSTALL_ROOT`` re-roots every path (tests, as in ``v1_guard``).
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from stackhull.core import naming
from stackhull.core.checks import CheckContext, CheckResult, register_check

CHECK = "install.cli_link"
_OPT = "/opt/stackhull"
_LINK = f"/usr/local/bin/{naming.LONG_CLI}"
_TARGET = naming.INSTALL_TARGET
_OLD_TARGETS = (f"{_TARGET.rsplit('/', 1)[0]}/{naming.CLI}",)  # what an earlier install linked to
TARGETS = (_TARGET, *_OLD_TARGETS)  # a link to one of these is ours
# Our links on PATH; the last is the predecessor's command name, which an adopted host links to this install.
_LINKS = (f"/usr/local/bin/{naming.CLI}", _LINK, "/usr/local/bin/cognitivesystems")
_STD_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")


def _root() -> str:
    return os.environ.get(naming.env("INSTALL_ROOT"), "")


def is_opt_install() -> bool:
    """Return True when this process runs from the /opt/stackhull install (``sys.prefix`` or the binary)."""
    opt = Path(_root() + _OPT).resolve()
    for p in (Path(sys.prefix), Path(sys.argv[0]) if sys.argv and sys.argv[0] else None):
        if p is None:
            continue
        try:
            r = p.resolve()
        except OSError:
            continue
        if r == opt or opt in r.parents:
            return True
    return False


def _usable(path: Path) -> bool:
    """Return True when ``path`` resolves to an executable regular file (a dangling link or a directory is not)."""
    try:
        if path.is_symlink() and (target := os.readlink(path)) in TARGETS:
            path = Path(_root() + target)  # our own link, followed inside the (test) install root
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _provider() -> tuple[str, Path | None]:
    """Return ``("ok", path)`` for a working provider, ``("broken", link)`` for a dead entry at the link path, else ``("none", None)``.

    The standard link location is looked at first: any entry there that is not a working command (a dangling link,
    a directory, a file without the exec bit) is ``broken``. Otherwise any standard directory or the PATH may provide it.
    """
    root = _root()
    link = Path(root + _LINK)
    if link.exists() or link.is_symlink():
        return ("ok", link) if _usable(link) else ("broken", link)
    dirs = [root + d for d in _STD_DIRS] + os.environ.get("PATH", "").split(os.pathsep)
    found = shutil.which(naming.LONG_CLI, path=os.pathsep.join(d for d in dirs if d))
    return ("ok", Path(found)) if found else ("none", None)


def _old_links() -> list[Path]:
    """Return our links on PATH that still point at an earlier entry point."""
    root = _root()
    out = []
    for name in _LINKS:
        link = Path(root + name)
        try:
            if link.is_symlink() and os.readlink(link) in _OLD_TARGETS:
                out.append(link)
        except OSError:
            continue
    return out


def repoint_links() -> list[str]:
    """Point each of our links that names an earlier entry point at the current target; return the links changed.

    The swap is atomic (a fresh temporary link renamed over it), and a link that changed meanwhile is left alone.
    """
    done = []
    for link in _old_links():
        tmp = link.with_name(f".{link.name}.{os.getpid()}.tmp")
        os.symlink(_TARGET, tmp)  # fails rather than replace anything already there
        try:
            if os.readlink(link) not in _OLD_TARGETS:
                continue  # someone else changed it since it was read
            os.replace(tmp, link)
        finally:
            if tmp.is_symlink():
                tmp.unlink()
        done.append(str(link))
    return done


def check_cli_link(ctx: CheckContext) -> CheckResult | None:
    """Warn when an /opt/stackhull install has no working ``stackhull`` command; ``None`` on a dev or pip install."""
    if not is_opt_install():
        return None
    if old := _old_links():
        return CheckResult(CHECK, "warn", f"{', '.join(map(str, old))} still point at {_OLD_TARGETS[0]}, an entry "
                           f"point a later release may not ship", naming.cmd("doctor", "--fix", CHECK))  # fmt: skip
    kind, found = _provider()
    if kind == "ok":
        return CheckResult(CHECK, "ok", f"the stackhull command is provided ({found})")
    if kind == "broken":
        return CheckResult(CHECK, "warn", f"{found} exists but is not a working command (a dangling link, a directory "
                           "or a file that cannot run)",
                           f"remove {found} by hand, then run: {naming.cmd('doctor', '--fix', CHECK)}")  # fmt: skip
    return CheckResult(CHECK, "warn", "no stackhull command is on this host's PATH",
                       naming.cmd("doctor", "--fix", CHECK))  # fmt: skip


def fix_cli_link(*, euid: int) -> str:
    """Create ``/usr/local/bin/stackhull`` -> ``/opt/stackhull/current/bin/stackhull``; return what was done.

    First, our links that still point at an earlier entry point are pointed at the current target.

    Raises ``PermissionError`` when not root (or the directory or link cannot be written) and ``RuntimeError`` when
    something else already has the name. The link is made with one ``symlink`` call on the final path, which fails
    instead of replacing anything, so a racing writer is never clobbered. Running it again, or after install.sh
    linked it, changes nothing.
    """
    if euid != 0:
        raise PermissionError("run as root")
    root = _root()
    try:
        moved = repoint_links()
    except PermissionError:
        raise PermissionError("permission denied re-pointing a link; run as root") from None
    note = "".join(f"re-pointed {m} -> {_TARGET}; " for m in moved)
    link = Path(root + _LINK)
    if link.is_symlink() and os.readlink(link) == _TARGET:
        return f"{note}already linked" if note else "already linked"
    if link.exists() or link.is_symlink():
        raise RuntimeError(f"{_LINK} exists and is not StackHull's link; it was left alone")
    kind, other = _provider()
    if kind == "ok":
        raise RuntimeError(f"{other} already provides stackhull; it was left alone")
    try:
        if not link.parent.is_dir():
            os.makedirs(link.parent, mode=0o755, exist_ok=True)
            # the mode makedirs would have used
            os.chmod(link.parent, 0o755)  # nosec B103
        os.symlink(_TARGET, link)
    except FileExistsError:
        raise RuntimeError(f"{_LINK} appeared meanwhile; it was left alone") from None
    except PermissionError:
        raise PermissionError(f"permission denied creating {link}; run as root") from None
    return f"{note}linked {_LINK} -> {_TARGET}"


register_check(CHECK, check_cli_link, order=11, phases=["doctor"])
