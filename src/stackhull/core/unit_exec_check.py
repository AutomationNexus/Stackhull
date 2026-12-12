"""Doctor checks ``install.unit_exec`` and ``install.legacy_env``, and the unit rewrite run at the service start.

Notes
-----
The unit of an /opt/stackhull install starts ``EXEC_PATH``. At the same start, the command links on PATH that
still point at an earlier entry point are re-pointed (``cli_link.repoint_links``). A unit written by an earlier install can name
another entry point of the same venv; ``serve`` points it at ``EXEC_PATH`` when it starts (``ensure_at_start``)
and reloads systemd, without restarting anything. A later start whose file already names ``EXEC_PATH`` reloads
again when systemd has not loaded it (a reload that failed). The check judges what systemd has loaded
(``systemctl show``), so a drop-in or a pending reload counts; when systemd cannot be asked it falls back to the
unit file. A unit that starts anything else is the operator's and is reported, never changed.
``CS_INSTALL_ROOT`` re-roots the unit path (tests only).

``install.legacy_env`` lists the variables this version reads that the unit's environment sets (``Environment=``
or ``EnvironmentFile=``, as systemd loaded them; the drop-in files under ``/etc`` when systemd cannot be asked).
It only reports: such a setting keeps working, and it is the operator's to keep or remove.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
from pathlib import Path
from types import ModuleType

from stackhull.core import naming, paths
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.core.cli_link import is_opt_install, repoint_links

CHECK = "install.unit_exec"
ENV_CHECK = "install.legacy_env"
READ_ENV = (*paths.ENV_VARS, naming.env("LOG_LEVEL"))
log = logging.getLogger(__name__)


def installed_unit_path() -> Path:
    """Return the unit file path, under ``CS_INSTALL_ROOT`` when that is set."""
    return Path(os.environ.get(naming.env("INSTALL_ROOT"), "") + str(_unit().UNIT_PATH))


def _unit() -> ModuleType:
    """Return the unit module, imported late: it reads the runtime's bootstrap config, and the runtime imports this."""
    from stackhull.core import unit

    return unit


def ensure_at_start() -> bool:
    """Run ``ensure_unit_exec`` and ``repoint_links`` for an /opt/stackhull install; never raises.

    Return True when the unit changed. Each step catches every error and only logs it: the service must start
    even when a step fails (an exception here would make ``Restart=on-failure`` restart it forever).
    """
    try:
        if not is_opt_install():
            return False
    except Exception as exc:
        log.warning("could not tell whether this is an /opt/stackhull install: %s", type(exc).__name__)
        return False
    try:
        for link in repoint_links():
            log.warning("%s now points at the current entry point", link)
    except Exception as exc:
        log.warning("could not re-point a command link: %s", type(exc).__name__)
    try:
        unit = _unit()
        changed = unit.ensure_unit_exec(installed_unit_path())
    except Exception as exc:
        log.warning("could not point the unit at the current entry point: %s", type(exc).__name__)
        return False
    if changed:
        log.warning("the unit now starts %s (systemd reloaded; it takes effect at the next start)", unit.EXEC_PATH)
        return True
    try:  # an earlier start rewrote the file but its reload failed: systemd still runs the old definition
        if unit.reload_if_stale(installed_unit_path()):
            log.warning("systemd had not loaded the unit's current ExecStart; reloaded (it takes effect at the next "
                        "start)")  # fmt: skip
    except Exception as exc:
        log.warning("could not ask systemd about the unit, or reload it: %s", type(exc).__name__)
    return False


_HINT = naming.cmd("doctor", "--fix", CHECK)


def fix_unit_exec(*, euid: int) -> str:
    """Point the unit's ``ExecStart`` at ``EXEC_PATH`` and reload systemd, from the operator's shell; say what was done.

    The same rewrite the service runs at its start, outside any sandbox a drop-in may give the service. A
    current file that systemd has not loaded is reloaded. Nothing is restarted: the change takes effect at the
    next service restart. Raises ``PermissionError`` when not root.
    """
    if euid != 0:
        raise PermissionError("run as root")
    unit, path = _unit(), installed_unit_path()
    systemd = unit.Systemd()
    later = "; it takes effect at the next service restart (systemctl restart stackhull)"
    if unit.ensure_unit_exec(path, systemd):
        return f"pointed {path} at {unit.EXEC_PATH} and reloaded systemd{later}"
    if unit.reload_if_stale(path, systemd):
        return f"reloaded systemd, which had not loaded {path}{later}"
    return f"{path} was not changed"


def _loaded() -> dict[str, str] | None:
    """Return what systemd has loaded for the unit, or ``None`` when it cannot be asked or has not loaded it."""
    try:
        shown = _unit().loaded_unit()
    except Exception:
        return None
    return shown if shown.get("LoadState") == "loaded" else None


def check_unit_exec(ctx: CheckContext) -> CheckResult | None:
    """Warn when systemd's loaded unit still starts an earlier entry point; ``None`` off an /opt/stackhull install.

    The loaded unit (``systemctl show``) covers drop-ins, a reload that has not happened and a unit outside
    ``/etc``. When systemd cannot be asked, the unit file is judged instead and the summary says so.
    """
    if not is_opt_install():
        return None
    unit = _unit()
    path, want = installed_unit_path(), unit.EXEC_PATH
    state, exe = unit.unit_exec(path)
    shown = _loaded()
    if shown is not None:
        return _judge_loaded(shown, state, exe, want)
    if state == "missing":
        return None
    note = "; systemd could not be asked, so this is judged from the unit file"
    if state == "ok":
        return CheckResult(CHECK, "ok", f"the unit starts {want}{note}")
    if state == "old":
        return CheckResult(CHECK, "warn", f"{path} still starts {exe}; the service points it at {want} "
                           f"when it starts{note}", _HINT, {"exec": exe, "want": want})  # fmt: skip
    what = (exe or "not a single plain path") + (", and the unit file is a symlink" if path.is_symlink() else "")
    return CheckResult(CHECK, "ok", f"the unit's ExecStart is customised ({what}); it is left alone{note}", None,
                       {"exec": exe, "want": want})  # fmt: skip


def _judge_loaded(shown: dict[str, str], state: str, exe: str | None, want: str) -> CheckResult:
    unit = _unit()
    execs = unit.shown_execs(shown.get("ExecStart", ""))
    stale = shown.get("NeedDaemonReload") == "yes"
    files = [p for p in (shown.get("FragmentPath", ""), *shown.get("DropInPaths", "").split()) if p]
    data = {"exec": execs, "want": want, "need_daemon_reload": stale, "files": files, "file_state": state}
    old = [p for p in execs if unit.is_old_exec(p)]
    if old or (stale and state == "old"):
        name = old[0] if old else exe
        if state == "old" or stale:
            return CheckResult(CHECK, "warn", f"systemd's loaded unit still starts {name}"
                               + ("; the unit file changed and systemd has not reloaded it" if stale else ""),
                               _HINT, data)  # fmt: skip
        where = ", ".join(files) or "a file systemd loaded"
        if files and Path(files[0]).is_symlink():
            return CheckResult(CHECK, "warn", f"systemd's loaded unit still starts {name}; {where} is a symlink, "
                               "and the service rewrites only a regular unit file",
                               f"point its ExecStart= at {want} yourself, then systemctl daemon-reload", data)  # fmt: skip
        return CheckResult(CHECK, "warn", f"systemd's loaded unit still starts {name}, set in {where}, which is "
                           "not the unit file the service rewrites",
                           "edit the ExecStart= line there, then systemctl daemon-reload", data)  # fmt: skip
    if execs and all(p == want for p in execs):
        return CheckResult(CHECK, "ok", f"systemd's loaded unit starts {want}", None, data)
    shown_exe = " ".join(execs) or "no ExecStart"
    return CheckResult(CHECK, "ok", f"the unit's ExecStart is customised ({shown_exe}); it is left alone",
                       None, data)  # fmt: skip


def _env_names(words: list[str]) -> set[str]:
    return {w.removeprefix("export ").partition("=")[0].strip() for w in words} & set(READ_ENV)


def _shown_env() -> dict[str, list[str]] | None:
    """Map each ``READ_ENV`` variable systemd sets for the loaded unit to its source; ``None`` when it cannot tell.

    ``Environment=`` (every unit file and drop-in, wherever it lives) and each ``EnvironmentFile=``. Only the
    variable names are read from an environment file, never the values.
    """
    try:
        shown = _unit().Systemd().show(_unit().UNIT_NAME, "LoadState", "Environment", "EnvironmentFiles")
    except Exception:
        return None
    if shown.get("LoadState") != "loaded":
        return None
    found: dict[str, list[str]] = {}
    try:
        words = shlex.split(shown.get("Environment", ""))
    except ValueError:
        words = shown.get("Environment", "").split()
    for name in _env_names(words):
        found.setdefault(name, []).append("Environment=")
    for env_file in re.findall(r"(\S+) \(ignore_errors=", shown.get("EnvironmentFiles", "")):
        for name in _env_names([ln.strip() for ln in _env_file_lines(env_file)
                                if not ln.lstrip().startswith(("#", ";"))]):
            found.setdefault(name, []).append(env_file)
    return found


def _env_file_lines(path_text: str) -> list[str]:
    """Return the lines of an ``EnvironmentFile=`` path systemd reported.

    The file is looked up by listing its directory: the entry systemd named must be in that listing, and only
    that listed name is opened. An unreadable or absent file gives no lines.
    """
    listed = Path(path_text)
    if not listed.is_absolute():
        return []
    try:
        for entry in listed.parent.iterdir():
            if entry.name == listed.name:
                return entry.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    return []


def dropin_env(unit_path: Path) -> dict[str, list[str]]:
    """Map each variable of ``READ_ENV`` the unit's environment sets to where it is set.

    Read from systemd (``systemctl show -p Environment -p EnvironmentFiles``) when it can be asked; else from the
    ``Environment=`` lines in ``<unit>.d/*.conf``, mapped to their drop-ins.
    """
    if (shown := _shown_env()) is not None:
        return shown
    found: dict[str, list[str]] = {}
    for conf in sorted(unit_path.with_name(unit_path.name + ".d").glob("*.conf")):
        try:
            lines = conf.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for line in lines:
            key, _, value = line.strip().partition("=")
            if key.strip() != "Environment":
                continue
            try:
                words = shlex.split(value)
            except ValueError:
                words = value.split()
            for name in _env_names(words):
                found.setdefault(name, []).append(conf.name)
    return found


def check_legacy_env(ctx: CheckContext) -> CheckResult | None:
    """Report the variables this version reads that the unit's environment sets; ``None`` when none. Never fails."""
    if not is_opt_install():
        return None
    found = dropin_env(installed_unit_path())
    if not found:
        return None
    names = ", ".join(f"{n} ({', '.join(found[n])})" for n in sorted(found))
    return CheckResult(ENV_CHECK, "ok", f"the unit's environment sets {names}; this version reads them", None,
                       {"variables": {n: found[n] for n in sorted(found)}})  # fmt: skip


register_check(CHECK, check_unit_exec, order=11, phases=["doctor"])
register_check(ENV_CHECK, check_legacy_env, order=12, phases=["doctor"])
