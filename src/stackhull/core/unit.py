"""The systemd unit, ``cs.toml`` and state tree the installer writes."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath

from stackhull.core import naming
from stackhull.core.atomic import atomic_write
from stackhull.core.localtoken import ensure_local_token
from stackhull.core.paths import DEFAULT_CONFIG, ensure_state_tree
from stackhull.core.runtime import DEFAULT_PORT, load_bootstrap_config
from stackhull.core.systemd import Systemd

UNIT_NAME = "stackhull.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
EXEC_PATH = naming.INSTALL_TARGET
ROOT_MARKER = naming.ROOT_MARKER
# Entry points an earlier install started the unit with; each sits beside EXEC_PATH in every published venv.
OLD_EXECS = (naming.CLI,)
_EXEC_START = re.compile(r"(?m)^ExecStart=(?P<prefix>[-@:+!]*)(?P<exe>/\S+)(?P<rest>[^\n]*)$")
SHOWN = ("LoadState", "NeedDaemonReload", "ExecStart", "DropInPaths", "FragmentPath")  # what the check asks systemd
_SHOWN_PATH = re.compile(r"\bpath=(\S+)")

_UNIT = """\
[Unit]
Description=Stackhull manager
After=network-online.target docker.service
Wants=network-online.target docker.service

[Service]
Type=simple
ExecStart={exec_path} serve
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
"""


def render_unit(exec_path: str = EXEC_PATH) -> str:
    """Return the unit text. No ``ProtectHome``/``ProtectSystem``, no ``User=``, no ``Environment=``."""
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", exec_path):
        raise ValueError("exec_path must be a plain absolute path")
    return _UNIT.format(exec_path=exec_path)


def _write(path: Path, text: str, mode: int) -> bool:
    """Write ``text`` atomically unless the file already holds it; return True when it changed."""
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        os.chmod(path, mode)
        return False
    if not path.parent.exists():
        path.parent.mkdir(parents=True)
        os.chmod(path.parent, 0o755)  # nosec B103 - a systemd/etc dir; the unit and cs.toml hold no secret
    atomic_write(path, text.encode("utf-8"), mode)
    return True


def install_unit(
    port: int | None = None, *, unit_path: Path = UNIT_PATH, config_path: Path = DEFAULT_CONFIG,
    systemd: Systemd | None = None,
) -> list[str]:  # fmt: skip
    """Write the unit and ``cs.toml``, create the state tree and local token, reload systemd.

    ``cs.toml`` gets only the port and the state dir, never a ``[dev]`` table. An existing file keeps
    everything but a ``port`` that ``--port`` changes. Returns the names of the files that changed.
    """
    changed = []
    if _write(unit_path, render_unit(), 0o644):
        changed.append(str(unit_path))
    toml = config_path.read_text(encoding="utf-8") if config_path.is_file() else None
    if toml is None:
        toml = f'port = {port or DEFAULT_PORT}\nstate_dir = "/var/lib/stackhull"\n'
    elif port is not None and load_bootstrap_config(config_path).port != port:
        toml, n = re.subn(r"(?m)^port\s*=.*$", f"port = {port}", toml)
        toml = toml if n else f"port = {port}\n{toml}"
    if _write(config_path, toml, 0o644):
        changed.append(str(config_path))
    paths = ensure_state_tree(load_bootstrap_config(config_path).state_dir)
    for root in (paths.root, config_path.parent):  # install.sh refuses a root without this marker (step 3)
        _write(root / ROOT_MARKER, "stackhull\n", 0o600)
    ensure_local_token(paths)
    if str(unit_path) in changed:
        (systemd or Systemd()).daemon_reload()
    return changed


def unit_exec(unit_path: Path | None = None) -> tuple[str, str | None]:
    """Return what the installed unit starts: ``(state, executable)``.

    ``ok``: it starts ``EXEC_PATH``. ``old``: an earlier entry point (``OLD_EXECS``) in the same ``current/bin/``,
    which ``ensure_unit_exec`` rewrites. ``custom``: anything else (another path, more than one ``ExecStart``),
    which is the operator's and is left alone. ``missing``: no unit file. A file that is not valid UTF-8 was not
    written by an install, so it counts as ``custom``; so does a unit file that is a symlink, which a rewrite
    would replace with a regular file.
    """
    path = unit_path or UNIT_PATH
    try:
        text = _read(path)
    except FileNotFoundError:
        return "missing", None
    except UnicodeDecodeError:
        return "custom", None
    lines = list(_EXEC_START.finditer(text))
    if len(lines) != 1 or len(re.findall(r"(?m)^\s*ExecStart\s*=", text)) != 1:
        return "custom", None
    exe = lines[0]["exe"]
    if exe == EXEC_PATH:
        return "ok", exe
    if is_old_exec(exe) and not path.is_symlink():
        return "old", exe
    return "custom", exe


def _read(path: Path) -> str:
    """Return the unit text exactly as stored (strict UTF-8, line endings kept: no newline translation)."""
    return path.read_bytes().decode("utf-8")


def is_old_exec(exe: str) -> bool:
    """Return True when ``exe`` is an earlier entry point (``OLD_EXECS``) in the same directory as ``EXEC_PATH``."""
    here, want = PurePosixPath(exe), PurePosixPath(EXEC_PATH)
    return here.parent == want.parent and here.name in OLD_EXECS


def shown_execs(value: str) -> list[str]:
    """Return the program paths in a ``systemctl show -p ExecStart`` value (``{ path=... ; argv[]=... }``)."""
    return _SHOWN_PATH.findall(value)


def loaded_unit(systemd: Systemd | None = None) -> dict[str, str]:
    """Return what systemd has loaded for the unit (``SHOWN``); raises when systemd cannot be asked."""
    return (systemd or Systemd()).show(UNIT_NAME, *SHOWN)


def reload_if_stale(unit_path: Path | None = None, systemd: Systemd | None = None) -> bool:
    """Run ``daemon-reload`` when systemd says the unit file changed since it loaded it; True if it did.

    This retries a reload that failed after the file was rewritten: systemd then still reports
    ``NeedDaemonReload=yes``. A loaded ``ExecStart`` that names an earlier entry point without that flag comes
    from a drop-in override, which a reload does not change, so nothing is done. Nothing is started, stopped or
    restarted.
    """
    if unit_exec(unit_path)[0] != "ok":
        return False
    systemd = systemd or Systemd()
    if loaded_unit(systemd).get("NeedDaemonReload") != "yes":
        return False
    systemd.daemon_reload()
    return True


def ensure_unit_exec(unit_path: Path | None = None, systemd: Systemd | None = None) -> bool:
    """Point the unit's ``ExecStart`` at ``EXEC_PATH`` when it names an earlier entry point; return True if it did.

    Only the executable changes: its arguments and every other line stay as they are. Then systemd reloads its
    units; nothing is started, stopped or restarted, so the new path takes effect at the next start. A unit in
    any other state is left alone. Running it again changes nothing. The file's line endings are kept.
    """
    path = unit_path or UNIT_PATH
    state, _ = unit_exec(path)
    if state != "old":
        return False
    text = _read(path)
    new = _EXEC_START.sub(lambda m: f"ExecStart={m['prefix']}{EXEC_PATH}{m['rest']}", text, count=1)
    if new == text:
        return False
    atomic_write(path, new.encode("utf-8"), path.stat().st_mode & 0o777)
    (systemd or Systemd()).daemon_reload()
    return True
