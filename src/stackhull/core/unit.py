"""The systemd unit, ``cs.toml`` and state tree the installer writes."""

from __future__ import annotations

import os
import re
from pathlib import Path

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
