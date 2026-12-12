"""The read-only guards every dry-run module goes through.

Notes
-----
The dry-run never changes the v1 install. Docker is reached only through ``ReadOnlyDocker``,
subprocesses only through ``run_readonly``'s allowlist, and files only through ``read_file``.
The sole writes are the dry-run's own 0700 temp dir.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import stat
import subprocess  # nosec B404 - argv is matched against a fixed allowlist first
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any

READ_METHODS = frozenset({
    "version", "info", "ping", "list_containers", "inspect_container", "network_inspect",
    "inspect_image",
})  # fmt: skip
MAX_BYTES = 5 * 1024 * 1024
# ``env_values`` hands out only host/address/port-shaped variables (an allowlist of name
# shapes) whose value also looks like a host name, an IP address or a port; anything else stays unread
_ENV_NAME = re.compile(r"^(DOMAIN|HOST|[A-Z][A-Z0-9_]*_(DOMAIN|HOST|HOSTNAME|IP|IPV4|IPV6|ADDR|ADDRESS|PORT|FQDN))$")
_SECRET_NAME = re.compile(r"(?i)api[_-]?key|token|password|passwd|secret|private|credential|auth")
_ENV_VALUE = re.compile(
    r"^(?:[0-9]{1,5}"  # a port
    r"|(?:[0-9]{1,3}\.){3}[0-9]{1,3}"  # an IPv4 address
    r"|\[[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*\]|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*"  # an IPv6 address, bracketed or not
    r"|(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$"
)  # fmt: skip
MAX_DB_BYTES = 512 * 1024 * 1024
TIMEOUT = 10
_UNIT = r"[A-Za-z0-9@:._*?][A-Za-z0-9@:._\-*?]*"  # never an option: no leading "-"
_PROP = r"[A-Za-z]+(,[A-Za-z]+)*"
_ALLOWED = (
    re.compile(rf"systemctl cat {_UNIT}"),
    re.compile(rf"systemctl show {_UNIT} --property={_PROP}"),
    re.compile(rf"systemctl list-(units|timers) --all --plain --no-legend {_UNIT}"),
    re.compile(rf"systemctl list-unit-files --plain --no-legend {_UNIT}"),
    re.compile(r"ss -Htlnp"),
    re.compile(r"(iptables|ip6tables) -S"),
    re.compile(r"nft list ruleset"),
)
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}


class ReadOnlyViolation(Exception):
    """Something outside the read-only surface was asked for."""


class ReadRefused(OSError):
    """``read_file`` refused: a symlink, a non-regular file or an oversized file."""


class ReadOnlyDocker:
    """Wraps a controller and exposes only its read methods."""

    def __init__(self, docker: Any) -> None:
        """Wrap ``docker``; the controller itself is never handed on."""
        self._docker = docker

    def env_values(self, container: str, names: Iterable[str]) -> dict[str, str]:
        """Return only the named host/address variables of ``container``'s env (route templates).

        The whole env is never handed on: ``inspect_container(include_env=True)`` stays refused.
        A name must have an allowed shape (``DOMAIN``, ``HOST`` or a ``_DOMAIN``/``_HOST``/
        ``_HOSTNAME``/``_IP``/``_IPV4``/``_IPV6``/``_ADDR``/``_ADDRESS``/``_PORT``/``_FQDN`` suffix,
        never a credential-looking one) and its value must look like a host name, an IP address or
        a port. Anything else is left out, so the caller treats it as unknown.
        """
        wanted = {n for n in names if _ENV_NAME.fullmatch(n) and not _SECRET_NAME.search(n)}
        if not wanted:
            return {}
        out = {}
        for key, value in self._env(container):
            if key in wanted and _ENV_VALUE.fullmatch(value):
                out[key] = value
        return out

    def env_present(self, container: str, names: Iterable[str]) -> set[str]:
        """Return which of ``names`` are set in ``container``'s env: names only, never a value."""
        wanted = set(names)
        return {key for key, _ in self._env(container) if key in wanted} if wanted else set()

    def _env(self, container: str) -> list[tuple[str, str]]:
        info = self._docker.inspect_container(container, include_env=True) or {}
        out = []
        for item in (info.get("Config") or {}).get("Env") or []:
            key, eq, value = str(item).partition("=")
            if eq:
                out.append((key, value))
        return out

    def __getattr__(self, name: str) -> Any:
        """Return a read method, or raise ``ReadOnlyViolation`` for anything else."""
        if name not in READ_METHODS:
            raise ReadOnlyViolation(f"docker.{name} is not a read-only call")
        method = getattr(self._docker, name)
        if name != "inspect_container":
            return method

        def inspect_container(
            container: str, *, include_env: bool = False
        ) -> dict | None:
            if include_env:
                raise ReadOnlyViolation("container env values are never read")
            return method(container)

        return inspect_container


def run_readonly(
    argv: Sequence[str], *, timeout: int = TIMEOUT
) -> tuple[int, str] | None:
    """Run an allowlisted command; return ``(exit code, stdout)`` or ``None`` if it cannot run.

    Anything off the allowlist raises ``ReadOnlyViolation``. A missing binary or a timeout is
    ``None``, never a crash.
    """
    line = " ".join(argv)
    # each argument is one token, so the joined line is matched exactly as it will run
    one_token = all(a and not any(c.isspace() for c in a) for a in argv)
    if not one_token or not any(p.fullmatch(line) for p in _ALLOWED):
        raise ReadOnlyViolation(
            f"command not on the read-only allowlist: {argv[0] if argv else ''}"
        )
    try:
        done = subprocess.run(  # nosec B603 - allowlisted argv, no shell
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=_ENV,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode, done.stdout[:MAX_BYTES]


def read_file(path: str | Path, max_bytes: int = MAX_BYTES) -> bytes:
    """Read a regular file without following a symlink; refuse one over ``max_bytes``."""
    mode = os.lstat(path).st_mode
    if stat.S_ISLNK(mode):
        raise ReadRefused(f"{path} is a symlink")
    if not stat.S_ISREG(mode):
        raise ReadRefused(f"{path} is not a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ReadRefused(f"{path} is not a regular file")
        if st.st_size > max_bytes:
            raise ReadRefused(f"{path} is larger than {max_bytes} bytes")
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ReadRefused(f"{path} is larger than {max_bytes} bytes")
    return data


@contextlib.contextmanager
def dryrun_tempdir() -> Iterator[Path]:
    """Yield a private 0700 temp dir that is removed afterwards, whatever happens."""
    root = Path(tempfile.mkdtemp(prefix="cs-dryrun-"))
    try:
        os.chmod(root, 0o700)
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def private_copy(db: str | Path, tmp: Path) -> Path | None:
    """Copy a SQLite file (and its ``-wal``) into ``tmp``; the live file is never opened as SQLite.

    Each copy gets its own subdirectory: several apps call their DB ``config.db``, and a later
    copy must never overwrite an earlier one or inherit its ``-wal``. Returns the copy, or
    ``None`` for a missing or over-512-MiB file.
    """
    src = Path(db)
    try:
        if os.lstat(src).st_size > MAX_DB_BYTES:
            return None
        dest = Path(tempfile.mkdtemp(dir=tmp)) / src.name
        dest.write_bytes(read_file(src, MAX_DB_BYTES))
        wal = Path(f"{src}-wal")
        if wal.exists():
            Path(f"{dest}-wal").write_bytes(read_file(wal, MAX_DB_BYTES))
    except OSError:
        return None
    return dest
