"""The one wrapper for ``systemctl`` and ``systemd-run``.

Every call is an argv list (no shell) to an absolute binary with a fixed environment. Tests
replace the ``run`` callable with a recorder, so nothing here ever needs a real systemd.
"""

from __future__ import annotations

import re
import subprocess
from collections.abc import Callable, Sequence

SYSTEMCTL = "/usr/bin/systemctl"
SYSTEMD_RUN = "/usr/bin/systemd-run"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
TIMEOUT = 120
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,200}")

Run = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


class SystemdError(RuntimeError):
    """A ``systemctl`` or ``systemd-run`` call failed; the message names the call, not the output."""


def _run(argv: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv, env=ENV, capture_output=True, text=True, timeout=TIMEOUT, check=False,
        stdin=subprocess.DEVNULL,
    )  # fmt: skip


def _name(unit: str) -> str:
    if not _NAME.fullmatch(unit):
        raise ValueError(f"invalid unit name {unit[:40]!r}")
    return unit


class Systemd:
    """``systemctl`` / ``systemd-run`` with a replaceable ``run`` (argv list in, completed process out)."""

    def __init__(self, run: Run = _run) -> None:
        self.run = run

    def _ctl(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        done = self.run([SYSTEMCTL, *args])
        if check and done.returncode != 0:
            raise SystemdError(f"systemctl {args[0]} failed ({done.returncode}): {(done.stderr or '').strip()[:200]}")
        return done

    def daemon_reload(self) -> None:
        """``systemctl daemon-reload``."""
        self._ctl("daemon-reload")

    def enable(self, unit: str, *, now: bool = False) -> None:
        """``systemctl enable [--now] <unit>``."""
        self._ctl("enable", *(["--now"] if now else []), _name(unit))

    def disable(self, unit: str, *, now: bool = False) -> None:
        """``systemctl disable [--now] <unit>``."""
        self._ctl("disable", *(["--now"] if now else []), _name(unit))

    def start(self, unit: str) -> None:
        """``systemctl start <unit>``."""
        self._ctl("start", _name(unit))

    def stop(self, unit: str) -> None:
        """``systemctl stop <unit>``."""
        self._ctl("stop", _name(unit))

    def restart(self, unit: str) -> None:
        """``systemctl restart <unit>``."""
        self._ctl("restart", _name(unit))

    def is_active(self, unit: str) -> bool:
        """Return True when ``systemctl is-active --quiet <unit>`` exits 0 (never raises on a stopped unit)."""
        return self._ctl("is-active", "--quiet", _name(unit), check=False).returncode == 0

    def show(self, unit: str, *props: str) -> dict[str, str]:
        """Return ``systemctl show <unit> -p ...`` as a dict; a property printed on several lines is joined by newlines.

        This reads what systemd has loaded (the unit file with its drop-ins), not the files on disk.
        """
        if not props or not all(re.fullmatch(r"[A-Za-z]+", p) for p in props):
            raise ValueError("show needs plain property names")
        done = self._ctl("show", _name(unit), *(a for p in props for a in ("-p", p)))
        out: dict[str, str] = {}
        for line in (done.stdout or "").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                out[key] = f"{out[key]}\n{value}" if key in out else value
        return out

    def list_units(self, prefix: str) -> list[str]:
        """Service unit names starting with ``prefix`` (``list-unit-files``; empty on failure)."""
        done = self._ctl("list-unit-files", "--type=service", "--no-legend", "--no-pager", check=False)
        if done.returncode != 0:
            return []
        names = [line.split()[0] for line in (done.stdout or "").splitlines() if line.strip()]
        return sorted(n for n in names if n.startswith(prefix) and n.endswith(".service"))

    def run_transient(self, unit: str, argv: Sequence[str]) -> None:
        """Start ``argv`` as the transient service ``unit`` (``systemd-run --unit <unit> --collect``), detached."""
        if not argv or not str(argv[0]).startswith("/"):
            raise ValueError("a transient unit needs an absolute program path")
        done = self.run([SYSTEMD_RUN, "--unit", _name(unit), "--collect", *map(str, argv)])
        if done.returncode != 0:
            raise SystemdError(f"systemd-run failed ({done.returncode}): {(done.stderr or '').strip()[:200]}")
