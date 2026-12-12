"""Synthetic host tree for the ``cs adopt`` tests: a CS 1.x install plus the --no-start one."""

from __future__ import annotations

import os
import sqlite3
import sys
from dataclasses import dataclass, field
from pathlib import Path

from stackhull.adopt.detect import Layout
from stackhull.docker.controller import DockerError, DockerUnavailable

MANAGED = "io.stackhull.managed"
CS_TOML = """\
port = {port}
state_dir = '{state}'
"""


class FakeSystemd:
    """Records the systemctl calls and models which units are active."""

    def __init__(self, *, active: tuple[str, ...] = ("cognitivesystems.service",),
                 units: tuple[str, ...] = ("cognitivesystems.service",)) -> None:  # fmt: skip
        self.active = set(active)
        self.units = list(units)
        self.calls: list[tuple] = []

    def list_units(self, prefix: str) -> list[str]:
        self.calls.append(("list-unit-files", prefix))
        return [u for u in self.units if u.startswith(prefix) and u.endswith(".service")]

    def is_active(self, unit: str) -> bool:
        self.calls.append(("is-active", unit))
        return unit in self.active

    def stop(self, unit: str) -> None:
        self.calls.append(("stop", unit))
        self.active.discard(unit)

    def disable(self, unit: str, *, now: bool = False) -> None:
        self.calls.append(("disable", unit, now))

    def enable(self, unit: str, *, now: bool = False) -> None:
        self.calls.append(("enable", unit, now))
        self.active.add(unit)

    def daemon_reload(self) -> None:
        self.calls.append(("daemon-reload",))


class _Container:
    def __init__(self, name: str, labels: dict | None = None) -> None:
        self.name = name
        self.labels = labels or {}


class FakeDocker:
    """Returns fixed managed containers; records the label filters it was asked for.

    ``mounts`` maps a container name to its inspect ``Mounts`` list and ``labels`` to its labels;
    ``down`` makes every call raise ``DockerUnavailable``; ``error_on_inspect`` makes inspect raise
    ``DockerError``.
    """

    def __init__(self, names: tuple[str, ...] = ("sonarr", "radarr"), *,
                 mounts: dict[str, list[dict]] | None = None,
                 labels: dict[str, dict] | None = None, down: bool = False,
                 error_on_inspect: bool = False) -> None:  # fmt: skip
        self.names = list(names)
        self.mounts = mounts or {}
        self.labels = labels or {}
        self.down = down
        self.error_on_inspect = error_on_inspect
        self.filters: list[dict] = []

    def list_containers(self, labels: dict, all: bool = False) -> list[_Container]:
        if self.down:
            raise DockerUnavailable("down")
        self.filters.append({"labels": dict(labels), "all": all})
        return [_Container(n, self.labels.get(n)) for n in self.names]

    def inspect_container(self, name: str, *, include_env: bool = False) -> dict | None:
        if self.down:
            raise DockerUnavailable("down")
        if self.error_on_inspect:
            raise DockerError(500, "boom")
        return {"Name": name, "Mounts": self.mounts.get(name, [])}


def bind(source: str, dest: str = "/config") -> dict:
    """One inspect ``Mounts`` entry of a bind mount."""
    return {"Type": "bind", "Source": source, "Destination": dest}


@dataclass
class Host:
    """One synthetic host: the layout and the fakes the apply is driven with."""

    root: Path
    layout: Layout
    systemd: FakeSystemd = field(default_factory=FakeSystemd)
    docker: FakeDocker = field(default_factory=FakeDocker)
    out: list[str] = field(default_factory=list)

    @property
    def run_root(self) -> Path:
        return self.root / "var/lib/stackhull-adoption"

    def say(self, text: str) -> None:
        self.out.append(text)


def _db(path: Path, apps: tuple[str, ...], schema: int = 7) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
        conn.execute("INSERT INTO schema_version VALUES (?, 'now')", (schema,))
        conn.execute(
            "CREATE TABLE apps (id TEXT PRIMARY KEY, installed INTEGER NOT NULL DEFAULT 0)"
        )
        for app in apps:
            conn.execute("INSERT INTO apps VALUES (?, 1)", (app,))
        conn.execute("INSERT INTO apps VALUES ('not-installed', 0)")
        conn.commit()
    finally:
        conn.close()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def build(
    tmp_path: Path, *, version: str = "1.10.1", apps: tuple[str, ...] = ("sonarr", "radarr"),
    port: int = 8800, v1: bool = False, state_outside: bool = False,
    exec_start: str | None = None, target_exec: bool = True, prep: bool = True,
) -> Host:  # fmt: skip
    """Create a CS 1.x tree and the preparatory StackHull install under ``tmp_path``."""
    root = tmp_path
    var_lib = root / "var/lib"
    state = root / "srv/csdata" if state_outside else var_lib / "cognitivesystems"
    etc = root / "etc/cognitivesystems"
    opt = root / "opt/cognitivesystems"
    target_etc = root / "etc/stackhull"
    target_state = var_lib / "stackhull"
    target_opt = root / "opt/stackhull"
    unit = root / "etc/systemd/system/cognitivesystems.service"
    target_unit = root / "etc/systemd/system/stackhull.service"
    bin_dir = root / "usr/local/bin"
    exec_path = opt / "current/bin/cs"
    target_exec_path = target_opt / "current/bin/stackhull"

    (root / "run/systemd/system").mkdir(parents=True, exist_ok=True)
    state.mkdir(parents=True, exist_ok=True)
    _write(state / "cs.toml", CS_TOML.format(port=port, state=state))
    if v1:
        _write(state / "state.json", "{}")
    else:
        _db(state / "cs.db", apps)
    _write(state / ".cs-root", "cognitivesystems\n")
    _write(state / "local-token", "the-cs-token\n")
    _write(state / "secrets/host.env", "SECRET=value\n")
    _write(state / "stacks/sonarr/compose.yml", "services: {}\n")
    _write(state / "backups/big.tar", "x" * 64)
    _write(etc / "cs.toml", CS_TOML.format(port=port, state=state))
    _write(etc / ".cs-root", "cognitivesystems\n")

    meta = opt / f"venv-3.12/lib/python3.12/site-packages/cognitivesystems-{version}.dist-info/METADATA"
    _write(meta, f"Metadata-Version: 2.4\nName: cognitivesystems\nVersion: {version}\n")
    _write(exec_path, "#!/bin/sh\n")

    start = exec_start or str(exec_path)
    _write(unit, f"[Service]\nExecStart={start} serve\n[Install]\nWantedBy=multi-user.target\n")
    _write(target_unit.parent / ".keep", "")

    if prep:
        target_state.mkdir(parents=True, exist_ok=True)
        _write(target_state / ".cs-root", "stackhull\n")
        _write(target_state / "local-token", "the-prep-token\n")
        for name in ("secrets", "docker-config", "stacks", "jobs", "locks", "packs"):
            (target_state / name).mkdir(exist_ok=True)
        _write(target_etc / "cs.toml", CS_TOML.format(port=port, state=target_state))
        _write(target_etc / ".cs-root", "stackhull\n")
    if target_exec:
        _write(target_exec_path, "#!/bin/sh\n")
    bin_dir.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":  # symlinks need a privilege tests do not assume
        _write(bin_dir / "cs", "placeholder\n")
        _write(bin_dir / "cognitivesystems", "placeholder\n")
    else:
        os.symlink(str(exec_path), bin_dir / "cs")
        os.symlink(str(exec_path), bin_dir / "cognitivesystems")

    layout = Layout(
        unit_name="cognitivesystems.service",
        unit=unit,
        etc=etc,
        config_path=etc / "cs.toml",
        state=state,
        opt=opt,
        exec_path=exec_path,
        bin_cs=bin_dir / "cs",
        alias=bin_dir / "cognitivesystems",
        target_etc=target_etc,
        target_config_path=target_etc / "cs.toml",
        target_state=target_state,
        target_unit=target_unit,
        target_exec=target_exec_path,
        systemd_dir=root / "run/systemd/system",
        var_lib=var_lib,
    )
    return Host(root=root, layout=layout)
