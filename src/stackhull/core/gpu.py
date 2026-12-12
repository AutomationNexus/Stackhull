"""Host GPU facts for the ``gpu`` app option.

Detection runs in lifecycle and check code, never in the renderer: the facts are a render input.
Every host call sits behind ``GpuHost`` so tests inject a fake.
"""

from __future__ import annotations

import os
import shutil
import stat as statmod
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

__all__ = ["GPU_MODES", "NVIDIA_HOOK", "GpuFacts", "GpuHost", "SystemGpuHost", "detect_gpu_facts"]

GPU_MODES = ("none", "dri", "nvidia")
NVIDIA_HOOK = "nvidia-container-runtime-hook"  # the toolkit's hook binary; ``--gpus`` needs it
_SMI_TIMEOUT = 5.0


@dataclass(frozen=True)
class GpuFacts:
    """What the host offers: render nodes and their numeric groups, and the NVIDIA toolkit."""

    dri_nodes: tuple[str, ...] = ()  # sorted names under /dev/dri that are character devices
    dri_render: bool = False  # at least one ``renderD*`` node
    dri_gids: tuple[int, ...] = ()  # sorted, de-duplicated, never 0
    dri_root_only: bool = False  # nodes exist but every one is owned by gid 0
    nvidia_hook: bool = False
    nvidia_gpus: int = 0  # lines of ``nvidia-smi -L`` that name a GPU
    nvidia_runtime: bool | None = None  # ``docker info`` Runtimes lists nvidia; diagnosis only

    @property
    def nvidia_available(self) -> bool:
        """Say whether ``--gpus`` can work: the hook is on PATH and a GPU is listed."""
        return self.nvidia_hook and self.nvidia_gpus > 0


class GpuHost(Protocol):
    """Every host read the detection makes."""

    def dri_nodes(self) -> list[tuple[str, int, int]]:
        """Return ``(name, st_mode, st_gid)`` for each entry of /dev/dri."""

    def which(self, name: str) -> str | None:
        """Return the path of an executable on PATH, or None."""

    def run(self, argv: list[str], timeout: float) -> tuple[int, str] | None:
        """Run a command; None when it is missing, fails to start or times out."""


class SystemGpuHost:
    """The real host; ``dev`` re-bases /dev/dri for tests."""

    def __init__(self, dev: Path = Path("/dev/dri")) -> None:
        self.dev = dev

    def dri_nodes(self) -> list[tuple[str, int, int]]:
        """Stat each entry of the directory (symlinks are not followed)."""
        try:
            names = sorted(os.listdir(self.dev))
        except OSError:
            return []
        out: list[tuple[str, int, int]] = []
        for name in names:
            try:
                st = os.lstat(self.dev / name)
            except OSError:
                continue
            out.append((name, st.st_mode, st.st_gid))
        return out

    def which(self, name: str) -> str | None:
        """Look the executable up on PATH."""
        return shutil.which(name)

    def run(self, argv: list[str], timeout: float) -> tuple[int, str] | None:
        """Run with a timeout; a missing binary or a timeout is None."""
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return done.returncode, done.stdout


def detect_gpu_facts(host: GpuHost | None = None, *, docker_runtimes: list[str] | None = None) -> GpuFacts:
    """Collect the facts; nothing here raises for a missing device or tool."""
    host = host or SystemGpuHost()
    nodes = sorted(
        (n, g) for n, mode, g in host.dri_nodes()
        if statmod.S_ISCHR(mode) and (n.startswith("renderD") or n.startswith("card"))
    )
    gids = tuple(sorted({g for _, g in nodes if g != 0}))
    hook = host.which(NVIDIA_HOOK) is not None
    gpus = 0
    if hook and host.which("nvidia-smi") is not None:
        res = host.run(["nvidia-smi", "-L"], _SMI_TIMEOUT)
        if res is not None and res[0] == 0:
            gpus = sum(1 for ln in res[1].splitlines() if ln.startswith("GPU "))
    return GpuFacts(
        dri_nodes=tuple(n for n, _ in nodes),
        dri_render=any(n.startswith("renderD") for n, _ in nodes),
        dri_gids=gids,
        dri_root_only=bool(nodes) and not gids,
        nvidia_hook=hook,
        nvidia_gpus=gpus,
        nvidia_runtime=None if docker_runtimes is None else "nvidia" in docker_runtimes,
    )


GpuFactsFn = Callable[[], GpuFacts]
