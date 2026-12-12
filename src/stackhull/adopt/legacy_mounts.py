"""Containers still bound to the predecessor's state dir after an adoption (FU-1).

The adoption renames the state dir in place and never touches a container, so every container
deployed before it keeps a bind mount on the old path. Mounts render with ``create_host_path:
False``, which means such a container cannot start again after a restart or reboot until it is
redeployed. This module finds those containers: the doctor reports them (a warn, by design: report,
never fix) and ``--purge-old`` refuses while any remain.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.adopt.ledger import ROOT, Ledger
from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.docker.controller import MANAGED_LABEL, DockerError, DockerUnavailable, label_value

CHECK_ID = "adopt.legacy_mounts"
APP_LABEL = "io.stackhull.app"


@dataclass(frozen=True)
class LegacyBind:
    """One bind mount of a managed container that still points into the old state dir."""

    container: str
    app: str | None
    source: str


def legacy_root(root: Path | str = ROOT) -> Path | None:
    """Return the old state dir recorded by the newest adoption run, or ``None`` when it is not applied or purged."""
    led = Ledger.newest(root)
    if led is None or led.state not in ("applied", "purged"):
        return None
    state = (led.data.get("source") or {}).get("state")
    return Path(state) if state else None


def _posix(path: str | Path) -> str:
    return os.path.realpath(path).replace("\\", "/").rstrip("/")


def _inside(path: str, base: Path | str) -> bool:
    """Path containment (equal or below), so a sibling such as ``<root>-old`` is not matched."""
    p, b = _posix(path), _posix(base)
    return bool(b) and (p == b or p.startswith(b + "/"))


def legacy_binds(docker: Any, root: Path | str) -> list[LegacyBind]:
    """Return the managed containers (ours or the predecessor's labels) with a bind mount inside ``root``.

    Raises ``DockerUnavailable`` when the daemon cannot be asked.
    """
    found: list[LegacyBind] = []
    for summary in docker.list_containers({MANAGED_LABEL: "true"}, all=True):
        info = docker.inspect_container(summary.name)
        if not info:
            continue
        for mount in info.get("Mounts") or []:
            source = mount.get("Source")
            if mount.get("Type") == "bind" and source and _inside(str(source), root):
                found.append(LegacyBind(summary.name, label_value(summary.labels, APP_LABEL), str(source)))
                break
    return sorted(found, key=lambda b: (b.app or "", b.container))


def apps_of(binds: list[LegacyBind]) -> list[str]:
    """Sorted distinct app ids of ``binds`` (containers without an app label are left out)."""
    return sorted({b.app for b in binds if b.app})


def redeploy_lines(apps: list[str], containers: list[str] | None = None) -> list[str]:
    """Return the operator's next steps: one ``cs redeploy`` per app, then the purge.

    Containers without an app label cannot be named by app; with no app ids at all they are listed
    so the operator can find the app that owns each.
    """
    lines = [f"cs redeploy {app}" for app in sorted(apps)]
    if not lines:
        lines = [f"redeploy the app that owns container {name}" for name in sorted(containers or [])]
    return lines + ["then `cs adopt --purge-old`"]


def check_legacy_mounts(ctx: CheckContext, *, root: Path | str = ROOT) -> CheckResult | None:
    """Doctor check ``adopt.legacy_mounts``: containers that still mount the old state dir."""
    old = legacy_root(root)
    if old is None:
        return None
    if ctx.docker is None:
        return CheckResult(CHECK_ID, "warn", "skipped: Docker is not available to inspect containers")
    try:
        binds = legacy_binds(ctx.docker, old)
    except (DockerUnavailable, DockerError) as exc:
        return CheckResult(
            CHECK_ID, "warn", f"skipped: Docker could not be asked ({type(exc).__name__})",
            data={"skipped": True},
        )
    if not binds:
        return CheckResult(CHECK_ID, "ok", "no container mounts the old state dir")
    apps = apps_of(binds)
    names = ", ".join(sorted({b.container for b in binds}))
    containers = sorted({b.container for b in binds})
    hint = "; ".join(f"cs redeploy {a}" for a in apps) or "redeploy the app that owns each container listed"
    return CheckResult(
        CHECK_ID, "warn",
        f"{len(binds)} container(s) still mount {old} and cannot start again after a restart or "
        f"reboot until redeployed: {names}",
        hint, {"apps": apps, "containers": containers},
    )  # fmt: skip


register_check(CHECK_ID, check_legacy_mounts, order=62, phases=["doctor"])
