"""The adoption plan: what ``cs adopt --dry-run`` prints and ``--json`` emits.

Building the plan is read-only. Blockers make the command exit 2; nothing in this module
writes to the host.
"""

from __future__ import annotations

from typing import Any

from stackhull.adopt.detect import Probe

PLAN_VERSION = 1

STEPS: tuple[tuple[str, str, str], ...] = (
    ("quiesce", "stop and disable the predecessor unit", "systemctl stop/disable cognitivesystems*"),
    ("snapshot", "snapshot the database and the data dirs",
     "online copy of cs.db + tar of secrets, stacks, certs, acme, imports, docker-config and /etc/cognitivesystems"),
    ("rename-state", "rename the state dir",
     "/var/lib/cognitivesystems -> /var/lib/stackhull (same filesystem, so it is atomic)"),
    ("rename-etc", "rename the config dir",
     "/etc/cognitivesystems -> /etc/stackhull, then rewrite state_dir in cs.toml"),
    ("install-unit", "write the StackHull unit and markers", "stackhull.service with the predecessor's port"),
    ("start", "enable and start stackhull.service", "systemctl enable --now stackhull.service"),
    ("verify", "verify health, the app list and the containers",
     "GET /api/health, cs.db app count, managed container ids"),
    ("finalize", "repoint the cognitivesystems command", "/usr/local/bin/cognitivesystems -> the StackHull binary"),
)

KEPT = (
    "containers and networks keep their ids (Docker is never touched)",
    "containers still carrying the predecessor's labels are read normally until their next redeploy",
    "the predecessor unit file, /opt/cognitivesystems and its venv stay on disk",
    "the snapshot in the run directory stays as the rollback source",
)


def build(probe: Probe) -> dict[str, Any]:
    """Return the plan as a JSON-ready dict."""
    install = probe.install
    return {
        "plan_version": PLAN_VERSION,
        "source": None if install is None else {
            "version": install.version,
            "port": install.port,
            "state": str(install.state),
            "etc": str(probe.layout.etc),
            "unit": str(probe.layout.unit),
            "bin": str(probe.layout.exec_path),
            "schema": install.schema,
            "apps": list(install.apps),
            "state_bytes": install.state_bytes,
            "etc_bytes": install.etc_bytes,
        },
        "target": {
            "state": str(probe.layout.target_state),
            "etc": str(probe.layout.target_etc),
            "unit": str(probe.layout.target_unit),
        },
        "steps": [{"id": sid, "title": title, "detail": detail} for sid, title, detail in STEPS],
        "kept": list(KEPT),
        "blockers": list(probe.blockers),
        "ok": probe.ok,
    }


def _size(n: int) -> str:
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TiB"


def render(plan: dict[str, Any]) -> list[str]:
    """Render the plan as plain lines (the caller prints them)."""
    lines: list[str] = []
    source = plan.get("source")
    if source is not None:
        apps = source["apps"]
        shown = ", ".join(apps[:8]) + (f", +{len(apps) - 8} more" if len(apps) > 8 else "")
        lines += [
            f"Predecessor: cognitivesystems {source['version']} on port {source['port']}",
            f"  state  {source['state']}  ({_size(source['state_bytes'])})",
            f"  config {source['etc']}  ({_size(source['etc_bytes'])})",
            f"  apps   {len(apps)}" + (f": {shown}" if apps else ""),
            f"Target: stackhull in {plan['target']['state']} and {plan['target']['etc']}",
            "",
            "Steps:",
        ]
        for i, step in enumerate(plan["steps"], 1):
            lines.append(f"  {i}. {step['title']}")
            lines.append(f"     {step['detail']}")
        lines += ["", "What does not change:"]
        lines += [f"  - {item}" for item in plan["kept"]]
    if plan["blockers"]:
        lines += ["", "Blockers:"]
        lines += [f"  - {b}" for b in plan["blockers"]]
        lines += ["", "Nothing can be adopted on this host until the blockers are cleared."]
    else:
        lines += ["", "Dry run: nothing was changed. Apply with `cs adopt --apply` (it asks for a typed phrase)."]
    return lines
