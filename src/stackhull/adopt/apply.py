"""``cs adopt --apply``: move a cognitivesystems 1.x install in place.

The order matters: everything that reads the old paths happens before the renames; cs.toml is
rewritten before ``install_unit`` (which keeps an existing state_dir); the service starts only
after the tree is in place; verification comes before the ledger says ``applied``. Each step is
idempotent and probes the filesystem, so ``cs adopt --resume`` after a crash or reboot simply
re-runs the unfinished part.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import sqlite3
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from stackhull.adopt import legacy_mounts, snapshot
from stackhull.adopt.detect import Install, Layout, probe, read_db
from stackhull.adopt.ledger import ROOT, Ledger
from stackhull.core.atomic import atomic_write
from stackhull.core.systemd import Systemd, SystemdError
from stackhull.core.unit import install_unit
from stackhull.docker.controller import MANAGED_LABEL, DockerError, DockerUnavailable

# The state dirs install_unit creates empty; anything else in a target state dir means real data.
_SKELETON_DIRS = ("secrets", "docker-config", "stacks", "jobs", "locks", "packs")
_SKELETON_FILES = (".cs-root", "local-token")


class AdoptError(RuntimeError):
    """The adoption stopped; the message says what happened and what to run next."""


class LinksBroken(AdoptError):
    """The adoption is applied, but the link check after it found a broken app link."""


# links(out, held) -> False when an app link is broken; it prints its own report through ``out``. ``held`` names
# the apps (or containers) verify found still mounting the old state dir, ``None`` when Docker could not tell; the
# check must not queue a sync then, since a consumer the sync restarts cannot start again until redeployed.
LinkCheck = Callable[[Callable[[str], None], list[str] | None], bool]


def held_by_legacy_binds(ledger: Ledger) -> list[str] | None:
    """Return the apps (else the containers) still bound to the old state dir; ``None`` when that is unknown."""
    noted = (ledger.data.get("facts") or {}).get("legacy_binds")
    if noted is None:  # Docker could not be asked, or verify never noted it: unknown, so no sync
        return None
    return list(noted.get("apps") or []) or list(noted.get("containers") or [])


def check_links(ledger: Ledger, links: LinkCheck | None, out: Callable[[str], None]) -> None:
    """Run the post-adoption link check; raise ``LinksBroken`` (the ledger stays ``applied``) when it fails."""
    if links is not None and not links(out, held_by_legacy_binds(ledger)):
        raise LinksBroken(f"the adoption is applied ({ledger.run_dir}), but app links are broken (listed above); "
                          "fix them, then run `cs links sync`")


@dataclass(frozen=True)
class Context:
    """Everything one apply/resume/rollback run needs (all injected for tests)."""

    layout: Layout
    install: Install
    ledger: Ledger
    systemd: Systemd
    docker: Any
    health: Callable[[int], bool]
    out: Callable[[str], None]

    @property
    def run_dir(self) -> Path:
        """The run's directory (the ledger and the snapshot live here)."""
        return self.ledger.run_dir


def default_health(port: int, *, timeout: float = 90.0) -> bool:
    """Poll ``GET /api/health`` on loopback until it answers 200 or ``timeout`` passes."""
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/health"
    while time.monotonic() < deadline:
        try:
            # the URL is a loopback health probe built above
            with urllib.request.urlopen(url, timeout=3) as reply:  # nosec B310
                if reply.status == 200:
                    return True
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(1)
    return False


def _default_out(text: str) -> None:
    print(text, flush=True)  # (the CLI's job is to print)


def is_skeleton(root: Path) -> bool:
    """Return True when ``root`` is absent or only the empty tree ``install_unit`` writes."""
    if not root.exists():
        return True
    try:
        entries = list(root.iterdir())
    except OSError:
        return False
    for path in entries:
        if path.is_symlink():
            return False
        if path.is_file() and path.name in _SKELETON_FILES:
            continue
        if path.is_dir() and path.name in _SKELETON_DIRS and not any(path.iterdir()):
            continue
        return False
    return True


def _same_filesystem(a: Path, b: Path) -> bool:
    try:
        return os.stat(a).st_dev == os.stat(b).st_dev
    except OSError:
        return False


def _check_target(layout: Layout, install: Install, systemd: Systemd) -> None:
    """Refuse before anything changes: destination data, another manager, cross-fs renames."""
    if not layout.target_exec.is_file():
        raise AdoptError(
            f"no {layout.target_exec}; install StackHull first: `sudo sh install.sh --no-start`"
        )
    if not is_skeleton(layout.target_state):
        raise AdoptError(
            f"{layout.target_state} already holds data; this host looks adopted already — "
            "inspect it with `cs adopt --dry-run`"
        )
    if layout.systemd_dir.is_dir() and systemd.is_active(layout.target_unit.name):
        raise AdoptError(
            f"{layout.target_unit.name} is running; stop it first: "
            f"`sudo systemctl stop {layout.target_unit.name}`"
        )
    for source, target in ((install.state.parent, layout.target_state.parent),
                           (layout.etc.parent, layout.target_etc.parent)):  # fmt: skip
        if not _same_filesystem(source, target):
            raise AdoptError(
                f"{source} and {target} are on different filesystems; the adoption renames in place "
                "and cannot move data across them"
            )


def _refuse_prior(prior: Ledger | None) -> None:
    if prior is None:
        return
    if prior.state == "running":
        raise AdoptError(
            f"an unfinished adoption exists ({prior.run_dir}); finish it with `sudo cs adopt --resume` "
            "or undo it with `sudo cs adopt --rollback`"
        )
    if prior.state == "applied":
        raise AdoptError(
            f"this host was already adopted ({prior.run_dir}); nothing to do. "
            "Run `cs adopt --dry-run` to inspect, or `cs adopt --rollback` to undo it"
        )


# ---------------------------------------------------------------------- helpers
def _rewrite_state_dir(config_path: Path, state: Path) -> None:
    """Point ``state_dir`` in cs.toml at ``state`` (the file keeps everything else)."""
    text = config_path.read_text(encoding="utf-8")
    line = f"state_dir = {json.dumps(str(state))}"  # JSON escapes are valid TOML string escapes
    new, found = re.subn(r"(?m)^state_dir\s*=.*$", lambda _m: line, text)
    if not found:
        new = text + ("" if text.endswith("\n") else "\n") + line + "\n"
    if new != text:
        atomic_write(config_path, new.encode("utf-8"), 0o644)


def _link(link: Path, target: str) -> None:
    """Point ``link`` at ``target``; leave a real file we did not create untouched."""
    if link.is_symlink() and os.readlink(link) == target:
        return
    if link.exists() and not link.is_symlink():
        return
    tmp = link.with_name(link.name + ".adopt-tmp")
    tmp.unlink(missing_ok=True)
    os.symlink(target, tmp)
    os.replace(tmp, link)


def _container_names(docker: Any) -> list[str] | None:
    """Sorted managed container names, or ``None`` when Docker cannot be asked."""
    if docker is None:
        return None
    try:
        return sorted(c.name for c in docker.list_containers({MANAGED_LABEL: "true"}, all=True))
    except (DockerUnavailable, DockerError):
        return None


def _start_service(ctx: Context) -> None:
    ctx.systemd.enable(ctx.layout.target_unit.name, now=True)


# ---------------------------------------------------------------------- steps
def _step_quiesce(ctx: Context) -> None:
    units = set(ctx.systemd.list_units("cognitivesystems"))
    units.add(ctx.layout.unit_name)
    for unit in sorted(units):
        if ctx.systemd.is_active(unit):
            ctx.out(f"stopping {unit}")
            ctx.systemd.stop(unit)
        with suppress(SystemdError):
            ctx.systemd.disable(unit)  # a unit that was never enabled fails here; that is fine
    if ctx.systemd.is_active(ctx.layout.target_unit.name):
        ctx.systemd.stop(ctx.layout.target_unit.name)  # the --no-start install should not be up


def _step_snapshot(ctx: Context) -> None:
    ctx.ledger.note("pre_containers", _container_names(ctx.docker))
    if snapshot.complete(ctx.run_dir):
        ctx.out("snapshot already complete")
        return
    ctx.out(f"snapshotting {ctx.install.state} and {ctx.layout.etc}")
    hashes = snapshot.create(ctx.run_dir, state=ctx.install.state, etc=ctx.layout.etc)
    ctx.ledger.note("snapshot", hashes)


def _step_rename_state(ctx: Context) -> None:
    source, target = ctx.install.state, ctx.layout.target_state
    if not source.exists():
        if (target / "cs.db").is_file():
            ctx.out(f"state already at {target}")
            return
        raise AdoptError(f"neither {source} nor {target} holds cs.db; refusing to continue")
    if target.exists():
        if not is_skeleton(target):
            raise AdoptError(f"{target} already holds data; refusing to overwrite it")
        shutil.rmtree(target)
    ctx.out(f"renaming {source} -> {target}")
    os.rename(source, target)


def _step_rename_etc(ctx: Context) -> None:
    source, target = ctx.layout.etc, ctx.layout.target_etc
    if source.exists():
        if target.exists():
            aside = ctx.run_dir / "prep-etc"
            shutil.rmtree(aside, ignore_errors=True)
            shutil.move(str(target), str(aside))
        ctx.out(f"renaming {source} -> {target}")
        os.rename(source, target)
    elif not target.is_dir():
        raise AdoptError(f"neither {source} nor {target} exists; refusing to continue")
    # On a resume the rename may already have happened and this file may still name the old dir.
    _rewrite_state_dir(ctx.layout.target_config_path, ctx.layout.target_state)


def _step_install_unit(ctx: Context) -> None:
    changed = install_unit(
        ctx.install.port, unit_path=ctx.layout.target_unit, config_path=ctx.layout.target_config_path,
        systemd=ctx.systemd,
    )  # fmt: skip
    ctx.out("unit and cs.toml in place" + (f" (changed: {', '.join(changed)})" if changed else ""))


def _step_start(ctx: Context) -> None:
    _start_service(ctx)
    ctx.out(f"started {ctx.layout.target_unit.name}")


def _step_verify(ctx: Context) -> None:
    if not ctx.health(ctx.install.port):
        raise AdoptError(
            f"the service is not answering on port {ctx.install.port}; check "
            f"`journalctl -u {ctx.layout.target_unit.name}` and rerun `cs adopt --resume`"
        )
    db = ctx.layout.target_state / "cs.db"
    try:
        schema, apps = read_db(db)
    except sqlite3.Error as exc:
        raise AdoptError(f"cannot read {db} ({type(exc).__name__}); rerun `cs adopt --resume`") from exc
    want = tuple(ctx.ledger.data["source"]["apps"])
    if tuple(apps) != want:
        raise AdoptError(
            f"the database lists {len(apps)} apps, the predecessor listed {len(want)}; "
            "inspect with `cs apps` before deciding to continue or roll back"
        )
    before = ctx.ledger.data["facts"].get("pre_containers")
    now = _container_names(ctx.docker)
    missing = sorted(set(before) - set(now)) if before is not None and now is not None else []
    if missing:  # containers created in the meantime (a crash, then a resume) are fine
        raise AdoptError(
            f"{len(missing)} managed containers disappeared during the adoption ({', '.join(missing[:5])})"
            + "; containers are never touched by the adoption — inspect `docker ps -a`"
        )
    ctx.ledger.note("schema_after", schema)
    _note_legacy_binds(ctx)
    ctx.out(f"verified: {len(apps)} apps, {len(now or [])} managed containers, schema {schema}")


def _note_legacy_binds(ctx: Context) -> None:
    """Record (never fail on) containers still bound to the old state dir; ``--purge-old`` refuses on them."""
    if ctx.docker is None:
        ctx.ledger.note("legacy_binds", None)
        return
    try:
        binds = legacy_mounts.legacy_binds(ctx.docker, ctx.install.state)
    except (DockerUnavailable, DockerError) as exc:
        ctx.ledger.note("legacy_binds", None)
        ctx.out(f"warning: Docker could not be asked ({type(exc).__name__}) which containers still mount the old state dir")
        return
    ctx.ledger.note("legacy_binds", {
        "apps": legacy_mounts.apps_of(binds), "containers": sorted({b.container for b in binds}),
    })  # fmt: skip
    if binds:
        ctx.out(
            f"warning: {len(binds)} container(s) still mount {ctx.install.state} and cannot start "
            "again after a restart or reboot until redeployed"
        )


def report_redeploys(ledger: Ledger, out: Callable[[str], None]) -> None:
    """Print the sorted ``cs redeploy <app>`` list verify found, then the purge step."""
    noted = ledger.data["facts"].get("legacy_binds") or {}
    apps = list(noted.get("apps") or [])
    containers = list(noted.get("containers") or [])
    if not apps and not containers:
        return
    out("containers still bound to the old state dir; redeploy each app:")
    for line in legacy_mounts.redeploy_lines(apps, containers):
        out(f"  {line}")


def report_dns(out: Callable[[str], None]) -> None:
    """Print the post-adopt DNS step: the predecessor's records read as foreign and need a run then review."""
    out("DNS: records the previous product created read as foreign to StackHull; after you switch DNS on, "
        "run `cs dns run` first, wait for the dns.reconcile job to finish (watch it on the Jobs page in the panel), then open the review "
        "queue with `cs dns pending` (it only lists it) and approve with `cs dns apply --all`. Only records "
        "that conflict with a StackHull record, or are exact duplicates, become review items; the rest are "
        "listed as foreign. `cs dns status` shows the mode, the last run and how many items wait for review.")


def _step_finalize(ctx: Context) -> None:
    _link(ctx.layout.bin_cs, str(ctx.layout.target_exec))
    if ctx.layout.alias.is_symlink():
        _link(ctx.layout.alias, str(ctx.layout.target_exec))
    ctx.ledger.note("applied_version", ctx.install.version)


_STEP_FUNCS: dict[str, Callable[[Context], None]] = {
    "quiesce": _step_quiesce,
    "snapshot": _step_snapshot,
    "rename-state": _step_rename_state,
    "rename-etc": _step_rename_etc,
    "install-unit": _step_install_unit,
    "start": _step_start,
    "verify": _step_verify,
    "finalize": _step_finalize,
}

# Steps a resume must not treat as done just because the ledger says so after a rollback.
_STEP_ORDER = tuple(_STEP_FUNCS)


# ---------------------------------------------------------------------- run
def run_steps(ctx: Context, *, only_pending: bool = False) -> None:
    """Run the apply steps in order; a failure marks the step and raises ``AdoptError``."""
    for step in _STEP_ORDER:
        state = ctx.ledger.step(step)["state"]
        if only_pending and state == "done":
            continue
        ctx.ledger.set_step(step, "running")
        try:
            _STEP_FUNCS[step](ctx)
        except (AdoptError, SystemdError, snapshot.SnapshotError) as exc:
            ctx.ledger.set_step(step, "failed", type(exc).__name__)
            raise AdoptError(
                f"adoption stopped at {step}: {exc}\n"
                "The host is unchanged for the steps that did not run. Finish with "
                "`sudo cs adopt --resume`, or undo everything with `sudo cs adopt --rollback`."
            ) from exc
        except Exception as exc:  # (something unexpected: record and stop)
            ctx.ledger.set_step(step, "failed", type(exc).__name__)
            raise AdoptError(
                f"adoption stopped at {step}: {type(exc).__name__} — see `cs adopt --dry-run` and "
                "the ledger in " + str(ctx.run_dir)
            ) from exc
        if os.environ.get("CS_ADOPT_FAULT") == step:  # the VM gate: die exactly between two steps
            os.kill(os.getpid(), signal.SIGKILL)
        ctx.ledger.set_step(step, "done")


def install_from_ledger(ledger: Ledger) -> Install:
    """Rebuild the install facts from a run's ledger (for ``--resume`` and ``--rollback``)."""
    source = ledger.data["source"]
    return Install(
        version=str(source.get("version") or ""),
        port=int(source.get("port") or 8800),
        state=Path(source["state"]),
        config_text="",
        schema=None,
        apps=tuple(source.get("apps") or ()),
        state_bytes=0,
        etc_bytes=0,
    )


def make_context(
    *, layout: Layout, install: Install, ledger: Ledger, systemd: Systemd | None = None,
    docker: Any = None, health: Callable[[int], bool] | None = None,
    out: Callable[[str], None] | None = None,
) -> Context:  # fmt: skip
    """Assemble a ``Context`` with the real defaults (tests pass every piece)."""
    return Context(
        layout=layout,
        install=install,
        ledger=ledger,
        systemd=systemd or Systemd(),
        docker=docker,
        health=health or default_health,
        out=out or _default_out,
    )


def apply(
    *, layout: Layout = Layout(), root: Path | str = ROOT, systemd: Systemd | None = None,
    docker: Any = None, health: Callable[[int], bool] | None = None,
    out: Callable[[str], None] | None = None, links: LinkCheck | None = None,
) -> Ledger:  # fmt: skip
    """Run the whole adoption; returns the applied ledger (``LinksBroken`` when ``links`` finds a broken link)."""
    sysd = systemd or Systemd()
    _refuse_prior(Ledger.newest(root))  # before detection: an adopted host no longer detects
    result = probe(layout)
    if not result.ok:
        raise AdoptError("cannot adopt this host:\n" + "\n".join(f"  - {b}" for b in result.blockers))
    install = result.install
    if install is None:  # probe().ok guarantees it; help the type checker
        raise AdoptError("cannot adopt this host: detection found no install")
    _check_target(layout, install, sysd)
    ledger = Ledger.create(root, source={
        "version": install.version, "port": install.port, "state": str(install.state),
        "apps": list(install.apps),
    })  # fmt: skip
    ctx = make_context(layout=layout, install=install, ledger=ledger, systemd=sysd,
                       docker=docker, health=health, out=out)  # fmt: skip
    out = ctx.out
    out(f"adoption run {ledger.data['run_id']} (rollback source: {ledger.run_dir})")
    run_steps(ctx)
    ledger.set_state("applied")
    report_dns(out)
    out("adoption complete; the predecessor unit and /opt/cognitivesystems stay on disk until "
        "`cs adopt --purge-old`")
    report_redeploys(ledger, out)
    check_links(ledger, links, out)
    return ledger


__all__ = [
    "AdoptError",
    "Context",
    "LinkCheck",
    "LinksBroken",
    "apply",
    "check_links",
    "default_health",
    "held_by_legacy_binds",
    "install_from_ledger",
    "is_skeleton",
    "make_context",
    "probe",
    "run_steps",
]
