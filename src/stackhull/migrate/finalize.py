"""Finalize: drop v1 for good (MIGRATION section 5 step 12, WP-40 part d).

Allowed only from ``applied``. A pinned ``pre-finalize`` backup comes first; then the recorded v1 units
and the pipx install go, the snapshot goes, the v1 state root is kept and listed (it holds v1 secrets),
``cognitivesystems`` links to ``cs`` when nothing else provides it, and the panel port moves to 8800 only
when asked. An install layout that is not a pipx venv is listed with its command, never guessed at. Not
cancellable. Afterwards the run is ``finalized``: rollback, the update hold and the extra image keeps end.
"""

from __future__ import annotations

import re
import shutil
import subprocess  # nosec B404 - argv lists only, no shell
from collections.abc import Callable
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.core.jobs import JobContext, register_kind
from stackhull.core.paths import DEFAULT_CS_TOML
from stackhull.core.systemd import Systemd
from stackhull.core.unit import UNIT_NAME
from stackhull.backups.run import space_need
from stackhull.lifecycle import records
from stackhull.migrate.apply import LOCKS, Env, Seams, StepError
from stackhull.migrate.space import FIX, gb
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.reports import get_report
from stackhull.migrate.steps.s00_preconditions import backup_pinned
from stackhull.migrate.steps.s01_freeze import targets
from stackhull.migrate.v1_reader import HostEnv

KIND = "migrate.finalize"
PHRASE = "finalize migration"
UNIT_DIR = Path("/etc/systemd/system")
LINK_DIR = Path("/usr/local/bin")
PANEL_PORT = 8800
GLOBAL_PIPX = "/opt/pipx/"


class FinalizeRefused(Exception):
    """Finalize cannot start; ``code`` is ``no_run`` or ``not_applied``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _run(argv: list[str]) -> int:
    return subprocess.run(argv, capture_output=True, check=False, timeout=300).returncode  # nosec B603


def _units(env: Env, unit_dir: Path) -> list[str]:
    """Remove the recorded v1 unit files (never the manager's own), then reload systemd."""
    gone = []
    for u in targets(env.plan):
        path = unit_dir / u["name"]
        if u["name"] == UNIT_NAME or not path.is_file():
            continue
        path.unlink()
        gone.append(u["name"])
    env.systemd.daemon_reload()
    return gone


def _install(env: Env, run: Callable[[list[str]], int]) -> str:
    """Remove a pipx v1 install; return a note naming what was done or the command to run by hand."""
    lay = env.plan.get("install_layout") or {}
    venv = lay.get("venv")
    if lay.get("kind") != "pipx" or not venv or any(venv == m or venv.startswith(m + "/") for m in env.host.manager_dirs):
        return f"v1 install not removed (layout {lay.get('kind') or 'unknown'}); remove it by hand: rm -rf {venv or '<venv>'}"
    pipx = env.host.which("pipx")
    if pipx:
        argv = [pipx, "uninstall", *(["--global"] if venv.startswith(GLOBAL_PIPX) else []), "cognitivesystems"]
        if run(argv) == 0:
            return "v1 install removed with pipx"
        return f"pipx uninstall failed; run by hand: {' '.join(argv)}"
    for link in lay.get("links") or []:
        Path(link).unlink(missing_ok=True)
    shutil.rmtree(venv, ignore_errors=True)
    return f"v1 venv {venv} and its links removed"


def _link(env: Env, link_dir: Path) -> bool:
    """Add ``cognitivesystems`` -> ``cs`` unless something already provides the name."""
    dest = link_dir / "cognitivesystems"
    if env.host.which("cognitivesystems") or dest.exists() or dest.is_symlink():
        return False
    dest.symlink_to(link_dir / "cs")
    return True


def _port(cs_toml: Path) -> None:
    """Set the top-level ``port`` (the one ``load_bootstrap_config`` reads); a table's own ``port`` stays."""
    text = cs_toml.read_text("utf-8")
    head, table, rest = text.partition("\n[") if not text.startswith("[") else ("", "", text)
    head, n = re.subn(r"(?m)^port\s*=.*$", f"port = {PANEL_PORT}", head)
    text = head + table + rest if n else f"port = {PANEL_PORT}\n{text}"
    atomic_write(cs_toml, text.encode("utf-8"), 0o644)


def _panel_port(rt: Any, cs_toml: Path) -> int | None:
    """Return the top-level ``port`` of ``cs.toml`` (what ``_port`` writes), else the running manager's."""
    try:
        text = cs_toml.read_text("utf-8")
        head = "" if text.startswith("[") else text.partition("\n[")[0]
        if found := re.search(r"(?m)^port\s*=\s*(\d+)\s*$", head):
            return int(found.group(1))
    except (OSError, ValueError):
        pass
    return getattr(getattr(rt, "bootstrap", None), "port", None)


def _space(env: Env) -> None:
    """Refuse, with the numbers and before anything changes, a pre-finalize backup that cannot fit (WP-129)."""
    try:
        target, need, free = space_need(env.rt, records.installed_apps(env.rt.db), True, env.seams.free_bytes)
    except Exception:  # not measurable here: the backup's own preflight still refuses it
        return
    if free < need:
        msg = (f"the pre-finalize backup needs about {gb(need)} ({need} bytes) on the backup target {target}, "
               f"{gb(free)} ({free} bytes) free: {FIX.replace('the dry-run', 'cs migrate --finalize')}; "
               "the migration stays applied")  # fmt: skip
        env.ctx.log(msg)
        raise StepError("disk_space", msg)


def run_finalize(
    rt: Any, ctx: Any, *, systemd: Systemd | None = None, host: HostEnv | None = None, seams: Seams | None = None,
    report: dict[str, Any] | None = None, move_panel_port: bool = False, run: Callable[[list[str]], int] = _run, unit_dir: Path = UNIT_DIR,
    link_dir: Path = LINK_DIR, cs_toml: Path = DEFAULT_CS_TOML,
) -> Ledger:  # fmt: skip
    """Finalize the newest run; v1's state root is kept."""
    led = Ledger.newest(rt.paths.root)
    if led is None or led.state != "applied":
        raise FinalizeRefused("not_applied", "only an applied migration can be finalized")
    report = report or get_report(rt.db, led.data["report_id"]) or {"plan": {}}
    env = Env(rt, ctx, report, led, systemd or Systemd(), host or HostEnv(), seams or Seams())
    ctx.step("pinned backup")
    _space(env)
    (env.seams.backup or (lambda e: backup_pinned(e, "pre-finalize")))(env)
    with ctx.locked(*LOCKS):
        units = _units(env, unit_dir)
        ctx.log(f"removed v1 units: {', '.join(units) or 'none'}")
        note = _install(env, run)
        ctx.log(note)
        shutil.rmtree(led.run_dir / "v1", ignore_errors=True)
        state_root = str(Path(env.plan.get("v1_state_path") or "").parent) if env.plan.get("v1_state_path") else None
        ctx.log(f"v1 state root kept (holds v1 secrets; delete it by hand when you are sure): {state_root or 'none'}")
        linked = _link(env, link_dir)
        if move_panel_port:
            _port(cs_toml)
            ctx.log(f"cs.toml now has port = {PANEL_PORT}: restart the manager to use it")
        elif (port := _panel_port(rt, cs_toml)) not in (None, PANEL_PORT):  # finalize cannot run twice
            ctx.log(f"the panel still listens on port {port}; to move it to {PANEL_PORT} (v1's dashboard port, "
                    f"free now that v1 is gone), set port = {PANEL_PORT} in {cs_toml} and restart the manager "
                    f"(systemctl restart {UNIT_NAME})")  # fmt: skip
        led.note("finalize", {"units": units, "install": note, "state_root": state_root, "linked": linked,
                              "panel_port_moved": move_panel_port})  # fmt: skip
        led.set_state("finalized")
    return led


def _job(ctx: JobContext, params: dict[str, Any]) -> None:
    run_finalize(ctx.runtime, ctx, move_panel_port=bool(params.get("move_panel_port")))


register_kind(KIND, _job, locks=lambda params, rt: [], single_flight=True)
