"""``cs doctor``: the host and network checks, ``--fix`` and ``--preflight``."""

from __future__ import annotations

import argparse
import subprocess
from collections.abc import Callable
from typing import Any

from stackhull.cli.output import ask, say, say_json, warn
from stackhull.cli.commands import _common
from stackhull.core.cli_link import CHECK as CLI_LINK, fix_cli_link
from stackhull.core.unit_exec_check import CHECK as UNIT_EXEC, fix_unit_exec
from stackhull.core.checks import CheckContext, CheckResult, SystemHostProbe, checks_document, run_checks
from stackhull.core.settings import Settings
from stackhull.core.runtime import DEFAULT_PORT
from stackhull.migrate.v1_reader import read_v1
from stackhull.net.preflight import SYSCTL_DROPIN, fix_accept_ra


def _fix_install(rt: Any, check: str, fix: Callable[..., str]) -> int:
    """Run ``fix`` for a warned install check, then the check again; 0 when it reads ok."""
    res = run_checks(rt.check_context, phase="doctor", ids=[check])
    if not res or res[0].status != "warn":
        say(f"{check}: nothing to fix")
        return 0
    try:
        say(fix(euid=rt.host.geteuid()))
    except (PermissionError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
        warn(f"fix failed: {exc}")
        return 1
    after = run_checks(rt.check_context, phase="doctor", ids=[check])[0]
    say(f"{after.status}  {after.id}  {after.summary}")
    return 0 if after.status == "ok" else 1


def _fix_cli_link(rt: Any) -> int:
    return _fix_install(rt, CLI_LINK, fix_cli_link)


def _doctor_fix(rt: Any, a: Any) -> int:
    if a.fix == CLI_LINK:
        return _fix_cli_link(rt)
    if a.fix == UNIT_EXEC:
        return _fix_install(rt, UNIT_EXEC, fix_unit_exec)
    ids = ["ipv6.accept_ra"]
    res = run_checks(rt.check_context, phase="doctor", ids=ids)[0]
    if res.status == "ok":
        say("ipv6.accept_ra: nothing to fix")
        return 0
    devs = [u["dev"] for u in res.data.get("uplinks", []) if "dev" in u]
    say(f"will write {SYSCTL_DROPIN}:")
    for d in devs:
        say(f"  net.ipv6.conf.{d}.accept_ra = 2")
    say("and apply each setting with sysctl -w")
    if not a.yes:
        if not _common.interactive():
            warn("--fix needs --yes when not run from a terminal")
            return 2
        if not ask("Apply? [y/N] "):
            say("aborted; nothing was changed")
            return _common.DECLINED
    try:
        fix_accept_ra(devs, confirm=True, host=rt.host, db=rt.db)
    except PermissionError:
        warn("fix failed: run as root")
        return 1
    except (ValueError, RuntimeError) as exc:
        warn(f"fix failed: {exc}")
        return 1
    after = run_checks(rt.check_context, phase="doctor", ids=ids)[0]
    say(f"{after.status}  {after.id}  {after.summary}")
    return 1 if after.status == "fail" else 0


def _show_checks(results: list[CheckResult], as_json: bool) -> int:
    counts = {s: sum(r.status == s for r in results) for s in ("ok", "warn", "fail")}
    if as_json:
        say_json(checks_document(results))
    else:
        for r in results:
            say(f"{r.status:<4}  {r.id}  {r.summary}")
            if r.hint and r.status != "ok":
                say(f"      {r.hint}")
        say(f"{counts['ok']} ok, {counts['warn']} warn, {counts['fail']} fail")
    return 1 if counts["fail"] else 0


def doctor(rt: Any, a: Any) -> int:
    """``cs doctor``."""
    if a.fix:
        return _doctor_fix(rt, a)
    return _show_checks(run_checks(rt.check_context, phase="doctor"), a.json)


PREFLIGHT_IDS = ("os.systemd", "os.arch", "os.root", "docker.daemon", "os.cgroup", "docker.version")


def doctor_preflight(a: Any) -> int:
    """``cs doctor --preflight``: the checks that need Python, with no runtime and no state dir (install.sh step 7).

    Adds ``v1.detected`` (a warning) or, for a v1 whose migration finished and left only its state dir,
    ``v1.leftover_state`` (ok), and, when v1's state root overlaps the manager's, ``v1.state_root_collision``.
    """
    ctx = CheckContext(Settings(), _common.make_docker(), None, DEFAULT_PORT, SystemHostProbe())
    results = run_checks(ctx, phase="setup", ids=PREFLIGHT_IDS)
    env = _common.make_host_env()
    v1 = _common.detect_v1(_common.ReadOnlyDocker(ctx.docker), env)
    gone = _common.retired_v1(v1, env) if v1 is not None else None
    if gone is not None:
        kept = str(v1.state_path.parent)
        results.append(CheckResult("v1.leftover_state", "ok",
                                   f"a finalized v1 migration left {kept}; it holds v1 secrets - delete it by hand "
                                   "when you are sure", data={"dir": kept}))  # fmt: skip
    elif v1 is not None:
        where = str(v1.state_path) if v1.state_path else "no state file"
        results.append(CheckResult("v1.detected", "warn", f"a v1 install was found ({where})", data={"state": str(v1.state_path or "")}))
        try:
            clash = read_v1(v1.state_path, env).blockers if v1.state_path else []
        except ValueError:
            clash = []
        results += [CheckResult("v1.state_root_collision", "fail", b["message"], b["hint"])
                    for b in clash if b["code"] == "state_root_collision"]  # fmt: skip
    return _show_checks(results, a.json)


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``cs doctor`` parser."""
    s = sub.add_parser("doctor", help="run the host and network checks")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fix", choices=["ipv6.accept_ra", CLI_LINK, UNIT_EXEC])
    s.add_argument("--yes", action="store_true", help="apply --fix without asking")
    s.add_argument("--preflight", action="store_true", help="only the checks install.sh needs, with no state dir")


HANDLERS = {"doctor": doctor}
