"""The program's own verbs.

``cs uninstall``, ``self-update`` and ``selftest``, and the hidden ``_selfupdate-finish`` and ``_install-unit``.
"""

from __future__ import annotations

import argparse
import contextlib
import time
from pathlib import Path
from typing import Any

from stackhull.cli.client import ApiFailure, DaemonDown, LocalClient
from stackhull.cli.output import JobPrinter, ask, say, warn
from stackhull.cli.commands import _common
from stackhull.cli.commands._common import POLL_SECONDS, follow
from stackhull.core import naming
from stackhull.core.paths import StatePaths
from stackhull.cli.uninstall import run as run_uninstall
from stackhull.core.unit import install_unit as write_unit
from stackhull.updates import selfupdate, selftest as selftest_checks


def install_unit(a: Any) -> int:
    """Hidden ``cs _install-unit [--port P]``: the unit, ``cs.toml``, the state tree and the local token."""
    changed = write_unit(a.port)
    say("changed: " + (", ".join(changed) if changed else "nothing"))
    return 0


def selftest(a: Any) -> int:
    """``cs selftest [--db-copy PATH]``: print each check; exit 1 when one fails."""
    rows = selftest_checks.run(Path(a.db_copy) if a.db_copy else None)
    for name, ok, detail in rows:
        say(f"{'ok  ' if ok else 'FAIL'} {name}: {detail}")
    return 0 if all(ok for _, ok, _ in rows) else 1


def selfupdate_finish(a: Any) -> int:
    """Hidden ``cs _selfupdate-finish <ts>``: the swap, run by the transient unit from the old venv."""
    cfg = _common.load_bootstrap_config()
    state = selfupdate.finish(a.ts, paths=StatePaths(cfg.state_dir), opt=selfupdate.install_root(),
                              health=selfupdate.http_health(cfg.port))  # fmt: skip
    say(f"self-update {a.ts}: {state}")
    return 0 if state == "ok" else 1


def _self_update_result(client: LocalClient, ts: str, wait: float = 300) -> dict[str, Any] | None:
    """Poll until the finisher's result for ``ts`` is final; the daemon is down while it restarts."""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            last = client.get("/api/system/self-update")["last"]
        except (DaemonDown, ApiFailure):
            last = None
        if last and last["ts"] == ts and last["state"] in ("ok", "rolled_back", "failed"):
            return last
        _common.sleep(POLL_SECONDS)
    return None


STATUS = "/api/system/self-update"


def _print_notes(notes: list[dict[str, Any]]) -> None:
    for n in notes:
        say(f"## {n['version']}")
        say(n["text"])
        say("")


def _check(info: dict[str, Any]) -> None:
    say(f"running {info['current']}, latest {info['latest'] or 'unknown (PyPI unreachable)'}: "
        + ("update available" if info["update_available"] else "up to date"))  # fmt: skip
    if info.get("target"):
        say(f"update: {info['current']} -> {info['target']} ({info.get('bump') or 'unknown'} release)"
            + ("; a major release is never installed automatically" if info.get("bump") == "major" else ""))  # fmt: skip
    auto = info.get("auto_update") or {}
    if auto:
        say("automatic update: " + ("on" if auto.get("enabled") else "off (updates.self_update_auto)")
            + (f"; waiting: {auto['reason']}" if auto.get("enabled") and auto.get("reason") else ""))  # fmt: skip
    pre = info.get("preview") or {}
    if pre.get("risk"):
        warn(f"{pre['risk']['kind']}: {pre['risk']['note']} (back up before updating)")
    if pre.get("state") == "ready":
        say(f"release notes for {info['target']}:")
        _print_notes(pre.get("notes") or [])
    elif pre.get("state") in ("not_checked", "unavailable"):
        say(f"release notes: {pre.get('reason')}")
    new = info.get("whats_new")
    if new and new.get("notes") and not new.get("seen"):
        say(f"what's new since {new.get('from_version') or 'the update'} ({naming.cmd('self-update', '--notes')} marks it read)")
    rb = info.get("rollback") or {}
    if rb.get("available"):
        say(f"rollback available: {rb['from_version']} -> {rb['to_version']} ({naming.cmd('self-update', '--rollback')})")
        if rb.get("segment_revert"):  # the revert runs first and costs per-app downtime
            say("  the stack-network migration is reverted first; every app is recreated on the shared network")


def _after_update(client: LocalClient) -> None:
    """Show the new version's release notes once (best effort: the daemon has just restarted)."""
    try:
        new = client.get(STATUS).get("whats_new")
        if new and not new.get("seen") and new.get("notes"):
            say(f"what's new in {new['to_version']}:")
            _print_notes(new["notes"])
            client.post(f"{STATUS}/whats-new/seen", {})
    except (DaemonDown, ApiFailure, KeyError, TypeError, AttributeError):
        pass


def notes(client: LocalClient) -> int:
    """``cs self-update --notes``: the release notes since the last update; marks them read."""
    new = client.get(STATUS).get("whats_new")
    if not new or not new.get("notes"):
        say("no release notes since an update")
        return 0
    say(f"what's new since {new.get('from_version') or 'the update'} (running {new['to_version']}):")
    _print_notes(new["notes"])
    client.post(f"{STATUS}/whats-new/seen", {})
    return 0


def _rollback_result(client: LocalClient, ts: str, to_version: str | None, wait: float = 300) -> dict[str, Any] | None:
    """Poll for the rollback ``ts``; an older version it returned to may not report rollbacks.

    So the version it returns to running (with no rollback result of its own to show) counts as ``ok``.
    """
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            info = client.get(STATUS)
        except (DaemonDown, ApiFailure):
            info = None
        last = info and info.get("last")
        if last and last["ts"] == ts and last["state"] in ("ok", "rolled_back", "failed"):
            return last
        if info and to_version and info["current"] == to_version and not (last and last.get("kind") == "rollback"):
            return {"ts": ts, "state": "ok", "version_from": None, "version_to": to_version, "reason": None}
        _common.sleep(POLL_SECONDS)
    return None


def rollback(client: LocalClient, a: Any) -> int:
    """``cs self-update --rollback [--confirm]``: return to the version the last update replaced."""
    rb = client.get(STATUS).get("rollback") or {}
    if not rb.get("available"):
        warn(f"no rollback: {rb.get('refused_reason') or 'this daemon does not offer one'}")
        return 1
    say(f"rollback {rb['from_version']} -> {rb['to_version']}: {rb.get('warning') or ''}".rstrip(": "))
    if not (a.confirm or (_common.interactive() and ask(
            f"Roll back {rb['from_version']} to {rb['to_version']}? The service restarts. [y/N] "))):  # fmt: skip
        warn("pass --confirm to roll back" if not _common.interactive() else "cancelled")
        return _common.DECLINED
    job = client.post(f"{STATUS}/rollback", {"confirm": True})
    JobPrinter("system.self_update", None).header(job["job_id"])
    status = None
    with contextlib.suppress(DaemonDown):  # the daemon restarts under the stream
        status = follow(client, job["job_id"])
        if status is None:
            return 1
    if status == "failed":  # refused before the swap: no result file is written, so do not poll for one
        return 1
    result = _rollback_result(client, job["ts"], job.get("to_version"))
    if result is None:
        warn(f"no result yet; check: {naming.cmd('self-update', '--check')} (rollback {job['ts']})")
        return 1
    say(f"self-update rollback {result['state']}: {rb['from_version']} -> {rb['to_version']}"
        + (f" ({result['reason']})" if result.get("reason") else ""))  # fmt: skip
    return 0 if result["state"] == "ok" else 1


def self_update(client: LocalClient, a: Any) -> int:
    """``cs self-update``: ``--check`` reports; otherwise confirm, queue the job, then wait for the result.

    The update installs exactly the target the status names (pinned), never "the latest when the job runs".
    """
    if getattr(a, "rollback", False) or getattr(a, "notes", False):
        if a.version or a.wheel or a.find_links or a.check or (a.rollback and a.notes):
            warn("--rollback and --notes take no other option (but --confirm)")
            return 2
        return rollback(client, a) if a.rollback else notes(client)
    info = client.get(f"{STATUS}?refresh=true" + ("&preview=true" if a.check else ""))
    if a.check:
        _check(info)
        return 0
    if not a.wheel:  # a wheel's version is only known to the job; everything else is decided here, before a job
        try:
            running = selfupdate.version_key(info["current"])
            if a.version and selfupdate.version_key(a.version) == running:
                say(f"already on {info['current']}; nothing to do")
                return 0
            if a.version and selfupdate.version_key(a.version) < running:
                warn(f"{a.version} is not higher than the running version {info['current']}; nothing was changed")
                return 1
        except selfupdate.SelfUpdateError as exc:
            warn(str(exc))
            return 2
        if not a.version and info["latest"] and not info["update_available"]:
            say(f"already up to date: running {info['current']} (latest {info['latest']})")
            return 0
    pinned = None if (a.version or a.wheel) else (info.get("target") or (info["latest"] if info["update_available"] else None))
    target = a.version or ("the wheel" if a.wheel else pinned or "the latest release")
    if not a.version and not a.wheel and info.get("bump") == "major":
        warn(f"{target} is a major release: read its notes first ({naming.cmd('self-update', '--check')})")
    if not (a.yes or (_common.interactive() and ask(f"Update {info['current']} to {target}? The service restarts. [y/N] "))):
        warn("pass --yes to confirm" if not _common.interactive() else "cancelled")
        return _common.DECLINED
    body = {k: v for k, v in {"version": a.version or pinned, "wheel": a.wheel and str(Path(a.wheel).resolve()),
                              "find_links": a.find_links and str(Path(a.find_links).resolve())}.items() if v}  # fmt: skip
    job = client.post(STATUS, body)
    JobPrinter("system.self_update", None).header(job["job_id"])
    status = None
    with contextlib.suppress(DaemonDown):  # the daemon restarts under the stream
        status = follow(client, job["job_id"])
        if status is None:
            return 1
    if status == "failed":  # refused before the swap: no result file is written, so do not poll for one
        return 1
    result = _self_update_result(client, job["ts"])
    if result is None:
        warn(f"no result yet; check: {naming.cmd('self-update', '--check')} (result file {job['ts']}.json)")
        return 1
    say(f"self-update {result['state']}: {result['version_from']} -> {result['version_to']}"
        + (f" ({result['reason']})" if result["reason"] else ""))  # fmt: skip
    if result["state"] == "ok":
        _after_update(client)
    return 0 if result["state"] == "ok" else 1


def uninstall(a: Any) -> int:
    """``cs uninstall``."""
    return run_uninstall(a, tty=_common.interactive(), make_docker=_common.make_docker)


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ``uninstall``, ``self-update`` and ``selftest`` parsers and the two hidden ones."""
    s = sub.add_parser("uninstall", help="remove the program; keep state, config and apps unless purged")
    s.add_argument("--purge-state", action="store_true", help="also remove the state dir and /etc/stackhull")
    s.add_argument("--purge-apps", action="store_true", help="also take every app down and remove its named volumes")
    s.add_argument("--confirm", action="append", default=[], metavar="PHRASE", help="the typed phrase of a purge (repeatable)")
    s.add_argument("--yes", action="store_true", help="skip the plain prompt; never satisfies a purge phrase")

    s = sub.add_parser("self-update", help="install a newer stackhull into a new venv and swap to it, rolling back on failure")
    s.add_argument("--version", help="the release to install (default: the exact newer release --check shows)")
    s.add_argument("--wheel", help="install this local wheel (the host only; with --find-links for its dependencies)")
    s.add_argument("--find-links", help="a directory of wheels to resolve the locked dependencies from")
    s.add_argument("--check", action="store_true",
                   help="report the versions, the exact target, its release notes and the rollback; change nothing")
    s.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    s.add_argument("--rollback", action="store_true",
                   help="return to the version the last update replaced (restores its database if it was migrated)")
    s.add_argument("--confirm", action="store_true", help="confirm --rollback without asking")
    s.add_argument("--notes", action="store_true", help="show the release notes since the last update; mark them read")

    s = sub.add_parser("selftest", help="check the install: imports, manifests, migrations on a copy of cs.db, settings")
    s.add_argument("--db-copy", help="migrate this disposable copy of cs.db (default: copy the live one, or skip)")

    sub.add_parser("_selfupdate-finish", help=argparse.SUPPRESS).add_argument("ts")  # the transient unit only
    sub.add_parser("_install-unit", help=argparse.SUPPRESS).add_argument("--port", type=int, default=None)  # install.sh only


CLIENT_HANDLERS = {"self-update": self_update}
