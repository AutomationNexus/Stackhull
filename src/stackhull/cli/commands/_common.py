"""Helpers shared by the verb modules, and the patch seams.

Tests replace ``is_root``, ``interactive``, ``sleep``, ``make_docker``, ``make_host_env``, ``detect_v1``,
``ReadOnlyDocker``, ``load_bootstrap_config`` and ``threading`` on this module. The verb modules and
``cli/__init__`` call them as ``_common.<name>`` at call time, so one patch reaches every caller.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

from stackhull.cli.client import ApiFailure, LocalClient
from stackhull.cli.output import JobPrinter, say, warn
from stackhull.core.runtime import load_bootstrap_config as load_bootstrap_config  # a seam: not used here
from stackhull.docker.controller import Docker
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.v1_reader import HostEnv, V1Install, detect_v1, retired_v1_at as _retired_v1_at


POLL_SECONDS = 2
MAX_FOLLOW = 5000
TERMINAL = ("succeeded", "failed", "cancelled", "interrupted")
# The exit code of a confirmation that was declined, or not given off a terminal: "needs a human", never
# "done" (0) nor "failed" (1), the same for every verb, so a wrapper script can tell the three apart.
DECLINED = 2
LOG_STAMP = re.compile(r"^\S+Z ")  # the stored line starts with its UTC timestamp


def is_root() -> bool:
    """Return True when running as root (replaced in tests)."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def interactive() -> bool:
    """Return True when stdin and stdout are both terminals (replaced in tests)."""
    return sys.stdin.isatty() and sys.stdout.isatty()


def sleep(seconds: float) -> None:
    """Wait between log polls (replaced in tests)."""
    time.sleep(seconds)


def run_job(rt: Any, kind: str, params: dict[str, Any], app: str | None = None) -> int:
    """Run a job inline, stream its log, and map the outcome to an exit code.

    The job runs in a thread so Ctrl-C can flag it for cancellation; a second Ctrl-C leaves.
    """
    printer = JobPrinter(kind, app)
    box: dict[str, Any] = {}

    def work() -> None:
        try:
            box["rec"] = rt.runner.run_inline(
                kind, params, app_id=app, actor="operator", on_event=printer
            )
        except BaseException as exc:  # reported on the main thread
            box["exc"] = exc

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    interrupted = False
    while thread.is_alive():
        try:
            thread.join(0.2)
        except KeyboardInterrupt:
            if interrupted:
                warn("interrupted")
                rt.abandoned = True  # the job thread still runs; main must not close the runtime
                return 1
            interrupted = True
            warn("cancelling the job (Ctrl-C again to leave now)")
            if printer.job_id is not None:
                rt.runner.cancel(printer.job_id)
    if "exc" in box:
        raise box["exc"]
    rec = box["rec"]
    printer.header(rec.id)
    say(f"job {rec.id} {rec.status}")
    if rec.error:
        say(f"error: {rec.error}")
    say(f"log: {rt.runner.log_path(rec.id)}")
    return 0 if rec.status == "succeeded" else 1


def _show_job(client: LocalClient, job: dict[str, Any], kind: str, a: Any) -> int:
    """Follow a queued job (or just print its id with ``--no-wait``) and map its outcome."""
    job_id = job["job_id"]
    if a.no_wait:
        say(job_id)
        return 0
    JobPrinter(kind, a.app).header(job_id)
    status = follow(client, job_id)
    if status is None:  # a second Ctrl-C
        return 1
    rec = client.get(f"/api/jobs/{job_id}")
    say(f"job {job_id} {rec['status']}")
    if rec["error"]:
        say(f"error: {rec['error']}")
    if path := client.log_path(job_id):
        say(f"log: {path}")
    return 0 if status == "succeeded" else 1


def follow(client: LocalClient, job_id: int, *, quiet: bool = False) -> str | None:
    """Print the job's log until a terminal status; Ctrl-C cancels it, a second one leaves."""
    last, status, interrupts = 0, "", 0
    while status not in TERMINAL:
        try:
            for event_id, event in client.events(job_id, last):
                last = event_id or last
                if event["type"] == "log" and not quiet:
                    say(LOG_STAMP.sub("", event["line"], count=1))
                elif event["type"] == "status":
                    status = event["status"]
            if status not in TERMINAL:  # the stream dropped; resume from the last id
                status = client.get(f"/api/jobs/{job_id}")["status"]
        except KeyboardInterrupt:
            interrupts += 1
            if interrupts > 1:
                warn("interrupted")
                return None
            warn("cancelling the job (Ctrl-C again to leave now)")
            with contextlib.suppress(ApiFailure):
                client.post(f"/api/jobs/{job_id}/cancel")
    return status


def api_error(exc: ApiFailure, a: Any) -> int:
    """Map an API error answer to a message and an exit code."""
    app = getattr(a, "app", None)
    if exc.status == 401:
        warn("the local token was rejected; is cs.toml pointing at the same state dir as the service?")
        return 1
    if exc.status == 404 and app:
        warn(f"unknown app {app!r}")
        return 2
    warn(exc.message)
    errors = exc.detail.get("errors") if exc.status == 422 and isinstance(exc.detail, dict) else None
    for e in errors or []:
        warn(f"  {'.'.join(str(x) for x in e.get('loc', []) if x != 'body')}: {e.get('msg')}")
    return 2 if exc.status == 422 else 1


def make_docker() -> Any:
    """Return the real controller (replaced in tests); it connects only when first used."""
    return Docker()


def make_host_env() -> HostEnv:
    """Return the real host facts (replaced in tests)."""
    return HostEnv()


def retired_v1(v1: V1Install | None, env: HostEnv) -> Path | None:
    """Return the finalized ledger dir when ``v1`` is only the leftover state a finished migration kept."""
    from stackhull.core.paths import DEFAULT_CONFIG, state_dir

    try:
        configured: Path | None = state_dir(config_path=DEFAULT_CONFIG)
    except ValueError:
        configured = None
    return _retired_v1_at(v1, env, configured)


V1_HINT = (
    "This interpreter is not StackHull's install (/opt/stackhull) and a v1 install is on this host. "
    "Reinstall v1 from a saved wheel (for example: pipx install --force cognitivesystems==0.1.5), "
    "then install StackHull with install.sh."
)


def v1_guard(argv: list[str]) -> int | None:
    """Return 1 (after printing the hint) when ``cs`` runs from outside /opt/stackhull on a v1 host.

    ``--version``, ``doctor`` and ``migrate --dry-run`` are always allowed.
    """
    if argv[:1] in (["--version"], ["doctor"]) or (argv[:1] == ["migrate"] and "--dry-run" in argv):
        return None
    opt = Path(os.environ.get("CS_INSTALL_ROOT", "") + "/opt/stackhull").resolve()
    if opt in Path(sys.prefix).resolve().parents or Path(sys.prefix).resolve() == opt:
        return None
    env = make_host_env()
    v1 = detect_v1(ReadOnlyDocker(make_docker()), env)
    if v1 is None or retired_v1(v1, env) is not None:
        return None
    warn(V1_HINT)
    return 1
