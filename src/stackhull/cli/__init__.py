"""The ``cs`` / ``stackhull`` console entry point."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import Callable, Sequence
from typing import Any

from stackhull.cli import commands
from stackhull.cli.client import ApiFailure, CallTimeout, DaemonDown, LocalClient
from stackhull.cli.output import warn
from stackhull.cli.parser import build_parser
from stackhull.core import naming
from stackhull.core.logsetup import configure_logging
from stackhull.core.runtime import BootstrapError, open_runtime
from stackhull.docker.controller import DockerUnavailable

__all__ = ["build_parser", "main"]


FD_SOFT_LIMIT = 65536


def raise_fd_limit(want: int = FD_SOFT_LIMIT) -> None:
    """Lift the soft ``RLIMIT_NOFILE`` toward ``want`` (capped at the hard limit).

    systemd starts services with a soft limit of 1024. The unit sets ``LimitNOFILE``, but
    self-update never rewrites the unit, so existing installs only get the higher limit from here.
    """
    try:
        import resource
    except ImportError:  # not POSIX
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = want if hard == resource.RLIM_INFINITY else min(want, hard)
    if soft != resource.RLIM_INFINITY and soft < target:
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))


def _serve(args: Any) -> int:
    from stackhull.api.listeners import serve
    from stackhull.core.unit_exec_check import ensure_at_start

    raise_fd_limit()
    ensure_at_start()  # once per start: an earlier unit's ExecStart is pointed at the current entry point
    return serve(args.port)


DAEMON_DOWN = "the stackhull service is not running; start it with: systemctl start stackhull"


def _timeout_message(exc: CallTimeout) -> str:
    return (f"the stackhull service did not answer within {exc.timeout:.0f}s; it may be busy and may still finish "
            f"the request: check with {naming.CLI} status, then try again")


def main(
    argv: Sequence[str] | None = None, *, runtime_factory: Callable[[], Any] = open_runtime,
    client_factory: Callable[[], LocalClient] = LocalClient.from_state,
) -> int:  # fmt: skip
    """Run the CLI; returns 0 on success, 1 on failure, 2 on a usage error."""
    old_umask = os.umask(0o077)
    rt = None
    try:
        configure_logging(level="WARNING")
        raw = sys.argv[1:] if argv is None else list(argv)
        try:
            args = build_parser().parse_args(raw)
        except SystemExit as exc:
            return exc.code if isinstance(exc.code, int) else 2
        if not commands._common.is_root():
            warn("Run as root (sudo).")
            return 1
        try:
            if (refused := commands.v1_guard(raw)) is not None:  # v1's venv upgraded to StackHull
                return refused
            if args.command == "_install-unit":
                return commands.install_unit(args)
            if args.command == "uninstall":
                return commands.uninstall(args)
            if args.command == "doctor" and args.preflight:  # no runtime: the state dir may not exist yet
                return commands.doctor_preflight(args)
            if args.command == "selftest":  # in-process and read-only: no runtime, so no state dir is created
                return commands.selftest(args)
            if args.command == "_selfupdate-finish":
                return commands.selfupdate_finish(args)
            if args.command == "serve":
                return _serve(args)
            if args.command == "migrate" and args.dry_run:  # in-process, no runtime: it would create the state dir
                return commands.migrate(args)
            if args.command == "adopt":  # in-process, pre-runtime: the boot guard refuses a mid-adoption host
                return commands.adopt(args)
            if args.command == "backup" and args.action == "restore" and args.manager:
                return commands.restore_manager(args)  # in-process: the restore stops the service itself
            if args.command == "dns" and args.action == "old-zone":  # in-process: no API route
                rt = runtime_factory()
                return commands.dns_old_zone(rt, args)
            if args.command in commands.CLIENT_HANDLERS:  # no in-process fallback: two runners race
                return commands.CLIENT_HANDLERS[args.command](client_factory(), args)
            rt = runtime_factory()
            return commands.HANDLERS[args.command](rt, args)
        except DaemonDown:
            warn(DAEMON_DOWN)
        except ApiFailure as exc:
            return commands.api_error(exc, args)
        except BootstrapError as exc:
            warn(str(exc))
        except CallTimeout as exc:
            warn(_timeout_message(exc))
        except DockerUnavailable:
            warn("Docker is not reachable; is the docker service running?")
        except KeyboardInterrupt:
            warn("interrupted")
        except Exception as exc:
            warn(f"internal error: {type(exc).__name__}")
        return 1
    finally:
        if rt is not None and not getattr(rt, "abandoned", False):  # else a job thread still runs
            with contextlib.suppress(Exception):
                rt.close()
        os.umask(old_umask)
