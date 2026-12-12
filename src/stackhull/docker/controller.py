"""Docker controller: the protocol, the project guard and the real implementation.

The Docker SDK handles inspect, networks, containers, exec, logs and events; the
Compose CLI handles the per-app projects ``cs-<id>``.  Every Compose call goes
through ``Docker._compose`` and needs a validated ``ProjectName`` (RISKS R14).
"""

from __future__ import annotations

import contextlib
import copy
import logging
import os
import queue
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from stackhull.core import logctx
from stackhull.core.redaction import redact
from stackhull.docker.images import validate_pinned_ref

log = logging.getLogger(__name__)

DEFAULT_HOST = "unix:///var/run/docker.sock"
MANAGED_LABEL = "io.stackhull.managed"
# The predecessor's label namespace (adoption, WP-3). Docker labels are immutable, so containers and networks
# rendered before the carve-out keep these forever: reads accept either namespace, writes only ours, and an
# ordinary redeploy converges a container to our labels.
LABEL_PREFIX = "io.stackhull."
LEGACY_PREFIX = "io.cognitivesystems."
LEGACY_MANAGED_LABEL = LEGACY_PREFIX + "managed"
_V1_PROJECT = "cognitivesystems"
_PROJECT_LABEL = "com.docker.compose.project"
_PROJECT_RE = re.compile(r"cs-[a-z][a-z0-9]*(-[a-z0-9]+)*")
_PROXY_VOLUME_RE = re.compile(r"(cs-[a-z][a-z0-9]*(?:-[a-z0-9]+)*)-dockerapi")  # an app's socket-proxy volume (WP-261b)
_PROJECT_MAX = 35
_SERVICE_RE = re.compile(r"[a-z0-9][a-z0-9_.-]*")
_ENV_ALLOW = ("PATH", "HOME", "LANG", "LC_ALL")
_TAIL_LINES = 50
_OUTPUT_CAP = 1024 * 1024
_STDERR_TAIL = 4096
_EXPLANATION_MAX = 500

TIMEOUT_PULL = 30 * 60
TIMEOUT_UP = 10 * 60
TIMEOUT_DEFAULT = 5 * 60
TIMEOUT_PS = 30


# ---------------------------------------------------------------- errors


class DockerUnavailable(Exception):
    """The daemon or the CLI cannot be reached (fixed message, no SDK text)."""


class DockerError(Exception):
    """A daemon API error, with a redacted, truncated explanation."""

    def __init__(self, status: int | None, explanation: str) -> None:
        super().__init__(f"Docker API error {status}: {explanation}")
        self.status = status
        self.explanation = explanation


class InvalidProjectName(ValueError):
    """The value is not a valid ``cs-<id>`` Compose project name."""


class V1ProjectRefused(InvalidProjectName):
    """The shared v1 Compose project may never be targeted (RISKS R14)."""


class UnmanagedRefused(Exception):
    """The object does not carry ``io.stackhull.managed=true``."""


class RestartNotObserved(Exception):
    """A restart left ``State.StartedAt`` unchanged (RISKS R10)."""


# ---------------------------------------------------------------- types


@dataclass(frozen=True)
class ProjectName:
    """A validated Compose project name: ``cs-<id>`` only (RISKS R14)."""

    value: str

    def __post_init__(self) -> None:
        """Validate; refuse the v1 project with its own error."""
        value = self.value
        if not isinstance(value, str):
            raise InvalidProjectName("project name must be a string")
        if value.lower() == _V1_PROJECT:
            raise V1ProjectRefused(
                "the v1 Compose project is never targeted by the v2 controller"
            )
        if len(value) > _PROJECT_MAX or _PROJECT_RE.fullmatch(value) is None:
            raise InvalidProjectName(f"invalid project name {value[:40]!r}: expected cs-<id>")

    @classmethod
    def for_app(cls, app_id: str) -> ProjectName:
        """Build the project name for an app id."""
        return cls(f"cs-{app_id}")

    def __str__(self) -> str:
        """Return the bare project name."""
        return self.value


@dataclass(frozen=True)
class DockerVersions:
    """Engine, Compose and API versions plus the engine component names."""

    engine: str
    compose: str | None
    api: str
    components: tuple[str, ...] = ()


@dataclass(frozen=True)
class DaemonInfo:
    """The six daemon facts doctor needs; host identity and proxies are dropped."""

    operating_system: str
    security_options: tuple[str, ...]
    cgroup_version: str
    cgroup_driver: str
    docker_root_dir: str
    server_version: str


@dataclass(frozen=True)
class ContainerSummary:
    """One container as listed by the daemon."""

    name: str
    id: str
    image: str
    state: str
    status: str
    labels: Mapping[str, str] = field(default_factory=dict)
    started_at: str | None = None
    image_id: str = ""  # the local image the container was created from (``sha256:...``)
    health: str | None = None  # ``State.Health.Status`` (``starting``/``healthy``/``unhealthy``); None: no healthcheck


@dataclass(frozen=True)
class ImageSummary:
    """The four facts about a local image the migration plan records."""

    id: str
    repo_tags: tuple[str, ...] = ()
    repo_digests: tuple[str, ...] = ()
    architecture: str = ""
    size: int = 0  # bytes, as the daemon lists it (``list_images``)


@dataclass(frozen=True)
class ExecResult:
    """Result of an exec in a managed container."""

    exit_code: int
    stdout: str
    stderr: str
    truncated: bool = False  # a stream hit the 1 MiB cap and the rest was discarded


@dataclass(frozen=True)
class OneshotResult:
    """Result of a one-shot helper container."""

    exit_code: int | None
    stdout: str
    stderr_tail: str
    timed_out: bool


@dataclass(frozen=True)
class ComposeResult:
    """Result of a Compose invocation; a non-zero exit is ``ok=False``, not an exception."""

    ok: bool
    exit_code: int | None
    output_tail: tuple[str, ...]
    duration_s: float
    timed_out: bool = False


@dataclass(frozen=True)
class RestartResult:
    """``State.StartedAt`` before and after a restart."""

    started_before: str
    started_after: str


@dataclass(frozen=True)
class ProjectInfo:
    """One row of ``docker compose ls``."""

    name: str
    status: str
    config_files: str


@dataclass(frozen=True)
class OneshotMount:
    """A bind mount for a one-shot container."""

    source: str
    target: str
    read_only: bool = True


# ---------------------------------------------------------------- protocol


class LogStream(Protocol):
    """An open container log: iterate ``("stdout" | "stderr", chunk)``; ``close`` ends it from any thread."""

    def __iter__(self) -> Iterator[tuple[str, bytes]]:
        """Yield chunks (not necessarily whole lines) until the log ends or is closed."""

    def close(self) -> None:
        """Stop the stream and release its connections."""


class TtySession(Protocol):
    """An open interactive exec (TTY and stdin). ``recv`` blocks; ``close`` may be called from any thread."""

    def recv(self) -> bytes:
        """Return the next output bytes, or ``b""`` once the process or the socket is gone."""

    def send(self, data: bytes) -> None:
        """Write to the process's stdin."""

    def resize(self, rows: int, cols: int) -> None:
        """Set the terminal size."""

    def exited(self) -> bool:
        """Ask the daemon (exec inspect) whether the process has exited."""

    def close(self) -> None:
        """Shut the socket. Docker never closes a TTY exec's stdin, so the process may live on."""

    def hangup(self) -> None:
        """Send the process SIGHUP, as a terminal hangup would; best effort."""


class DockerController(Protocol):
    """The one narrow interface every later WP uses to talk to Docker."""

    def version(self) -> DockerVersions:
        """Engine, API and Compose versions."""

    def info(self) -> DaemonInfo:
        """Return the daemon facts doctor needs."""

    def ping(self) -> bool:
        """Return True if the daemon answers; never raises."""

    def list_containers(
        self, labels: Mapping[str, str], all: bool = True
    ) -> list[ContainerSummary]:
        """Containers carrying every given label."""

    def inspect_container(self, name: str, *, include_env: bool = False) -> dict | None:
        """Return the inspect dict (``Config.Env`` removed by default) or ``None``."""

    def inspect_image(self, ref: str) -> ImageSummary | None:
        """Return a local image's id, tags, digests and architecture, or ``None`` (read-only)."""

    def list_images(self) -> list[ImageSummary]:
        """Every local image, dangling ones included, with its size (read-only)."""

    def remove_image(self, image_id: str) -> None:
        """Remove one image by id, never forced; ``DockerError`` 409 when it is in use or referenced twice."""

    def start_container(self, name: str) -> None:
        """Start a managed container."""

    def stop_container(self, name: str, timeout: int = 30) -> None:
        """Stop a managed container."""

    def remove_container(self, name: str, *, force: bool = False) -> None:
        """Remove one stopped managed container by name: no volumes; ``force`` only for a throwaway helper (D33)."""

    def v1_stop(self, name: str, timeout: int = 30) -> None:
        """Stop one v1 container (project ``stackhull``) by name; others raise ``UnmanagedRefused``."""

    def v1_start(self, name: str) -> None:
        """Start one v1 container by name (same guard)."""

    def v1_remove(self, name: str) -> None:
        """Remove one v1 container by name: no volumes, no force (same guard)."""

    def v1_scoped_up_no_deps(
        self, service: str, *, compose_file: Path, project_dir: Path, env_file: Path | None = None
    ) -> ComposeResult:
        """Run the only compose call for the v1 project: ``up -d --no-deps --pull never <service>`` (RISKS R14).

        ``env_file`` is the snapshot copy of the live ``.env`` (RISKS R62), passed as ``--env-file``.
        """

    def restart_container(self, name: str, timeout: int = 30) -> RestartResult:
        """Restart a managed container and observe the restart."""

    def network_inspect(self, name: str) -> dict | None:
        """Return the network inspect dict or ``None``."""

    def network_subnets(self) -> list[str]:
        """Every Docker network's IPAM subnets (read-only; the Stackhull network is included)."""

    def network_create(
        self,
        name: str,
        *,
        driver: str,
        enable_ipv6: bool,
        ipam: Sequence[Mapping[str, str]],
        labels: Mapping[str, str],
        options: Mapping[str, str] | None = None,
        internal: bool = False,
    ) -> dict:
        """Create a network and return its inspect dict."""

    def network_remove(self, name: str) -> None:
        """Remove a managed network."""

    def network_connect(
        self,
        network: str,
        container: str,
        *,
        aliases: Sequence[str] = (),
        ipv4: str | None = None,
        ipv6: str | None = None,
        gw_priority: int | None = None,
    ) -> None:
        """Attach ``container`` to ``network`` with optional aliases, static addresses and gateway priority."""

    def network_disconnect(self, network: str, container: str, *, force: bool = False) -> None:
        """Detach ``container`` from ``network`` (``force`` for a running one)."""

    def volume_remove(self, name: str) -> bool:
        """Remove one app's socket-proxy volume ``cs-<app>-dockerapi`` by its exact name; True when it was there.

        Any other name is refused (``ValueError``), as is a volume that its own compose project did not make
        (``UnmanagedRefused``); a missing one is not an error. Never a prune, never another volume.
        """

    def exec(
        self,
        container: str,
        argv: Sequence[str],
        *,
        user: str | None = None,
        env: Mapping[str, str] | None = None,
        workdir: str | None = None,
        timeout: int = 60,
    ) -> ExecResult:
        """Run a command in a managed container."""

    def exec_tty(self, container: str, argv: Sequence[str], *, user: str | None = None) -> TtySession:
        """Start ``argv`` with a TTY and stdin in a managed container (default user unless ``user``)."""

    def logs(
        self, container: str, *, tail: int = 200, since: int | None = None, until: int | None = None
    ) -> list[str]:
        """Log lines (Unix-second bounds)."""

    def log_stream(self, container: str, *, tail: int = 200, follow: bool = False,
                   since: int | None = None) -> LogStream:  # fmt: skip
        """Open the log of a managed container as ``(stream, bytes)`` chunks; the caller closes it.

        ``since`` is an epoch second (the daemon's ``time.time()`` minus the window) to start from.
        """

    def stats(self, container: str) -> dict:
        """One-shot daemon stats of a managed container (the decoded document)."""

    def events(
        self,
        *,
        filters: Mapping[str, Any] | None = None,
        since: int | None = None,
        until: int | None = None,
    ) -> Iterator[dict]:
        """Yield decoded daemon events."""

    def run_oneshot(
        self,
        image_ref: str,
        argv: Sequence[str],
        *,
        network: str | None = None,
        user: str = "65534:65534",
        mounts: Sequence[OneshotMount] = (),
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        timeout: int = 30,
    ) -> OneshotResult:
        """Run a locked-down helper container to completion."""

    def start_helper(
        self,
        name: str,
        image: str,
        *,
        network: str | None = None,
        mounts: Sequence[OneshotMount] = (),
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        user: str | None = None,
        group_add: Sequence[str] = (),
    ) -> None:
        """Start a detached, managed helper from an app's own image (its command, no compose).

        ``user`` (``uid:gid``) overrides the image's user; ``None`` keeps it. ``group_add`` adds supplementary
        groups (the main container's, so the helper reads what main reads). ``env`` reaches the daemon
        directly: it is in no compose file, ``.env`` or database row. The caller stops and removes it
        (``stop_container``, ``remove_container``).
        """

    def compose_pull(self, project: ProjectName, stack_dir: Path, **kw: Any) -> ComposeResult:
        """``compose pull`` for one project."""

    def compose_up(self, project: ProjectName, stack_dir: Path, **kw: Any) -> ComposeResult:
        """``compose up --detach --remove-orphans`` for one project (``pull_never=True``: ``--pull never``)."""

    def pull_image(self, ref: str, **kw: Any) -> ComposeResult:
        """``docker pull --quiet`` of one digest-pinned ref with the managed ``DOCKER_CONFIG``."""

    def compose_down(self, project: ProjectName, stack_dir: Path, **kw: Any) -> ComposeResult:
        """``compose down --remove-orphans`` (volumes are kept)."""

    def compose_restart(
        self, project: ProjectName, stack_dir: Path, services: Sequence[str] = (), **kw: Any
    ) -> ComposeResult:
        """``compose restart`` for one project."""

    def compose_recreate(self, project: ProjectName, stack_dir: Path, services: Sequence[str], **kw: Any) -> ComposeResult:
        """``compose up --detach --no-deps --force-recreate <services>`` (a new container, a fresh namespace join)."""

    def compose_create(self, project: ProjectName, stack_dir: Path, *, force_recreate: bool = False,
                       **kw: Any) -> ComposeResult:  # fmt: skip
        """``compose up --no-start --remove-orphans``: create or re-create the containers, start none (WP-291)."""

    def compose_stop(self, project: ProjectName, stack_dir: Path, **kw: Any) -> ComposeResult:
        """``compose stop`` for one project."""

    def compose_start(self, project: ProjectName, stack_dir: Path, **kw: Any) -> ComposeResult:
        """``compose start`` for one project."""

    def compose_ps(self, project: ProjectName, stack_dir: Path) -> list[dict]:
        """``compose ps --all`` rows for one project."""

    def compose_ls(self) -> list[ProjectInfo]:
        """All Compose projects on the daemon (read-only)."""


# ---------------------------------------------------------------- helpers


def _signal_group(proc: Any, kill: bool) -> None:
    """Terminate (or kill) the child's process group."""
    if hasattr(os, "killpg"):
        sig = signal.SIGKILL if kill else signal.SIGTERM
        with contextlib.suppress(ProcessLookupError):
            os.killpg(os.getpgid(proc.pid), sig)
    elif kill:
        proc.kill()
    else:
        proc.terminate()


def _group_kwargs() -> dict[str, Any]:
    if os.name == "posix":
        return {"start_new_session": True}
    return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}


def _spawn(
    argv: list[str],
    env: Mapping[str, str],
    timeout: float,
    on_line: Callable[[str], None] | None = None,
    collect: list[str] | None = None,
) -> ComposeResult:
    """Run ``argv`` (no shell), redacting merged output line by line."""
    started = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv,
            env=dict(env),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            **_group_kwargs(),
        )
    except OSError:
        raise DockerUnavailable("The docker CLI could not be executed.") from None
    tail: deque[str] = deque(maxlen=_TAIL_LINES)

    def pump() -> None:
        for raw in proc.stdout:
            line = redact(raw.rstrip("\r\n"))
            tail.append(line)
            if collect is not None:
                collect.append(line)
            if on_line is not None:
                try:
                    on_line(line)
                except Exception:  # a broken callback must not stall the child's pipe
                    log.debug("on_line callback failed", exc_info=True)

    reader = logctx.start_thread(pump)  # WP-338: keeps the job's log context
    timed_out = False
    try:
        code: int | None = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out, code = True, None
        _signal_group(proc, kill=False)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _signal_group(proc, kill=True)
            proc.wait()
    reader.join(5)
    return ComposeResult(
        ok=code == 0 and not timed_out,
        exit_code=code,
        output_tail=tuple(tail),
        duration_s=time.monotonic() - started,
        timed_out=timed_out,
    )


def _decode(data: bytes | str | None, cap: int = _OUTPUT_CAP) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data[:cap]
    return data[:cap].decode("utf-8", errors="replace")


def check_v1_service(service: str, compose_file: Path) -> None:
    """Refuse a service name that is not one valid name defined in ``compose_file``."""
    import yaml

    if not isinstance(service, str) or _SERVICE_RE.fullmatch(service) is None:
        raise ValueError(f"invalid service name {str(service)[:40]!r}")
    try:
        doc = yaml.safe_load(Path(compose_file).read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        raise ValueError("the v1 compose file is unreadable") from None
    if service not in (doc.get("services") or {}):
        raise ValueError(f"service {service!r} is not in the v1 compose file")


def legacy_label(key: str) -> str | None:
    """Return the predecessor-namespace twin of one of our labels, or ``None`` for another namespace (Compose's)."""
    return LEGACY_PREFIX + key[len(LABEL_PREFIX):] if key.startswith(LABEL_PREFIX) else None


def managed_labels(labels: Mapping[str, str] | None) -> bool:
    """Return True when the labels mark a managed object: ours, or the predecessor's (adoption, WP-3)."""
    have = labels or {}
    return have.get(MANAGED_LABEL) == "true" or have.get(LEGACY_MANAGED_LABEL) == "true"


def label_matches(want: Mapping[str, str], have: Mapping[str, str]) -> bool:
    """Every wanted label is present, under our namespace or the predecessor's."""
    for k, v in want.items():
        twin = legacy_label(k)
        if have.get(k) != v and not (twin is not None and have.get(twin) == v):
            return False
    return True


def label_value(labels: Mapping[str, str] | None, key: str) -> str | None:
    """One label's value, read under our namespace or the predecessor's (``None`` when both are absent)."""
    have = labels or {}
    value = have.get(key)
    if value is not None:
        return value
    twin = legacy_label(key)
    return have.get(twin) if twin is not None else None


def label_filter_variants(labels: Mapping[str, str]) -> list[dict[str, str]]:
    """Return the exact label sets a list query must run: ours, plus the legacy-twin set when it differs."""
    variants = [dict(labels)]
    twin = {legacy_label(k) or k: v for k, v in labels.items()}
    if twin != variants[0]:
        variants.append(twin)
    return variants


def _is_managed(labels: Mapping[str, str] | None) -> bool:
    return managed_labels(labels)


def proxy_volume_project(name: str) -> str | None:
    """Return the compose project (``cs-<app>``) of a socket-proxy volume name ``cs-<app>-dockerapi``, else ``None``.

    The one volume shape ``volume_remove`` accepts: it carries a unix socket, never data.
    """
    found = _PROXY_VOLUME_RE.fullmatch(name)
    return found.group(1) if found else None


# ---------------------------------------------------------------- real implementation


class _SdkLogStream:
    """stdout and stderr as two SDK streams (a merged one cannot tell them apart), one feeder thread each."""

    def __init__(self, streams: Mapping[str, Any]) -> None:
        self._streams = dict(streams)
        self._q: queue.Queue[tuple[str, bytes] | None] = queue.Queue(maxsize=64)
        self._closed = threading.Event()
        self._feeders = [
            threading.Thread(target=self._feed, args=(n, s), name=f"cs-log-{n}", daemon=True)
            for n, s in self._streams.items()
        ]
        for t in self._feeders:
            t.start()

    def _put(self, item: tuple[str, bytes] | None) -> None:
        while not self._closed.is_set():
            try:
                self._q.put(item, timeout=0.5)
                return
            except queue.Full:
                continue

    def _feed(self, name: str, stream: Any) -> None:
        try:
            for chunk in stream:
                self._put((name, chunk))
        except Exception:  # noqa: S110 - closed under us, or the container went away: the stream ends
            pass
        finally:
            self._put(None)

    def __iter__(self) -> Iterator[tuple[str, bytes]]:
        """Yield chunks until both feeders are done or the stream is closed."""
        live = len(self._feeders)
        while live and not self._closed.is_set():
            try:
                item = self._q.get(timeout=0.5)
            except queue.Empty:
                continue
            if item is None:
                live -= 1
            else:
                yield item

    def close(self) -> None:
        """Close both SDK streams (which shuts their sockets) and wait for the feeders."""
        self._closed.set()
        for stream in self._streams.values():
            with contextlib.suppress(Exception):
                stream.close()
        for t in self._feeders:
            t.join(timeout=5)



class _SdkTty:
    """The raw exec socket of the low-level SDK API; the same object is read in one thread and written in another."""

    def __init__(self, api: Any, exec_id: str, sock: Any, user: str = "", proc: Path = Path("/proc")) -> None:
        self._api, self._id, self._user, self._proc = api, exec_id, user, proc
        self._sock = getattr(sock, "_sock", sock)  # the SDK hands back a SocketIO over the real socket
        self._outer = sock

    def recv(self) -> bytes:
        """Return the next chunk; ``b""`` at EOF or once closed."""
        try:
            return bytes(self._sock.recv(65536))
        except OSError:
            return b""

    def send(self, data: bytes) -> None:
        """Write all of ``data`` to stdin."""
        self._sock.sendall(data)

    def resize(self, rows: int, cols: int) -> None:
        """Resize the exec's pseudo-terminal."""
        self._api.exec_resize(self._id, height=rows, width=cols)

    def exited(self) -> bool:
        """Return True once exec inspect says the process is no longer running."""
        return not self._api.exec_inspect(self._id).get("Running", True)

    def close(self) -> None:
        """Shut down and close the socket, which wakes a blocked ``recv``."""
        with contextlib.suppress(Exception):
            self._sock.shutdown(socket.SHUT_RDWR)
        for sock in (self._sock, self._outer):
            with contextlib.suppress(Exception):
                sock.close()

    def hangup(self) -> None:
        """SIGHUP the shell through a second exec (Docker has no exec kill and the socket close is no hangup).

        The host pid from exec inspect is used only after ``/proc/<pid>/cgroup`` names this container
        (pid reuse, a remote daemon); the signal goes to the pid inside the container, as the same user.
        """
        info = self._api.exec_inspect(self._id)
        pid, cid = info.get("Pid") or 0, info.get("ContainerID") or ""
        if not info.get("Running") or pid <= 0 or len(cid) < 12:
            return
        try:
            if cid not in (self._proc / str(pid) / "cgroup").read_text(encoding="utf-8"):
                return
            status = (self._proc / str(pid) / "status").read_text(encoding="utf-8")
        except OSError:
            return
        ns = [line.split()[1:] for line in status.splitlines() if line.startswith("NSpid:")]
        if not ns or not ns[0] or not ns[0][-1].isdigit():
            return
        kill = self._api.exec_create(cid, ["sh", "-c", 'kill -HUP "$1"', "sh", ns[0][-1]], user=self._user)
        self._api.exec_start(kill["Id"])


class Docker:
    """The real controller: Docker SDK plus the Compose CLI, on one explicit endpoint."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        *,
        docker_config: Path | None = None,
        docker_bin: str | None = None,
        timeout: int = 60,
        client: Any = None,
    ) -> None:
        self.host = host
        self._docker_config = docker_config
        self._docker_bin = docker_bin
        self._timeout = timeout
        self._client = client

    # -- plumbing

    def _sdk(self) -> Any:
        """Return the SDK client, created lazily (importing this module needs no SDK or daemon)."""
        if self._client is None:
            # Absolute import: this resolves to the Docker SDK, not stackhull.docker.
            # Do NOT turn it into a relative import.
            import docker

            try:
                self._client = docker.DockerClient(base_url=self.host, timeout=self._timeout)
            except Exception:
                raise DockerUnavailable("The Docker daemon is not reachable.") from None
        return self._client

    @contextlib.contextmanager
    def _errors(self) -> Iterator[None]:
        """Map SDK exceptions to ``DockerError`` / ``DockerUnavailable``."""
        import docker.errors

        try:
            yield
        except docker.errors.APIError as exc:
            explanation = redact(str(exc.explanation or ""))[:_EXPLANATION_MAX]
            raise DockerError(exc.status_code, explanation) from None
        except (docker.errors.DockerException, OSError):
            raise DockerUnavailable("The Docker daemon is not reachable.") from None

    def _bin(self) -> str:
        if self._docker_bin is None:
            self._docker_bin = shutil.which("docker") or ""
        if not self._docker_bin or not os.path.isabs(self._docker_bin):
            raise DockerUnavailable("The docker CLI was not found.")
        return self._docker_bin

    def _env(self, with_config: bool) -> dict[str, str]:
        env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
        env["DOCKER_HOST"] = self.host
        if with_config and self._docker_config is not None:
            env["DOCKER_CONFIG"] = str(self._docker_config)
        return env

    def _compose(
        self,
        project: ProjectName,
        stack_dir: Path,
        args: Sequence[str],
        *,
        timeout: float,
        on_line: Callable[[str], None] | None = None,
        with_config: bool = False,
        collect: list[str] | None = None,
    ) -> ComposeResult:
        """Run Compose on one project; the single choke point for every project call."""
        if not isinstance(project, ProjectName):
            raise TypeError("project must be a ProjectName")
        stack = Path(stack_dir)
        argv = [
            self._bin(), "compose", "--ansi", "never",
            "--project-name", str(project),
            "--project-directory", str(stack),
            "--file", str(stack / "compose.yml"),
            *args,
        ]  # fmt: skip
        return _spawn(argv, self._env(with_config), timeout, on_line, collect)

    # -- daemon facts

    def version(self) -> DockerVersions:
        """Engine/API from the SDK; Compose from ``compose version --short``."""
        with self._errors():
            raw = self._sdk().version()
        compose: str | None = None
        try:
            res = _spawn(
                [self._bin(), "compose", "version", "--short"], self._env(False), 15,
            )  # fmt: skip
        except DockerUnavailable:
            res = None
        if res is not None and res.ok and res.output_tail:
            compose = res.output_tail[-1].strip() or None
        return DockerVersions(
            engine=str(raw.get("Version", "")),
            compose=compose,
            api=str(raw.get("ApiVersion", "")),
            components=tuple(str(c.get("Name", "")) for c in raw.get("Components") or ()),
        )

    def info(self) -> DaemonInfo:
        """Only the six fields doctor needs; hostname, ID, proxies and registry config are dropped."""
        with self._errors():
            raw = self._sdk().info()
        return DaemonInfo(
            operating_system=str(raw.get("OperatingSystem", "")),
            security_options=tuple(raw.get("SecurityOptions") or ()),
            cgroup_version=str(raw.get("CgroupVersion", "")),
            cgroup_driver=str(raw.get("CgroupDriver", "")),
            docker_root_dir=str(raw.get("DockerRootDir", "")),
            server_version=str(raw.get("ServerVersion", "")),
        )

    def ping(self) -> bool:
        """Return True if the daemon answers; never raises."""
        try:
            return bool(self._sdk().ping())
        except Exception:
            return False

    # -- containers

    def list_containers(
        self, labels: Mapping[str, str], all: bool = True
    ) -> list[ContainerSummary]:
        """Containers carrying every label in ``labels``, under our namespace or the predecessor's.

        Docker's label filter is an AND over one exact key, so a container rendered before the
        carve-out (labels are immutable) is found only by a second query on the legacy twins.
        """
        out: list[ContainerSummary] = []
        seen: set[str] = set()
        with self._errors():
            client = self._sdk()
            for variant in label_filter_variants(labels):
                filters = {"label": [f"{k}={v}" for k, v in variant.items()]}
                for c in client.containers.list(all=all, filters=filters):
                    if c.id in seen:
                        continue
                    seen.add(c.id)
                    attrs = c.attrs or {}
                    state = attrs.get("State")
                    started = state.get("StartedAt") if isinstance(state, dict) else None
                    if started is None:  # list responses carry no State: one get gives StartedAt and Health together
                        with contextlib.suppress(Exception):
                            state = client.containers.get(c.id).attrs["State"]
                            started = state["StartedAt"]
                    health = (state.get("Health") or {}).get("Status") if isinstance(state, dict) else None
                    out.append(
                        ContainerSummary(
                            name=c.name,
                            id=c.id,
                            image=str((attrs.get("Config") or {}).get("Image") or attrs.get("Image", "")),
                            state=str(c.status),
                            status=str(attrs.get("Status") or c.status),
                            labels=dict(c.labels or {}),
                            started_at=started,
                            image_id=str(attrs.get("ImageID", "")),
                            health=str(health) if health else None,
                        )
                    )
        return out

    def _get(self, name: str) -> Any:
        import docker.errors

        try:
            return self._sdk().containers.get(name)
        except docker.errors.NotFound:
            raise DockerError(404, "no such container") from None

    def _managed(self, name: str) -> Any:
        container = self._get(name)
        if not _is_managed(container.labels):
            raise UnmanagedRefused(f"container {name!r} is not a managed container")
        return container

    def inspect_container(self, name: str, *, include_env: bool = False) -> dict | None:
        """Return the inspect dict, ``Config.Env`` removed unless ``include_env`` (S1)."""
        import docker.errors

        with self._errors():
            try:
                attrs = copy.deepcopy(self._sdk().containers.get(name).attrs)
            except docker.errors.NotFound:
                return None
        if not include_env:
            (attrs.get("Config") or {}).pop("Env", None)
        return attrs

    def inspect_image(self, ref: str) -> ImageSummary | None:
        """Return a local image's id, tags, digests and architecture, or ``None`` (read-only)."""
        import docker.errors

        with self._errors():
            try:
                attrs = self._sdk().images.get(ref).attrs
            except docker.errors.NotFound:
                return None
        return ImageSummary(
            str(attrs.get("Id", "")),
            tuple(attrs.get("RepoTags") or ()),
            tuple(attrs.get("RepoDigests") or ()),
            str(attrs.get("Architecture", "")),
        )

    def list_images(self) -> list[ImageSummary]:
        """Every local image, dangling ones included, with its size (read-only)."""
        with self._errors():
            rows = [i.attrs for i in self._sdk().images.list()]
        return [
            ImageSummary(str(a.get("Id", "")), tuple(a.get("RepoTags") or ()),
                         tuple(a.get("RepoDigests") or ()), "", int(a.get("Size") or 0))
            for a in rows
        ]  # fmt: skip

    def remove_image(self, image_id: str) -> None:
        """Remove one image by id; never forced, so a used or multiply-referenced image answers 409."""
        import docker.errors

        with self._errors():
            try:
                self._sdk().images.remove(image_id, force=False)
            except docker.errors.ImageNotFound:
                return

    def start_container(self, name: str) -> None:
        """Start a managed container."""
        with self._errors():
            self._managed(name).start()

    def stop_container(self, name: str, timeout: int = 30) -> None:
        """Stop a managed container."""
        with self._errors():
            self._managed(name).stop(timeout=timeout)

    def remove_container(self, name: str, *, force: bool = False) -> None:
        """Remove one managed container by name; volumes are kept, ``force`` is for a throwaway helper (WP-159, D33)."""
        with self._errors():
            self._managed(name).remove(v=False, force=force)

    def _v1(self, name: str) -> Any:
        container = self._get(name)
        if (container.labels or {}).get(_PROJECT_LABEL) != _V1_PROJECT:
            raise UnmanagedRefused(f"container {name!r} is not in the v1 project")
        return container

    def v1_stop(self, name: str, timeout: int = 30) -> None:
        """Stop one v1 container by name."""
        with self._errors():
            self._v1(name).stop(timeout=timeout)

    def v1_start(self, name: str) -> None:
        """Start one v1 container by name."""
        with self._errors():
            self._v1(name).start()

    def v1_remove(self, name: str) -> None:
        """Remove one v1 container by name; volumes are kept and nothing is forced."""
        with self._errors():
            self._v1(name).remove(v=False, force=False)

    def v1_scoped_up_no_deps(
        self, service: str, *, compose_file: Path, project_dir: Path, on_line=None, timeout: float = TIMEOUT_UP,
        env_file: Path | None = None,
    ) -> ComposeResult:
        """Recreate one v1 service from the snapshot compose file (and ``.env``); never pulls, never touches siblings."""
        check_v1_service(service, compose_file)
        argv = [
            self._bin(), "compose", "--ansi", "never", "--project-name", _V1_PROJECT,
            "--project-directory", str(project_dir), "--file", str(compose_file),
            *(["--env-file", str(env_file)] if env_file is not None else []),
            "up", "-d", "--no-deps", "--pull", "never", service,
        ]  # fmt: skip
        return _spawn(argv, self._env(False), timeout, on_line)

    def restart_container(self, name: str, timeout: int = 30) -> RestartResult:
        """Restart a managed container; raise ``RestartNotObserved`` if StartedAt is unchanged."""
        with self._errors():
            container = self._managed(name)
            container.reload()
            before = container.attrs["State"]["StartedAt"]
            container.restart(timeout=timeout)
            container.reload()
            after = container.attrs["State"]["StartedAt"]
        if before == after:
            raise RestartNotObserved(f"container {name!r} restarted but StartedAt did not change")
        return RestartResult(started_before=before, started_after=after)

    # -- networks

    def network_inspect(self, name: str) -> dict | None:
        """Return the network inspect dict or ``None``."""
        import docker.errors

        with self._errors():
            try:
                net = self._sdk().networks.get(name)
            except docker.errors.NotFound:
                return None
            return copy.deepcopy(net.attrs)

    def network_subnets(self) -> list[str]:
        """Every Docker network's IPAM subnets (read-only; the Stackhull network is included)."""
        with self._errors():
            nets = [copy.deepcopy(n.attrs) for n in self._sdk().networks.list()]
        return [
            c["Subnet"] for n in nets for c in (n.get("IPAM") or {}).get("Config") or []
            if c.get("Subnet")
        ]  # fmt: skip

    def network_create(
        self,
        name: str,
        *,
        driver: str,
        enable_ipv6: bool,
        ipam: Sequence[Mapping[str, str]],
        labels: Mapping[str, str],
        options: Mapping[str, str] | None = None,
        internal: bool = False,
    ) -> dict:
        """Create a network and return the inspect dict (never the create response)."""
        from docker.types import IPAMConfig, IPAMPool

        pools = [
            IPAMPool(subnet=p["subnet"], gateway=p.get("gateway"), iprange=p.get("ip_range"))
            for p in ipam
        ]
        with self._errors():
            self._sdk().networks.create(
                name,
                driver=driver,
                enable_ipv6=enable_ipv6,
                ipam=IPAMConfig(pool_configs=pools),
                labels=dict(labels),
                options=dict(options or {}),
                internal=internal,
            )
        inspected = self.network_inspect(name)
        if inspected is None:
            raise DockerError(404, "network disappeared after creation")
        return inspected

    def network_remove(self, name: str) -> None:
        """Remove a managed network; anything else (e.g. the v1 network) is refused."""
        import docker.errors

        with self._errors():
            try:
                net = self._sdk().networks.get(name)
            except docker.errors.NotFound:
                return
            if not _is_managed((net.attrs or {}).get("Labels")):
                raise UnmanagedRefused(f"network {name!r} is not a managed container")
            net.remove()

    def network_connect(
        self,
        network: str,
        container: str,
        *,
        aliases: Sequence[str] = (),
        ipv4: str | None = None,
        ipv6: str | None = None,
        gw_priority: int | None = None,
    ) -> None:
        """Attach ``container`` to ``network`` (``POST /networks/{id}/connect``).

        The endpoint config carries the aliases, a static address of either family when one is given, and the
        gateway priority when set. The SDK's ``connect_container_to_network`` (docker-py 7) predates ``GwPriority``
        (API 1.44), so the request body is built here and posted through the SDK's own JSON helper.
        """
        endpoint: dict[str, Any] = {}
        if aliases:
            endpoint["Aliases"] = list(aliases)
        ipam = {"IPv4Address": ipv4} if ipv4 else {}
        if ipv6:
            ipam["IPv6Address"] = ipv6
        if ipam:
            endpoint["IPAMConfig"] = ipam
        if gw_priority is not None:
            endpoint["GwPriority"] = int(gw_priority)
        with self._errors():
            api = self._sdk().api
            res = api._post_json(
                api._url("/networks/{0}/connect", network),
                data={"Container": container, "EndpointConfig": endpoint},
            )
            api._raise_for_status(res)

    def network_disconnect(self, network: str, container: str, *, force: bool = False) -> None:
        """Detach ``container`` from ``network`` (``POST /networks/{id}/disconnect``)."""
        with self._errors():
            self._sdk().api.disconnect_container_from_network(container, network, force=force)

    def volume_remove(self, name: str) -> bool:
        """Remove the socket-proxy volume ``cs-<app>-dockerapi`` of an app; anything else is refused."""
        import docker.errors

        project = proxy_volume_project(name)
        if project is None:
            raise ValueError(f"volume {name!r} is not an app's socket-proxy volume")
        with self._errors():
            try:
                volume = self._sdk().volumes.get(name)
            except docker.errors.NotFound:
                return False
            if ((volume.attrs or {}).get("Labels") or {}).get(_PROJECT_LABEL) != project:
                raise UnmanagedRefused(f"volume {name!r} was not made by {project}")
            volume.remove()
            return True

    # -- exec, logs, events

    def exec(
        self,
        container: str,
        argv: Sequence[str],
        *,
        user: str | None = None,
        env: Mapping[str, str] | None = None,
        workdir: str | None = None,
        timeout: int = 60,
    ) -> ExecResult:
        """Run ``argv`` in a managed container; output capped at 1 MiB per stream.

        The output is read as a stream into two capped buffers (extra bytes are read and dropped, and
        ``ExecResult.truncated`` is set), so memory stays bounded. One deadline covers create, start, every
        chunk and inspect. The stream is read in the calling thread; no reader thread is ever created. A
        watchdog ``threading.Timer`` closes the stream at the deadline, which breaks a read that is blocked on a
        silent command, and it is always cancelled and joined before this method returns or raises. Create, start
        and inspect cannot be interrupted; each is itself bounded only by the SDK client timeout, and the deadline
        is checked as soon as it returns. Known limit:
        the process started by the exec cannot be killed through the SDK; on a timeout Stackhull stops reading and
        closes the stream, and the process runs on until it exits.
        """
        with self._errors():
            target = self._managed(container)
        deadline = time.monotonic() + timeout
        timed_out = threading.Event()

        def timeout_error() -> DockerError:
            return DockerError(408, f"exec of {argv[0]!r} timed out after {timeout}s")

        def expired() -> bool:
            return timed_out.is_set() or time.monotonic() > deadline

        bufs = (bytearray(), bytearray())
        truncated = False
        stream: Any = None
        timer: threading.Timer | None = None
        try:
            with self._errors():
                api = self._sdk().api
                exec_id = api.exec_create(
                    target.id,
                    list(argv),
                    user=user or "",
                    environment=dict(env) if env else None,
                    workdir=workdir,
                )["Id"]
                if expired():
                    raise timeout_error()
                stream = api.exec_start(exec_id, stream=True, demux=True)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise timeout_error()

                def expire(target_stream: Any = stream) -> None:
                    timed_out.set()  # first: the reader must see it as soon as the close breaks its read
                    try:
                        target_stream.close()
                    except Exception:  # nothing may escape a timer thread
                        pass

                timer = threading.Timer(remaining, expire)
                timer.daemon = True
                timer.start()
                try:
                    for chunk in stream:
                        if expired():
                            raise timeout_error()
                        for buf, part in zip(bufs, chunk if isinstance(chunk, tuple) else (chunk, None), strict=False):
                            if not part:
                                continue
                            room = _OUTPUT_CAP - len(buf)
                            if len(part) > room:
                                truncated = True
                            if room > 0:
                                buf += part[:room]
                except DockerError:
                    raise
                except Exception as exc:
                    if expired():
                        raise timeout_error() from exc
                    raise
                # Rare false-408 boundary: a chunk can land just before the deadline and the check just after.
                if expired():
                    raise timeout_error()
                code = api.exec_inspect(exec_id).get("ExitCode")
                if expired():  # inspect is not interruptible; the deadline still covers it
                    raise timeout_error()
        finally:
            if timer is not None:
                timer.cancel()
                timer.join()
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()
        return ExecResult(
            exit_code=int(code if code is not None else -1),
            stdout=_decode(bytes(bufs[0])),
            stderr=_decode(bytes(bufs[1])),
            truncated=truncated,
        )

    def exec_tty(self, container: str, argv: Sequence[str], *, user: str | None = None) -> TtySession:
        """Start ``argv`` with a TTY and stdin in a managed container; the caller closes the session."""
        with self._errors():
            target = self._managed(container)
            api = self._sdk().api
            exec_id = api.exec_create(target.id, list(argv), stdin=True, tty=True, user=user or "")["Id"]
            return _SdkTty(api, exec_id, api.exec_start(exec_id, tty=True, socket=True), user=user or "")

    def logs(
        self, container: str, *, tail: int = 200, since: int | None = None, until: int | None = None
    ) -> list[str]:
        """Last ``tail`` lines within the optional ``since``/``until`` window."""
        with self._errors():
            raw = self._get(container).logs(
                stdout=True, stderr=True, tail=tail, since=since, until=until
            )
        return _decode(raw, cap=len(raw) if raw else 0).splitlines()

    def log_stream(self, container: str, *, tail: int = 200, follow: bool = False,
                   since: int | None = None) -> LogStream:  # fmt: skip
        """Open a managed container's log; stdout and stderr arrive marked."""
        with self._errors():
            target = self._managed(container)
            return _SdkLogStream({
                name: target.logs(stdout=name == "stdout", stderr=name == "stderr", stream=True,
                                  follow=follow, tail=tail, since=since)
                for name in ("stdout", "stderr")
            })  # fmt: skip

    def stats(self, container: str) -> dict:
        """Return one stats document of a managed container without waiting for a second cycle."""
        with self._errors():
            return dict(self._managed(container).stats(stream=False, one_shot=True))

    def events(
        self,
        *,
        filters: Mapping[str, Any] | None = None,
        since: int | None = None,
        until: int | None = None,
    ) -> Iterator[dict]:
        """Yield decoded events; bound with ``until`` or by closing the iterator."""
        flt = dict(filters) if filters is not None else {"label": [f"{MANAGED_LABEL}=true"]}
        with self._errors():
            stream = self._sdk().events(since=since, until=until, filters=flt, decode=True)
            yield from stream

    # -- one-shot helpers

    def run_oneshot(
        self,
        image_ref: str,
        argv: Sequence[str],
        *,
        network: str | None = None,
        user: str = "65534:65534",
        mounts: Sequence[OneshotMount] = (),
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        timeout: int = 30,
    ) -> OneshotResult:
        """Run a read-only, cap-dropped, digest-pinned container; always force-removed."""
        if not validate_pinned_ref(image_ref):
            raise ValueError("image_ref must be digest-pinned (name@sha256:<64 hex>)")
        import docker.errors
        import requests.exceptions
        from docker.types import Mount

        merged = {**(labels or {}), MANAGED_LABEL: "true"}
        container = None

        def create() -> Any:
            return self._sdk().containers.create(
                image_ref,
                command=list(argv),
                user=user,
                network=network,
                environment=dict(env) if env else None,
                labels=merged,
                read_only=True,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges"],
                mounts=[
                    Mount(target=m.target, source=m.source, type="bind", read_only=m.read_only)
                    for m in mounts
                ],
                detach=True,
            )

        with self._errors():
            try:
                try:
                    container = create()
                except docker.errors.ImageNotFound:
                    # create never pulls: fetch the exact pinned ref once, then retry once
                    pull = _spawn(
                        [self._bin(), "pull", "--quiet", image_ref],
                        self._env(True), TIMEOUT_PULL,
                    )  # fmt: skip
                    if not pull.ok:
                        tail = redact("\n".join(pull.output_tail))[-_EXPLANATION_MAX:]
                        raise DockerError(None, tail) from None
                    container = create()
                container.start()
                timed_out, code = False, None
                try:
                    code = int(container.wait(timeout=timeout)["StatusCode"])
                except (requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError):
                    timed_out = True
                stdout = _decode(container.logs(stdout=True, stderr=False))
                stderr = container.logs(stdout=False, stderr=True) or b""
                tail = redact(_decode(stderr[-_STDERR_TAIL:]))
                return OneshotResult(code, stdout, tail, timed_out)
            finally:
                if container is not None:
                    with contextlib.suppress(Exception):
                        container.remove(force=True)

    def start_helper(
        self,
        name: str,
        image: str,
        *,
        network: str | None = None,
        mounts: Sequence[OneshotMount] = (),
        env: Mapping[str, str] | None = None,
        labels: Mapping[str, str] | None = None,
        user: str | None = None,
        group_add: Sequence[str] = (),
    ) -> None:
        """Start a detached, managed helper from ``image``; the capability for low ports is the only one kept."""
        from docker.types import Mount

        with self._errors():
            self._sdk().containers.run(
                image,
                name=name,
                network=network,
                environment=dict(env) if env else None,
                labels={**(labels or {}), MANAGED_LABEL: "true"},
                read_only=True,
                tmpfs={"/tmp": ""},  # nosec B108 - a tmpfs inside the helper container, not a host temp path
                cap_drop=["ALL"],
                cap_add=["NET_BIND_SERVICE"],
                security_opt=["no-new-privileges"],
                mounts=[
                    Mount(target=m.target, source=m.source, type="bind", read_only=m.read_only)
                    for m in mounts
                ],
                detach=True,
                **({"user": user} if user else {}),
                **({"group_add": list(group_add)} if group_add else {}),
            )

    # -- compose

    def compose_pull(
        self, project: ProjectName, stack_dir: Path, *, on_line=None, timeout: float = TIMEOUT_PULL
    ) -> ComposeResult:
        """``pull --quiet`` with the managed ``DOCKER_CONFIG``."""
        return self._compose(
            project, stack_dir, ["pull", "--quiet"],
            timeout=timeout, on_line=on_line, with_config=True,
        )  # fmt: skip

    def compose_up(
        self, project: ProjectName, stack_dir: Path, *, on_line=None, timeout: float = TIMEOUT_UP,
        pull_never: bool = False,
    ) -> ComposeResult:
        """``up --detach --remove-orphans`` (safe: the project is always ``cs-<id>``)."""
        args = ["up", "--detach", "--remove-orphans", *(["--pull", "never"] if pull_never else [])]
        return self._compose(
            project, stack_dir, args, timeout=timeout, on_line=on_line, with_config=True
        )

    def pull_image(self, ref: str, *, on_line=None, timeout: float = TIMEOUT_PULL) -> ComposeResult:
        """``pull --quiet`` of one ``repo@sha256:<digest>`` ref (never a tag) with the managed config."""
        if not validate_pinned_ref(ref):
            raise ValueError(f"image ref {ref!r} is not digest-pinned")
        return _spawn([self._bin(), "pull", "--quiet", ref], self._env(True), timeout, on_line)

    def compose_down(
        self, project: ProjectName, stack_dir: Path, *, on_line=None, timeout: float = TIMEOUT_DEFAULT,
        volumes: bool = False,
    ) -> ComposeResult:
        """``down --remove-orphans``; ``volumes`` also removes the stack's own named volumes (never an external one)."""
        args = ["down", "--remove-orphans", *(["--volumes"] if volumes else [])]
        return self._compose(project, stack_dir, args, timeout=timeout, on_line=on_line)

    def compose_restart(
        self,
        project: ProjectName,
        stack_dir: Path,
        services: Sequence[str] = (),
        *,
        on_line=None,
        timeout: float = TIMEOUT_DEFAULT,
    ) -> ComposeResult:
        """``restart [services]``."""
        for svc in services:
            if _SERVICE_RE.fullmatch(svc) is None:
                raise ValueError(f"invalid service name {svc!r}")
        return self._compose(
            project, stack_dir, ["restart", *services], timeout=timeout, on_line=on_line
        )

    def compose_recreate(
        self, project: ProjectName, stack_dir: Path, services: Sequence[str], *, on_line=None,
        timeout: float = TIMEOUT_UP,
    ) -> ComposeResult:
        """``up --detach --no-deps --force-recreate <services>``: Docker pins ``container:`` by id at create time."""
        if not services or any(_SERVICE_RE.fullmatch(svc) is None for svc in services):
            raise ValueError(f"invalid service names {list(services)!r}")
        args = ["up", "--detach", "--no-deps", "--force-recreate", *services]
        return self._compose(project, stack_dir, args, timeout=timeout, on_line=on_line, with_config=True)

    def compose_create(
        self, project: ProjectName, stack_dir: Path, *, force_recreate: bool = False, on_line=None,
        timeout: float = TIMEOUT_UP
    ) -> ComposeResult:  # fmt: skip
        """``up --no-start --remove-orphans``: containers on the current networks, none started (WP-291)."""
        args = ["up", "--no-start", "--remove-orphans", *(("--force-recreate",) if force_recreate else ())]
        return self._compose(project, stack_dir, args, timeout=timeout, on_line=on_line, with_config=True)

    def compose_stop(
        self, project: ProjectName, stack_dir: Path, *, on_line=None, timeout: float = TIMEOUT_DEFAULT
    ) -> ComposeResult:
        """``stop``."""
        return self._compose(project, stack_dir, ["stop"], timeout=timeout, on_line=on_line)

    def compose_start(
        self, project: ProjectName, stack_dir: Path, *, on_line=None, timeout: float = TIMEOUT_DEFAULT
    ) -> ComposeResult:
        """``start``."""
        return self._compose(project, stack_dir, ["start"], timeout=timeout, on_line=on_line)

    def compose_ps(self, project: ProjectName, stack_dir: Path) -> list[dict]:
        """``ps --all --format json`` rows (one object per line, or one array)."""
        lines: list[str] = []
        res = self._compose(
            project, stack_dir, ["ps", "--all", "--format", "json"],
            timeout=TIMEOUT_PS, collect=lines,
        )  # fmt: skip
        if not res.ok:
            raise DockerError(res.exit_code, "compose ps failed")
        return _parse_json_rows(lines)

    def compose_ls(self) -> list[ProjectInfo]:
        """``compose ls --all --format json`` (read-only, no project)."""
        lines: list[str] = []
        res = _spawn(
            [self._bin(), "compose", "--ansi", "never", "ls", "--all", "--format", "json"],
            self._env(False), TIMEOUT_PS, collect=lines,
        )  # fmt: skip
        if not res.ok:
            raise DockerError(res.exit_code, "compose ls failed")
        return [
            ProjectInfo(
                name=str(r.get("Name", "")),
                status=str(r.get("Status", "")),
                config_files=str(r.get("ConfigFiles", "")),
            )
            for r in _parse_json_rows(lines)
        ]


def _parse_json_rows(lines: Sequence[str]) -> list[dict]:
    """Parse JSON-lines, tolerating a single JSON array and stray non-JSON lines."""
    import json

    rows: list[dict] = []
    text = "\n".join(lines).strip()
    if text.startswith("["):
        with contextlib.suppress(ValueError):
            return [r for r in json.loads(text) if isinstance(r, dict)]
    for line in lines:
        line = line.strip()
        if line.startswith("{"):
            with contextlib.suppress(ValueError):
                row = json.loads(line)
                if isinstance(row, dict):
                    rows.append(row)
    return rows
