"""In-memory ``DockerController`` for unit tests on any OS.

It reuses the real controller's guard, labels, result types and errors, reads
and writes inspect dicts with real Docker capitalisation, and reproduces the
behaviours that have hurt before: an unchanged ``compose_up`` does not restart
anything, ``down`` keeps external networks, and the fake refuses the
v1 project exactly like the real controller.  A later WP that needs
another knob adds it here, never in production code.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import ipaddress
import json
import queue
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from stackhull.docker.controller import (
    _V1_PROJECT,
    MANAGED_LABEL,
    ComposeResult,
    ContainerSummary,
    DaemonInfo,
    DockerError,
    DockerVersions,
    ExecResult,
    ImageSummary,
    OneshotMount,
    OneshotResult,
    ProjectInfo,
    ProjectName,
    RestartNotObserved,
    RestartResult,
    UnmanagedRefused,
    check_v1_service,
    label_matches,
    managed_labels,
    proxy_volume_project,
)
from stackhull.docker.images import helper_image, validate_pinned_ref

_PROJECT_LABEL = "com.docker.compose.project"
_SERVICE_LABEL = "com.docker.compose.service"


@dataclass(frozen=True)
class Call:
    """One recorded controller call; ``env`` arguments are recorded as keys only."""

    method: str
    args: dict[str, Any] = field(default_factory=dict)


def throwaway_bundle(
    names: Sequence[str], *, staging: bool = False, days: int = 90
) -> tuple[bytes, bytes]:
    """Return a self-signed ``(fullchain_pem, key_pem)`` for ``names``, made at call time (tests)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    cn = "(STAGING) Pretend Pear X1" if staging else "Throwaway Test CA"
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(issuer).issuer_name(issuer)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=min(-1, days - 1))).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    pem = serialization.Encoding.PEM
    private = key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert.public_bytes(pem), private


def csr_certificate(csr_pem: bytes, *, staging: bool = False, days: int = 90) -> bytes:
    """Return a PEM certificate for the CSR's key and SANs, signed by a throwaway issuer (lego ``--csr``)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    csr = x509.load_pem_x509_csr(csr_pem)
    sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    cn = "(STAGING) Pretend Pear X1" if staging else "Throwaway Test CA"
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(csr.subject).issuer_name(issuer)
        .public_key(csr.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=min(-1, days - 1))).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(list(sans)), False)
        .sign(issuer_key, hashes.SHA256())
    )  # fmt: skip
    return cert.public_bytes(serialization.Encoding.PEM)


def image_id(ref: str) -> str:
    """Return the fake local image id of ``ref`` (what ``inspect_image`` and a container's ``Image`` agree on)."""
    return "sha256:" + hashlib.sha256(ref.encode()).hexdigest()


@dataclass
class _Container:
    name: str
    image: str
    labels: dict[str, str]
    id: str = ""
    status: str = "running"
    started_at: str = ""
    health: str | None = None
    env: list[str] = field(default_factory=list)
    networks: dict[str, dict[str, Any]] = field(default_factory=dict)
    svc_hash: str = ""
    lines: list[tuple[float, str, str]] = field(default_factory=list)  # (time, text, stdout|stderr)
    inspect_extra: dict[str, Any] = field(default_factory=dict)
    joins: str = ""  # network_mode container:<name>, pinned to that container's id at create time (as Docker does)

    @property
    def project(self) -> str | None:
        return self.labels.get(_PROJECT_LABEL)


class FakeLogStream:
    """An open fake log: the tail, then (when following) lines pushed by ``add_log_lines``."""

    def __init__(self, chunks: Sequence[tuple[str, bytes]], follow: bool) -> None:
        self._q: queue.Queue[tuple[str, bytes] | None] = queue.Queue()
        self.closed = False
        for chunk in chunks:
            self._q.put(chunk)
        if not follow:
            self._q.put(None)

    def push(self, chunk: tuple[str, bytes]) -> None:
        """Deliver one more chunk to a reader that is following."""
        self._q.put(chunk)

    def __iter__(self) -> Iterator[tuple[str, bytes]]:
        """Yield queued chunks until the stream is closed."""
        while not self.closed and (item := self._q.get()) is not None:
            yield item

    def close(self) -> None:
        """End the stream and wake a blocked reader."""
        self.closed = True
        self._q.put(None)


class FakeTty:
    """An open fake interactive exec: ``feed`` is the process's output, ``sent`` what the client wrote."""

    def __init__(self, container: str, argv: list[str], user: str | None) -> None:
        self.container, self.argv, self.user = container, argv, user
        self._q: queue.Queue[bytes | None] = queue.Queue()
        self.sent: list[bytes] = []
        self.resizes: list[tuple[int, int]] = []
        self.closed = False
        self.lingers = False  # True: the process survives the close, as if the hangup was lost
        self.ignores_close = False  # True: only ``hangup`` ends it (a real Docker TTY exec)
        self.hung_up = False

    def feed(self, data: bytes) -> None:
        """Deliver output to the reader."""
        self._q.put(data)

    def exit(self) -> None:
        """End the process: the reader sees EOF."""
        self._q.put(None)

    def recv(self) -> bytes:
        """Block for output; ``b""`` after ``exit`` or ``close``."""
        item = self._q.get()
        if item is None:
            self._q.put(None)  # stays at EOF
            return b""
        return item

    def send(self, data: bytes) -> None:
        """Record stdin."""
        if self.closed:
            raise OSError("closed")
        self.sent.append(data)

    def resize(self, rows: int, cols: int) -> None:
        """Record the size."""
        self.resizes.append((rows, cols))

    def exited(self) -> bool:
        """Return whether the process is gone: once closed (or hung up), unless ``lingers``."""
        return self.closed and not self.lingers and (self.hung_up or not self.ignores_close)

    def hangup(self) -> None:
        """Record the SIGHUP."""
        self.hung_up = True

    def close(self) -> None:
        """Close the socket and wake the reader."""
        self.closed = True
        self.exit()


class FakeDocker:
    """An in-memory ``DockerController`` with fault-injection knobs."""

    def __init__(self, clock: Callable[[], float] | None = None) -> None:
        """Create an empty daemon; ``clock`` defaults to a fake advancing 1 s per use."""
        self._now = 1_800_000_000.0
        self._clock = clock or self._tick
        self.calls: list[Call] = []
        self.containers: dict[str, _Container] = {}
        self.networks: dict[str, dict[str, Any]] = {}
        self.volumes: dict[str, dict[str, Any]] = {}  # named compose volumes by name; only their labels
        self.images: dict[str, ImageSummary] = {}
        self._events: list[dict] = []
        self._fail: dict[str, list[Any]] = {}
        self._frozen: set[str] = set()
        self._oneshots: dict[str, OneshotResult] = {}
        self._lego: dict[str, Any] | None = None
        self.lego_runs: list[dict[str, Any]] = []
        self._execs: list[tuple[str, tuple[str, ...], ExecResult]] = []
        self.log_streams: list[tuple[str, FakeLogStream]] = []  # every stream ever opened
        self.ttys: list[FakeTty] = []  # every interactive exec ever started
        self._stats: dict[str, Any] = {}
        self._drop_ipv6 = False
        self._seq = 0
        self._versions = DockerVersions("28.1.1", "2.33.1", "1.49", ("Engine",))
        self._info = DaemonInfo(
            "Ubuntu 24.04 LTS", ("name=seccomp,profile=builtin", "name=cgroupns"),
            "2", "systemd", "/var/lib/docker", "28.1.1",
        )  # fmt: skip

    # -- knobs

    def fail_next(self, method: str, result_or_exc: Any) -> None:
        """Make the next ``method`` call raise (an exception) or return (anything else)."""
        self._fail.setdefault(method, []).append(result_or_exc)

    def set_versions(self, **fields: Any) -> None:
        """Override ``DockerVersions`` fields, e.g. ``compose="2.32.4"``."""
        self._versions = dataclasses.replace(self._versions, **fields)

    def set_info(self, **fields: Any) -> None:
        """Override ``DaemonInfo`` fields, e.g. a rootless daemon."""
        self._info = dataclasses.replace(self._info, **fields)

    def drop_ipv6_next_network(self) -> None:
        """Create the next network with ``EnableIPv6=false``."""
        self._drop_ipv6 = True

    def script_oneshot(
        self, image_ref: str, stdout: str, exit_code: int = 0, timed_out: bool = False
    ) -> None:
        """Script the result of ``run_oneshot`` for ``image_ref``."""
        self._oneshots[image_ref] = OneshotResult(
            None if timed_out else exit_code, stdout, "", timed_out
        )

    def script_lego(
        self, names: Sequence[str] | None = None, *, staging: bool = False, days: int = 90,
        exit_code: int = 0, stderr_tail: str = "", timed_out: bool = False, stdout: str = "",
    ) -> None:  # fmt: skip
        """Script lego: on exit 0 write a throwaway bundle into the mounted ``/data`` directory (lego's ``--path``).

        ``names`` defaults to the argv's ``--domains``; each run is kept in ``lego_runs`` with the
        argv, the env, the mounts and the text of the mounted token file (None without one).
        """
        self._lego = {"names": names, "staging": staging, "days": days}
        self._oneshots[helper_image("lego")] = OneshotResult(
            None if timed_out else exit_code, stdout, stderr_tail, timed_out
        )

    def _lego_run(self, argv: list[str], mounts: Sequence[OneshotMount], env: Mapping[str, str]) -> None:
        src = {m.target: Path(m.source) for m in mounts}
        run = src.get("/run/cs")
        csr = (run / "cert.csr").read_bytes() if "--csr" in argv and run else None
        self.lego_runs.append({
            "argv": argv, "env": dict(env), "mounts": [(m.source, m.target, m.read_only) for m in mounts],
            "token": (run / "cf_token").read_text() if run and (run / "cf_token").exists() else None,
            "csr": csr,
        })  # fmt: skip
        if self._oneshots[helper_image("lego")].exit_code != 0:
            return
        want = [argv[i + 1] for i, a in enumerate(argv) if a == "--domains"]
        name = argv[argv.index("--cert.name") + 1]
        if csr is not None:  # lego v5 with a CSR writes the chain only: it never sees the key
            out = src[argv[argv.index("--path") + 1]] / "certificates"
            out.mkdir(exist_ok=True)
            (out / f"{name}.crt").write_bytes(csr_certificate(csr, staging=self._lego["staging"],
                                                              days=self._lego["days"]))  # fmt: skip
            return
        crt, key = throwaway_bundle(self._lego["names"] or want, staging=self._lego["staging"],
                                    days=self._lego["days"])  # fmt: skip
        out = src[argv[argv.index("--path") + 1]] / "certificates"
        out.mkdir(exist_ok=True)
        (out / f"{name}.crt").write_bytes(crt)
        (out / f"{name}.key").write_bytes(key)

    def script_exec(self, container: str, argv_prefix: Sequence[str], result: ExecResult) -> None:
        """Script ``exec`` results for commands starting with ``argv_prefix``."""
        self._execs.append((container, tuple(argv_prefix), result))

    def freeze_restart(self, name: str) -> None:
        """Make restarts of ``name`` leave ``StartedAt`` unchanged."""
        self._frozen.add(name)

    def set_health(self, container: str, status: str) -> None:
        """Set ``State.Health.Status`` (``starting``/``healthy``/``unhealthy``)."""
        self._need(container).health = status

    def add_log_lines(self, container: str, lines: Sequence[str], stream: str = "stdout") -> None:
        """Append log lines (``stream``: stdout or stderr), each stamped by the clock; followers get them too."""
        c = self._need(container)
        c.lines.extend((self._clock(), line, stream) for line in lines)
        for name, s in self.log_streams:
            if name == container and not s.closed:
                for line in lines:
                    s.push((stream, line.encode() + b"\n"))

    def script_stats(self, container: str, doc: Any) -> None:
        """Set the document ``stats`` returns for ``container``: a dict, or a callable returning one."""
        self._stats[container] = doc

    def add_container(
        self,
        name: str,
        *,
        image: str = "example.com/app:1",
        labels: Mapping[str, str] | None = None,
        project: str | None = None,
        service: str | None = None,
        status: str = "running",
        env: Sequence[str] = (),
        networks: Sequence[str] = (),
        inspect_extra: Mapping[str, Any] | None = None,
    ) -> None:
        """Add a pre-existing container (e.g. an unmanaged v1 one); no guard applies.

        ``inspect_extra`` is merged into the inspect dict (``Mounts``, ``HostConfig``, ...).
        """
        lab = dict(labels or {})
        if project:
            lab[_PROJECT_LABEL] = project
            lab[_SERVICE_LABEL] = service or name
        c = self._new(name, image, lab, list(env))
        c.status = status
        c.inspect_extra = dict(inspect_extra or {})
        for net in networks:
            self._attach(c, net, [name])

    def add_network(
        self,
        name: str,
        *,
        subnets: Sequence[str] = (),
        enable_ipv6: bool = False,
        labels: Mapping[str, str] | None = None,
    ) -> None:
        """Add a pre-existing network (e.g. unmanaged v1) without the managed label."""
        self._make_network(name, "bridge", enable_ipv6, [{"subnet": s} for s in subnets],
                           labels or {}, {})  # fmt: skip

    # -- internals

    def _tick(self) -> float:
        self._now += 1
        return self._now

    def _stamp(self) -> str:
        t = datetime.fromtimestamp(self._clock(), tz=UTC)
        return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "000Z"

    def _enter(self, method: str, **args: Any) -> Any:
        self.calls.append(Call(method, args))
        queue = self._fail.get(method)
        if queue:
            item = queue.pop(0)
            if isinstance(item, BaseException):
                raise item
            return item
        return None

    def _need(self, name: str) -> _Container:
        if name not in self.containers:
            raise DockerError(404, "no such container")
        return self.containers[name]

    def _managed(self, name: str) -> _Container:
        c = self._need(name)
        if not managed_labels(c.labels):
            raise UnmanagedRefused(f"container {name!r} is not a managed container")
        return c

    def _emit(self, action: str, c: _Container) -> None:
        attrs = {"name": c.name, **c.labels}
        self._events.append({"Type": "container", "Action": action, "time": int(self._clock()),
                             "Actor": {"ID": c.id, "Attributes": attrs}})  # fmt: skip

    def _new(self, name: str, image: str, labels: dict[str, str], env: list[str]) -> _Container:
        self._seq += 1
        c = _Container(name=name, image=image, labels=labels, env=env)
        c.id = hashlib.sha256(f"{name}/{self._seq}".encode()).hexdigest()
        c.started_at = self._stamp()
        self.containers[name] = c
        self._emit("start", c)
        return c

    def _remove(self, c: _Container) -> None:
        self.containers.pop(c.name, None)
        self._emit("destroy", c)

    def _attach(self, c: _Container, net: str, aliases: list[str]) -> None:
        entry: dict[str, Any] = {"IPAddress": "", "GlobalIPv6Address": "", "Aliases": aliases}
        inspect = self.networks[net]
        used = sum(net in x.networks for x in self.containers.values()) + 2
        for pool in inspect["IPAM"]["Config"]:
            addr = ipaddress.ip_network(pool["Subnet"])[used]
            if addr.version == 4:
                entry["IPAddress"] = str(addr)
            elif inspect["EnableIPv6"]:
                entry["GlobalIPv6Address"] = str(addr)
        c.networks[net] = entry

    def _make_network(
        self, name: str, driver: str, ipv6: bool, ipam: Sequence[Mapping[str, str]],
        labels: Mapping[str, str], options: Mapping[str, str],
    ) -> dict:  # fmt: skip
        if name in self.networks:
            raise DockerError(409, f"network with name {name} already exists")
        pools = []
        for p in ipam:
            gateway = p.get("gateway") or str(ipaddress.ip_network(p["subnet"])[1])
            pool = {"Subnet": p["subnet"], "Gateway": gateway}
            if p.get("ip_range"):
                pool["IPRange"] = p["ip_range"]
            pools.append(pool)
        self._seq += 1
        self.networks[name] = {
            "Name": name, "Id": hashlib.sha256(f"net/{name}/{self._seq}".encode()).hexdigest(),
            "Driver": driver, "EnableIPv6": ipv6 and not self._drop_ipv6,
            "IPAM": {"Driver": "default", "Config": pools},
            "Labels": dict(labels), "Options": dict(options),
        }  # fmt: skip
        self._drop_ipv6 = False
        return self._net_view(name)

    @staticmethod
    def _guard(project: Any) -> None:
        if not isinstance(project, ProjectName):
            raise TypeError("project must be a validated ProjectName")

    @staticmethod
    def _result(ok: bool, lines: Sequence[str], on_line: Callable[[str], None] | None) -> ComposeResult:
        for line in lines:
            if on_line is not None:
                on_line(line)
        return ComposeResult(ok, 0 if ok else 1, tuple(lines), 0.0)

    def _project(self, project: ProjectName) -> list[_Container]:
        return [c for c in self.containers.values() if c.project == str(project)]

    # -- daemon facts

    def version(self) -> DockerVersions:
        """Return the scripted versions."""
        if (f := self._enter("version")) is not None:
            return f
        return self._versions

    def info(self) -> DaemonInfo:
        """Return the scripted daemon facts."""
        if (f := self._enter("info")) is not None:
            return f
        return self._info

    def ping(self) -> bool:
        """Return True unless a failure is injected."""
        f = self._enter("ping")
        return True if f is None else bool(f)

    # -- containers

    def list_containers(self, labels: Mapping[str, str], all: bool = True) -> list[ContainerSummary]:
        """Containers carrying every given label."""
        if (f := self._enter("list_containers", labels=dict(labels), all=all)) is not None:
            return f
        return [
            ContainerSummary(c.name, c.id, c.image, c.status, c.status, dict(c.labels), c.started_at,
                             self._image_of(c), c.health)
            for c in self.containers.values()
            if (all or c.status == "running") and label_matches(labels, c.labels)
        ]

    def inspect_container(self, name: str, *, include_env: bool = False) -> dict | None:
        """Return a real-shaped inspect dict (no ``Config.Env`` by default), or ``None``."""
        if (f := self._enter("inspect_container", name=name, include_env=include_env)) is not None:
            return f
        c = self.containers.get(name) or next((x for x in self.containers.values() if x.id == name), None)
        if c is None:
            return None
        state: dict[str, Any] = {"Status": c.status, "Running": c.status == "running",
                                 "StartedAt": c.started_at}  # fmt: skip
        if c.health:
            state["Health"] = {"Status": c.health}
        out: dict[str, Any] = {
            "Id": c.id, "Name": "/" + c.name, "State": state,
            "Image": (self.images.get(c.image) or ImageSummary(image_id(c.image))).id,
            "Config": {"Image": c.image, "Labels": dict(c.labels)},
            "NetworkSettings": {"Networks": copy.deepcopy(c.networks)},
        }  # fmt: skip
        if include_env:
            out["Config"]["Env"] = list(c.env)
        if c.joins:
            out["HostConfig"] = {"NetworkMode": f"container:{c.joins}"}
        out.update(copy.deepcopy(c.inspect_extra))
        return out

    def add_image(self, ref: str, summary: ImageSummary) -> None:
        """Make ``inspect_image(ref)`` return ``summary``."""
        self.images[ref] = summary

    def inspect_image(self, ref: str) -> ImageSummary | None:
        """Return the scripted image summary, or ``None``."""
        if (f := self._enter("inspect_image", ref=ref)) is not None:
            return f
        return self.images.get(ref)

    def _image_of(self, c: _Container) -> str:
        return (self.images.get(c.image) or ImageSummary(image_id(c.image))).id

    def list_images(self) -> list[ImageSummary]:
        """Every scripted image once (several refs of one id are one image)."""
        self._enter("list_images")
        return list({s.id: s for s in self.images.values()}.values())

    def remove_image(self, image_id: str) -> None:
        """Remove an unused image (409 when a container, stopped or not, was created from it)."""
        self._enter("remove_image", image_id=image_id)  # never a ``force`` argument
        if image_id in {self._image_of(c) for c in self.containers.values()}:
            raise DockerError(409, "image is being used by a container")
        self.images = {r: s for r, s in self.images.items() if s.id != image_id}

    def _gone_ns(self, c: _Container) -> str | None:
        """Return Docker's error when ``c`` joins the namespace of a container that no longer exists."""
        if not c.joins or any(x.id == c.joins for x in self.containers.values()):
            return None
        return f"Error response from daemon: joining network namespace of container: No such container: {c.joins}"

    def start_container(self, name: str) -> None:
        """Start a managed container (a no-op when already running)."""
        self._enter("start_container", name=name)
        c = self._managed(name)
        if c.status != "running" and (err := self._gone_ns(c)):
            raise DockerError(500, err)
        if c.status != "running":
            c.status, c.started_at = "running", self._stamp()
            self._emit("start", c)

    def stop_container(self, name: str, timeout: int = 30) -> None:
        """Stop a managed container."""
        self._enter("stop_container", name=name, timeout=timeout)
        c = self._managed(name)
        c.status = "exited"
        self._emit("die", c)

    def remove_container(self, name: str, *, force: bool = False) -> None:
        """Remove one managed container (no volumes are modelled)."""
        self._enter("remove_container", name=name, force=force)
        self._remove(self._managed(name))

    def _v1(self, name: str) -> _Container:
        c = self._need(name)
        if c.project != _V1_PROJECT:
            raise UnmanagedRefused(f"container {name!r} is not in the v1 project")
        return c

    def v1_stop(self, name: str, timeout: int = 30) -> None:
        """Stop one v1 container."""
        self._enter("v1_stop", name=name)
        c = self._v1(name)
        c.status = "exited"
        self._emit("die", c)

    def v1_start(self, name: str) -> None:
        """Start one v1 container."""
        self._enter("v1_start", name=name)
        c = self._v1(name)
        if c.status != "running":
            c.status, c.started_at = "running", self._stamp()
            self._emit("start", c)

    def v1_remove(self, name: str) -> None:
        """Remove one v1 container (no volumes are modelled, nothing is forced)."""
        self._enter("v1_remove", name=name)
        self._remove(self._v1(name))

    def v1_scoped_up_no_deps(self, service: str, *, compose_file: Path, project_dir: Path,
                             on_line=None, timeout: float = 0, env_file: Path | None = None) -> ComposeResult:  # fmt: skip
        """Recreate one v1 service from its compose file as the real call would (``--pull never``)."""
        check_v1_service(service, compose_file)
        extra = {"env_file": str(env_file)} if env_file is not None else {}
        if (f := self._enter("v1_scoped_up_no_deps", service=service, compose_file=str(compose_file),
                             project_dir=str(project_dir), **extra)) is not None:  # fmt: skip
            return f
        spec = yaml.safe_load(Path(compose_file).read_text(encoding="utf-8"))["services"][service]
        name = str(spec.get("container_name") or service)
        image = str(spec.get("image", ""))
        if image not in self.images:
            return self._result(False, [f"pull access denied: {image} not found locally"], on_line)
        old = self.containers.get(name)
        if old is not None and old.project != _V1_PROJECT:
            return self._result(False, [f"container name {name} is already in use"], on_line)
        if old is not None:
            if old.status != "running":
                old.status, old.started_at = "running", self._stamp()
            return self._result(True, [f"Container {name}  Running"], on_line)
        labels = {_PROJECT_LABEL: _V1_PROJECT, _SERVICE_LABEL: service}
        c = self._new(name, image, labels, [])
        self.images.setdefault(image, ImageSummary(image_id(image), (), (image,), "amd64"))
        if _V1_PROJECT in self.networks:
            self._attach(c, _V1_PROJECT, [service])
        return self._result(True, [f"Container {name}  Started"], on_line)

    def _bounce(self, c: _Container) -> None:
        c.status = "running"
        if c.name not in self._frozen:
            c.started_at = self._stamp()
        self._emit("restart", c)

    def restart_container(self, name: str, timeout: int = 30) -> RestartResult:
        """Restart a managed container; ``RestartNotObserved`` if StartedAt is unchanged."""
        if (f := self._enter("restart_container", name=name, timeout=timeout)) is not None:
            return f
        c = self._managed(name)
        before = c.started_at
        self._bounce(c)
        if before == c.started_at:
            raise RestartNotObserved(f"container {name!r} restarted but StartedAt did not change")
        return RestartResult(before, c.started_at)

    # -- networks

    def network_inspect(self, name: str) -> dict | None:
        """Return the network inspect dict (with ``Containers``) or ``None``."""
        if (f := self._enter("network_inspect", name=name)) is not None:
            return f
        return self._net_view(name)

    def network_subnets(self) -> list[str]:
        """Every network's IPAM subnets, the StackHull network included."""
        if (f := self._enter("network_subnets")) is not None:
            return f
        return [p["Subnet"] for n in self.networks.values() for p in n["IPAM"]["Config"]]

    def _net_view(self, name: str) -> dict | None:
        net = self.networks.get(name)
        if net is None:
            return None
        out = copy.deepcopy(net)
        out["Containers"] = {
            c.id: {"Name": c.name, "IPv4Address": c.networks[name]["IPAddress"],
                   "IPv6Address": c.networks[name].get("GlobalIPv6Address", "")}
            for c in self.containers.values() if name in c.networks
        }  # fmt: skip
        return out

    def network_create(
        self, name: str, *, driver: str, enable_ipv6: bool, ipam: Sequence[Mapping[str, str]],
        labels: Mapping[str, str], options: Mapping[str, str] | None = None, internal: bool = False,
    ) -> dict:  # fmt: skip
        """Create a network and return its inspect dict."""
        if (f := self._enter("network_create", name=name, driver=driver, enable_ipv6=enable_ipv6,
                             ipam=[dict(p) for p in ipam], labels=dict(labels))) is not None:  # fmt: skip
            return f
        net = self._make_network(name, driver, enable_ipv6, ipam, labels, options or {})
        self.networks[name]["Internal"] = internal
        return self._net_view(name) or net

    def network_remove(self, name: str) -> None:
        """Remove a managed, unused network."""
        self._enter("network_remove", name=name)
        net = self.networks.get(name)
        if net is None:
            return
        if not managed_labels(net["Labels"]):
            raise UnmanagedRefused(f"network {name!r} is not a managed container")
        if any(name in c.networks for c in self.containers.values()):
            raise DockerError(403, f"network {name} has active endpoints")
        del self.networks[name]

    def network_connect(
        self, network: str, container: str, *, aliases: Sequence[str] = (),
        ipv4: str | None = None, ipv6: str | None = None, gw_priority: int | None = None,
    ) -> None:  # fmt: skip
        """Attach ``container`` to a network, recording the aliases and any static addresses, as Docker does."""
        self._enter("network_connect", network=network, container=container, aliases=list(aliases),
                    ipv4=ipv4, ipv6=ipv6, gw_priority=gw_priority)  # fmt: skip
        c = self._need(container)
        if network not in self.networks:
            raise DockerError(404, f"network {network} not found")
        if network in c.networks:
            raise DockerError(403, f"endpoint with name {container} already exists in network {network}")
        self._attach(c, network, list(aliases) or [container])
        if ipv4:
            c.networks[network]["IPAddress"] = ipv4
        if ipv6:
            c.networks[network]["GlobalIPv6Address"] = ipv6

    def network_disconnect(self, network: str, container: str, *, force: bool = False) -> None:
        """Detach ``container`` from a network; error as Docker does when it is not attached."""
        self._enter("network_disconnect", network=network, container=container, force=force)
        c = self._need(container)
        if network not in self.networks:
            raise DockerError(404, f"network {network} not found")
        if network not in c.networks:
            raise DockerError(403, f"container {container} is not connected to network {network}")
        del c.networks[network]

    def volume_remove(self, name: str) -> bool:
        """Remove an app's socket-proxy volume; ``compose_down`` keeps volumes, as the real ``down`` does."""
        self._enter("volume_remove", name=name)
        project = proxy_volume_project(name)
        if project is None:
            raise ValueError(f"volume {name!r} is not an app's socket-proxy volume")
        volume = self.volumes.get(name)
        if volume is None:
            return False
        if volume["Labels"].get(_PROJECT_LABEL) != project:
            raise UnmanagedRefused(f"volume {name!r} was not made by {project}")
        del self.volumes[name]
        return True

    # -- exec, logs, events, one-shots

    def exec(
        self, container: str, argv: Sequence[str], *, user: str | None = None,
        env: Mapping[str, str] | None = None, workdir: str | None = None, timeout: int = 60,
    ) -> ExecResult:  # fmt: skip
        """Run a scripted (or trivial ``echo``) command in a running managed container."""
        if (f := self._enter("exec", container=container, argv=list(argv), user=user,
                             env=sorted(env or {}), workdir=workdir)) is not None:  # fmt: skip
            return f
        c = self._managed(container)
        if c.status != "running":
            raise DockerError(409, f"container {container} is not running")
        for name, prefix, result in self._execs:
            if name == container and tuple(argv[: len(prefix)]) == prefix:
                return result
        out = " ".join(argv[1:]) + "\n" if argv and argv[0] == "echo" else ""
        return ExecResult(0, out, "")

    def exec_tty(self, container: str, argv: Sequence[str], *, user: str | None = None) -> FakeTty:
        """Start an interactive exec in a running managed container."""
        if (f := self._enter("exec_tty", container=container, argv=list(argv), user=user)) is not None:
            return f
        if self._managed(container).status != "running":
            raise DockerError(409, f"container {container} is not running")
        tty = FakeTty(container, list(argv), user)
        self.ttys.append(tty)
        return tty

    def logs(
        self, container: str, *, tail: int = 200, since: int | None = None, until: int | None = None
    ) -> list[str]:
        """Last ``tail`` lines with ``since <= time < until`` (Unix seconds)."""
        if (f := self._enter("logs", container=container, tail=tail, since=since, until=until)) is not None:
            return f
        lines = [
            line for ts, line, _ in self._need(container).lines
            if (since is None or ts >= since) and (until is None or ts < until)
        ]  # fmt: skip
        return lines[-tail:] if tail else []

    def log_stream(self, container: str, *, tail: int = 200, follow: bool = False,
                   since: int | None = None) -> FakeLogStream:  # fmt: skip
        """Open the log of a managed container: the last ``tail`` lines, then new ones if ``follow``."""
        if (f := self._enter("log_stream", container=container, tail=tail, follow=follow,
                             since=since)) is not None:  # fmt: skip
            return f
        c = self._managed(container)
        selected = [line for line in c.lines if since is None or line[0] >= since]
        chunks = [(kind, line.encode() + b"\n") for _, line, kind in selected[-tail:]] if tail else []
        stream = FakeLogStream(chunks, follow)
        self.log_streams.append((container, stream))
        return stream

    def stats(self, container: str) -> dict:
        """Return the scripted stats document (default: an idle container)."""
        if (f := self._enter("stats", container=container)) is not None:
            return f
        self._managed(container)
        doc = self._stats.get(container)
        doc = doc() if callable(doc) else copy.deepcopy(doc)
        return doc if doc is not None else {
            "cpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 0, "online_cpus": 1},
            "memory_stats": {"usage": 0, "limit": 0, "stats": {}},
        }

    def events(
        self, *, filters: Mapping[str, Any] | None = None, since: int | None = None,
        until: int | None = None,
    ) -> Iterator[dict]:  # fmt: skip
        """Yield recorded container events within the window (default filter: managed)."""
        self._enter("events", since=since, until=until)
        wanted = (filters or {"label": [f"{MANAGED_LABEL}=true"]}).get("label", [])
        for ev in list(self._events):
            attrs = ev["Actor"]["Attributes"]
            if all(attrs.get(k) == v for k, _, v in (w.partition("=") for w in wanted)) and (
                (since is None or ev["time"] >= since) and (until is None or ev["time"] < until)
            ):
                yield copy.deepcopy(ev)

    def run_oneshot(
        self, image_ref: str, argv: Sequence[str], *, network: str | None = None,
        user: str = "65534:65534", mounts: Sequence[OneshotMount] = (),
        env: Mapping[str, str] | None = None, labels: Mapping[str, str] | None = None,
        timeout: int = 30,
    ) -> OneshotResult:  # fmt: skip
        """Return the scripted result for ``image_ref`` (default: exit 0, no output)."""
        if not validate_pinned_ref(image_ref):
            raise ValueError("run_oneshot needs a digest-pinned image reference")
        if (f := self._enter("run_oneshot", image_ref=image_ref, argv=list(argv), network=network,
                             user=user, env=sorted(env or {}), labels=dict(labels or {}),
                             mounts=[(m.source, m.target, m.read_only) for m in mounts],
                             timeout=timeout)) is not None:  # fmt: skip
            return f
        if self._lego is not None and image_ref == helper_image("lego"):
            self._lego_run(list(argv), mounts, env or {})
        return self._oneshots.get(image_ref, OneshotResult(0, "", "", False))

    def start_helper(self, name: str, image: str, *, network: str | None = None,
                     mounts: Sequence[OneshotMount] = (), env: Mapping[str, str] | None = None,
                     labels: Mapping[str, str] | None = None, user: str | None = None,
                     group_add: Sequence[str] = ()) -> None:  # fmt: skip
        """Start a managed helper container (the call keeps the env's names, never its values)."""
        if self._enter("start_helper", name=name, image=image, network=network, env=sorted(env or {}),
                       labels=dict(labels or {}), user=user, group_add=list(group_add),
                       mounts=[(m.source, m.target, m.read_only) for m in mounts]) is not None:  # fmt: skip
            return
        if name in self.containers:
            raise DockerError(409, f"container name {name} is already in use")
        c = self._new(name, image, {**(labels or {}), MANAGED_LABEL: "true"}, [f"{k}={v}" for k, v in (env or {}).items()])
        if network:
            self._attach(c, network, [name])

    # -- compose

    def _fail_up(self, message: str, on_line: Any) -> ComposeResult:
        return self._result(False, [message], on_line)

    def compose_up(self, project: ProjectName, stack_dir: Path, *, on_line=None,
                   timeout: float = 0, pull_never: bool = False) -> ComposeResult:  # fmt: skip
        """Apply ``compose.yml``: create, recreate only changed services, drop orphans.

        ``pull_never`` fails when a service image is not in ``images`` (pulled or added).
        """
        self._guard(project)
        if (f := self._enter("compose_up", project=str(project), stack_dir=str(stack_dir),
                             pull_never=pull_never)) is not None:  # fmt: skip
            return f
        return self._apply(project, stack_dir, on_line, pull_never)

    def compose_recreate(self, project: ProjectName, stack_dir: Path, services: Sequence[str], *,
                         on_line=None, timeout: float = 0) -> ComposeResult:  # fmt: skip
        """``up --no-deps --force-recreate <services>``: new containers for those services, nothing else."""
        self._guard(project)
        if not services:
            raise ValueError("compose_recreate needs services")
        if (f := self._enter("compose_recreate", project=str(project), stack_dir=str(stack_dir),
                             services=list(services))) is not None:  # fmt: skip
            return f
        return self._apply(project, stack_dir, on_line, False, tuple(services))

    def _apply(self, project: ProjectName, stack_dir: Path, on_line: Any, pull_never: bool,
               force: tuple[str, ...] = (), force_all: bool = False) -> ComposeResult:  # fmt: skip
        try:
            doc = yaml.safe_load((Path(stack_dir) / "compose.yml").read_text(encoding="utf-8")) or {}
        except OSError:
            return self._fail_up("no configuration file provided: not found", on_line)
        defs = doc.get("networks") or {}

        def netname(key: str) -> tuple[str, bool]:
            d = defs.get(key) or {}
            if d.get("external"):
                return d.get("name", key), True
            return d.get("name", f"{project}_{key}"), False

        services = doc.get("services") or {}
        if pull_never:
            for spec in services.values():
                if str(spec.get("image", "")) not in self.images:
                    return self._fail_up(f"pull access denied: {spec.get('image')} not found locally", on_line)
        wiring: dict[str, list[str]] = {}
        for svc, spec in services.items():
            keys = list(spec.get("networks") or ["default"])
            wiring[svc] = [netname(k)[0] for k in keys]
            for k in keys:
                name, external = netname(k)
                if external and name not in self.networks:
                    return self._fail_up(
                        f"network {name} declared as external, but could not be found", on_line
                    )
        for svc, spec in services.items():
            owner = self.containers.get(spec.get("container_name", ""))
            if not spec.get("container_name"):
                return self._fail_up(f"service {svc}: container_name is required", on_line)
            if owner is not None and owner.project != str(project):
                return self._fail_up(f"container name {owner.name} is already in use", on_line)
        lines: list[str] = []
        for svc, spec in services.items():
            if force and svc not in force and not force_all:
                continue
            digest = hashlib.sha256(json.dumps(spec, sort_keys=True, default=str).encode()).hexdigest()
            name = spec["container_name"]
            for net in wiring[svc]:
                if net not in self.networks:
                    self._make_network(net, "bridge", False, [], {_PROJECT_LABEL: str(project)}, {})
            old = self.containers.get(name)
            if old is not None and old.svc_hash == digest and not force and not force_all:
                if old.status != "running" and (err := self._gone_ns(old)):
                    return self._fail_up(err, on_line)
                if old.status != "running":
                    old.status, old.started_at = "running", self._stamp()
                lines.append(f"Container {name}  Running")
                continue
            if old is not None:
                self._remove(old)
            labels = {str(k): str(v) for k, v in dict(spec.get("labels") or {}).items()}
            labels.update({_PROJECT_LABEL: str(project), _SERVICE_LABEL: svc})
            env = spec.get("environment") or {}
            env = [f"{k}={v}" for k, v in env.items()] if isinstance(env, dict) else list(env)
            image = str(spec.get("image", ""))
            self.images.setdefault(image, ImageSummary(image_id(image), (), (image,), "amd64"))  # compose pulls
            c = self._new(name, image, labels, env)
            c.svc_hash = digest
            mode = str(spec.get("network_mode") or "")
            if mode.startswith("container:") and (target := self.containers.get(mode.split(":", 1)[1])):
                c.joins = target.id
            for net in wiring[svc]:
                self._attach(c, net, [svc])
            lines.append(f"Container {name}  Started")
        for c in self._project(project) if not force and not force_all else ():
            if c.labels[_SERVICE_LABEL] not in services:
                self._remove(c)
                lines.append(f"Container {c.name}  Removed")
        for key, spec in (doc.get("volumes") or {}).items():  # compose makes a declared, not external, volume
            if not (spec or {}).get("external"):
                name = (spec or {}).get("name", f"{project}_{key}")
                self.volumes.setdefault(name, {"Labels": {_PROJECT_LABEL: str(project)}})
        return self._result(True, lines, on_line)

    def compose_create(self, project: ProjectName, stack_dir: Path, *, force_recreate: bool = False,
                       on_line=None, timeout: float = 0) -> ComposeResult:  # fmt: skip
        """``up --no-start``: apply the render, then leave every container that was not running stopped."""
        self._guard(project)
        if (f := self._enter("compose_create", project=str(project), stack_dir=str(stack_dir),
                             force_recreate=force_recreate)) is not None:  # fmt: skip
            return f
        was = {c.name: c.status for c in self._project(project)}
        res = self._apply(project, stack_dir, on_line, False, force_all=force_recreate)
        for c in self._project(project):
            if was.get(c.name, "exited") != "running":
                c.status = "exited"
        return res

    def compose_down(self, project: ProjectName, stack_dir: Path, *, on_line=None,
                     timeout: float = 0) -> ComposeResult:  # fmt: skip
        """Remove the project's containers and its own networks; never external ones."""
        self._guard(project)
        if (f := self._enter("compose_down", project=str(project), stack_dir=str(stack_dir))) is not None:
            return f
        lines = []
        for c in self._project(project):
            self._remove(c)
            lines.append(f"Container {c.name}  Removed")
        for name, net in list(self.networks.items()):
            if net["Labels"].get(_PROJECT_LABEL) == str(project):
                del self.networks[name]
        return self._result(True, lines, on_line)

    def pull_image(self, ref: str, *, on_line=None, timeout: float = 0) -> ComposeResult:
        """Record the pull and add the image to ``images`` (a validated, digest-pinned ref)."""
        if not validate_pinned_ref(ref):
            raise ValueError(f"image ref {ref!r} is not digest-pinned")
        if (f := self._enter("pull_image", ref=ref)) is not None:
            return f
        self.images.setdefault(ref, ImageSummary(image_id(ref), (), (ref,), "amd64"))
        return self._result(True, [], on_line)

    def compose_pull(self, project: ProjectName, stack_dir: Path, *, on_line=None,
                     timeout: float = 0) -> ComposeResult:  # fmt: skip
        """Succeed without doing anything (images are not modelled)."""
        self._guard(project)
        if (f := self._enter("compose_pull", project=str(project), stack_dir=str(stack_dir))) is not None:
            return f
        return self._result(True, [], on_line)

    def compose_restart(self, project: ProjectName, stack_dir: Path, services: Sequence[str] = (),
                        *, on_line=None, timeout: float = 0) -> ComposeResult:  # fmt: skip
        """Restart the project's containers (all, or the named services); StartedAt advances."""
        self._guard(project)
        if (f := self._enter("compose_restart", project=str(project), stack_dir=str(stack_dir),
                             services=list(services))) is not None:  # fmt: skip
            return f
        for c in self._project(project):
            if (not services or c.labels[_SERVICE_LABEL] in services) and (err := self._gone_ns(c)):
                c.status = "exited"  # Docker stopped it, then could not start it again
                return self._result(False, [f"Cannot restart container {c.id}: {err.split(': ', 1)[1]}"], on_line)
            if not services or c.labels[_SERVICE_LABEL] in services:
                self._bounce(c)
        return self._result(True, [], on_line)

    def compose_stop(self, project: ProjectName, stack_dir: Path, *, on_line=None,
                     timeout: float = 0) -> ComposeResult:  # fmt: skip
        """Stop every container of the project."""
        self._guard(project)
        if (f := self._enter("compose_stop", project=str(project), stack_dir=str(stack_dir))) is not None:
            return f
        for c in self._project(project):
            c.status = "exited"
            self._emit("die", c)
        return self._result(True, [], on_line)

    def compose_start(self, project: ProjectName, stack_dir: Path, *, on_line=None,
                      timeout: float = 0) -> ComposeResult:  # fmt: skip
        """Start every stopped container of the project; fail like Compose when a service has none."""
        self._guard(project)
        if (f := self._enter("compose_start", project=str(project), stack_dir=str(stack_dir))) is not None:
            return f
        try:
            doc = yaml.safe_load((Path(stack_dir) / "compose.yml").read_text(encoding="utf-8")) or {}
        except OSError:
            return self._fail_up("no configuration file provided: not found", on_line)
        have = {c.labels.get(_SERVICE_LABEL) for c in self._project(project)}
        for svc in doc.get("services") or {}:
            if svc not in have:
                return self._fail_up(f'service "{svc}" has no container to start', on_line)
        for c in self._project(project):
            if c.status != "running" and (err := self._gone_ns(c)):
                return self._fail_up(err, on_line)
            if c.status != "running":
                c.status, c.started_at = "running", self._stamp()
                self._emit("start", c)
        return self._result(True, [], on_line)

    def compose_ps(self, project: ProjectName, stack_dir: Path) -> list[dict]:
        """Rows shaped like ``compose ps --format json``."""
        self._guard(project)
        if (f := self._enter("compose_ps", project=str(project), stack_dir=str(stack_dir))) is not None:
            return f
        return [
            {"Name": c.name, "Service": c.labels[_SERVICE_LABEL], "State": c.status,
             "Image": c.image, "Project": str(project)}
            for c in self._project(project)
        ]  # fmt: skip

    def compose_ls(self) -> list[ProjectInfo]:
        """All projects with at least one container (including an unguarded v1 one)."""
        if (f := self._enter("compose_ls")) is not None:
            return f
        names = sorted({c.project for c in self.containers.values() if c.project})
        return [
            ProjectInfo(n, f"running({sum(c.project == n for c in self.containers.values())})", "")
            for n in names
        ]
