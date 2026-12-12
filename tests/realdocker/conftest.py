"""Fixtures of the real-Docker suite: a ``hullrd-`` lab on the daemon, removed in teardown.

Rules every fixture keeps (they mirror how the 2026-12-01 WSL experiments were run):

- every network, container, compose project and volume is named ``hullrd-...`` and removed when its test ends;
  nothing else on the daemon is ever touched (the host may run its own containers and a ``stackhull``
  network). A session preflight refuses to start while any ``hullrd-`` object is left over, and the session ends
  by asserting none is left.
- every object also carries the ``io.hullrd.test=1`` label (Compose services included), and teardown sweeps by
  that label as well as by the ``hullrd-`` prefix; each cleanup step is isolated, so one failed or hung step never
  skips the rest.
- the lab's Docker networks come from 10.220.0.0/16 and fd00:220::/48: outside CS's own 10.89-10.99 stack range (so
  a CS install on the same daemon can never collide with the lab) and outside the experiments' 10.211 nets. The
  preflight refuses to start when any existing network overlaps the pool. (The never-handshaking WireGuard tunnel's
  ``10.99.0.2/32`` in ``lab.py`` is not a Docker network: it lives only on gluetun's wg interface, inside its own
  namespace.)
- images are read from the production pin table (``docker.images.helper_image``), never typed in here: the
  ``probe-musl`` python/alpine probe for every stand-in container, and gluetun's pin for the VPN test.
"""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import time
import warnings
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from realdocker._guard import ENV, skip_reason

PREFIX = "hullrd-"
POOL4 = ipaddress.ip_network("10.220.0.0/16")
POOL6 = ipaddress.ip_network("fd00:220::/48")
LABEL = "io.hullrd.test=1"  # marks every object the lab makes (never CS's managed label)
LABEL_KEY, LABEL_VALUE = LABEL.split("=", 1)
PROBE = "/hullrd/probe.py"
HERE = Path(__file__).resolve().parent


def pytest_report_header(config):
    """Print whether the suite runs, or why it is skipped, in pytest's header.

    ``-q`` hides the header; ``-rs`` lists the skip reasons in the summary instead (the runner script passes it).
    """
    why = skip_reason()
    return f"realdocker: {'RUNNING on the local daemon' if why is None else 'skipped: ' + why}"


def docker(*args: str, check: bool = True, timeout: float = 180, env: dict[str, str] | None = None,
           ) -> subprocess.CompletedProcess[str]:  # fmt: skip
    """Run the docker CLI; a failure raises with its stderr (never an env value: none is passed on argv)."""
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False, env=env)
    if check and p.returncode != 0:
        raise AssertionError(f"docker {' '.join(args[:3])} ... failed ({p.returncode}): {p.stderr.strip()[-800:]}")
    return p


def leftovers() -> list[str]:
    """Every ``hullrd-`` (exact prefix, not docker's substring filter) or ``LABEL``-labelled container, network, volume."""
    out: set[str] = set()
    for kind, argv, fmt in (("container", ("ps", "-a"), "{{.Names}}"), ("network", ("network", "ls"), "{{.Name}}"),
                            ("volume", ("volume", "ls"), "{{.Name}}")):  # fmt: skip
        out |= {f"{kind} {n}" for n in docker(*argv, "--format", fmt).stdout.split() if n.startswith(PREFIX)}
        out |= {f"{kind} {n}" for n in docker(*argv, "--filter", f"label={LABEL}", "--format", fmt).stdout.split()}
    return sorted(out)


def _attempt(errors: list[str], what: str, fn: Callable[[], object]) -> None:
    """Run one cleanup step; record a failure (a timeout included) instead of letting it skip the next steps."""
    try:
        fn()
    except Exception as exc:  # teardown must reach every step
        errors.append(f"{what}: {type(exc).__name__}: {str(exc)[-300:]}")


def sweep(errors: list[str]) -> None:
    """Remove every leftover: containers first (they hold networks), then networks and volumes."""
    items: list[str] = []
    _attempt(errors, "list leftovers", lambda: items.extend(leftovers()))
    for want in (("container",), ("network", "volume")):
        for item in items:
            kind, name = item.split(" ", 1)
            if kind not in want:
                continue
            argv = ("rm", "-f", "-v", name) if kind == "container" else (kind, "rm", name)
            _attempt(errors, f"remove {item}", lambda argv=argv: docker(*argv, timeout=120))  # a failure is recorded


def _pool_overlaps() -> list[str]:
    ids = docker("network", "ls", "-q").stdout.split()
    if not ids:
        return []
    hits = []
    for net in json.loads(docker("network", "inspect", *ids).stdout):
        for c in (net.get("IPAM") or {}).get("Config") or []:
            try:
                sub = ipaddress.ip_network(c.get("Subnet") or "", strict=False)
            except ValueError:
                continue
            pool = POOL4 if sub.version == 4 else POOL6
            if sub.overlaps(pool):
                hits.append(f"{net['Name']} {sub}")
    return hits


@dataclass
class Net:
    """One lab network: dual-stack bridge ``10.220.<n>.0/24`` + ``fd00:220:0:<n>::/80``."""

    name: str
    v4: str
    v6: str | None
    gw4: str
    gw6: str | None


@dataclass
class Ctr:
    """One lab container; addresses are read live (a recreate changes them)."""

    name: str

    def inspect(self) -> dict[str, Any]:
        return json.loads(docker("inspect", self.name).stdout)[0]

    def endpoint(self, net: Net | str) -> dict[str, Any] | None:
        nets = self.inspect()["NetworkSettings"]["Networks"] or {}
        return nets.get(net if isinstance(net, str) else net.name)

    def ip4(self, net: Net) -> str:
        ep = self.endpoint(net)
        assert ep and ep["IPAddress"], f"{self.name} has no IPv4 address on {net.name}"
        return ep["IPAddress"]

    def ip6(self, net: Net) -> str:
        ep = self.endpoint(net)
        assert ep and ep["GlobalIPv6Address"], f"{self.name} has no IPv6 address on {net.name}"
        return ep["GlobalIPv6Address"]

    def id(self) -> str:
        return self.inspect()["Id"]


@dataclass
class Lab:
    """Creates ``hullrd-`` objects on the daemon and removes exactly those (plus any ``hullrd-`` straggler)."""

    tmp: Path
    images: dict[str, str]
    counter: list[int]
    nets: list[str] = field(default_factory=list)
    ctrs: list[str] = field(default_factory=list)
    projects: list[tuple[str, Path]] = field(default_factory=list)

    # -- networks

    def net(self, name: str, *, v6: bool = True) -> Net:
        assert name.startswith(PREFIX), name
        self.counter[0] += 1
        n = self.counter[0]
        assert n < 255, "lab subnet pool exhausted"
        v4, gw4 = f"10.220.{n}.0/24", f"10.220.{n}.1"
        args = ["network", "create", "--driver", "bridge", "--label", LABEL, "--subnet", v4, "--gateway", gw4]
        sub6 = gw6 = None
        if v6:
            sub6, gw6 = f"fd00:220:0:{n:x}::/80", f"fd00:220:0:{n:x}::1"
            args += ["--ipv6", "--subnet", sub6, "--gateway", gw6]
        self.nets.append(name)
        docker(*args, name)
        return Net(name, v4, sub6, gw4, gw6)

    # -- containers

    def run(self, name: str, nets: list[tuple[Net, list[str]]], *, serve: tuple[int, ...] = (8080,),
            cmd: list[str] | None = None, gw: dict[str, int] | None = None, publish: Sequence[str] = (),
            network_mode: str | None = None) -> Ctr:  # fmt: skip
        """Start a probe container on ``nets`` (aliases per net, optional ``gw-priority``) serving ``serve``."""
        assert name.startswith(PREFIX), name
        args = ["run", "-d", "--name", name, "--label", LABEL, "--cap-add", "NET_ADMIN",
                "-e", f"HULLRD_NAME={name}", "-v", f"{self.tmp / 'probe.py'}:{PROBE}:ro"]  # fmt: skip
        if network_mode:
            args += ["--network", network_mode]
        else:
            args += ["--hostname", name]
            for net, aliases in nets:
                spec = f"name={net.name}" + "".join(f",alias={a}" for a in aliases)
                if gw and net.name in gw:
                    spec += f",gw-priority={gw[net.name]}"
                args += ["--network", spec]
        for p in publish:
            args += ["-p", p]
        self.ctrs.append(name)
        docker(*args, self.images["probe"], "python", PROBE, *(cmd or ["serve", *map(str, serve)]))
        self.wait_running(name)
        return Ctr(name)

    def wait_running(self, name: str, timeout: float = 60, *, min_ready: int = 1) -> None:
        """Wait until the probe in ``name`` printed its readiness line (``{"serving": ...}`` / ``{"proxy": ...}``).

        The probe prints it only after every listener is bound, so a container that is merely ``Running`` (python
        still starting) never counts as ready. ``docker logs`` keeps the lines of earlier starts, so after a restart
        pass ``min_ready`` = the count before it plus one.
        """
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            st = json.loads(docker("inspect", name).stdout)[0]["State"]
            if st["Running"] and _ready(docker("logs", name, check=False).stdout) >= min_ready:
                return
            if st["Status"] in ("exited", "dead"):
                logs = docker("logs", "--tail", "20", name, check=False)
                raise AssertionError(f"{name} exited: {logs.stdout[-800:]} {logs.stderr[-800:]}")
            time.sleep(0.3)
        raise AssertionError(f"{name} did not print its readiness line within {timeout}s")

    def restart(self, name: str) -> None:
        """``docker restart`` a probe container and wait for the readiness line of the NEW start."""
        seen = _ready(docker("logs", name, check=False).stdout)
        docker("restart", name)
        self.wait_running(name, min_ready=seen + 1)

    def compose(self, project: str, doc: dict[str, Any], *args: str, env: dict[str, str] | None = None) -> None:
        """Write ``doc`` as ``<tmp>/<project>/compose.yml`` and run ``docker compose -p <project> <args>``."""
        assert project.startswith(PREFIX), project
        d = self.tmp / project
        d.mkdir(exist_ok=True)
        f = d / "compose.yml"
        if (project, f) not in self.projects:
            self.projects.append((project, f))
        for svc in doc.get("services", {}).values():
            svc.setdefault("labels", {})[LABEL_KEY] = LABEL_VALUE
            if svc.get("container_name"):
                assert svc["container_name"].startswith(PREFIX), svc["container_name"]
                if svc["container_name"] not in self.ctrs:
                    self.ctrs.append(svc["container_name"])
        f.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        docker("compose", "-p", project, "-f", str(f), *args, env=env)

    # -- probes

    def exec(self, ctr: str, *argv: str, check: bool = True, timeout: float = 120) -> str:
        return docker("exec", ctr, *argv, check=check, timeout=timeout).stdout

    def check(self, ctr: str, targets: list[str], timeout: float = 3.0) -> dict[str, dict[str, Any]]:
        """Connect from ``ctr`` to every ``host:port`` (``[v6]:port``) at once; ``{target: result}``."""
        out = json.loads(self.exec(ctr, "python", PROBE, "check", str(timeout), *targets))
        return {r["target"]: r for r in out}

    def resolve(self, ctr: str, name: str) -> dict[str, Any]:
        return json.loads(self.exec(ctr, "python", PROBE, "resolve", name))

    def flush_neigh(self, *ctrs: str) -> None:
        """Empty the IPv6 neighbour caches, so the next v6 connect needs neighbour discovery (cold ND)."""
        for c in ctrs:
            self.exec(c, "ip", "-6", "neigh", "flush", "all")

    # -- teardown

    def teardown(self) -> list[str]:
        """Remove everything this lab made, then any ``hullrd-``/labelled straggler; return the failed steps."""
        errors: list[str] = []
        for project, f in reversed(self.projects):
            _attempt(errors, f"compose down {project}", lambda project=project, f=f: docker(
                "compose", "-p", project, "-f", str(f), "down", "-v", "--remove-orphans", "--timeout", "2",
                check=False, timeout=300))
        for c in reversed(self.ctrs):
            _attempt(errors, f"rm {c}", lambda c=c: docker("rm", "-f", "-v", c, check=False, timeout=120))
        for n in reversed(self.nets):
            _attempt(errors, f"network rm {n}", lambda n=n: docker("network", "rm", n, check=False, timeout=120))
        sweep(errors)
        return errors


def _ready(logs: str) -> int:
    """How many readiness lines (``{"serving": [...]}`` / ``{"proxy": port}``) the probe printed in ``logs``."""
    n = 0
    for line in logs.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        n += isinstance(doc, dict) and ("serving" in doc or "proxy" in doc)
    return n


def v6(addr: str, port: int) -> str:
    return f"[{addr}]:{port}"


def v4(addr: str, port: int) -> str:
    return f"{addr}:{port}"


@pytest.fixture(scope="session")
def rd_session(tmp_path_factory):
    """Preflight once: no ``hullrd-`` leftovers, no pool overlap, images present; assert nothing is left at the end."""
    if (why := skip_reason()) is not None:
        if os.environ.get(ENV) == "1":  # asked for explicitly: a refusal must not read as a green, all-skipped gate
            pytest.fail(f"{ENV}=1 but the real-Docker suite cannot run: {why}", pytrace=False)
        pytest.skip(why)
    from stackhull.apps import vpn
    from stackhull.docker.images import helper_image

    left = leftovers()
    assert not left, f"hullrd- leftovers from an earlier run, remove them first: {left}"
    overlap = _pool_overlaps()
    assert not overlap, f"existing networks overlap the lab pool {POOL4}/{POOL6}: {overlap}"
    images = {"probe": helper_image("probe-musl"), "gluetun": helper_image(vpn.GLUETUN)}
    for ref in images.values():
        if docker("image", "inspect", ref, check=False).returncode != 0:
            docker("pull", ref, timeout=900)
    tmp = tmp_path_factory.mktemp("hullrd")
    shutil.copy(HERE / "probe.py", tmp / "probe.py")
    (tmp / "probe.py").chmod(0o644)
    yield {"tmp": tmp, "images": images, "counter": [0]}
    left = leftovers()
    if left:  # remove them anyway, so the next run's preflight starts clean, then fail loudly
        errors: list[str] = []
        sweep(errors)
        raise AssertionError(f"hullrd- objects left after the run (now swept, errors: {errors}): {left}")


@pytest.fixture
def lab(rd_session, tmp_path):
    """A per-test lab; every object it made is removed when the test ends, pass or fail."""
    tmp = tmp_path / "lab"
    tmp.mkdir()
    shutil.copy(rd_session["tmp"] / "probe.py", tmp / "probe.py")
    (tmp / "probe.py").chmod(0o644)
    tmp.chmod(0o755)
    box = Lab(tmp, rd_session["images"], rd_session["counter"])
    try:
        yield box
    finally:
        errors = box.teardown()
        if errors:
            warnings.warn(f"realdocker teardown steps failed: {errors}", stacklevel=1)
