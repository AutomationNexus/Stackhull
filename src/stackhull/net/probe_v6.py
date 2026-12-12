"""The doctor IPv6 probe: a real egress test in a musl and a glibc container (RISKS R5)."""

from __future__ import annotations

import json
import logging
import re
import socket
from dataclasses import dataclass
from typing import Any

from stackhull.core.checks import CheckContext, CheckResult, register_check
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.docker.images import helper_image
from stackhull.net.ipam import ULA_WARNING

log = logging.getLogger(__name__)

PROBE_LABEL = "io.stackhull.probe"
LIBCS = ("musl", "glibc")
TIMEOUT_S = 30
# A large public dual-stack endpoint (A and AAAA records, TCP 443); override with
# ``network.probe_target`` (``host:port``).
DEFAULT_PROBE_TARGET = "www.google.com:443"

# Passed to ``python3 -c`` with the target host and port as argv. It prints ONE JSON line and
# never a resolved address (doctor output must not carry public IPs).
PROBE_SCRIPT = """
import glob, json, platform, socket, sys
host, port = sys.argv[1], int(sys.argv[2])
if glob.glob("/lib/ld-musl-*"):
    libc = "musl"
else:
    libc = "glibc" if platform.libc_ver()[0] == "glibc" else "unknown"
out = {"libc": libc, "first_family": None, "v6_addrs": 0, "v4_addrs": 0,
       "egress": False, "egress_v4": False, "error": None}

def connect(family, addr):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(addr)
        return True
    except OSError:
        return False
    finally:
        s.close()

try:
    res = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    six = [r for r in res if r[0] == socket.AF_INET6]
    four = [r for r in res if r[0] == socket.AF_INET]
    out["first_family"] = "v6" if res[0][0] == socket.AF_INET6 else "v4"
    out["v6_addrs"], out["v4_addrs"] = len(six), len(four)
    out["egress"] = bool(six) and connect(socket.AF_INET6, six[0][4])
    out["egress_v4"] = bool(four) and connect(socket.AF_INET, four[0][4])
except Exception as exc:
    out["error"] = type(exc).__name__
print(json.dumps(out))
"""

_KEYS = {"libc": str, "v6_addrs": int, "v4_addrs": int, "egress": bool, "egress_v4": bool}
_ERROR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,59}")
_TARGET = re.compile(r"[A-Za-z0-9.-]{1,253}:\d{1,5}")


@dataclass(frozen=True)
class ProbeRun:
    """One probe container's outcome (``output`` is the parsed, whitelisted JSON line)."""

    libc: str
    image: str
    skipped: bool = False
    exit_code: int | None = None
    timed_out: bool = False
    output: dict[str, Any] | None = None
    reason: str | None = None


def parse_probe_output(stdout: str) -> dict[str, Any] | None:
    """Return the probe's JSON line keeping only known keys, or ``None`` if unusable."""
    for line in reversed(stdout.strip().splitlines()):
        try:
            raw = json.loads(line)
        except ValueError:
            continue
        if not isinstance(raw, dict) or any(not isinstance(raw.get(k), t) for k, t in _KEYS.items()):
            continue
        family = raw.get("first_family")
        if family not in ("v4", "v6", None):
            continue
        err = raw.get("error")
        if err is not None and not (isinstance(err, str) and _ERROR.fullmatch(err)):
            err = "invalid"  # only an exception class name is accepted, never free text
        return {**{k: raw[k] for k in _KEYS}, "first_family": family, "error": err}
    return None


def run_probe(docker: Any, libc: str, settings: Any) -> ProbeRun:
    """Run the ``libc`` probe on the default network; with v6 off no container starts."""
    image = helper_image(f"probe-{libc}")
    net = settings.network
    if net.v6_mode == "off":
        return ProbeRun(libc, image, skipped=True)
    target = net.probe_target or DEFAULT_PROBE_TARGET
    if _TARGET.fullmatch(target) is None:
        return ProbeRun(libc, image, reason="network.probe_target must be host:port")
    host, _, port = target.rpartition(":")
    res = docker.run_oneshot(
        image,
        ["python3", "-c", PROBE_SCRIPT, host, port],
        network=net.name,
        labels={MANAGED_LABEL: "true", PROBE_LABEL: "ipv6"},
        timeout=TIMEOUT_S,
    )
    return ProbeRun(
        libc, image, exit_code=res.exit_code, timed_out=res.timed_out,
        output=parse_probe_output(res.stdout),
    )  # fmt: skip


def host_v6_egress(target: str | None) -> bool:
    """Return whether this host itself can open a TCP connection to ``target`` over IPv6."""
    target = target or DEFAULT_PROBE_TARGET
    if _TARGET.fullmatch(target) is None:
        return False
    host, _, port = target.rpartition(":")
    try:
        infos = socket.getaddrinfo(host, int(port), socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        try:
            sock.connect(infos[0][4])
        except OSError:
            return False
    return True


def classify(run: ProbeRun, v6_mode: str, host_egress: bool | None = None) -> CheckResult:
    """Map a probe run to the ``ipv6.probe.<libc>`` check result (table in WP-06).

    ``host_egress`` is the host's own IPv6 egress (``None`` when not tested); it only matters when the
    container has none, to tell a host without IPv6 from a broken container path.
    """
    cid = f"ipv6.probe.{run.libc}"
    out = run.output or {}
    data: dict[str, Any] = {
        "libc": out.get("libc"), "egress": out.get("egress"), "egress_v4": out.get("egress_v4"),
        "first_family": out.get("first_family"), "image_digest": run.image.partition("@")[2],
    }  # fmt: skip
    if run.skipped or v6_mode == "off":
        return CheckResult(cid, "ok", "IPv6 is off; probe skipped", data={**data, "skipped": True})

    def fail(summary: str, hint: str | None = None) -> CheckResult:
        return CheckResult(cid, "fail", summary, hint, data)

    if run.reason or run.timed_out or run.exit_code != 0 or run.output is None:
        why = run.reason or (
            "timed out" if run.timed_out
            else f"exit code {run.exit_code}" if run.exit_code != 0
            else "no parseable output"
        )  # fmt: skip
        return fail(f"probe failed: {why}")
    if out["libc"] != run.libc:
        return fail(f"probe image is not {run.libc}", "the probe image pin table is wrong")
    if out["v6_addrs"] == 0:
        return CheckResult(cid, "warn", "probe target has no AAAA record; set network.probe_target",
                           "network.probe_target", data)  # fmt: skip
    if not out["egress"]:
        if host_egress is False:
            return CheckResult(
                cid, "warn", "this host has no IPv6 egress, so containers cannot have it either",
                "to turn container IPv6 off run `cs setup --v6-mode off`, or fix the host's IPv6", data,
            )
        hint = (
            "the prefix does not route back to the host; add the return route"
            if v6_mode == "routed"
            else "check the v6 masquerade rule for the subnet (ip6tables/nft nat POSTROUTING)"
        )
        return fail("IPv6 egress failed from a container", hint)
    if out["first_family"] == "v4":
        if v6_mode == "ula":
            return CheckResult(cid, "ok", f"IPv6 egress works; {ULA_WARNING}", data=data)
        return CheckResult(cid, "warn", "IPv6 egress works but containers prefer IPv4 (RFC 6724)",
                           "preferring IPv4 is harmless: see ipv6.probe in docs/troubleshooting.md", data)  # fmt: skip
    return CheckResult(cid, "ok", "IPv6 egress works and IPv6 is preferred", data=data)


def _check(libc: str):
    def run(ctx: CheckContext) -> CheckResult:
        net = ctx.settings.network
        if net.v6_mode != "off" and ctx.docker.network_inspect(net.name) is None:
            return CheckResult(f"ipv6.probe.{libc}", "warn", "skipped: the network does not exist",
                               "cs setup", {"skipped": True})  # fmt: skip
        run = run_probe(ctx.docker, libc, ctx.settings)
        out = run.output or {}
        host = None
        if net.v6_mode != "off" and not run.skipped and out.get("v6_addrs") and out.get("egress") is False:
            host = host_v6_egress(net.probe_target)  # only a failing container path needs the host's answer
        return classify(run, net.v6_mode, host)

    return run


for _i, _libc in enumerate(LIBCS):
    register_check(f"ipv6.probe.{_libc}", _check(_libc), order=40 + _i, phases=["doctor"])
