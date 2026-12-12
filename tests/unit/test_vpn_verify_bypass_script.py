"""The forced-connect probe script really runs; an empty skip list skips no interface.

The other verify tests stub ``_ns``, so the script itself never ran. On the gate host every sidecar row read
"the bypass probe could not run": ``"".split(",")`` gave ``("",)`` and every interface name starts with "".
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys

import pytest

from stackhull.net import vpn_verify

pytestmark = pytest.mark.skipif(not hasattr(socket, "if_nameindex"), reason="needs socket.if_nameindex")


def run(skip: str) -> dict:
    out = subprocess.run(
        [sys.executable, "-c", vpn_verify._BYPASS_SCRIPT, json.dumps([]), "1", skip],
        capture_output=True, text=True, timeout=30, check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def names() -> list[str]:
    return [n for _, n in socket.if_nameindex() if n != "lo"]


def test_an_empty_skip_list_keeps_every_interface():
    got = run("")
    assert got == {"ifaces": len(names()), "hit": 0, "err": 0}


def test_the_tunnel_skip_list_drops_only_tunnel_interfaces():
    want = [n for n in names() if not n.startswith(vpn_verify.TUNNEL_DEVS)]
    assert run(",".join(vpn_verify.TUNNEL_DEVS))["ifaces"] == len(want)
