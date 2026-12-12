"""Static checks of the gate script and its tls-echo fixture (the gate itself needs a VM)."""

from __future__ import annotations

import ast
import ipaddress
import re
import sys
from pathlib import Path

from stackhull.apps.manifest import load_manifest
from stackhull.apps.registry import Registry

GATE = Path(__file__).resolve().parents[1] / "gate"
SCRIPT = GATE / "m3_gate.sh"
FIX_APP = GATE / "fixtures" / "apps" / "tls-echo"
FIX_IMG = GATE / "fixtures" / "images" / "tls-echo"
PIN = re.compile(r"@sha256:[0-9a-f]{64}$")


def text(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_manifest_validates():
    m = load_manifest(FIX_APP / "app.yml")
    assert m.id == "tls-echo"
    assert m.name == "TlsEcho"
    assert "certs" in m.capabilities


def test_id_is_not_bundled():
    assert "tls-echo" not in {m.id for m in Registry.load().all()}


def test_fixture_has_no_hooks():
    assert not (FIX_APP / "hooks.py").exists()
    assert not list(FIX_APP.rglob("hooks.py"))


def test_image_refs_are_local_registry():
    m = load_manifest(FIX_APP / "app.yml")
    assert m.containers.main.image.startswith("127.0.0.1:5000/")


def test_dockerfile_from_is_digest_pinned():
    froms = [ln.split()[1] for ln in text(FIX_IMG / "Dockerfile").splitlines() if ln.startswith("FROM ")]
    assert froms
    for ref in froms:
        assert PIN.search(ref), ref


def test_script_image_constants_are_pinned():
    consts = re.findall(r'^(REG_IMAGE|BASE_IMAGE|BUSYBOX_IMAGE)="([^"]+)"$', text(SCRIPT), re.M)
    assert {k for k, _ in consts} == {"REG_IMAGE", "BASE_IMAGE", "BUSYBOX_IMAGE"}
    for _, ref in consts:
        assert PIN.search(ref), ref
    base = dict(consts)["BASE_IMAGE"]
    assert text(FIX_IMG / "Dockerfile").startswith(f"FROM {base}\n")


def test_server_is_stdlib_only():
    tree = ast.parse(text(FIX_IMG / "server.py"))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0])
    std = set(sys.stdlib_module_names)
    assert mods <= std, mods - std


def test_address_literals_are_reserved():
    docs = ipaddress.ip_network("2001:db8::/32")
    lan = [ipaddress.ip_network(n) for n in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.0.2.0/24")]
    for p in (SCRIPT, FIX_APP / "app.yml", FIX_IMG / "server.py", FIX_IMG / "Dockerfile"):
        body = text(p)
        for lit in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", body):
            try:
                ip = ipaddress.ip_address(lit)
            except ValueError:
                continue
            if lit == "0.0.0.0":
                continue
            assert any(ip in n for n in lan), (p.name, lit)
        for lit in re.findall(r"(?<![\w:])[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])", body):
            try:
                ip = ipaddress.ip_address(lit)
            except ValueError:
                continue
            assert ip == ipaddress.ip_address("::1") or ip in docs or ip.is_unspecified, (p.name, lit)


def test_script_shape():
    body = text(SCRIPT)
    assert body.startswith("#!/usr/bin/env bash\n")
    assert "set -uo pipefail" in body
    assert not re.search(r"^\s*set -[a-z]*x", body, re.M)
    assert "--cleanup" in body
    assert "EXPECTED=35" in body
    assert "\r" not in body
