"""Golden tests for stalwart (WP-30 part a): its compose stack, the Host-OR router and the TCP routes."""

import difflib
import os
from pathlib import Path, PurePosixPath

import pytest
import yaml

from stackhull.apps.manifest import load_manifest
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.lifecycle.alloc import desired_binds
from stackhull.render.compose import RenderContext, render_app
from stackhull.render.traefik import AppEdge, render_edge, render_tcp

HERE = Path(__file__).parent / "stalwart"
HERE_G1 = Path(__file__).parent / "expected" / "stalwart_g1"
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"
STATE = StatePaths(PurePosixPath("/var/lib/stackhull"))  # type: ignore[arg-type]
DIGEST = "sha256:" + "a" * 64
NETWORK = {
    "v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1",
    "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1",
}  # fmt: skip
SETTINGS = Settings.model_validate({
    "network": NETWORK,
    "edge": {"domain": "example.com", "tcp_entrypoints": {"smtp": 25, "smtps": 465, "imaps": 993}},
})  # fmt: skip
MANIFEST = load_manifest(BUNDLED / "stalwart" / "app.yml")
MANIFEST_G1 = load_manifest(BUNDLED / "stalwart" / "app.g1.yml")  # D32: generation 1, Stalwart 1.x


def compose() -> bytes:
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests={"main": DIGEST}, rev=1, options={},
        binds=desired_binds(MANIFEST, {}, "domain", SETTINGS), addresses={}, exposure="domain", cert="default",
    )  # fmt: skip
    return render_app(MANIFEST, ctx, {}).compose_yaml


def edge() -> dict[str, bytes]:
    apps = [AppEdge(MANIFEST, "domain", "app")]
    out = {n: d for n, d in render_edge(SETTINGS, apps, ("172.30.0.1", 8800)).files.items() if "stalwart" in n}
    out["_tcp.yml"] = render_tcp(SETTINGS, apps)
    return out


def actual() -> dict[str, bytes]:
    return {"compose.yml": compose(), **{n.replace("/", "_"): d for n, d in edge().items()}}


def test_stalwart_golden():
    got = actual()
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        HERE.mkdir(exist_ok=True)
        for name, data in got.items():
            (HERE / name).write_bytes(data)
        return
    assert set(got) == {p.name for p in HERE.iterdir()}
    for name, data in got.items():
        want = (HERE / name).read_bytes()
        if want != data:
            diff = difflib.unified_diff(want.decode().splitlines(), data.decode().splitlines(), name, "actual", lineterm="")
            pytest.fail("\n".join(diff))


def test_the_host_rule_answers_on_every_mail_host():
    (name,) = [n for n in edge() if n.endswith("stalwart.yml") and n != "_tcp.yml"]
    rule = yaml.safe_load(edge()[name])["http"]["routers"]["app-stalwart"]["rule"]
    for label in ("stalwart", "mail", "autodiscover", "autoconfig", "mta-sts"):
        assert f"Host(`{label}.example.com`)" in rule


def test_no_443_passthrough_and_every_tcp_route_sends_proxy_v2():
    tcp = yaml.safe_load(edge()["_tcp.yml"])["tcp"]
    assert sorted(tcp["routers"]) == ["stalwart-tcp-imaps", "stalwart-tcp-smtp", "stalwart-tcp-smtps"]
    assert all(r["entryPoints"] != ["websecure"] for r in tcp["routers"].values())
    assert sorted(tcp["serversTransports"]) == ["stalwart-tcp-imaps", "stalwart-tcp-smtp", "stalwart-tcp-smtps"]
    assert all(t == {"proxyProtocol": {"version": 2}} for t in tcp["serversTransports"].values())


def test_the_stack_has_no_privilege_and_the_certs_and_hash():
    text = compose().decode()
    assert "cap_add" not in text and "sysctls" not in text and "privileged" not in text
    assert "CS_FALLBACK_ADMIN_HASH: ${CS_SECRET__ADMIN_PASSWORD_HASH:?missing}" in text
    assert "/opt/certs" in text and "/opt/stalwart" in text


def compose_g1() -> bytes:
    ctx = RenderContext(
        settings=SETTINGS, state=STATE, digests={"main": DIGEST}, rev=1, options={},
        binds=desired_binds(MANIFEST_G1, {}, "domain", SETTINGS), addresses={}, exposure="domain", cert="default",
    )  # fmt: skip
    return render_app(MANIFEST_G1, ctx, {}).compose_yaml


def test_stalwart_generation_1_golden():
    got = compose_g1()
    want_file = HERE_G1 / "compose.yml"
    if os.environ.get("HULL_UPDATE_GOLDENS") == "1":
        assert not os.environ.get("CI"), "HULL_UPDATE_GOLDENS is refused when CI is set"
        HERE_G1.mkdir(parents=True, exist_ok=True)
        want_file.write_bytes(got)
        return
    assert {p.name for p in HERE_G1.iterdir()} == {"compose.yml"}
    want = want_file.read_bytes()
    if want != got:
        diff = difflib.unified_diff(want.decode().splitlines(), got.decode().splitlines(), "compose.yml", "actual", lineterm="")
        pytest.fail(chr(10).join(diff))


def test_generation_1_has_its_own_mounts_no_fallback_hash_and_the_image_user():
    text = compose_g1().decode()
    assert "/etc/stalwart" in text and "/var/lib/stalwart" in text and "/opt/stalwart" not in text
    assert "g1/etc" in text and "g1/data" in text
    assert "CS_FALLBACK_ADMIN_HASH" not in text and "user:" not in text  # the image's own user (2000)
    assert "stalwartlabs/stalwart" in text and "v1.2.4" in text
