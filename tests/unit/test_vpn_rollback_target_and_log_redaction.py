"""A rolled-back shared tunnel takes the job's own app along; gluetun's key previews stay out of job logs."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from test_shared_vpn import MANAGED, joined, member, on_tunnel, recreate_then_fail, tunnel_id
from test_shared_vpn import srt as _srt

from stackhull.apps import vpn
from stackhull.core.redaction import MASK, redact_summary_line
from stackhull.lifecycle import health, records, shared_vpn
from stackhull.lifecycle.health import HealthGateFailed, ProbeResult
from stackhull.lifecycle.redeploy import LifecycleError

srt = _srt  # the shared-VPN runtime fixture of test_shared_vpn


def two_members(rt, ctx):
    """``a`` and ``b`` on the tunnel, each main created on ``container:cs-vpn-gluetun``."""
    for a in ("a", "b"):
        member(rt, a)
        shared_vpn.reconcile(ctx, a)
    on_tunnel(rt, "a")
    on_tunnel(rt, "b")
    assert shared_vpn.deployed(rt) == ["a", "b"]


def new_port(rt, app_id, host_port=18081):
    """A changed main port: the member's next job re-renders ``cs-vpn``."""
    rt.db.connection().execute(
        "INSERT INTO ports(app_id, container, container_port, proto, family, host_ip, host_port, created_at)"
        f" VALUES ('{app_id}', 'main', 8081, 'tcp', 'v4', '0.0.0.0', {host_port}, 'x')")  # fmt: skip
    rt.db.connection().commit()


def unhealthy_once(rt, monkeypatch):
    """The VM failure: the re-rendered gluetun goes unhealthy; the restored one is healthy again."""
    up, box = rt.docker.compose_up, {"armed": True}

    def compose_up(project, stack_dir, **kw):
        res = up(project, stack_dir, **kw)
        if str(project) == "cs-vpn" and res.ok:
            rt.docker.set_health(vpn.SHARED_CONTAINER, "unhealthy" if box.pop("armed", False) else "healthy")
        return res

    monkeypatch.setattr(rt.docker, "compose_up", compose_up)


@pytest.mark.parametrize("fail", [recreate_then_fail, unhealthy_once], ids=["up-fails", "health-gate-fails"])
def test_a_rollback_moves_the_jobs_own_member_onto_the_restored_tunnel(srt, monkeypatch, fail):
    ctx = StubCtx(srt)
    two_members(srt, ctx)
    new_port(srt, "b")  # b's own job re-renders cs-vpn (the VM's paperless/trawl redeploy)
    fail(srt, monkeypatch)
    with pytest.raises((LifecycleError, HealthGateFailed)):
        shared_vpn.reconcile(ctx, "b")
    live = tunnel_id(srt)
    for a in ("a", "b"):  # before the fix, b stayed on the replaced gluetun's id with only `lo`
        assert joined(srt, a) == f"container:{live}", a
        assert srt.docker.inspect_container(f"cs-{a}")["State"]["Running"], a
        assert not health.namespace_gone(srt, a), a
    assert shared_vpn.deployed(srt) == ["a", "b"]
    assert not any("warning" in line for line in ctx.lines)


def test_a_rolled_back_leaver_whose_stack_left_the_tunnel_is_stopped_not_recreated_off_it(srt, monkeypatch):
    ctx = StubCtx(srt)
    two_members(srt, ctx)
    member(srt, "b", {"enabled": False})  # b turns its VPN off; its job writes that stack before cs-vpn moves
    stack = srt.paths.stacks / "b"
    (stack / "compose.yml").write_text(yaml.safe_dump({"services": {"b": {
        "container_name": "cs-b", "image": "example.com/app:1", "labels": MANAGED}}}))  # fmt: skip
    recreate_then_fail(srt, monkeypatch)
    srt.docker.calls.clear()
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b")  # a leave: b is no longer a member
    assert shared_vpn.deployed(srt) == ["a", "b"]  # the restored record still carries b
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}"
    assert not srt.docker.inspect_container("cs-b")["State"]["Running"]  # fail closed: no plain net until its own job
    assert ("compose_recreate", ["b"]) not in [(c.method, c.args.get("services")) for c in srt.docker.calls]
    assert any(line.startswith("b: left stopped: its render left the shared VPN") for line in ctx.lines)
    assert records.wants_running(srt.db, "b")


def test_a_rollback_never_restarts_a_member_that_is_being_removed(srt, monkeypatch):
    ctx = StubCtx(srt)
    two_members(srt, ctx)
    records.set_desired_state(srt.db, "b", "stopped")  # remove_app: down, then stopped, then the reconcile
    srt.docker.containers["cs-b"].status = "exited"
    recreate_then_fail(srt, monkeypatch)
    srt.docker.calls.clear()
    with pytest.raises(LifecycleError):
        shared_vpn.reconcile(ctx, "b", leaving=True)
    assert ("compose_recreate", ["b"]) not in [(c.method, c.args.get("services")) for c in srt.docker.calls]
    assert joined(srt, "a") == f"container:{tunnel_id(srt)}"


def test_an_unreadable_member_stack_counts_as_off_the_tunnel(srt):
    assert shared_vpn._stack_on_shared(srt, "nope") is False
    stack = srt.paths.stacks / "a"
    stack.mkdir(parents=True, exist_ok=True)
    (stack / "compose.yml").write_text("services: [")
    assert shared_vpn._stack_on_shared(srt, "a") is False
    (stack / "compose.yml").write_text(yaml.safe_dump({"services": {"a": {"network_mode": "container:cs-vpn-gluetun"}}}))
    assert shared_vpn._stack_on_shared(srt, "a") is True


# --- C: gluetun's settings summary in the health gate's log tail -------------------------------------

B, L = "├──", "└──"  # gotree's branch glyphs; built here so the source stays ASCII
PREVIEWS = ("wO...0=", "kP...q=", "s5...t5", "u1...r9", "c3...d4", "ab...cd", "ee...ff", "gg...hh")
SYNTHETIC_GLUETUN_LOG = [
    "2026-11-12T10:00:00Z INFO Settings summary:",
    f"{B} VPN settings:",
    f"|   {B} VPN provider settings:",
    "|   |   " + B + " Name: custom",
    f"|   {B} Wireguard settings:",
    f"|   |   {B} Private key: {PREVIEWS[0]}",
    f"|   |   {B} Pre-shared key: {PREVIEWS[1]}",
    f"|   |   {B} Interface addresses:",
    f"|   |   |   {L} 10.2.0.2/32",
    f"|   |   {B} Server public key: srvpub=",
    f"|   {B} OpenVPN settings:",
    f"|   |   {B} User: {PREVIEWS[3]}",
    f"|   |   {B} Password: {PREVIEWS[2]}",
    f"|   |   {B} Client key: {PREVIEWS[4]}",
    f"|   |   {L} Encrypted key: {PREVIEWS[6]} (key passhrapse {PREVIEWS[7]})",
    f"{B} Public IP settings:",
    f"|   {L} IP data API: ipinfo (token {PREVIEWS[5]})",
    "2026-11-12T10:00:01Z ERROR adding outbound subnet to routes: no route to host",
]


def test_the_gate_log_tail_masks_gluetuns_key_previews_and_keeps_the_rest():
    lines: list[str] = []
    docker = SimpleNamespace(logs=lambda name, tail: list(SYNTHETIC_GLUETUN_LOG))
    ctx = SimpleNamespace(runtime=SimpleNamespace(docker=docker), log=lines.append)
    with pytest.raises(HealthGateFailed, match="unhealthy"):
        health._fail(ctx, ProbeResult(False, "docker health unhealthy", vpn.SHARED_CONTAINER))
    text = "\n".join(lines)
    assert not [p for p in PREVIEWS if p in text]
    for label in ("Private key", "Pre-shared key", "User", "Password", "Client key", "Encrypted key"):
        assert f"{label}: {MASK}" in text, label
    assert f"(token {MASK})" in text
    # what an operator debugs a tunnel with is kept: the public key, the addresses, gluetun's own errors
    assert "Server public key: srvpub=" in text and "10.2.0.2/32" in text and "no route to host" in text
    assert len(lines) == len(SYNTHETIC_GLUETUN_LOG) + 2  # the reason and the header, then one line per line


def test_an_ordinary_log_line_is_left_alone():
    for line in ("redis: ready to accept connections", "hello Private key: is a phrase", "Name: custom"):
        assert redact_summary_line(line) == line


@pytest.mark.parametrize("label", ["Private_key", "API key", "Key", "Passphrase", "Key passphrase", "Password",
                                   "Secret", "Client secret", "Token", "Auth tokens", "Wireguard PSK",
                                   "PrivateKey", "ApiKey", "API_KEY", "APIKEY", "clientSecret", "Public key password",
                                   "Publicity token", "Republic key"])  # camel case and the public exemption
@pytest.mark.parametrize("glyph", [B, L, "|--", "`--"])
def test_an_unlisted_credential_label_in_the_tree_is_masked(label, glyph):
    """The fallback: a label the explicit list does not name still has its value masked inside the tree."""
    got = redact_summary_line(f"|   |   {glyph} {label}: zz...99")
    assert got == f"|   |   {glyph} {label}: {MASK}"


@pytest.mark.parametrize("line", [
    f"|   |   {B} Server public key: srvpub=",  # a public key is not secret
    f"|   {B} Public key: pub=",
    f"|   {B} PublicKey: pub=",  # camel case too
    f"|   {B} Server_public_key: pub=",
    f"|   {B} Keyboard layout: us",  # camel or not, "key" only as a whole word
    f"|   |   {B} Keep-alive interval: 25s",  # "key" only as a whole word
    f"|   {B} Monkey business: on",
    f"|   {B} Wireguard settings:",  # a header has no value
    "Token: plain line outside the tree",  # no branch glyph: not the settings tree
    "2026-11-12T10:00:01Z ERROR the token endpoint answered: 500",
])
def test_the_fallback_leaves_public_keys_and_lines_outside_the_tree_alone(line):
    assert redact_summary_line(line) == line
