"""A custom WireGuard endpoint may be a hostname, resolved on save and at redeploy.

The endpoint is the shared tunnel's: it is saved by ``PUT /api/vpn`` and re-resolved when ``cs-vpn``
is reconciled; a member's own redeploy never resolves anything.
"""

from __future__ import annotations

import socket
import time
from types import SimpleNamespace

import pytest
from _panel_helpers import install

from stackhull.apps import vpn
from stackhull.core import activity
from stackhull.lifecycle import records, redeploy, shared_vpn
from stackhull.lifecycle.redeploy import LifecycleError

KEY = "wg-key-synthetic-0002"
HOST = "vpn.example.com"
IPV4 = "192.0.2.10"
TUNNEL = {
    "provider": "custom", "type": "wireguard",
    "wireguard_addresses": ["10.64.0.2/32"], "wireguard_private_key": KEY,
    "endpoint_port": 51820, "server_public_key": "A" * 43 + "=",
}  # fmt: skip


def answer(*addresses: str):
    """Return a fake ``getaddrinfo`` that answers with ``addresses``, and the list of names it saw."""
    seen: list[str] = []

    def fake(host, *args, **kwargs):
        seen.append(host)
        rows = []
        for a in addresses:
            fam = socket.AF_INET6 if ":" in a else socket.AF_INET
            sockaddr = (a, 0, 0, 0) if fam == socket.AF_INET6 else (a, 0)
            rows.append((fam, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
        return rows

    return fake, seen


@pytest.fixture
def rt(bundled):
    install(bundled, "qbittorrent")
    return bundled


@pytest.fixture
def resolve(monkeypatch):
    """Replace the one resolver seam: no test reaches a real name server."""
    fake, seen = answer(IPV4)
    monkeypatch.setattr(vpn, "_getaddrinfo", fake)
    return seen


def check(rt, body):
    """Validate ``body["vpn"]`` as a ``PUT /api/vpn`` body: the shared tunnel holds the endpoint."""
    return shared_vpn.validate(rt, dict(body["vpn"]))


def put(rt, body):
    tunnel = dict(body["vpn"])
    assert not (errs := shared_vpn.validate(rt, tunnel)), errs
    return shared_vpn.store(rt, tunnel)


def group(rt):
    return shared_vpn.group(rt)


# -- resolution ----------------------------------------------------------------------------------


def test_the_resolver_prefers_ipv4_and_strips_a_scope_suffix(monkeypatch):
    fake, _ = answer("2001:db8::1", IPV4)
    monkeypatch.setattr(vpn, "_getaddrinfo", fake)
    assert vpn.resolve_endpoint(HOST) == IPV4
    only6, _ = answer("fe80::1%eth0")
    monkeypatch.setattr(vpn, "_getaddrinfo", only6)
    assert vpn.resolve_endpoint(HOST) == "fe80::1"


def test_a_hung_resolver_gives_up_after_the_bound(monkeypatch):
    monkeypatch.setattr(vpn, "ENDPOINT_TIMEOUT_S", 0.05)
    monkeypatch.setattr(vpn, "_getaddrinfo", lambda *a, **k: time.sleep(0.5))
    started = time.monotonic()
    assert vpn.resolve_endpoint(HOST) is None
    assert time.monotonic() - started < 0.5


def test_a_hostname_is_normalised_and_an_address_is_not_one():
    assert vpn.hostname("  VPN.Example.COM. ") == HOST
    assert vpn.hostname("   ") is None and vpn.hostname(None) is None
    for not_a_name in (IPV4, "2001:db8::1", "https://vpn.example.com", "vpn.example.com/x", "vpn_example"):
        with pytest.raises(ValueError):
            vpn.hostname(not_a_name)


# -- save ----------------------------------------------------------------------------------------


def test_a_save_resolves_the_host_and_stores_both(rt, resolve):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": "VPN.Example.COM"}})
    saved = group(rt)
    assert saved["endpoint_host"] == HOST and saved["endpoint_ip"] == IPV4
    assert resolve == [HOST]


def test_the_stored_ip_is_derived_so_a_client_sent_one_is_ignored(rt, resolve):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST, "endpoint_ip": "203.0.113.9"}})
    assert group(rt)["endpoint_ip"] == IPV4


def test_a_name_that_does_not_resolve_is_refused(rt, monkeypatch):
    monkeypatch.setattr(vpn, "_getaddrinfo", lambda *a, **k: [])
    assert check(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})["vpn.endpoint_host"] == [f"{HOST} does not resolve"]
    assert records.get_app(rt.db, vpn.SHARED_ID) is None  # nothing was stored


@pytest.mark.parametrize("bad", ["https://vpn.example.com", "vpn.example.com/x", "vpn_example", "192.0.2.1", "2001:db8::1"])
def test_only_a_hostname_is_accepted_and_nothing_is_resolved(rt, resolve, bad):
    errs = check(rt, {"vpn": {**TUNNEL, "endpoint_host": bad}})
    assert "vpn.endpoint_host" in errs and resolve == []


def test_clearing_the_host_keeps_the_hand_entered_ip(rt, resolve):
    put(rt, {"vpn": {**TUNNEL, "endpoint_ip": "203.0.113.9"}})
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    assert group(rt)["endpoint_ip"] == IPV4
    put(rt, {"vpn": {"endpoint_host": None}})
    saved = group(rt)
    assert "endpoint_host" not in saved and saved["endpoint_ip"] == IPV4 and resolve == [HOST]


def test_a_named_provider_still_refuses_the_endpoint_fields(rt, resolve):
    body = {"provider": "mullvad", "type": "wireguard",
            "wireguard_addresses": ["10.64.0.2/32"], "wireguard_private_key": KEY,
            "endpoint_host": HOST}  # fmt: skip
    errs = check(rt, {"vpn": body})
    assert "custom provider" in errs["vpn.endpoint_host"][0] and resolve == []


def test_the_api_answers_422_on_the_endpoint_host_field(papi, monkeypatch):
    monkeypatch.setattr(vpn, "_getaddrinfo", lambda *a, **k: [])
    r = papi.client().put("/api/vpn", json={**TUNNEL, "endpoint_host": HOST})
    assert r.status_code == 422, r.text
    got = {".".join(e["loc"]): e["msg"] for e in r.json()["detail"]["errors"]}
    assert got["vpn.endpoint_host"] == f"{HOST} does not resolve"
    assert r.text.count(HOST) == 1  # only in the message, never echoed from the input


# -- redeploy ------------------------------------------------------------------------------------


def stored(rt):
    return records.get_app(rt.db, vpn.SHARED_ID)


def recent(rt):
    return activity.list_recent(rt.db, action="vpn.endpoint_changed")


def test_a_redeploy_stores_a_changed_ip_with_an_activity_row(rt, resolve, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    fake, _ = answer("203.0.113.9")  # the provider moved its edge
    monkeypatch.setattr(vpn, "_getaddrinfo", fake)
    redeploy._repin_endpoint(SimpleNamespace(runtime=rt, log=lambda line: None), stored(rt))
    assert group(rt)["endpoint_ip"] == "203.0.113.9" and group(rt)["endpoint_host"] == HOST
    row = recent(rt)[0]
    assert row.target == vpn.SHARED_ID
    assert row.detail["from"] == IPV4 and row.detail["to"] == "203.0.113.9" and row.detail["host"] == HOST


def test_a_failed_re_resolve_keeps_the_ip_and_warns_once(rt, resolve, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    monkeypatch.setattr(vpn, "_getaddrinfo", lambda *a, **k: [])
    lines: list[str] = []
    app = redeploy._repin_endpoint(SimpleNamespace(runtime=rt, log=lines.append), stored(rt))
    assert app.options["vpn"]["endpoint_ip"] == IPV4
    assert group(rt)["endpoint_ip"] == IPV4 and recent(rt) == []
    assert len(lines) == 1 and "did not resolve" in lines[0] and IPV4 in lines[0]


def _job(rt):
    return SimpleNamespace(runtime=rt, log=lambda line: None, step=lambda name: None, check_cancel=lambda: None)


def test_the_re_resolve_runs_before_the_tunnel_render_and_the_render_never_resolves(rt, resolve, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    install(rt, "qbittorrent", options={"vpn": {"enabled": True}})
    records.upsert_app(rt.db, vpn.SHARED_ID, options={**records.get_app(rt.db, vpn.SHARED_ID).options,
                                                      "members": ["qbittorrent"]},
                       exposure="internal", auth_mode="none")  # fmt: skip
    monkeypatch.setattr(shared_vpn, "_held", lambda: (shared_vpn.LOCK,))
    seen: list[list[str]] = []

    def stop(*args, **kwargs):
        seen.append(list(resolve))
        raise LifecycleError("stop at the render")

    monkeypatch.setattr(shared_vpn, "render_shared_vpn", stop)
    with pytest.raises(LifecycleError, match="stop at the render"):
        shared_vpn.reconcile(_job(rt), None)
    assert seen == [[HOST, HOST]]  # the save's lookup and the reconcile's re-resolve, both before the render


def test_a_members_own_redeploy_never_resolves_an_endpoint(rt, resolve, monkeypatch):
    put(rt, {"vpn": {**TUNNEL, "endpoint_host": HOST}})
    legacy = {"enabled": True, "legacy_own": {**{k: v for k, v in TUNNEL.items() if k not in vpn.SECRET_FIELDS},
                                              "endpoint_host": "old.example.com"}}  # fmt: skip
    install(rt, "qbittorrent", options={"vpn": legacy})

    def stop(*args, **kwargs):
        raise LifecycleError("stop before the render")

    monkeypatch.setattr(redeploy.alloc, "allocate_app", stop)
    with pytest.raises(LifecycleError, match="stop before the render"):
        redeploy.redeploy_app(_job(rt), "qbittorrent")
    assert resolve == [HOST]  # only the tunnel save resolved; the member's legacy endpoint is inert
    assert records.get_app(rt.db, "qbittorrent").options["vpn"] == legacy
