"""qBittorrent ``configure`` turns automatic torrent management on, and only when it is off."""

from __future__ import annotations

from types import SimpleNamespace

from fakes.qbittorrent import FakeQbit
from _hook_helpers import make_ctx

from stackhull.apps.qbittorrent import hooks as qbit_hooks


def _qbit(prefs):
    qb = FakeQbit(("u", "p"))
    qb.prefs.update(prefs)
    return qb


def _run_configure(qb):
    ctx, _ = make_ctx()
    ctx.settings = SimpleNamespace(categories=(), subnets=())
    ctx.secrets = SimpleNamespace(get=lambda n: SimpleNamespace(reveal=lambda: "u" if "user" in n else "p"))
    ctx.http = SimpleNamespace(
        request=lambda m, p, **kw: _resp(qb.handle(m, p, {}, kw.get("data", "").encode())),
        get=lambda p: _resp(qb.handle("GET", p, {"Cookie": "SID=sid1"}, b"")),
        post=lambda p, **kw: _resp(qb.handle("POST", p, {"Cookie": "SID=sid1"}, kw.get("data", "").encode())),
    )
    qbit_hooks.configure(ctx)


def _resp(t):
    import json

    status, _, body = t
    return SimpleNamespace(status=status, text=body.decode(), json=lambda: json.loads(body or b"null"))


def test_configure_turns_automatic_torrent_management_on_once():
    qb = _qbit({"auto_tmm_enabled": False})
    _run_configure(qb)
    assert qb.prefs["auto_tmm_enabled"] is True and qb.writes == 1


def test_configure_leaves_tmm_alone_when_already_on():
    qb = _qbit({"auto_tmm_enabled": True})
    _run_configure(qb)
    assert qb.writes == 0


def test_configure_never_writes_an_interface_or_address_preference():
    """qBittorrent stays dual-stack; StackHull leaves its listen interface and address alone."""
    qb = _qbit({"auto_tmm_enabled": True, "current_interface_address": "", "current_network_interface": ""})
    _run_configure(qb)
    assert qb.writes == 0
    assert qb.prefs["current_interface_address"] == "" and qb.prefs["current_network_interface"] == ""
