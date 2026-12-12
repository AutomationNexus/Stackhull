"""qBittorrent ``configure`` keeps Traefik's subnets in its reverse-proxy list (operator entries stay)."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from fakes.qbittorrent import FakeQbit
from _hook_helpers import make_ctx

from stackhull.apps.qbittorrent import hooks as qbit_hooks

SUBNETS = ("10.20.0.0/24", "fd10:20::/80", "10.11.12.0/24", "fd10:11:12::/80")
CORE = "10.11.12.0/24"


class Files:
    def __init__(self, wrote=None):
        self.data = {}
        if wrote is not None:
            self.data[("stack", "trusted_proxies.json")] = json.dumps(wrote).encode()

    def read(self, root, rel):
        return self.data.get((root, rel))

    def write(self, root, rel, data, **kw):
        self.data[(root, rel)] = data.encode() if isinstance(data, str) else data
        return True


def _resp(t):
    status, _, body = t
    return SimpleNamespace(status=status, text=body.decode(), json=lambda: json.loads(body or b"null"))


def _ctx(qb, subnets=SUBNETS, files=None):
    ctx, _ = make_ctx()
    ctx.settings = SimpleNamespace(categories=(), subnets=subnets)
    ctx.files = files or Files()
    ctx.secrets = SimpleNamespace(get=lambda n: SimpleNamespace(reveal=lambda: "u" if "user" in n else "p"))
    ctx.http = SimpleNamespace(
        request=lambda m, p, **kw: _resp(qb.handle(m, p, {}, kw.get("data", "").encode())),
        get=lambda p: _resp(qb.handle("GET", p, {"Cookie": "SID=sid1"}, b"")),
        post=lambda p, **kw: _resp(qb.handle("POST", p, {"Cookie": "SID=sid1"}, kw.get("data", "").encode())),
    )
    return ctx


def _qbit(**prefs):
    qb = FakeQbit(("u", "p"))
    qb.prefs.update({"auto_tmm_enabled": True, "web_ui_reverse_proxy_enabled": True}, **prefs)
    return qb


def _listed(qb):
    return qb.prefs["web_ui_reverse_proxies_list"].split(";")


def test_core_only_list_is_merged_in_one_call_then_idempotent():
    qb = _qbit(web_ui_reverse_proxies_list=CORE)
    ctx = _ctx(qb)
    qbit_hooks.configure(ctx)
    assert qb.writes == 1
    assert _listed(qb) == [CORE, "10.20.0.0/24", "fd10:20::/80", "fd10:11:12::/80"]
    qbit_hooks.configure(_ctx(qb, files=ctx.files))
    assert qb.writes == 1


def test_operator_entry_survives_and_stale_cs_subnet_is_removed():
    qb = _qbit(web_ui_reverse_proxies_list="192.0.2.0/24, 10.99.0.0/24;10.11.12.0/24")
    ctx = _ctx(qb, subnets=("10.20.0.0/24", CORE), files=Files(wrote=["10.99.0.0/24", CORE]))
    qbit_hooks.configure(ctx)
    assert _listed(qb) == ["192.0.2.0/24", CORE, "10.20.0.0/24"]
    assert json.loads(ctx.files.read("stack", "trusted_proxies.json")) == ["10.20.0.0/24", CORE]


def test_foreign_entry_is_never_removed_without_a_record():
    qb = _qbit(web_ui_reverse_proxies_list="10.99.0.0/24")
    qbit_hooks.configure(_ctx(qb, subnets=(CORE,)))
    assert _listed(qb) == ["10.99.0.0/24", CORE]


def test_empty_subnets_make_no_call():
    qb = _qbit(web_ui_reverse_proxy_enabled=False, web_ui_reverse_proxies_list="192.0.2.0/24")
    qbit_hooks.configure(_ctx(qb, subnets=()))
    assert qb.writes == 0 and qb.prefs["web_ui_reverse_proxy_enabled"] is False


def test_disabled_reverse_proxy_is_turned_on_without_touching_a_matching_list():
    qb = _qbit(web_ui_reverse_proxy_enabled=False, web_ui_reverse_proxies_list=";".join(SUBNETS))
    sent, orig = [], qbit_hooks._set_prefs
    qbit_hooks._set_prefs = lambda ctx, prefs: (sent.append(prefs), orig(ctx, prefs))[1]
    try:
        qbit_hooks.configure(_ctx(qb))
    finally:
        qbit_hooks._set_prefs = orig
    assert sent == [{"web_ui_reverse_proxy_enabled": True}]  # the list already matched: left untouched
    assert _listed(qb) == list(SUBNETS)


def test_refused_set_preferences_raises():
    qb = _qbit(web_ui_reverse_proxies_list="")
    orig = qb.handle
    qb.handle = lambda m, p, h, b: (403, [], b"") if p.endswith("setPreferences") else orig(m, p, h, b)
    with pytest.raises(RuntimeError, match="refused the preference change"):
        qbit_hooks.configure(_ctx(qb))
