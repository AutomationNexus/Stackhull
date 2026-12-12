"""forwardAuth ``verify`` (302 to the login, filtered Cookie, strip mode), ``safe_rd``, login ``rd``."""

from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from _api_helpers import BRIDGE, make_api
from _auth_helpers import PANEL, PASSWORD, PROXY, USER, Browser, cookies_of, setup_admin, trust_proxy

from stackhull.api import auth as web

pytestmark = pytest.mark.usefixtures("cheap_hash")
OUTSIDER = ("203.0.113.9", 1)
FWD = {
    "x-forwarded-proto": "https",
    "x-forwarded-host": "app.example.com",
    "x-forwarded-uri": "/a/b?c=1",
    "x-forwarded-method": "GET",
}


@pytest.fixture
def api(cli, monkeypatch):
    api = make_api(cli)
    setup_admin(api)
    trust_proxy(monkeypatch)
    api.rt.store.update("edge", {"domain": "example.com"}, actor="operator")
    return api


def edge_client(api, cookie=None, peer=PROXY, **headers):
    h = {**FWD, **headers}
    if cookie:
        h["cookie"] = cookie
    return Browser(api, base=BRIDGE, peer=peer, headers=h)


def sso_value(api):
    b = Browser(api, base=BRIDGE, peer=PROXY, headers=PANEL)
    return cookies_of(b.post("/api/auth/login", {"username": USER, "password": PASSWORD}))["cs_sso"].value


def verify(b, path="/api/auth/verify"):
    return b.client.get(path, headers=b.headers, follow_redirects=False)


def test_valid_sso_gives_200_and_a_filtered_cookie(api):
    sso = sso_value(api)
    r = verify(edge_client(api, f"theme=dark; cs_sso={sso}; cs_admin=x; sid=1"))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.headers["cookie"] == "theme=dark; sid=1"
    assert "cookie" not in verify(edge_client(api, f"cs_sso={sso}")).headers  # nothing left: omitted


def test_no_session_redirects_get_and_head_to_the_panel_login(api):
    for method in ("GET", "HEAD"):
        r = verify(edge_client(api, **{"x-forwarded-method": method}))
        assert r.status_code == 302 and r.headers["cache-control"] == "no-store"
        loc = urlsplit(r.headers["location"])
        assert (loc.scheme, loc.netloc, loc.path) == ("https", "cs.example.com", "/login")
        assert parse_qs(loc.query)["rd"] == ["https://app.example.com/a/b?c=1"]
    api.rt.store.update("edge", {"https_port": 8443}, actor="operator")
    r = verify(edge_client(api, **{"x-forwarded-host": "app.example.com:8443"}))
    assert urlsplit(r.headers["location"]).netloc == "cs.example.com:8443"


def test_other_methods_get_401_and_a_bad_cookie_is_no_session(api):
    assert verify(edge_client(api, **{"x-forwarded-method": "POST"})).status_code == 401
    assert verify(edge_client(api, "cs_sso=not-a-session")).status_code == 302


def test_untrusted_peer_gets_401_and_no_forwarded_header_is_read(api):
    r = verify(edge_client(api, peer=OUTSIDER))
    assert r.status_code == 401 and "location" not in r.headers
    r = verify(edge_client(api, f"cs_sso={sso_value(api)}; a=1", peer=OUTSIDER))
    assert r.status_code == 200 and "cookie" not in r.headers


def test_rd_outside_domain_rejected(api):
    r = verify(edge_client(api, **{"x-forwarded-host": "evil.example.net"}))
    assert r.status_code == 302 and r.headers["location"] == "https://cs.example.com/login"
    r = verify(edge_client(api, **{"x-forwarded-proto": "http"}))
    assert r.headers["location"] == "https://cs.example.com/login"


def test_strip_mode_filters_for_any_peer_without_reading_a_session(api):
    b = edge_client(api, "a=1; cs_sso=bad; CS_admin=x; b=2", peer=OUTSIDER)
    r = verify(b, "/api/auth/verify?mode=strip")
    assert r.status_code == 200 and r.headers["cookie"] == "a=1; b=2" and r.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "url",
    [
        "http://app.example.com/",
        "//app.example.com/",
        "https://example.com.evil.net/",
        "https://evil.com/",
        "https://user@app.example.com/",
        "https://app.example.com\\@evil.com/",
        "https://app.example.com:444/",
        "https://app.example.com./",
        "https://app.example.com/ x",
        "https://exämple.com/",
        "javascript:alert(1)",
        "https://app.example.com/\r\nSet-Cookie: x=1",
        " https://app.example.com/",
        "",
        None,
        "https://app.example.com:99999/",
    ],
)
def test_safe_rd_refuses(url):
    s = SimpleNamespace(edge=SimpleNamespace(domain="example.com", https_port=443))
    assert web.safe_rd(url, s) is None


def test_safe_rd_accepts_the_domain_its_subdomains_and_the_edge_port():
    s = SimpleNamespace(edge=SimpleNamespace(domain="example.com", https_port=8443))
    assert web.safe_rd("https://example.com/x?y=1#f", s) == "https://example.com/x?y=1#f"
    assert web.safe_rd("https://a.b.example.com:8443/", s) == "https://a.b.example.com:8443/"
    assert web.safe_rd("https://a.example.com:443/", s) is None
    assert web.safe_rd("https://a.example.com/", SimpleNamespace(edge=SimpleNamespace(domain=None))) is None


def test_login_returns_a_validated_rd_only_with_an_sso_login(api):
    def login(rd, **headers):
        b = Browser(api, base=BRIDGE, peer=PROXY, headers={**PANEL, **headers})
        return b.post("/api/auth/login", {"username": USER, "password": PASSWORD, "rd": rd})

    assert login("https://app.example.com/x").json() == {"redirect": "https://app.example.com/x"}
    assert login("https://evil.example.net/").json() == {"redirect": None}
    assert login(None).json() == {"redirect": None}
    assert login("https://app.example.com/x", **{"x-forwarded-proto": "http"}).json() == {"redirect": None}


def test_login_through_the_edge_passes_check_origin_only_from_the_trusted_peer(api):
    body = {"username": USER, "password": PASSWORD}
    headers = {**PANEL, "origin": "https://cs.example.com"}
    ok = Browser(api, base=BRIDGE, peer=PROXY, headers=headers).post("/api/auth/login", body)
    assert ok.status_code == 200 and "cs_sso" in cookies_of(ok)
    bad = Browser(api, base=BRIDGE, peer=OUTSIDER, headers=headers).post("/api/auth/login", body)
    assert bad.status_code == 403


def test_peer_cache_refreshes_on_a_miss_at_most_every_ten_seconds(monkeypatch):
    calls, now = [], [100.0]
    monkeypatch.setattr(web.time, "monotonic", lambda: now[0])
    found = [frozenset()]
    web.set_peer_source(lambda: calls.append(1) or found[0])

    def req(host):
        return SimpleNamespace(client=SimpleNamespace(host=host))

    try:
        assert web.trusted_peer(req("172.30.0.9")) is False and len(calls) == 1
        assert web.trusted_peer(req("172.30.0.9")) is False and len(calls) == 1  # inside the window
        now[0] += 11
        found[0] = frozenset({"172.30.0.5"})
        assert web.trusted_peer(req("172.30.0.5")) is True and len(calls) == 2
        assert web.trusted_proxy_peers() == {"172.30.0.5"}

        def down():
            raise RuntimeError("docker down")

        web.set_peer_source(down)
        assert web.trusted_peer(req("172.30.0.5")) is False and web.trusted_proxy_peers() == frozenset()
    finally:
        web.set_peer_source(None)


def test_a_loopback_peer_is_never_looked_up():
    calls = []
    web.set_peer_source(lambda: calls.append(1) or frozenset({"172.30.0.5"}))
    try:
        conn = SimpleNamespace(
            client=SimpleNamespace(host="127.0.0.1"), headers={"x-forwarded-proto": "https"}
        )
        assert web.trusted_peer(conn) is False
        assert web.request_is_https(conn) is False
        assert calls == []  # no Docker-backed peer read on the loopback path
    finally:
        web.set_peer_source(None)
