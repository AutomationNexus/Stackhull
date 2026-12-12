"""The Host allowlist and the baseline response headers."""

from __future__ import annotations

from _api_helpers import BRIDGE, LOOPBACK, make_api

DOMAIN = "example.com"  # set by configure()


def get(api, host, base=LOOPBACK, path="/api/health"):
    return api.client(base=base, token=False).get(path, headers={"Host": host})


def test_host_allowlist_dns_rebinding(cli):
    api = make_api(cli)
    # loopback: any port, three names, case-insensitive
    for host in ("localhost:9000", "127.0.0.1:8800", "LOCALHOST", "[::1]:1234"):
        assert get(api, host).status_code == 200, host
    for host in ("evil.example.org", f"cs.{DOMAIN}", f"{DOMAIN}:8800"):
        r = get(api, host)
        assert r.status_code == 400 and r.json()["code"] == "bad_host", host
    # bridge: <gw>:<port> and cs.<domain> (with or without a port), nothing else
    for host in ("172.30.0.1:8800", f"cs.{DOMAIN}", f"CS.{DOMAIN}:8443"):
        assert get(api, host, BRIDGE).status_code == 200, host
    for host in ("evil.example.org", "localhost", "127.0.0.1:8800", DOMAIN, "172.30.0.1:9"):
        r = get(api, host, BRIDGE)
        assert r.status_code == 400 and r.json()["code"] == "bad_host", host


def test_missing_host_is_rejected(cli):
    api = make_api(cli)
    assert api.client(token=False).get("/api/health", headers={"Host": ""}).status_code == 400


def test_panel_name_needs_a_domain_and_follows_settings(cli):
    api = make_api(cli)
    api.rt.store.update("edge", {"domain": "other.org"}, actor="operator")  # the hook refreshes
    assert get(api, "cs.other.org", BRIDGE).status_code == 200
    assert get(api, f"cs.{DOMAIN}", BRIDGE).status_code == 400


def test_acme_path_accepts_names_under_the_domain(cli):
    api = make_api(cli)
    acme = "/.well-known/acme-challenge/token"
    for host in (DOMAIN, f"www.{DOMAIN}"):
        assert get(api, host, BRIDGE, acme).status_code != 400, host
    assert get(api, "evil.org", BRIDGE, acme).status_code == 400
    assert get(api, DOMAIN, BRIDGE, "/api/health").status_code == 400  # only under the ACME path
    assert get(api, DOMAIN, LOOPBACK, acme).status_code == 400  # never on loopback


def test_rejected_host_is_logged_truncated(cli, caplog):
    api = make_api(cli)
    with caplog.at_level("WARNING"):
        get(api, "x" * 500)
    line = next(r.getMessage() for r in caplog.records if "rejected Host" in r.getMessage())
    assert len(line) < 200


def check_headers(r, *, api_path):
    csp = r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp
    assert (r.headers.get("cache-control") == "no-store") is api_path


def test_baseline_security_headers(cli, tmp_path, monkeypatch):
    from stackhull.api import app as app_mod

    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<html>spa</html>", encoding="utf-8")
    (static / "assets" / "app.js").write_text("1", encoding="utf-8")
    monkeypatch.setattr(app_mod, "STATIC_DIR", static)
    api = make_api(cli)
    client = api.client()

    check_headers(client.get("/api/system/info"), api_path=True)  # a JSON route
    check_headers(api.client(token=False).get("/api/system/info"), api_path=True)  # an error
    check_headers(client.get("/api/nope"), api_path=True)  # a JSON 404, not the SPA
    r = client.get("/some/client/route")  # the SPA fallback
    assert r.status_code == 200 and "spa" in r.text
    check_headers(r, api_path=False)
    check_headers(client.get("/assets/app.js"), api_path=False)  # a static asset
    bad = api.client(token=False).get("/api/health", headers={"Host": "bad.example.org"})
    assert bad.status_code == 400
    check_headers(bad, api_path=True)  # the Host rejection too


def test_unknown_api_path_is_a_json_404_even_with_the_spa(cli, tmp_path, monkeypatch):
    from stackhull.api import app as app_mod

    (tmp_path / "index.html").write_text("<html>spa</html>", encoding="utf-8")
    monkeypatch.setattr(app_mod, "STATIC_DIR", tmp_path)
    r = make_api(cli).client().get("/api/does/not/exist")
    assert r.status_code == 404
    assert r.json()["code"] == "not_found"


def test_a_huge_host_header_is_bounded_before_redaction(cli, caplog):
    import time

    api = make_api(cli)
    with caplog.at_level("WARNING"):
        t0 = time.perf_counter()
        r = get(api, "a" * 65536)
        took = time.perf_counter() - t0
    assert r.status_code == 400
    line = next(r.getMessage() for r in caplog.records if "rejected Host" in r.getMessage())
    assert len(line) < 200 and took < 0.5, took
