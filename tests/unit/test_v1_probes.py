"""The v1 app probes (WP-16 part b1): key readers, the GET-only client, the offline qbit check."""

from __future__ import annotations

import http.server
import json
import socket
import sqlite3
import subprocess
import threading
import urllib.request
from pathlib import Path

import pytest
from v1_fixture import build_v1, qbit_conf

from stackhull.core.secrets import Secret
from stackhull.migrate import v1_probes
from stackhull.migrate.v1_probes import ProbeClient, ProbeError

REAL_GET = v1_probes.urllib_get  # the conftest replaces the module attribute for every test


@pytest.fixture
def fx(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    fx.tmp = tmp_path / "scratch"
    fx.tmp.mkdir()
    return fx


def dirs(fx, name):
    return [fx.config_root / name]


@pytest.mark.parametrize("app,folder", [
    ("sonarr", "Sonarr"), ("radarr", "Radarr"), ("prowlarr", "Prowlarr"), ("bazarr", "Bazarr"),
    ("jackett", "Jackett"), ("tautulli", "Tautulli"), ("crossseed", "CrossSeed"),
    ("plex", "Plex"), ("autobrr", "Autobrr"), ("seerr", "Seerr"),
])  # fmt: skip
def test_every_links_key_is_read_from_its_documented_place(fx, app, folder):
    status, secret = v1_probes.read_key(app, dirs(fx, folder), fx.tmp)
    assert status == "present"
    assert secret.reveal() == fx.keys[app]
    assert fx.keys[app] not in repr(secret) and fx.keys[app] not in str(secret)


def test_qbit_key_is_the_stored_hash_presence(fx):
    status, secret = v1_probes.read_key("qbittorrent", dirs(fx, "Qbittorrent"), fx.tmp)
    assert status == "present" and fx.pw not in secret.reveal()


def test_an_autobrr_key_under_the_predecessors_spelling_is_read(fx):
    db = fx.config_root / "Autobrr" / "autobrr.db"
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE api_key SET name = 'CognitiveSystems'")
    conn.commit()
    conn.close()
    status, secret = v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp)
    assert status == "present" and secret.reveal() == fx.keys["autobrr"]


def test_an_empty_autobrr_key_under_the_current_spelling_is_not_replaced_by_an_older_one(fx):
    db = fx.config_root / "Autobrr" / "autobrr.db"
    conn = sqlite3.connect(str(db))
    conn.execute("INSERT INTO api_key VALUES ('CognitiveSystems', ?)", (fx.keys["autobrr"],))
    conn.execute("UPDATE api_key SET key = '' WHERE name = 'Stackhull'")
    conn.commit()
    conn.close()
    status, secret = v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp)
    assert (status, secret) == ("missing", None)  # the current row is read; an empty key is not a key


def test_a_null_autobrr_key_falls_back_to_another_accepted_spelling(fx):
    db = fx.config_root / "Autobrr" / "autobrr.db"
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE api_key SET key = NULL WHERE name = 'Stackhull'")
    conn.execute("INSERT INTO api_key VALUES ('CognitiveSystems', ?)", (fx.keys["autobrr"],))
    conn.commit()
    conn.close()
    status, secret = v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp)
    assert status == "present" and secret.reveal() == fx.keys["autobrr"]


def test_a_non_text_autobrr_key_is_read_rather_than_reported_missing(fx):
    db = fx.config_root / "Autobrr" / "autobrr.db"
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE api_key SET key = x'313233343536' WHERE name = 'Stackhull'")  # a blob, not text
    conn.commit()
    conn.close()
    status, secret = v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp)
    assert status == "present" and secret.reveal() == "123456"


def test_an_autobrr_key_of_another_type_is_unreadable_not_present(fx, monkeypatch):
    monkeypatch.setattr(v1_probes, "query", lambda *a, **k: [(v1_probes.NAMES[0], 12345)])  # a number, not text
    assert v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp) == ("unreadable", None)


def test_key_status_missing_and_unreadable(fx):
    (fx.config_root / "Sonarr" / "config.xml").write_text("<Config><ApiKey> </ApiKey></Config>", encoding="utf-8")
    assert v1_probes.read_key("sonarr", dirs(fx, "Sonarr"), fx.tmp) == ("missing", None)
    (fx.config_root / "Sonarr" / "config.xml").unlink()
    assert v1_probes.read_key("sonarr", dirs(fx, "Sonarr"), fx.tmp) == ("unreadable", None)
    (fx.config_root / "Jackett" / "ServerConfig.json").write_text("{bad", encoding="utf-8")
    assert v1_probes.read_key("jackett", dirs(fx, "Jackett"), fx.tmp) == ("unreadable", None)
    (fx.config_root / "Autobrr" / "autobrr.db").write_bytes(b"not a database")
    assert v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp) == ("unreadable", None)
    assert v1_probes.read_key("seerr", [], fx.tmp) == ("unreadable", None)


def test_sqlite_is_only_ever_opened_on_a_private_copy(fx, monkeypatch):
    opened = []
    real = sqlite3.connect
    monkeypatch.setattr(v1_probes.sqlite3, "connect", lambda p, *a, **k: opened.append(Path(str(p))) or real(p, *a, **k))
    v1_probes.read_key("autobrr", dirs(fx, "Autobrr"), fx.tmp)
    v1_probes.arr_data("sonarr", dirs(fx, "Sonarr"), fx.tmp, None)
    v1_probes.qbit_candidates({"crossseed": dirs(fx, "CrossSeed"), "sonarr": dirs(fx, "Sonarr")}, fx.tmp)
    assert len(opened) >= 3
    for path in opened:
        assert fx.tmp in path.parents and fx.root not in path.parents


def test_probe_client_exposes_get_and_nothing_else():
    public = [n for n in dir(ProbeClient) if not n.startswith("_")]
    assert public == ["get"]
    assert not hasattr(ProbeClient("http://x", {}), "post")


def test_probe_client_sends_get_with_the_key_in_a_header_only():
    seen = []

    def transport(url, headers, timeout):
        seen.append((url, headers, timeout))
        return 200, json.dumps([{"id": 1, "name": "qb", "apiKey": "LEAK", "password": "LEAK", "fields": [
            {"name": "host", "value": "http://user:pw@qbittorrent:8080"},
            {"name": "password", "value": "LEAK"}, {"name": "port", "value": 8080}]}]).encode()

    got = ProbeClient("http://10.0.0.5:8989", {"X-Api-Key": "KEY"}, transport).get("/api/v3/x")
    assert seen == [("http://10.0.0.5:8989/api/v3/x", {"X-Api-Key": "KEY"}, 5.0)]
    assert "KEY" not in seen[0][0]
    assert got == [{"id": 1, "name": "qb", "fields": [
        {"name": "host", "value": "http://qbittorrent:8080"}, {"name": "port", "value": 8080}]}]
    assert "LEAK" not in json.dumps(got) and "pw" not in json.dumps(got)


@pytest.mark.parametrize("reply", [(401, b""), (200, b"<html>")])
def test_probe_client_failures_are_probe_errors(reply):
    with pytest.raises(ProbeError) as err:
        ProbeClient("http://10.0.0.5", {"X-Api-Key": "KEY"}, lambda *a: reply).get("/x")
    assert "KEY" not in str(err.value)


def test_real_transport_is_http_get_only():
    with pytest.raises(ProbeError):
        REAL_GET("https://10.0.0.5/x", {}, 1)
    with pytest.raises(ProbeError):
        REAL_GET("file:///etc/passwd", {}, 1)


def _server(seen, redirect_to=None):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("X-Api-Key")))
            self.send_response(302 if redirect_to else 200)
            if redirect_to:
                self.send_header("Location", redirect_to)
            self.end_headers()
            self.wfile.write(b"[]")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def test_real_transport_never_follows_a_redirect_or_uses_a_proxy(monkeypatch):
    other, proxy = [], []
    srv_b, url_b = _server(other)
    srv_p, url_p = _server(proxy)
    srv_a, url_a = _server([], redirect_to=url_b + "/next")
    for var in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(var, raising=False)
    for var in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(var, url_p)
    try:
        status, _ = REAL_GET(url_a + "/start", {"X-Api-Key": "KEY"}, 5)
    finally:
        for s in (srv_a, srv_b, srv_p):
            s.shutdown()
    assert status == 302 and other == [] and proxy == []


def test_base_url_uses_the_v1_network_ip_or_loopback():
    net = {"NetworkSettings": {"Networks": {"cognitivesystems": {"IPAddress": "172.30.0.20"}}}}
    assert v1_probes.base_url("sonarr", net) == "http://172.30.0.20:8989"
    assert v1_probes.base_url("plex", {"HostConfig": {"NetworkMode": "host"}}) == "http://127.0.0.1:32400"
    assert v1_probes.base_url("sonarr", {}) is None and v1_probes.base_url("jackett", net) is None


def test_arr_data_prefers_the_api_and_falls_back_to_a_db_copy(fx):
    client = ProbeClient("http://x", {}, lambda *a: (200, json.dumps([{"path": "/data/a"}]).encode()))
    api = v1_probes.arr_data("sonarr", dirs(fx, "Sonarr"), fx.tmp, client)
    assert api["root_folders"] == {"source": "api", "items": [{"path": "/data/a"}]}
    db = v1_probes.arr_data("sonarr", dirs(fx, "Sonarr"), fx.tmp, None)
    assert db["root_folders"]["source"] == "db"
    assert [i["name"] for i in db["notifications"]["items"]] == ["Webhook - Rarrnomore", "Plex"]
    assert db["download_clients"]["items"][0] == {
        "name": "qBittorrent", "implementation": "QBittorrent", "host": "qbittorrent", "port": 8080,
    }  # fmt: skip
    assert db["notifications"]["items"][0]["host"] == "rarrnomore"
    assert "applications" not in db
    assert v1_probes.arr_data("sonarr", [], fx.tmp, None)["root_folders"]["source"] == "none"


def test_config_js_is_parsed_statically(fx, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("config.js must never be executed")

    for name in ("run", "Popen", "check_output", "call"):
        monkeypatch.setattr(subprocess, name, refuse)
    monkeypatch.setattr("os.system", refuse)
    text = (fx.config_root / "CrossSeed" / "config.js").read_text(encoding="utf-8")
    got = v1_probes.parse_config_js(text)
    assert got["unparsed"] == []
    assert got["values"]["apiKey"] == fx.keys["crossseed"]
    assert got["values"]["dataDirs"] == ["/data/torrents"] and got["values"]["outputDir"] == "/data/torrents/out"
    assert got["values"]["torrentClients"][0].startswith("qbittorrent:http://user:")


@pytest.mark.parametrize("text,unparsed", [
    ("module.exports = { apiKey: process.env.KEY };", ["apiKey"]),
    ("module.exports = { dataDirs: [`${HOME}/x`] };", ["dataDirs"]),
    ("module.exports = { /* apiKey: 'no' */ outputDir: '/o' // trailing\n};", []),
])  # fmt: skip
def test_config_js_non_literal_values_are_listed(text, unparsed):
    assert v1_probes.parse_config_js(text)["unparsed"] == unparsed


@pytest.mark.parametrize("text", ["", "console.log(1)", "module.exports = { apiKey: 'x'", "require('fs')"])
def test_config_js_of_another_shape_is_none(text):
    assert v1_probes.parse_config_js(text) is None


def test_qbit_candidates_come_from_crossseed_and_the_arr_db(fx):
    got = v1_probes.qbit_candidates({a: dirs(fx, n) for a, n in (
        ("crossseed", "CrossSeed"), ("sonarr", "Sonarr"))}, fx.tmp)  # fmt: skip
    assert set(got) == {"crossseed", "sonarr"}
    assert all(isinstance(s, Secret) and s.reveal() == fx.pw for v in got.values() for s in v)
    assert fx.pw not in repr(got)


def test_qbit_candidates_skip_empty_and_env_references(fx):
    (fx.config_root / "CrossSeed" / "config.js").write_text(
        'module.exports = { torrentClients: ["qbittorrent:http://u:env:QB@h:1"] };', encoding="utf-8")
    got = v1_probes.qbit_candidates({"crossseed": dirs(fx, "CrossSeed")}, fx.tmp)
    assert got == {"crossseed": []}


def test_crossseed_candidate_is_url_decoded(fx):
    (fx.config_root / "CrossSeed" / "config.js").write_text(
        'module.exports = { torrentClients: ["qbittorrent:http://u:a%40b%2Fc@h:1"] };', encoding="utf-8")
    got = v1_probes.qbit_candidates({"crossseed": dirs(fx, "CrossSeed")}, fx.tmp)
    assert [s.reveal() for s in got["crossseed"]] == ["a@b/c"]


def test_qbit_check_outcomes_make_no_request(fx, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("the qbit check must not touch the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    conf = qbit_conf(fx.pw)
    good = {"crossseed": [Secret("a", fx.pw)]}
    assert v1_probes.check_qbit_candidates(conf, good) == {"result": "verified", "source": "crossseed", "deferred_to": "apply"}
    bad = v1_probes.check_qbit_candidates(conf, {"crossseed": [Secret("a", "wrong")]})
    assert bad == {"result": "no_match", "candidates": 1, "deferred_to": "apply"}
    for none in (None, "[Preferences]\n", 'WebUI\\Password_PBKDF2="@ByteArray(!!:!!)"\n'):
        assert v1_probes.check_qbit_candidates(none, good) == {"result": "unverified", "deferred_to": "apply"}


def test_the_check_module_has_no_login_or_post():
    src = Path(v1_probes.__file__).read_text(encoding="utf-8")
    for needle in ("auth/login", "method=\"POST\"", ".post(", "subprocess", "os.system"):
        assert needle not in src


@pytest.mark.parametrize("path,dests,targets,want", [
    ("/homeserver/data/media/tv", ["/data"], None, "ok"),
    ("/homeserver/data", [], None, "ok"),
    ("/data/media/tv", ["/data", "/config"], None, "deferred"),
    ("/data/media/tv", ["/data"], {"/data"}, "ok"),
    ("/data/media/tv", ["/data"], {"/config"}, "fail"),
    ("/elsewhere/x", ["/data"], {"/data"}, "warn"),
    ("/data2/x", ["/data"], None, "warn"),
])  # fmt: skip
def test_resolve_path(path, dests, targets, want):
    assert v1_probes.resolve_path(path, dests, targets) == want


@pytest.mark.parametrize("item,want", [
    ({"name": "Webhook - Rarrnomore", "host": "x"}, ("remove", None, None)),
    ({"name": "n", "host": "rarrnomore"}, ("remove", None, None)),
    ({"name": "qb", "host": "qbittorrent"}, ("takeover", "qbittorrent", "Qbittorrent (CS)")),
    ({"name": "sync", "host": "elsewhere.example.com"}, ("untouched", None, None)),
])  # fmt: skip
def test_classify_link(item, want):
    got = v1_probes.classify_link(item, {"qbittorrent": "qbittorrent"})
    assert (got["class"], got["target"], got["rename"]) == want


SOLVERS = {"flaresolverr": "flaresolverr", "172.30.0.9": "flaresolverr"}


@pytest.mark.parametrize("item,want", [
    ({"name": "FlareSolverr", "implementation": "FlareSolverr", "host": "http://flaresolverr:8191/"},
     ("takeover", "flaresolverr", "FlareSolverr (CS)")),
    ({"name": "FS", "implementation": "FlareSolverr", "host": "http://FlareSolverr:8191"},
     ("takeover", "flaresolverr", "FlareSolverr (CS)")),
    ({"name": "FlareSolverr (CS)", "implementation": "FlareSolverr", "host": "http://flaresolverr:8191/"},
     ("untouched", None, None)),  # already Stackhull's
    ({"name": "FlareSolverr (StackHull)", "implementation": "FlareSolverr", "host": "http://flaresolverr:8191/"},
     ("untouched", None, None)),  # either display suffix counts as ours
    ({"name": "FS", "implementation": "FlareSolverr", "host": "http://172.30.0.9:8191/"}, ("untouched", None, None)),
    ({"name": "FS", "implementation": "FlareSolverr", "host": "http://byparr:8191/"}, ("untouched", None, None)),
    ({"name": "Socks", "implementation": "Socks5", "host": "flaresolverr"}, ("untouched", None, None)),
])  # fmt: skip
def test_classify_an_indexer_proxy_as_the_prowlarr_hook_takes_it_over(item, want):
    """WP-139: a solver alias (the hook's own ``_solver_alias``) that maps to a v1 app; an IP is not taken over."""
    got = v1_probes.classify_link(item, SOLVERS, "indexer_proxies")
    assert (got["class"], got["target"], got["rename"]) == want


def test_prowlarr_indexer_proxies_are_read_by_api_and_from_the_db(fx):
    seen = []

    def transport(url, headers, timeout):
        seen.append(url)
        body = [{"name": "FlareSolverr", "implementation": "FlareSolverr",
                 "fields": [{"name": "host", "value": "http://flaresolverr:8191/"}]}]  # fmt: skip
        return 200, json.dumps(body if url.endswith("/indexerProxy") else []).encode()

    api = v1_probes.arr_data("prowlarr", dirs(fx, "Prowlarr"), fx.tmp, ProbeClient("http://x", {}, transport))
    assert "http://x/api/v1/indexerProxy" in seen and "root_folders" not in api
    assert api["indexer_proxies"] == {"source": "api", "items": [
        {"name": "FlareSolverr", "implementation": "FlareSolverr", "host": "http://flaresolverr:8191/", "port": None}]}  # fmt: skip
    db = sqlite3.connect(str(fx.config_root / "Prowlarr" / "prowlarr.db"))
    db.execute("CREATE TABLE IndexerProxies (Name TEXT, Implementation TEXT, Settings TEXT)")
    db.execute("INSERT INTO IndexerProxies VALUES ('FlareSolverr', 'FlareSolverr', ?)", ('{"host": "http://flaresolverr:8191/"}',))
    db.commit()
    db.close()
    got = v1_probes.arr_data("prowlarr", dirs(fx, "Prowlarr"), fx.tmp, None)["indexer_proxies"]
    assert got["source"] == "db" and got["items"][0]["host"] == "http://flaresolverr:8191/"
    assert "indexer_proxies" not in v1_probes.arr_data("sonarr", dirs(fx, "Sonarr"), fx.tmp, None)


def test_adguard_web_port_and_plex_paths(fx):
    assert v1_probes.adguard_web_port(dirs(fx, "AdGuard")) == 3000
    (fx.config_root / "AdGuard" / "AdGuardHome.yaml").write_text("http:\n  address: '[::]:80'\n", encoding="utf-8")
    assert v1_probes.adguard_web_port(dirs(fx, "AdGuard")) == 80
    assert v1_probes.adguard_web_port([]) is None
    assert v1_probes.plex_paths(None) is None
    bad = ProbeClient("http://x", {}, lambda *a: (500, b""))
    assert v1_probes.plex_paths(bad) is None


def _px(name, cls):
    return {"app": "prowlarr", "kind": "indexer_proxies", "name": name, "class": cls,
            "rename": "FlareSolverr (CS)" if cls == "takeover" else None}  # fmt: skip


@pytest.mark.parametrize("links,want", [
    ([_px("A", "takeover"), _px("Socks", "untouched"), _px("B", "takeover")], ["FlareSolverr (CS)", None, None]),
    ([_px("FlareSolverr (CS)", "untouched"), _px("A", "takeover")], [None, None]),  # the hook renames none again
    ([_px("FlareSolverr (StackHull)", "untouched"), _px("A", "takeover")], [None, None]),
    ([_px("A", "takeover")], ["FlareSolverr (CS)"]),
    # a suffixed proxy that is not FlareSolverr is never the one the hook adopts: the takeover keeps its rename
    ([_px("Other (CS)", "untouched"), _px("A", "takeover")], [None, "FlareSolverr (CS)"]),
    ([_px("Other (StackHull)", "untouched"), _px("A", "takeover")], [None, "FlareSolverr (CS)"]),
])  # fmt: skip
def test_only_the_first_proxy_takeover_keeps_the_rename(links, want):
    """WP-140: the hook renames one proxy; the other takeovers are retargeted under their own name."""
    v1_probes.name_proxy_takeovers(links)
    assert [x["rename"] for x in links] == want and all(x["class"] != "takeover" or x["name"] != "Socks" for x in links)
