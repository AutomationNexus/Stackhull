"""The ``cs network`` verbs (through the local API, scripted transport)."""

from __future__ import annotations

import json

from test_cli_client import Fake, jdoc, job_doc, run_with

OPTIONS = "/api/apps/web/options/network"
PREVIEW = ("POST", OPTIONS + "/preview")
LINES = {"app": "web", "lines": ["- bind main 80/tcp -> 0.0.0.0:80 (v4)", "+ bind main 80/tcp -> 0.0.0.0:7000 (v4)"]}
BIND = {"container": "main", "container_port": 80, "proto": "tcp", "host_port": 7000, "family": "both"}
DONE = [b"id: 1\n", b'data: {"type": "status", "status": "succeeded", "progress": 1}\n', b"\n"]


def sent(fake, method, path):
    return [json.loads(c[3]) for c in fake.calls if (c[0], c[1]) == (method, path)]


def test_show_lists_binds_and_addresses(cli, capsys):
    port = {"app_id": "web", "container": "main", "container_port": 80, "proto": "tcp",
            "family": "v4", "host_ip": "192.0.2.1", "host_port": 7000}  # fmt: skip
    addr = {"app_id": "web", "container": "main", "network": "cs_net", "family": "v4", "address": "172.30.0.9"}
    fake = Fake({("GET", "/api/network/ports"): [jdoc({"ports": [port]})],
                 ("GET", "/api/network/addresses"): [jdoc({"addresses": [addr]})]})  # fmt: skip
    assert run_with(cli, fake, "network", "show") == 0
    out = capsys.readouterr().out
    assert "web" in out and "80/tcp -> 192.0.2.1:7000" in out and "172.30.0.9 on cs_net" in out


def test_ports_check_prints_the_clash_and_exits_1(cli, capsys):
    reply = {"conflicts": ["7000/tcp is used by other"], "suggestion": 7001}
    fake = Fake({("POST", "/api/network/ports/check"): [jdoc(reply)]})
    assert run_with(cli, fake, "network", "ports", "--check", "7000/tcp", "--family", "v4") == 1
    out = capsys.readouterr().out
    assert "used by other" in out and "next free port: 7001" in out
    assert sent(fake, "POST", "/api/network/ports/check") == [
        {"proto": "tcp", "port": 7000, "family": "v4", "host_ip": None}]


def test_ports_check_free_exits_0(cli, capsys):
    fake = Fake({("POST", "/api/network/ports/check"): [jdoc({"conflicts": [], "suggestion": None})]})
    assert run_with(cli, fake, "network", "ports", "--check", "7100/udp") == 0
    assert "7100/udp is free" in capsys.readouterr().out


def test_bind_prints_the_preview_and_applies_only_with_yes(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(LINES)]})
    assert run_with(cli, fake, "network", "bind", "web", "80/tcp", "--host-port", "7000") == 0
    out = capsys.readouterr().out
    assert "+ bind main 80/tcp" in out and "re-run with --yes" in out
    assert not [c for c in fake.calls if c[0] == "PUT"]
    assert sent(fake, *PREVIEW) == [{"binds": [BIND]}]


def test_bind_with_yes_stores_and_follows_the_redeploy(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(LINES)],
                 ("PUT", OPTIONS): [jdoc({"app": "web", "job_id": 9}, 202)],
                 ("GET", "/api/jobs/9/events"): [(200, DONE)],
                 ("GET", "/api/jobs/9"): [jdoc(job_doc(status="succeeded"))]})  # fmt: skip
    assert run_with(cli, fake, "network", "bind", "web", "80/tcp", "--host-port", "7000", "--yes") == 0
    assert "job 9 succeeded" in capsys.readouterr().out
    assert sent(fake, "PUT", OPTIONS) == [{"binds": [BIND]}]


def test_bind_replaces_its_own_entry_and_keeps_the_others(cli, capsys):
    other = {"container": "main", "container_port": 443, "proto": "tcp", "host_port": 8443}
    cur = {"binds": [other, {**BIND, "host_port": 6000}]}
    fake = Fake({("GET", OPTIONS): [jdoc(cur)], PREVIEW: [jdoc(LINES)]})
    argv = ("network", "bind", "web", "80/tcp", "--host-port", "7000", "--host-ip-v4", "192.0.2.5")
    assert run_with(cli, fake, *argv) == 0
    assert sent(fake, *PREVIEW) == [{"binds": [other, {**BIND, "host_ip_v4": "192.0.2.5"}]}]


def test_bind_remove_drops_the_override(cli, capsys):
    other = {"container": "main", "container_port": 443, "proto": "tcp", "host_port": 8443}
    cur = {"binds": [other, BIND], "static_v4": "auto"}
    fake = Fake({("GET", OPTIONS): [jdoc(cur)], PREVIEW: [jdoc(LINES)]})
    assert run_with(cli, fake, "network", "bind", "web", "80/tcp", "--remove") == 0
    assert sent(fake, *PREVIEW) == [{"binds": [other], "static_v4": "auto"}]


def test_bind_needs_a_host_port_or_remove(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({})]})
    assert run_with(cli, fake, "network", "bind", "web", "80/tcp") == 2
    assert "--host-port" in capsys.readouterr().err


def test_a_422_prints_the_field_errors_and_exits_2(cli, capsys):
    err = {"loc": ["network", "binds", "0", "host_port"], "msg": "7000/tcp is used by other; the next free port is 7001",
           "type": "value_error"}  # fmt: skip
    body = {"code": "validation_error", "message": "invalid network options", "detail": {"errors": [err]}}
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(body, 422)]})
    assert run_with(cli, fake, "network", "bind", "web", "80/tcp", "--host-port", "7000", "--yes") == 2
    assert "network.binds.0.host_port: 7000/tcp is used by other" in capsys.readouterr().err
    assert not [c for c in fake.calls if c[0] == "PUT"]


def test_set_ip_merges_per_container_and_none_clears(cli, capsys):
    cur = {"static_v4": "172.30.0.9", "static_v6": {"main": "auto"}, "binds": [BIND]}
    fake = Fake({("GET", OPTIONS): [jdoc(cur)],
                 PREVIEW: [jdoc({"app": "web", "lines": ["+ address db v4: 172.30.0.10"]})]})  # fmt: skip
    argv = ("network", "set-ip", "web", "--container", "db", "--v4", "172.30.0.10", "--v6", "none")
    assert run_with(cli, fake, *argv) == 0
    assert "+ address db v4: 172.30.0.10" in capsys.readouterr().out
    assert sent(fake, *PREVIEW) == [{"static_v4": {"main": "172.30.0.9", "db": "172.30.0.10"},
                                     "static_v6": {"main": "auto"}, "binds": [BIND]}]  # fmt: skip


def test_set_ip_none_for_the_last_address_clears_the_key(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({"static_v4": {"main": "auto"}})], PREVIEW: [jdoc(LINES)]})
    assert run_with(cli, fake, "network", "set-ip", "web", "--v4", "none") == 0
    assert sent(fake, *PREVIEW) == [{"static_v4": None}]


def test_set_ip_not_installed_says_it_applies_at_install(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(LINES)],
                 ("PUT", OPTIONS): [jdoc({"app": "web", "job_id": None})]})  # fmt: skip
    assert run_with(cli, fake, "network", "set-ip", "web", "--v4", "auto", "--yes") == 0
    assert "applies at install" in capsys.readouterr().out


def test_set_ip_needs_an_address_option(cli, capsys):
    assert run_with(cli, Fake({("GET", OPTIONS): [jdoc({})]}), "network", "set-ip", "web") == 2


# ---- timed grants

GRANT = {"id": 3, "tool": "firefox", "app": "plex", "network": "cs-media",
         "expires_at": "2026-12-01T13:00:00Z", "seconds_left": 3600,
         "reachable_apps": ["plex", "tautulli", "wizarr"]}  # fmt: skip


def test_net_grant_prints_the_reachable_apps_warning(cli, capsys):
    fake = Fake({("POST", "/api/network/grants"): [jdoc(GRANT)]})
    assert run_with(cli, fake, "net", "grant", "firefox", "plex", "--for", "1h") == 0
    out = capsys.readouterr().out
    assert "firefox can now reach every app on cs-media (plex, tautulli, wizarr) until " in out
    assert sent(fake, "POST", "/api/network/grants") == [{"tool": "firefox", "app": "plex", "minutes": 60}]


def test_net_grant_refuses_a_bad_duration_before_calling_the_api(cli, capsys):
    fake = Fake({})
    assert run_with(cli, fake, "net", "grant", "firefox", "plex", "--for", "1d") == 2
    assert "expected a duration like" in capsys.readouterr().err and fake.calls == []


def test_net_grants_lists_the_countdown_and_json(cli, capsys):
    fake = Fake({("GET", "/api/network/grants"): [jdoc({"grants": [GRANT]})]})
    assert run_with(cli, fake, "net", "grants") == 0
    out = capsys.readouterr().out
    assert "firefox" in out and "cs-media" in out and "1h 00m left" in out
    assert run_with(cli, fake, "net", "grants", "--json") == 0
    assert '"seconds_left": 3600' in capsys.readouterr().out


def test_net_revoke_takes_an_id_or_a_tool_and_app(cli, capsys):
    done = {**GRANT, "seconds_left": 0}
    fake = Fake({("GET", "/api/network/grants"): [jdoc({"grants": [GRANT]})],
                 ("DELETE", "/api/network/grants/3"): [jdoc(done)]})  # fmt: skip
    assert run_with(cli, fake, "net", "revoke", "firefox", "plex") == 0
    assert "revoked grant 3: firefox left cs-media" in capsys.readouterr().out
    assert run_with(cli, fake, "net", "revoke", "3") == 0
    assert [c for c in fake.calls if c[0] == "DELETE"]  # by id and by pair both reach the route


def test_net_revoke_with_no_match_exits_2(cli, capsys):
    fake = Fake({("GET", "/api/network/grants"): [jdoc({"grants": []})]})
    assert run_with(cli, fake, "net", "revoke", "firefox", "plex") == 2
    assert "no active grant" in capsys.readouterr().err


def test_the_network_group_offers_the_same_verbs(cli, capsys):
    fake = Fake({("GET", "/api/network/grants"): [jdoc({"grants": [GRANT]})]})
    assert run_with(cli, fake, "network", "grants") == 0
    assert "firefox" in capsys.readouterr().out
