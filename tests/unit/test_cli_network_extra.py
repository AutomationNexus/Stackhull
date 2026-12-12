"""WP-19 part b: ``cs network extra list|add|rm`` and ``cs network attach|detach`` (scripted transport)."""

from __future__ import annotations

import json

from test_cli_client import Fake, jdoc, job_doc, run_with

EXTRA = "/api/network/extra"
OPTIONS = "/api/apps/web/options/network"
PREVIEW = ("POST", OPTIONS + "/preview")
DONE = [b"id: 1\n", b'data: {"type": "status", "status": "succeeded", "progress": 1}\n', b"\n"]
LINES = {"app": "web", "lines": ["+ attach main to lan", "~ the default route leaves the bridge"]}
WARN = {"status": "warn", "code": "host_isolation", "path": "", "hint": None,
        "message": "the host cannot reach containers on lan directly (macvlan limitation)"}  # fmt: skip
FAIL = {"status": "fail", "code": "subnet_overlap", "path": "v4_subnet", "hint": None,
        "message": "10.5.0.0/25 overlaps extra network br2 (10.5.0.0/24)"}  # fmt: skip


def sent(fake, method, path):
    return [json.loads(c[3]) for c in fake.calls if (c[0], c[1]) == (method, path) and c[3]]


def preview(findings=(), lines=("+ bridge network br3 v4 10.7.0.0/24",), job_id=None):
    return jdoc({"name": "br3", "findings": list(findings), "lines": list(lines), "job_id": job_id})


def test_list_shows_the_apps_and_the_warnings(cli, capsys):
    row = {"name": "lan", "driver": "macvlan", "parent": "eth0", "ipvlan_mode": "l2",
           "v4_subnet": "192.168.50.0/24", "v6_subnet": None, "attached_apps": ["web"],
           "warnings": [WARN]}  # fmt: skip
    fake = Fake({("GET", EXTRA): [jdoc({"extras": [row]})]})
    assert run_with(cli, fake, "network", "extra", "list") == 0
    out = capsys.readouterr().out
    assert "lan" in out and "macvlan" in out and "192.168.50.0/24" in out and "apps: web" in out
    assert "warn: the host cannot reach containers on lan" in out
    assert run_with(cli, fake, "network", "extra", "list", "--json") == 0
    assert json.loads(capsys.readouterr().out)[0]["warnings"] == [WARN]


def test_add_previews_and_applies_only_with_yes(cli, capsys):
    fake = Fake({("POST", EXTRA): [preview(), preview(job_id=4)]})
    argv = ("network", "extra", "add", "br3", "--driver", "bridge", "--v4-subnet", "10.7.0.0/24")
    assert run_with(cli, fake, *argv) == 0
    out = capsys.readouterr().out
    assert "+ bridge network br3" in out and "re-run with --yes" in out
    assert sent(fake, "POST", EXTRA) == [{"network": {"name": "br3", "driver": "bridge", "v4_subnet": "10.7.0.0/24"},
                                          "apply": False}]  # fmt: skip


def test_add_with_yes_queues_the_job_and_follows_it(cli, capsys):
    fake = Fake({("POST", EXTRA): [preview(), jdoc({"name": "br3", "findings": [], "lines": [], "job_id": 9}, 202)],
                 ("GET", "/api/jobs/9/events"): [(200, DONE)],
                 ("GET", "/api/jobs/9"): [jdoc(job_doc(status="succeeded"))]})  # fmt: skip
    argv = ("network", "extra", "add", "lan", "--driver", "macvlan", "--parent", "eth0",
            "--v4-subnet", "192.168.50.0/24", "--v4-gateway", "192.168.50.1", "--v4-ip-range", "192.168.50.192/26",
            "--v6-subnet", "2001:db8:50::/64", "--yes")  # fmt: skip
    assert run_with(cli, fake, *argv) == 0
    assert "job 9 succeeded" in capsys.readouterr().out
    first, second = sent(fake, "POST", EXTRA)
    assert first["apply"] is False and second["apply"] is True
    assert second["network"] == {"name": "lan", "driver": "macvlan", "parent": "eth0",
                                 "v4_subnet": "192.168.50.0/24", "v4_gateway": "192.168.50.1",
                                 "v4_ip_range": "192.168.50.192/26", "v6_subnet": "2001:db8:50::/64"}  # fmt: skip


def test_a_refused_preview_exits_non_zero_with_the_problem_and_never_applies(cli, capsys):
    fake = Fake({("POST", EXTRA): [preview([FAIL, WARN])]})
    argv = ("network", "extra", "add", "br3", "--driver", "bridge", "--v4-subnet", "10.5.0.0/25", "--yes")
    assert run_with(cli, fake, *argv) == 2
    cap = capsys.readouterr()
    assert "fail: 10.5.0.0/25 overlaps extra network br2" in cap.err and "warn: the host cannot reach" in cap.out
    assert len(sent(fake, "POST", EXTRA)) == 1  # only the preview was sent


def test_a_422_on_add_prints_the_field_errors_and_exits_2(cli, capsys):
    err = {"loc": ["body", "network"], "msg": "the macvlan driver needs a parent interface", "type": "value_error"}
    body = {"code": "validation_error", "message": "invalid request", "detail": {"errors": [err]}}
    fake = Fake({("POST", EXTRA): [jdoc(body, 422)]})
    assert run_with(cli, fake, "network", "extra", "add", "x", "--driver", "macvlan") == 2
    assert "needs a parent interface" in capsys.readouterr().err


def test_rm_previews_the_apps_then_applies_with_detach(cli, capsys):
    path = f"{EXTRA}/lan"
    lines = ["redeploy web without lan", "remove the Docker network lan and its address rows"]
    prev = jdoc({"name": "lan", "findings": [], "lines": lines, "job_id": None})
    fake = Fake({("DELETE", f"{path}?detach=true&apply=false"): [prev],
                 ("DELETE", f"{path}?detach=true&apply=true"): [jdoc({"name": "lan", "findings": [], "lines": lines,
                                                                     "job_id": 5}, 202)],
                 ("GET", "/api/jobs/5/events"): [(200, DONE)],
                 ("GET", "/api/jobs/5"): [jdoc(job_doc(job_id=5, status="succeeded"))]})  # fmt: skip
    assert run_with(cli, fake, "network", "extra", "rm", "lan", "--detach") == 0
    assert "redeploy web without lan" in capsys.readouterr().out
    assert fake.paths("DELETE") == [f"{path}?detach=true&apply=false"]
    assert run_with(cli, fake, "network", "extra", "rm", "lan", "--detach", "--yes") == 0
    assert "job 5 succeeded" in capsys.readouterr().out


def test_rm_refused_while_attached_exits_non_zero(cli, capsys):
    body = {"code": "conflict", "message": "lan is attached to web; detach first or delete with detach"}
    fake = Fake({("DELETE", f"{EXTRA}/lan?detach=false&apply=false"): [jdoc(body, 409)]})
    assert run_with(cli, fake, "network", "extra", "rm", "lan", "--yes") == 1
    assert "attached to web" in capsys.readouterr().err


def test_attach_adds_the_entry_through_the_options_routes(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({"binds": [], "attach": [{"network": "old", "container": "main"}]})],
                 PREVIEW: [jdoc(LINES)]})  # fmt: skip
    argv = ("network", "attach", "web", "lan", "--gw-priority", "-1", "--v4", "192.168.50.20", "--v6", "auto")
    assert run_with(cli, fake, *argv) == 0
    out = capsys.readouterr().out
    assert "+ attach main to lan" in out and "re-run with --yes" in out
    assert not [c for c in fake.calls if c[0] == "PUT"]
    (group,) = sent(fake, *PREVIEW)
    assert group["binds"] == [] and group["attach"] == [
        {"network": "old", "container": "main"},
        {"network": "lan", "container": "main", "gw_priority": -1, "ipv4_address": "192.168.50.20",
         "ipv6_address": "auto"}]  # fmt: skip


def test_attach_with_yes_stores_it_and_follows_the_redeploy(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(LINES)],
                 ("PUT", OPTIONS): [jdoc({"app": "web", "job_id": 8}, 202)],
                 ("GET", "/api/jobs/8/events"): [(200, DONE)],
                 ("GET", "/api/jobs/8"): [jdoc(job_doc(job_id=8, status="succeeded"))]})  # fmt: skip
    argv = ("network", "attach", "web", "lan", "--container", "db", "--yes")
    assert run_with(cli, fake, *argv) == 0
    assert "job 8 succeeded" in capsys.readouterr().out
    assert sent(fake, "PUT", OPTIONS) == [{"attach": [{"network": "lan", "container": "db"}]}]


def test_attach_replaces_the_same_network_and_container_only(cli, capsys):
    cur = {"attach": [{"network": "lan", "container": "main", "gw_priority": 1},
                      {"network": "lan", "container": "db"}]}  # fmt: skip
    fake = Fake({("GET", OPTIONS): [jdoc(cur)], PREVIEW: [jdoc(LINES)]})
    assert run_with(cli, fake, "network", "attach", "web", "lan") == 0
    assert sent(fake, *PREVIEW)[0]["attach"] == [{"network": "lan", "container": "db"},
                                                 {"network": "lan", "container": "main"}]  # fmt: skip


def test_detach_removes_the_network_and_drops_an_empty_attach(cli, capsys):
    cur = {"binds": [], "attach": [{"network": "lan", "container": "main"}]}
    fake = Fake({("GET", OPTIONS): [jdoc(cur)], PREVIEW: [jdoc({"app": "web", "lines": ["- attach main to lan"]})]})
    assert run_with(cli, fake, "network", "detach", "web", "lan") == 0
    assert "- attach main to lan" in capsys.readouterr().out
    assert sent(fake, *PREVIEW) == [{"binds": []}]


def test_detach_of_an_unattached_network_exits_2(cli, capsys):
    fake = Fake({("GET", OPTIONS): [jdoc({"attach": [{"network": "other"}]})]})
    assert run_with(cli, fake, "network", "detach", "web", "lan") == 2
    assert "not attached to lan" in capsys.readouterr().err
    assert not [c for c in fake.calls if c[0] in ("POST", "PUT")]


def test_a_refused_attach_preview_exits_non_zero_with_the_problem_text(cli, capsys):
    err = {"loc": ["network", "attach", "0", "ipv4_address"], "msg": "lan has no v4 ip_range for a dynamic address "
           "(give the network an ip_range (detach first) or use a static address)", "type": "value_error"}  # fmt: skip
    body = {"code": "validation_error", "message": "invalid network options", "detail": {"errors": [err]}}
    fake = Fake({("GET", OPTIONS): [jdoc({})], PREVIEW: [jdoc(body, 422)]})
    assert run_with(cli, fake, "network", "attach", "web", "lan", "--yes") == 2
    assert "give the network an ip_range" in capsys.readouterr().err
    assert not [c for c in fake.calls if c[0] == "PUT"]
