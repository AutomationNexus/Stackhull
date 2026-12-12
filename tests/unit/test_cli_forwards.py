"""``cs forwards list|confirm`` through the local API."""

from __future__ import annotations

import json

from test_cli_client import Fake, jdoc, run_with

LIST = ("GET", "/api/system/forwards")
PUT = ("PUT", "/api/system/forwards/sftpgo/2222/tcp")
PUT2 = ("PUT", "/api/system/forwards/stalwart/25/tcp")


def row(i, state="open", reason="no_vantage", **kw):
    app, rest = i.split(":")
    port, proto = rest.split("/")
    return {"id": i, "app": app, "port": int(port), "proto": proto, "need": "required", "state": state,
            "open": state in ("open", "broken"), "reason": reason, **kw}


ROWS = {"forwards": [row("sftpgo:2222/tcp"), row("stalwart:25/tcp", "verified", None)]}


def test_list_prints_id_state_reason(cli, capsys):
    assert run_with(cli, Fake({LIST: [jdoc(ROWS)]}), "forwards", "list") == 0
    assert capsys.readouterr().out.splitlines() == ["sftpgo:2222/tcp  open  no_vantage", "stalwart:25/tcp  verified"]


def test_list_json(cli, capsys):
    assert run_with(cli, Fake({LIST: [jdoc(ROWS)]}), "forwards", "list", "--json") == 0
    got = json.loads(capsys.readouterr().out)
    assert got[0] == {"id": "sftpgo:2222/tcp", "state": "open", "reason": "no_vantage", "need": "required",
                      "cells": [], "proven": []}


CELLS = [
    {"cell": "v4_tunnel", "family": "v4", "vantage": "tunnel", "state": "verified", "reason": None, "proof": "arrival",
     "since": "2026-01-01T00:00:00Z", "checked_at": "2026-01-01T00:00:00Z", "live_at": "2026-01-01T00:00:00Z"},
    {"cell": "v4_hairpin", "family": "v4", "vantage": "hairpin", "state": "inconclusive", "reason": "no_arrival",
     "proof": None, "since": None, "checked_at": None, "live_at": None},
    {"cell": "v6_tunnel", "family": "v6", "vantage": "tunnel", "state": "no_vantage", "reason": "tunnel_no_v6",
     "proof": None, "since": None, "checked_at": None, "live_at": None},
    {"cell": "v6_hairpin", "family": "v6", "vantage": "hairpin", "state": "config_ok", "reason": None,
     "proof": None, "since": None, "checked_at": None, "live_at": None},
]
MATRIX = {"forwards": [row("adguard:853/udp", "verified", None, cells=CELLS, proven=["v4"])]}


def test_list_prints_the_cell_matrix_under_each_forward(cli, capsys):
    assert run_with(cli, Fake({LIST: [jdoc(MATRIX)]}), "forwards", "list") == 0
    assert capsys.readouterr().out.splitlines() == [
        "adguard:853/udp  verified",
        "  v4  tunnel: verified (arrival)   hairpin: inconclusive (no_arrival)",
        "  v6  tunnel: no_vantage (tunnel_no_v6)   hairpin: config_ok",
    ]


def test_list_json_carries_cells_without_timestamps_or_addresses(cli, capsys):
    assert run_with(cli, Fake({LIST: [jdoc(MATRIX)]}), "forwards", "list", "--json") == 0
    (doc,) = json.loads(capsys.readouterr().out)
    assert doc["cells"][0] == {"cell": "v4_tunnel", "state": "verified", "reason": None, "proof": "arrival"}
    assert [c["cell"] for c in doc["cells"]] == ["v4_tunnel", "v4_hairpin", "v6_tunnel", "v6_hairpin"]
    assert doc["proven"] == ["v4"]


def test_confirm_all_ticks_only_open_ports(cli, capsys):
    f = Fake({LIST: [jdoc(ROWS)], PUT: [jdoc(ROWS)]})
    assert run_with(cli, f, "forwards", "confirm", "--all") == 0
    assert f.paths("PUT") == ["/api/system/forwards/sftpgo/2222/tcp"]
    assert [c[3] for c in f.calls if c[0] == "PUT"] == [b'{"done": true}']
    assert "sftpgo:2222/tcp: confirmed" in capsys.readouterr().out


def test_confirm_named_and_undo(cli):
    f = Fake({LIST: [jdoc(ROWS)], PUT: [jdoc(ROWS)]})
    assert run_with(cli, f, "forwards", "confirm", "sftpgo:2222/tcp", "--undo") == 0
    assert [c[3] for c in f.calls if c[0] == "PUT"] == [b'{"done": false}']


def test_confirm_unknown_id_fails_and_needs_an_id(cli, capsys):
    f = Fake({LIST: [jdoc(ROWS)]})
    assert run_with(cli, f, "forwards", "confirm", "nope:1/tcp") == 1
    assert f.paths("PUT") == [] and "no forward notice nope:1/tcp" in capsys.readouterr().err
    assert run_with(cli, Fake({LIST: [jdoc(ROWS)]}), "forwards", "confirm") == 2
