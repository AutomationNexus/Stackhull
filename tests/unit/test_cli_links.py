"""``cs links list|sync`` through the local API."""

from __future__ import annotations

import json

from test_cli_client import Fake, data, job_doc, jdoc, run_with

from stackhull.lifecycle.hooks import LINK_DEFERRED
from stackhull.links.reconcile import JOIN_DEFERRED

LINKS = ("GET", "/api/links")
ALL = ("POST", "/api/links/sync-all")
APP = ("GET", "/api/apps/sonarr/links")
EVENTS = ("GET", "/api/jobs/7/events")


def out_of(capsys):
    """The captured stdout; a non-UTF-8 console (Windows) prints the arrow as ``?``."""
    return capsys.readouterr().out.replace("?", "←")


KEYS = ["id", "consumer", "provider", "capability", "mode", "status", "writes", "error", "hint"]


def row(i=1, consumer="sonarr", provider="qbittorrent", cap="torrent-client", **kw):
    return {"id": i, "consumer": consumer, "provider": provider, "capability": cap, "mode": "auto",
            "status": "ok", "last_sync": "x", "last_error": None, "last_writes": 0, "hint": None, **kw}


def fake(rows, status="succeeded", error=None, app_rows=None):
    return Fake({
        ALL: [jdoc({"job_id": 7}, 202)],
        ("POST", "/api/links/1/sync"): [jdoc({"job_id": 7}, 202)],
        EVENTS: [(200, data({"type": "status", "status": status}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status=status, error=error))],
        LINKS: [jdoc(rows)],
        APP: [jdoc(app_rows if app_rows is not None else rows)],
    })  # fmt: skip


def test_sync_prints_one_line_per_link_and_exits_0_when_all_ok(cli, capsys):
    assert run_with(cli, fake([row()]), "links", "sync") == 0
    assert out_of(capsys).splitlines() == ["sonarr ← qbittorrent (torrent-client): ok, writes 0"]


def test_sync_json_is_exactly_the_contract(cli, capsys):
    rows = [row(last_writes=2), row(2, "radarr", mode="manual", last_writes=9),
            row(3, "lidarr", status="conflict", hint="Take over in the panel, or set the link to manual")]
    assert run_with(cli, fake(rows), "links", "sync", "--json") == 1
    got = json.loads(capsys.readouterr().out)
    assert list(got) == ["job", "links", "writes_total"] and got["job"] == 7 and got["writes_total"] == 2
    assert all(list(r) == KEYS for r in got["links"])
    assert [r["writes"] for r in got["links"]] == [2, 0, 0]  # a manual link reports no writes


def test_manual_and_off_are_skipped_and_do_not_fail_the_exit(cli, capsys):
    rows = [row(), row(2, "radarr", mode="manual", status="pending"), row(3, "lidarr", mode="off", status="inactive")]
    assert run_with(cli, fake(rows), "links", "sync") == 0
    out = out_of(capsys)
    assert "radarr ← qbittorrent (torrent-client): pending, skipped (manual)" in out and "skipped (off)" in out


def test_a_conflict_prints_the_hint_and_exits_1(cli, capsys):
    hint = "Take over in the panel, or set the link to manual"
    assert run_with(cli, fake([row(status="exists-unmanaged", hint=hint)]), "links", "sync") == 1
    assert hint in capsys.readouterr().out


def test_force_secrets_and_the_app_scope(cli, capsys):
    f = fake([row()])
    assert run_with(cli, f, "links", "sync", "sonarr", "--force-secrets") == 0
    # one app-scoped job, so an app whose rows do not exist yet is still synced
    assert [(m, p) for m, p, *_ in f.calls].count(ALL) == 1
    assert json.loads(f.calls[0][3]) == {"app": "sonarr", "force_secrets": True}
    assert APP in [(m, p) for m, p, *_ in f.calls] and LINKS not in [(m, p) for m, p, *_ in f.calls]


def test_a_failed_job_exits_2_without_a_table(cli, capsys):
    assert run_with(cli, fake([row()], status="failed", error="boom"), "links", "sync") == 2
    captured = capsys.readouterr()
    assert "boom" in captured.err + captured.out and "writes 0" not in captured.out


def intended_rows():
    """A healthy host's row set: links kept pending by a deferral and one waiting on a checklist step."""
    return [row(1, "sonarr", status="pending", last_error=LINK_DEFERRED),
            row(2, "radarr", status="pending", last_error=LINK_DEFERRED),
            row(3, "bazarr", status="pending", last_error=JOIN_DEFERRED),
            row(4, "wizarr", provider="plex", cap="media-server", status="checklist",
                last_error="waiting on the operator's plex-signin item")]  # fmt: skip


def test_intended_non_ok_rows_exit_0(cli, capsys):
    assert run_with(cli, fake(intended_rows()), "links", "sync") == 0
    out = out_of(capsys)
    assert "sonarr ← qbittorrent (torrent-client): pending, writes 0" in out


def test_an_error_row_exits_1(cli, capsys):
    rows = [*intended_rows(), row(5, "lidarr", status="error", last_error="lidarr returned 500")]
    assert run_with(cli, fake(rows), "links", "sync") == 1
    assert "lidarr returned 500" in capsys.readouterr().out


def test_a_pending_row_whose_error_is_not_a_deferral_exits_1(cli):
    rows = [row(status="pending", last_error="deferred: something else entirely")]
    assert run_with(cli, fake(rows), "links", "sync") == 1  # the deferral is compared by equality


def test_strict_exits_1_unless_every_auto_row_is_ok(cli):
    assert run_with(cli, fake(intended_rows()), "links", "sync", "--strict") == 1
    assert run_with(cli, fake([row()]), "links", "sync", "--strict") == 0


def test_a_failed_job_exits_2_even_under_strict(cli):
    f = fake(intended_rows(), status="failed", error="boom")
    assert run_with(cli, f, "links", "sync", "--strict") == 2  # the job's failure wins over the rows


def test_list_prints_status_and_mode_and_json_is_the_rows(cli, capsys):
    rows = [row(), row(2, "radarr", mode="manual")]
    assert run_with(cli, fake(rows), "links", "list") == 0
    assert "radarr ← qbittorrent (torrent-client): ok [manual]" in out_of(capsys)
    assert run_with(cli, fake(rows), "links", "list", "--json") == 0
    assert [list(r) for r in json.loads(capsys.readouterr().out)] == [KEYS, KEYS]


def test_list_exits_0_even_with_a_conflict_and_says_when_empty(cli, capsys):
    assert run_with(cli, fake([row(status="conflict")]), "links", "list") == 0
    capsys.readouterr()
    assert run_with(cli, fake([]), "links", "list") == 0 and "no links" in capsys.readouterr().out
