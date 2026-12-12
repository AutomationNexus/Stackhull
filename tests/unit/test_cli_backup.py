"""WP-23 part a2: ``cs backup run|list`` through the local API."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, job_doc, jdoc, run_with

RUN = ("POST", "/api/backups/run")
LIST = ("GET", "/api/backups")
EVENTS = ("GET", "/api/jobs/7/events")
FIELDS = ["id", "status", "apps", "path", "size", "started_at", "finished_at", "pinned", "retention_class"]


def row(set_id="20260102T000000Z-aaaa", **kw):
    return {"id": set_id, "status": "ok", "apps": ["a", "b"], "path": "/t/" + set_id, "size": 2048,
            "started_at": "2026-01-02T00:00:00Z", "finished_at": "2026-01-02T00:01:00Z", "pinned": False,
            "retention_class": "daily", **kw}  # fmt: skip


def fake(rows=(), status="succeeded", error=None):
    return Fake({
        RUN: [jdoc({"job_id": 7}, 202)],
        EVENTS: [(200, data({"type": "status", "status": status}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status=status, error=error))],
        LIST: [jdoc(list(rows))],
    })  # fmt: skip


def test_list_json_prints_only_the_rows_with_exactly_the_fields(cli, capsys):
    rows = [row(), row("20260101T000000Z-bbbb", status="incomplete", apps=None, finished_at=None)]
    assert run_with(cli, fake(rows), "backup", "list", "--json") == 0
    got = json.loads(capsys.readouterr().out)
    assert got == rows and all(list(r) == FIELDS for r in got)


def test_list_table_has_the_encryption_line(cli, capsys):
    assert run_with(cli, fake([row(pinned=True, retention_class="pinned")]), "backup", "list") == 0
    out = capsys.readouterr().out
    assert "20260102T000000Z-aaaa" in out and "pinned" in out and "apps=a,b" in out
    assert out.rstrip().endswith("encryption: none (see docs/updates-and-backups.md)")


def test_list_says_when_encryption_is_on(cli, capsys):
    f = fake([row()])
    f.routes[("GET", "/api/settings")] = [jdoc({"backups": {"values": {"encrypt": True}}})]
    assert run_with(cli, f, "backup", "list") == 0
    assert capsys.readouterr().out.rstrip().endswith("encryption: on, AES-256-GCM (see docs/updates-and-backups.md)")


def test_an_app_restore_refuses_key_file(cli, capsys, tmp_path):
    f = restore_fake()
    assert run_with(cli, f, "backup", "restore", SET, "--app", "a", "--key-file", str(tmp_path / "k")) == 2
    assert f.calls == [] and "--manager" in capsys.readouterr().err


def test_an_empty_list_says_so(cli, capsys):
    assert run_with(cli, fake([]), "backup", "list") == 0
    out = capsys.readouterr().out
    assert "no backups" in out and "encryption: none (see docs/updates-and-backups.md)" in out


def test_run_posts_the_apps_and_follows_the_job(cli, capsys):
    f = fake()
    assert run_with(cli, f, "backup", "run", "--app", "a", "--app", "b") == 0
    assert json.loads(f.calls[0][3]) == {"apps": ["a", "b"]}
    assert "job 7 succeeded" in capsys.readouterr().out


def test_run_without_apps_posts_an_empty_body(cli):
    f = fake()
    assert run_with(cli, f, "backup", "run") == 0 and json.loads(f.calls[0][3]) == {}


def test_no_wait_prints_only_the_job_id(cli, capsys):
    f = fake()
    assert run_with(cli, f, "backup", "run", "--no-wait") == 0
    assert capsys.readouterr().out.strip() == "7" and len(f.calls) == 1


@pytest.mark.parametrize("status", ["failed", "cancelled"])
def test_a_job_that_does_not_succeed_exits_1(cli, capsys, status):
    assert run_with(cli, fake(status=status, error="backup partial"), "backup", "run") == 1
    cap = capsys.readouterr()
    assert f"job 7 {status}" in cap.err + cap.out and "backup partial" in cap.err + cap.out


@pytest.mark.parametrize(("args", "needle"), [(["backup", "run", "--help"], "--no-wait"),
                                              (["backup", "list", "--help"], "--json")])  # fmt: skip
def test_help_lists_the_flags(cli, capsys, args, needle):
    assert run_with(cli, fake(), *args) == 0
    assert needle in capsys.readouterr().out


# -- restore (WP-23b1) --------------------------------------------------------------------------

PREVIEW = ("POST", "/api/backups/20260102T000000Z-aaaa/restore/preview")
APPLY = ("POST", "/api/backups/20260102T000000Z-aaaa/restore/apply")
SET = "20260102T000000Z-aaaa"


def preview(**kw):
    return {"set_id": SET, "app": "a", "installed": True, "archive": "apps/a.tar.gz", "sha256_ok": True,
            "size": 10, "free": 1000, "excluded": ["cache"], "images_now": {}, "images_backup": {},
            "restarts": ["b"], "rotated_secrets": [], "warnings": [], **kw}  # fmt: skip


def restore_fake(**kw):
    return Fake({
        PREVIEW: [jdoc(preview(**kw))],
        APPLY: [jdoc({"job_id": 7}, 202)],
        EVENTS: [(200, data({"type": "status", "status": "succeeded"}))],
        ("GET", "/api/jobs/7"): [jdoc(job_doc(status="succeeded"))],
    })  # fmt: skip


def test_restore_with_yes_previews_then_applies(cli, capsys):
    f = restore_fake()
    assert run_with(cli, f, "backup", "restore", SET, "--app", "a", "--yes") == 0
    assert [c[:2] for c in f.calls[:2]] == [PREVIEW, APPLY]
    assert json.loads(f.calls[1][3]) == {"app": "a"}
    out = capsys.readouterr().out
    assert "kept from the live dir: cache" in out and "restarted after: b" in out and "job 7 succeeded" in out


def test_restore_dry_run_never_applies(cli, capsys):
    f = restore_fake()
    assert run_with(cli, f, "backup", "restore", SET, "--app", "a", "--dry-run") == 0
    assert [c[:2] for c in f.calls] == [PREVIEW] and "nothing was changed" in capsys.readouterr().out


def test_restore_without_yes_and_without_a_terminal_does_not_apply(cli, capsys):
    f = restore_fake()
    assert run_with(cli, f, "backup", "restore", SET, "--app", "a") == 2
    assert [c[:2] for c in f.calls] == [PREVIEW] and "--yes" in capsys.readouterr().err


def test_restore_refuses_a_set_whose_sha_does_not_match(cli):
    f = restore_fake(sha256_ok=False)
    assert run_with(cli, f, "backup", "restore", SET, "--app", "a", "--yes") == 1
    assert [c[:2] for c in f.calls] == [PREVIEW]


def test_restore_needs_an_app_or_manager(cli):
    assert run_with(cli, restore_fake(), "backup", "restore", SET) == 2
