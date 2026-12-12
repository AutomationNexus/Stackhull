"""``cs update APP`` / ``--all`` / ``--rollback`` / ``--dry-run`` / ``--yes``."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, data, jdoc, job_doc, run_with
from test_cli_update import D1, D2, LIST, row

APPLY = ("POST", "/api/updates/apply")
ROLLBACK = ("POST", "/api/updates/rollback/a")
PREVIEW = ("POST", "/api/updates/rollback/a/preview")
PREVIEW_DOC = {"app": "a", "snapshot_job": 3, "source_rev": 1, "created_at": "2026-10-17T00:00:00+00:00",
               "age_seconds": 90, "current": {"main": D2}, "restored": {"main": D1},
               "warnings": ["config changes made since the snapshot are lost"]}  # fmt: skip


def jobs(*ids, status="succeeded"):
    out = {}
    for i in ids:
        out[("GET", f"/api/jobs/{i}/events")] = [(200, data({"type": "status", "status": status}))]
        out[("GET", f"/api/jobs/{i}")] = [jdoc(job_doc(status=status, error=None))]
    return out


def available(*apps, effective=True):
    return [row(a, available_digest=D2, last_result="available", auto_update_effective=effective) for a in apps]


def test_all_without_yes_does_not_apply(cli, capsys):
    f = Fake({LIST: [jdoc(available("a", "b"))]})
    assert run_with(cli, f, "update", "--all") == 2
    assert [c[1] for c in f.calls] == ["/api/updates"]
    assert "confirm with --yes" in capsys.readouterr().err


def test_all_with_yes_follows_each_job_and_skips_toggled_off(cli, capsys):
    rows = available("a", "b") + available("c", effective=False)
    f = Fake({LIST: [jdoc(rows)], APPLY: [jdoc({"job_ids": [7, 8]}, 202)], **jobs(7, 8)})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    post = next(c for c in f.calls if c[1] == "/api/updates/apply")
    assert json.loads(post[3]) == {"all": True}
    out = capsys.readouterr().out
    assert "skip (toggle off)" in out and "c " in out


def test_all_with_nothing_available_says_so(cli, capsys):
    f = Fake({LIST: [jdoc([row()])]})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    assert "nothing to update" in capsys.readouterr().out and len(f.calls) == 1


def test_dry_run_changes_nothing(cli, capsys):
    f = Fake({LIST: [jdoc(available("a"))]})
    assert run_with(cli, f, "update", "a", "--dry-run") == 0
    assert [c[1] for c in f.calls] == ["/api/updates"]
    assert "dry run" in capsys.readouterr().out


def test_one_app_is_applied_and_a_failed_job_exits_1(cli, capsys):
    f = Fake({LIST: [jdoc(available("a"))], APPLY: [jdoc({"job_ids": [7]}, 202)], **jobs(7, status="failed")})
    assert run_with(cli, f, "update", "a", "--yes") == 1
    post = next(c for c in f.calls if c[1] == "/api/updates/apply")
    assert json.loads(post[3]) == {"app": "a"}


def test_rollback_dry_run_shows_the_preview_only(cli, capsys):
    f = Fake({PREVIEW: [jdoc(PREVIEW_DOC)]})
    assert run_with(cli, f, "update", "a", "--rollback", "--dry-run") == 0
    assert [c[1] for c in f.calls] == ["/api/updates/rollback/a/preview"]
    cap = capsys.readouterr()
    assert "config changes made since the snapshot are lost" in cap.err and "dry run" in cap.out


def test_rollback_needs_yes_then_runs(cli, capsys):
    f = Fake({PREVIEW: [jdoc(PREVIEW_DOC)]})
    assert run_with(cli, f, "update", "a", "--rollback") == 2
    assert [c[1] for c in f.calls] == ["/api/updates/rollback/a/preview"]
    f = Fake({PREVIEW: [jdoc(PREVIEW_DOC)], ROLLBACK: [jdoc({"job_id": 7}, 202)], **jobs(7)})
    assert run_with(cli, f, "update", "a", "--rollback", "--yes") == 0
    assert "/api/updates/rollback/a" in [c[1] for c in f.calls]


def test_rollback_with_nothing_to_restore_exits_non_zero(cli, capsys):
    f = Fake({PREVIEW: [jdoc({"code": "conflict", "message": "nothing to roll back to for a"}, 409)]})
    assert run_with(cli, f, "update", "a", "--rollback", "--yes") != 0
    assert "nothing to roll back" in capsys.readouterr().err


@pytest.mark.parametrize("args", [("--rollback",), ("--all", "a"), ("--rollback", "--all")])
def test_bad_combinations_print_usage_and_exit_2(cli, capsys, args):
    f = Fake({})
    assert run_with(cli, f, "update", *args) == 2 and f.calls == []


def test_no_registry_credential_reaches_the_output(cli, capsys):
    f = Fake({LIST: [jdoc(available("a"))], APPLY: [jdoc({"job_ids": [7]}, 202)], **jobs(7)})
    run_with(cli, f, "update", "a", "--yes")
    cap = capsys.readouterr()
    assert "Authorization" not in cap.out + cap.err


def test_all_lists_a_digest_rolled_back_by_hand_as_skipped(cli, capsys):
    rows = available("a") + [row("b", available_digest=D2, held_digest=D2, last_result="available",
                                 auto_update_effective=True)]  # fmt: skip
    f = Fake({LIST: [jdoc(rows)], APPLY: [jdoc({"job_ids": [7]}, 202)], **jobs(7)})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    out = capsys.readouterr().out
    assert "skip (rolled back)" in out and "b " in out


VERS = {"current_tag": "1.2.3", "available_tag": None, "bump": None, "skipped_tag": None, "held_tag": None}


def vrow(app, tag, bump, **kw):
    return row(app, **{**VERS, "available_tag": tag, "bump": bump, "auto_update_effective": True, **kw})


def test_all_lists_gated_offers_with_the_command_and_queues_only_the_rest(cli, capsys):
    rows = [vrow("a", "1.3.0", "minor"), vrow("b", "2.0.0", "major"), vrow("c", "1.3.0", "track_manual"),
            vrow("d", "1.3.0", "patch", held_tag="1.3.0")]  # fmt: skip
    f = Fake({LIST: [jdoc(rows)], APPLY: [jdoc({"job_ids": [7], "skipped": []}, 202)], **jobs(7)})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    out = capsys.readouterr().out
    assert "update             a" in out and "1.2.3 -> 1.3.0" in out  # a version offer counts as an update
    assert "skip (major)" in out and "run cs updates apply b --allow-major" in out
    assert "skip (unverified)" in out and "run cs updates apply c --allow-major" in out
    assert "skip (held)" in out and "run cs updates apply d\n" in out  # a held patch needs no --allow-major
    assert [c[1] for c in f.calls].count("/api/updates/apply") == 1


def test_all_lists_a_gated_row_with_a_digest_move_once_as_a_digest_update(cli, capsys):
    """The server queues the digest move only, so no version arrow and no second skip line."""
    rows = [vrow("b", "2.0.0", "major", available_digest=D2, last_result="available")]
    f = Fake({LIST: [jdoc(rows)], APPLY: [jdoc({"job_ids": [7], "skipped": []}, 202)], **jobs(7)})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    out = capsys.readouterr().out
    lines = [ln for ln in out.splitlines() if ln.split()[1:2] == ["b"]]  # the row lines (not the hint)
    assert len(lines) == 1 and lines[0].startswith("update ") and "1" * 12 + " -> " + "ab" * 6 in lines[0]
    assert "1.2.3 -> 2.0.0" not in out and "skip (major)" not in out
    assert "2.0.0 is a major update; read the release notes: run cs updates apply b --allow-major" in out


def test_all_says_nothing_queued_when_the_server_queues_no_job(cli, capsys):
    """An empty ``job_ids`` (the offer went away since the list) is said, not silent."""
    f = Fake({LIST: [jdoc(available("a"))], APPLY: [jdoc({"job_ids": [], "skipped": []}, 202)]})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    assert capsys.readouterr().out.rstrip().endswith("nothing queued")


def test_all_with_only_gated_offers_queues_nothing(cli, capsys):
    f = Fake({LIST: [jdoc([vrow("b", "2.0.0", "major")])]})
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    out = capsys.readouterr().out
    assert "skip (major)" in out and "nothing to update" in out and len(f.calls) == 1


PLAN = ("GET", "/api/updates/plan")
PLAN_DOC = {"entries": [{"app": "a", "container": "main", "image": "example.test/a", "current": "1",
                         "target": "1.1", "version": "1.1", "bump": "patch"}],
            "gated": [{"app": "b", "container": "main", "tag": "3.0", "reason": "major"}],
            "health_timeout": None, "window": None}  # fmt: skip


def test_all_safe_previews_the_plan_and_queues_versions_only(cli, capsys):
    f = Fake({PLAN: [jdoc(PLAN_DOC)], APPLY: [jdoc({"job_ids": [9]}, 202)], **jobs(9)})
    assert run_with(cli, f, "update", "--all", "--safe", "--yes") == 0
    post = next(c for c in f.calls if c[1] == "/api/updates/apply")
    assert json.loads(post[3]) == {"all": True, "safe": True}
    captured = capsys.readouterr()
    assert "1 -> 1.1 (patch)" in captured.out
    assert "left for a manual apply: b/main 3.0 (major)" in captured.err


def test_all_safe_with_nothing_safe_says_so(cli, capsys):
    f = Fake({PLAN: [jdoc({**PLAN_DOC, "entries": []})]})
    assert run_with(cli, f, "update", "--all", "--safe", "--yes") == 0
    assert "nothing safe to update" in capsys.readouterr().out


def test_safe_needs_all(cli, capsys):
    f = Fake({})
    assert run_with(cli, f, "update", "a", "--safe") == 2
    assert f.calls == []
