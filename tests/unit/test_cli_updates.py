"""``cs updates ls | skip | hold | unhold | apply``."""

from __future__ import annotations

import json

from test_cli_client import Fake, data, jdoc, job_doc, run_with
from test_cli_update import LIST, row

APPLY = ("POST", "/api/updates/apply")
VERS = {"current_tag": "1.2.3", "available_tag": "1.3.0", "available_version": "1.3.0", "bump": "minor",
        "blocked_reason": None, "skipped_tag": None, "held_tag": None, "tags_checked_at": None,
        "tags_error": None, "notice": None}  # fmt: skip


def vrow(app="a", **kw):
    return row(app, **{**VERS, **kw})


def jobs(i):
    return {("GET", f"/api/jobs/{i}/events"): [(200, data({"type": "status", "status": "succeeded"}))],
            ("GET", f"/api/jobs/{i}"): [jdoc(job_doc(status="succeeded", error=None))]}


def test_ls_shows_the_move_the_bump_and_the_reasons(cli, capsys):
    rows = [vrow(), vrow("b", bump="major", available_tag="2.0.0", blocked_reason="3.0 needs a migration",
                          held_tag="2.0.0", tags_error="rate_limited",
                          notice={"kind": "skipped", "at": "t", "error_class": None, "message": "waits"}),
            vrow("c", bump="track_manual"), vrow("d", available_tag=None, bump=None)]  # fmt: skip
    assert run_with(cli, Fake({LIST: [jdoc(rows)]}), "updates", "ls") == 0
    out = capsys.readouterr().out
    assert "1.2.3 -> 1.3.0 (minor)" in out and "1.2.3 -> 2.0.0 (major)" in out
    assert "blocked: 3.0 needs a migration" in out and "held 2.0.0" in out and "version check: rate_limited" in out
    assert "skipped: waits" in out and "running version unknown" in out and "no version offer" in out


def test_ls_json_and_one_app(cli, capsys):
    assert run_with(cli, Fake({LIST: [jdoc([vrow(), vrow("b")])]}), "updates", "ls", "b", "--json") == 0
    assert [r["app"] for r in json.loads(capsys.readouterr().out)] == ["b"]


def test_ls_header_counts_only_announcing_profiles_and_live_offers(cli, capsys):
    rows = [vrow("a", profile="safe"), vrow("b", profile="manual"),
            vrow("c", profile="safe", available_digest="sha256:x", held_digest="sha256:x", available_tag=None)]
    assert run_with(cli, Fake({LIST: [jdoc(rows)]}), "updates", "ls") == 0
    out = capsys.readouterr().out
    assert "1 app has an update" in out  # the manual offer and the rolled-back digest stay out of the header
    assert "b" in out  # the manual app's row is still listed


def test_skip_and_hold_post_the_tag_and_unhold_deletes(cli, capsys):
    f = Fake({("POST", "/api/updates/a/skip"): [jdoc({"app": "a", "skipped_tag": "1.3.0"})],
              ("POST", "/api/updates/a/hold"): [jdoc({"app": "a", "held_tag": "1.3.0"})],
              ("DELETE", "/api/updates/a/hold"): [jdoc({"app": "a", "held_tag": None})]})
    assert run_with(cli, f, "updates", "skip", "a", "1.3.0") == 0
    assert run_with(cli, f, "updates", "hold", "a", "1.3.0") == 0
    assert run_with(cli, f, "updates", "unhold", "a") == 0
    assert [json.loads(c[3]) if c[3] else None for c in f.calls] == [{"tag": "1.3.0"}, {"tag": "1.3.0"}, None]
    assert "hold cleared" in capsys.readouterr().out


def test_apply_a_minor_sends_allow_major_false_and_follows_the_job(cli):
    f = Fake({LIST: [jdoc([vrow()])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a") == 0
    assert json.loads(next(c for c in f.calls if c[1] == "/api/updates/apply")[3]) == {"app": "a", "allow_major": False}


def test_apply_a_major_needs_allow_major_and_confirmation(cli, capsys):
    major = vrow(bump="major", available_tag="2.0.0")
    f = Fake({LIST: [jdoc([major])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a") == 1
    assert "--allow-major" in capsys.readouterr().err and APPLY[1] not in [c[1] for c in f.calls]
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major") == 2  # no tty: confirm with --yes
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major", "--yes") == 0
    assert json.loads(next(c for c in f.calls if c[1] == "/api/updates/apply")[3]) == {"app": "a", "allow_major": True}


def test_allow_major_needs_confirmation_even_when_no_major_is_known(cli, capsys):
    f = Fake({LIST: [jdoc([vrow()])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major") == 2  # no tty and no --yes: not done
    assert APPLY[1] not in [c[1] for c in f.calls] and "--yes" in capsys.readouterr().err
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major", "--yes") == 0

def test_apply_an_unidentified_track_move_needs_allow_major_and_confirmation(cli, capsys):
    track = vrow(bump="track_manual", current_tag="latest")
    f = Fake({LIST: [jdoc([track])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a") == 1
    err = capsys.readouterr().err
    assert "could not be identified" in err and "--allow-major" in err and APPLY[1] not in [c[1] for c in f.calls]
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major") == 2  # no tty: confirm with --yes
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major", "--yes") == 0
    assert json.loads(next(c for c in f.calls if c[1] == "/api/updates/apply")[3]) == {"app": "a", "allow_major": True}


def test_cs_update_app_on_an_unidentified_track_names_the_exact_command(cli, capsys):
    track = vrow(bump="track_manual", current_tag="latest", available_digest=None)
    f = Fake({LIST: [jdoc([track])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "update", "a", "--yes") == 1
    assert "cs updates apply a --allow-major" in capsys.readouterr().err
    assert APPLY[1] not in [c[1] for c in f.calls]
    major = vrow(bump="major", available_tag="2.0.0")
    f = Fake({LIST: [jdoc([major])]})
    assert run_with(cli, f, "update", "a", "--yes") == 1
    assert "cs updates apply a --allow-major" in capsys.readouterr().err


def test_cs_updates_apply_names_the_exact_command_too(cli, capsys):
    f = Fake({LIST: [jdoc([vrow(bump="track_manual", current_tag="latest")])]})
    assert run_with(cli, f, "updates", "apply", "a") == 1
    assert "run cs updates apply a --allow-major" in capsys.readouterr().err


# --- cs updates notes ------------------------------------------------------------------------------

NOTES = ("GET", "/api/updates/a/notes?container=main")
READY = {"state": "ready", "reason": None, "source": "LinuxServer/docker-sonarr", "from_version": "4.0.1",
         "to_version": "4.0.2", "risk": {"kind": "breaking", "note": "the config moved"},
         "notes": [{"version": "4.0.2", "text": "- more\n**Breaking:** the config moved",
                    "risk": {"kind": "breaking", "note": "the config moved"}}]}  # fmt: skip


def test_notes_prints_the_move_the_bodies_and_the_warning(cli, capsys):
    assert run_with(cli, Fake({NOTES: [jdoc(READY)]}), "updates", "notes", "a") == 0
    out, err = capsys.readouterr()
    assert "a 4.0.1 -> 4.0.2 (notes from LinuxServer/docker-sonarr):" in out
    assert "  4.0.2:" in out and "    - more" in out
    assert "breaking: the config moved (back up before updating)" in err


def test_notes_kept_over_a_failed_read_say_when_they_were_read(cli, capsys):
    stale = {**READY, "read_at": "2026-11-25T09:00:00Z", "stale": "the GitHub API's rate limit is reached"}
    assert run_with(cli, Fake({NOTES: [jdoc(stale)]}), "updates", "notes", "a") == 0
    out, err = capsys.readouterr()
    assert ("a: the newer read from GitHub failed (the GitHub API's rate limit is reached); "
            "this is from the notes read 2026-11-25T09:00:00Z") in err  # fmt: skip
    assert "    - more" in out


def test_kept_notes_that_do_not_cover_the_move_still_warn(cli, capsys):
    none = {"state": "none", "reason": "no published note covers this move", "read_at": "2026-11-25T09:00:00Z",
            "stale": "the GitHub API's rate limit is reached"}  # fmt: skip
    assert run_with(cli, Fake({NOTES: [jdoc(none)]}), "updates", "notes", "a") == 0
    out, err = capsys.readouterr()
    assert "no published note covers this move" in out
    assert "the newer read from GitHub failed (the GitHub API's rate limit is reached)" in err


def test_notes_asks_for_the_container_and_the_refresh(cli):
    path = "/api/updates/a/notes?container=db&refresh=true"
    f = Fake({("GET", path): [jdoc({**READY, "notes": []})]})
    assert run_with(cli, f, "updates", "notes", "a", "--container", "db", "--refresh") == 0
    assert f.paths("GET") == [path]


def test_notes_with_nothing_to_show_says_so_and_succeeds(cli, capsys):
    f = Fake({NOTES: [jdoc({"state": "none", "reason": "no published note covers this move"})]})
    assert run_with(cli, f, "updates", "notes", "a") == 0
    assert "no published note covers this move" in capsys.readouterr().out


def test_notes_that_cannot_be_read_fail_with_the_reason(cli, capsys):
    f = Fake({NOTES: [jdoc({"state": "unavailable", "reason": "the GitHub API's rate limit is reached",
                            "source": "LinuxServer/docker-sonarr"})]})  # fmt: skip
    assert run_with(cli, f, "updates", "notes", "a") == 1
    err = capsys.readouterr().err
    assert "the notes are unavailable (the GitHub API's rate limit is reached)" in err


# --- the tested ceiling ------------------------------------------------------------------------------

UNT = {"ceiling": "1.2", "untested_tag": "1.3.0", "untested_version": "1.3.0", "untested_bump": "minor",
       "untested_since": "2026-12-01T00:00:00Z", "available_tag": None, "available_version": None, "bump": None}  # fmt: skip


def test_ls_says_a_newer_version_is_not_yet_validated_and_a_block_names_the_fix(cli, capsys):
    rows = [vrow(**UNT), vrow("b", blocked_reason="3.0 needs a migration"),
            vrow("c", ceiling="1.2", above_ceiling=True, current_tag="1.4.0")]  # fmt: skip
    assert run_with(cli, Fake({LIST: [jdoc(rows)]}), "updates", "ls") == 0
    out = capsys.readouterr().out
    assert "untested: 1.3.0 (minor) is not yet validated by StackHull (StackHull has tested up to 1.2)" in out
    assert "blocked: 3.0 needs a migration. Update StackHull; a release that handles this raises the tested version." in out
    assert "StackHull has validated up to 1.2" in out


def test_apply_an_untested_release_names_the_exact_command(cli, capsys):
    f = Fake({LIST: [jdoc([vrow(**UNT)])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a") == 1
    err = capsys.readouterr().err
    assert "cs updates apply a --allow-untested" in err and APPLY[1] not in [c[1] for c in f.calls]


def test_a_combined_move_names_both_flags_whichever_one_was_already_passed(cli, capsys):
    refused = {"kind": "skipped", "at": "t", "error_class": "major_requires_allow", "message": "needs the flag"}
    both = vrow(**{**UNT, "notice": refused})
    f = Fake({LIST: [jdoc([both])]})
    assert run_with(cli, f, "updates", "apply", "a", "--allow-major") == 1  # untested still missing
    assert "cs updates apply a --allow-major --allow-untested" in capsys.readouterr().err
    assert run_with(cli, f, "updates", "apply", "a", "--allow-untested") == 1  # major still missing
    assert "cs updates apply a --allow-major --allow-untested" in capsys.readouterr().err


def test_apply_allow_untested_needs_confirmation_then_sends_the_flag(cli, capsys):
    f = Fake({LIST: [jdoc([vrow(**UNT)])], APPLY: [jdoc({"job_ids": [5]}, 202)], **jobs(5)})
    assert run_with(cli, f, "updates", "apply", "a", "--allow-untested") == 2  # no tty: confirm with --yes
    assert "--yes" in capsys.readouterr().err and APPLY[1] not in [c[1] for c in f.calls]
    assert run_with(cli, f, "updates", "apply", "a", "--allow-untested", "--yes") == 0
    sent = json.loads(next(c for c in f.calls if c[1] == "/api/updates/apply")[3])
    assert sent == {"app": "a", "allow_major": False, "allow_untested": True}


def test_cs_update_names_the_untested_command_and_all_skips_it(cli, capsys):
    f = Fake({LIST: [jdoc([vrow(**UNT)])]})
    assert run_with(cli, f, "update", "a", "--yes") == 1
    assert "cs updates apply a --allow-untested" in capsys.readouterr().err
    assert run_with(cli, f, "update", "--all", "--yes") == 0
    out = capsys.readouterr().out
    assert "skip (untested)" in out and "1 newer version not yet validated by StackHull" in out
    assert APPLY[1] not in [c[1] for c in f.calls]
