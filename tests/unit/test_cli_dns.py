"""``cs dns`` through the local API (a scripted transport stands in for the daemon)."""

from __future__ import annotations

import json

import pytest
from test_cli_client import Fake, jdoc, run_with

from stackhull.cli import build_parser

P = "/api/dns"
RUN = {"status": "ok", "reason": "", "applied": 1, "failed": 0, "skipped": 0, "backup_id": 7}
REC = {"type": "A", "name": "cs.example.com", "content": "192.0.2.50", "ttl": 300, "priority": None, "data": None,
       "owner": "cs", "source": "panel"}  # fmt: skip
PENDING = [{"id": 3, "action": "create", "item": "abc", "record": REC, "live": None, "reason": "review mode",
            "created_at": "2026-11-20T00:00:00Z"}]  # fmt: skip
ROW = {"id": 5, "name": "nas", "kind": "host", "v6_suffix": "::1", "v4_mode": "nat", "v4_fixed": None,
       "lan_addr": None, "value": None, "priority": None, "enabled": True, "created_at": "x", "updated_at": "x"}  # fmt: skip
STATUS = {"mode": "review", "domain_set": True, "zone_known": True, "cloudflare_configured": True,
          "last_run": {"status": "ok", "at": "2026-11-20T00:00:00Z", "reason": "", "counts": {"review": 2}},
          "facts": {"public_v4": {"value": "192.0.2.50", "fresh": True, "stale": False, "at": "2026-11-20T00:00:00Z"},
                    "host_v6": "2001:db8::10", "nat4": [{"port": 443, "proto": "tcp", "state": "ok"}]},
          "pending": 1}  # fmt: skip
PLAN = {"fresh": True, "at": None, "counts": {}, "notes": ["a note"],
        "items": [{"id": "abc", "class": "review", "action": "create", "record": REC, "live_id": None,
                   "reason": "review mode"}]}  # fmt: skip
IMPORT = {"adopt": [], "queued": 0, "notes": [], "records": [{"id": "a1", **REC, "owner": "foreign"}],
          "counts": {"owner": {"foreign": 1}, "type": {"A": 1}},
          "suggestions": [{"id": "0123456789ab", "name": "@", "kind": "host", "v6_suffix": "::1", "v4_mode": "nat",
                           "v4_fixed": None, "value": None, "priority": None, "note": None, "live_ids": ["a1"]}]}  # fmt: skip
BACKUPS = [{"id": 7, "taken_at": "2026-11-20T00:00:00Z", "reason": "pre-apply", "record_count": 2}]


def bodies(fake, method, path):
    return [json.loads(b) if b else None for m, p, _, b in fake.calls if (m, p) == (method, path)]


def test_the_parser_knows_every_action():
    p = build_parser()
    a = p.parse_args(["dns", "manual", "add", "@", "--v6-suffix", "::1", "--v4", "nat"])
    assert (a.manual_action, a.name, a.kind, a.v6_suffix, a.v4) == ("add", "@", "host", "::1", "nat")
    for argv in (["status", "--json"], ["plan", "--fresh", "--json"], ["pending", "--json"], ["apply", "--all"],
                 ["apply", "1", "2"], ["reject", "1"], ["manual", "ls", "--json"], ["manual", "rm", "4"],
                 ["manual", "set", "4", "--disable"], ["import", "--json"], ["accept", "abc"], ["backups", "--json"],
                 ["restore", "7", "--force"], ["run"], ["verify", "--json"]):  # fmt: skip
        p.parse_args(["dns", *argv])
    with pytest.raises(SystemExit):
        p.parse_args(["dns", "manual", "add", "nas", "--v4", "not-an-ip"])
    with pytest.raises(SystemExit):
        p.parse_args(["dns", "reject"])  # at least one id


def test_status_human_and_json(cli, capsys):
    fake = Fake({("GET", f"{P}/status"): [jdoc(STATUS)]})
    assert run_with(cli, fake, "dns", "status") == 0
    out = capsys.readouterr().out
    assert "mode: review" in out and "  token stored" in out and "****" not in out and "v4 forward 443/tcp: ok" in out
    assert "pending review: 1" in out and "review 2" in out
    assert run_with(cli, fake, "dns", "status", "--json") == 0
    assert json.loads(capsys.readouterr().out) == STATUS


def test_plan_fresh_and_pending(cli, capsys):
    fake = Fake({("GET", f"{P}/plan?fresh=true"): [jdoc(PLAN)], ("GET", f"{P}/pending"): [jdoc(PENDING)]})
    assert run_with(cli, fake, "dns", "plan", "--fresh") == 0
    out = capsys.readouterr().out
    assert "plan (fresh)" in out and "review  create   A cs.example.com 192.0.2.50" in out and "note: a note" in out
    assert run_with(cli, fake, "dns", "pending") == 0
    assert "   3 create" in capsys.readouterr().out


def test_apply_by_id_all_and_nothing(cli, capsys):
    fake = Fake({("GET", f"{P}/pending"): [jdoc(PENDING)], ("POST", f"{P}/pending/apply"): [jdoc(RUN)]})
    assert run_with(cli, fake, "dns", "apply", "3", "4") == 0
    assert run_with(cli, fake, "dns", "apply", "--all") == 0
    assert bodies(fake, "POST", f"{P}/pending/apply") == [{"ids": [3, 4]}, {"ids": [3]}]
    assert "ok: 1 applied, 0 failed, 0 skipped (backup 7)" in capsys.readouterr().out
    empty = Fake({("GET", f"{P}/pending"): [jdoc([])]})
    assert run_with(cli, empty, "dns", "apply", "--all") == 2
    failed = Fake({("POST", f"{P}/pending/apply"): [jdoc({**RUN, "status": "partial"})]})
    assert run_with(cli, failed, "dns", "apply", "3") == 1


def test_reject_and_accept(cli, capsys):
    fake = Fake({("POST", f"{P}/pending/reject"): [jdoc({"rejected": 1})],
                 ("POST", f"{P}/import/accept"): [jdoc([{**ROW, "name": "@"}])]})  # fmt: skip
    assert run_with(cli, fake, "dns", "reject", "3") == 0
    assert run_with(cli, fake, "dns", "accept", "0123456789ab") == 0
    assert bodies(fake, "POST", f"{P}/pending/reject") == [{"ids": [3]}]
    assert bodies(fake, "POST", f"{P}/import/accept") == [{"ids": ["0123456789ab"]}]
    out = capsys.readouterr().out
    assert "rejected 1 item(s)" in out and "added    5 @" in out


def test_manual_ls_add_set_rm(cli, capsys):
    fake = Fake({("GET", f"{P}/manual"): [jdoc([ROW])], ("POST", f"{P}/manual"): [jdoc(ROW, 201)],
                 ("PUT", f"{P}/manual/5"): [jdoc({**ROW, "enabled": False})], ("DELETE", f"{P}/manual/5"): [(204, [])]})  # fmt: skip
    assert run_with(cli, fake, "dns", "manual", "ls") == 0
    assert "nas" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "manual", "add", "nas", "--kind", "host", "--v6-suffix", "::1", "--v4", "nat") == 0
    assert run_with(cli, fake, "dns", "manual", "add", "box", "--v4", "198.51.100.7") == 0
    assert run_with(cli, fake, "dns", "manual", "add", "@", "--kind", "txt", "--value", "v=spf1 -all") == 0
    assert bodies(fake, "POST", f"{P}/manual") == [
        {"name": "nas", "kind": "host", "v4_mode": "nat", "v4_fixed": None, "v6_suffix": "::1"},
        {"name": "box", "kind": "host", "v4_mode": "fixed", "v4_fixed": "198.51.100.7"},
        {"name": "@", "kind": "txt", "value": "v=spf1 -all"}]  # fmt: skip
    assert run_with(cli, fake, "dns", "manual", "set", "5", "--disable") == 0
    assert bodies(fake, "PUT", f"{P}/manual/5") == [{"enabled": False}]
    assert "(disabled)" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "manual", "set", "5") == 2  # nothing to change
    assert run_with(cli, fake, "dns", "manual", "rm", "5") == 0
    assert "removed manual row 5" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "manual", "ls", "--json") == 0
    assert json.loads(capsys.readouterr().out) == [ROW]


def test_import_backups_restore_run_verify(cli, capsys):
    fake = Fake({("POST", f"{P}/import"): [jdoc(IMPORT)], ("GET", f"{P}/backups"): [jdoc(BACKUPS)],
                 ("POST", f"{P}/backups/7/restore"): [jdoc(RUN)], ("POST", f"{P}/run"): [jdoc({"job_id": 42}, 202)],
                 ("GET", f"{P}/token/verify"): [jdoc({"valid": True, "zone_found": False})]})  # fmt: skip
    assert run_with(cli, fake, "dns", "import") == 0
    out = capsys.readouterr().out
    assert "1 live records (foreign 1)" in out and "0123456789ab @ host v6 ::1 v4 nat" in out
    assert run_with(cli, fake, "dns", "backups") == 0
    assert "pre-apply" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "restore", "7", "--force") == 0
    assert bodies(fake, "POST", f"{P}/backups/7/restore") == [{"force": True}]
    assert run_with(cli, fake, "dns", "run") == 0
    assert "job 42" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "verify") == 1  # the zone is not visible: a scripted verify fails
    assert "the token is valid; zone: not found" in capsys.readouterr().out
    assert run_with(cli, fake, "dns", "verify", "--json") == 1
    assert json.loads(capsys.readouterr().out) == {"valid": True, "zone_found": False}


def test_verify_exits_zero_only_when_the_token_and_zone_are_both_good(cli, capsys):
    good = Fake({("GET", f"{P}/token/verify"): [jdoc({"valid": True, "zone_found": True})]})
    assert run_with(cli, good, "dns", "verify") == 0
    dead = Fake({("GET", f"{P}/token/verify"): [jdoc({"valid": False, "zone_found": False})]})
    assert run_with(cli, dead, "dns", "verify") == 1
    assert "the token is not valid" in capsys.readouterr().out


def test_dns_off_names_the_switch_to_review(cli, capsys):
    """While off, verify / plan --fresh / import print the API's hint and fail."""
    off = {"code": "dns_off", "message": "DNS management is off: switch it to review first (Settings → DNS), "
           "then try again", "detail": None}  # fmt: skip
    fake = Fake({("GET", f"{P}/token/verify"): [jdoc(off, 409)], ("GET", f"{P}/plan?fresh=true"): [jdoc(off, 409)],
                 ("POST", f"{P}/import"): [jdoc(off, 409)]})  # fmt: skip
    for argv in (["verify"], ["plan", "--fresh"], ["import"]):
        assert run_with(cli, fake, "dns", *argv) == 1, argv
        assert "switch it to review first" in capsys.readouterr().err, argv


def test_an_api_error_is_reported_not_raised(cli, capsys):
    fake = Fake({("POST", f"{P}/backups/7/restore"): [jdoc({"code": "conflict", "message": "dns: over the cap",
                                                             "detail": {}}, 409)]})  # fmt: skip
    assert run_with(cli, fake, "dns", "restore", "7") != 0
    assert "over the cap" in capsys.readouterr().err


def _timeouts(fake, method, path):
    return [t for m, p, t in fake.timeouts if (m, p) == (method, path)]


def test_apply_scales_the_timeout_with_the_ids_and_caps_it(cli):
    fake = Fake({("POST", f"{P}/pending/apply"): [jdoc(RUN)]})
    assert run_with(cli, fake, "dns", "apply", "1", "2") == 0
    assert run_with(cli, fake, "dns", "apply", *[str(i) for i in range(1, 72)]) == 0
    assert run_with(cli, fake, "dns", "apply", *[str(i) for i in range(1, 400)]) == 0
    assert _timeouts(fake, "POST", f"{P}/pending/apply") == [36, 243, 600]
    assert _timeouts(Fake({("GET", f"{P}/status"): [jdoc(STATUS)]}), "GET", "x") == []


def test_restore_waits_300_seconds(cli):
    fake = Fake({("POST", f"{P}/backups/7/restore"): [jdoc(RUN)]})
    assert run_with(cli, fake, "dns", "restore", "7") == 0
    assert _timeouts(fake, "POST", f"{P}/backups/7/restore") == [300.0]


@pytest.mark.parametrize("argv, path", [(("apply", "3"), f"{P}/pending/apply"),
                                        (("restore", "7"), f"{P}/backups/7/restore")])
def test_a_client_timeout_is_honest_reads_status_and_exits_3(cli, capsys, argv, path):
    fake = Fake({("POST", path): [(TimeoutError("timed out"), [])], ("GET", f"{P}/status"): [jdoc(STATUS)]})
    assert run_with(cli, fake, "dns", *argv) == 3
    cap = capsys.readouterr()
    assert "may still be applying" in cap.err and "cs dns status" in cap.err
    assert "internal error" not in cap.err
    assert "last run: ok at 2026-11-20" in cap.out
    assert fake.paths("GET") == [f"{P}/status"]


@pytest.mark.parametrize("verb", ["apply", "reject"])
def test_a_non_numeric_id_is_a_usage_error(cli, capsys, verb):
    fake = Fake({})
    assert run_with(cli, fake, "dns", verb, "abc") == 2
    err = capsys.readouterr().err
    assert "invalid int value: 'abc'" in err and "internal error" not in err
    assert fake.calls == []


def test_reject_sends_the_ids_as_integers(cli, capsys):
    fake = Fake({("POST", f"{P}/pending/reject"): [jdoc({"rejected": 2})]})
    assert run_with(cli, fake, "dns", "reject", "3", "4") == 0
    assert bodies(fake, "POST", f"{P}/pending/reject") == [{"ids": [3, 4]}]


SETTINGS = {"dns": {"values": {"mode": "review"}}, "edge": {"values": {"domain": "example.com"}}}
KEY = "0123456789abcdef"  # a plan item key: what a re-stamp approval sends, never the queue id
FORMER_ROW = {"id": 8, "action": "adopt", "item": KEY, "live": {"id": "f1", "comment": "managed by Formerapp [panel]"},
              "record": REC, "created_at": "2026-11-20T00:00:00Z",
              "reason": "carries a previous owner's note (Formerapp): a foreign A blocks a StackHull A at cs.<zone>"}
PLAIN_ROW = {**FORMER_ROW, "id": 9, "item": "fedcba9876543210",
             "reason": "a foreign A blocks a StackHull A at cs.<zone>: adopt it"}
RESTAMP_RUN = {**RUN, "rows": [{"item": KEY, "status": "applied", "reason": ""}]}


def restamp_fake(settings=SETTINGS, run=RESTAMP_RUN, pending=(FORMER_ROW, PLAIN_ROW, *PENDING)):
    return Fake({("GET", "/api/settings"): [jdoc(settings)],
                 ("GET", f"{P}/pending"): [jdoc(list(pending))],
                 ("POST", f"{P}/pending/restamp"): [jdoc(run)]})  # fmt: skip


def test_restamp_without_apply_lists_masked_rows_and_approves_nothing(cli, capsys):
    fake = restamp_fake()
    assert run_with(cli, fake, "dns", "restamp") == 0
    out = capsys.readouterr().out
    assert "1 record(s) carry a previous owner's note" in out and "(A 1)" in out
    assert "   8 A      cs.<zone>" in out and "example.com" not in out
    assert bodies(fake, "POST", f"{P}/pending/restamp") == []


def test_restamp_apply_with_yes_approves_only_the_flagged_rows_by_item_key(cli, capsys):
    fake = restamp_fake()
    assert run_with(cli, fake, "dns", "restamp", "--apply", "--yes") == 0
    assert bodies(fake, "POST", f"{P}/pending/restamp") == [{"items": [KEY]}]
    assert bodies(fake, "POST", f"{P}/pending/apply") == []  # never the queue-id path
    assert "ok: 1 applied" in capsys.readouterr().out


def test_restamp_apply_without_yes_and_no_terminal_asks_and_writes_nothing(cli, capsys):
    fake = restamp_fake()
    assert run_with(cli, fake, "dns", "restamp", "--apply") == 2
    assert bodies(fake, "POST", f"{P}/pending/restamp") == []
    assert "not confirmed; pass --yes" in capsys.readouterr().err


def test_restamp_apply_asks_on_a_terminal_and_a_no_writes_nothing(cli, monkeypatch):
    from stackhull.cli.commands import _common

    monkeypatch.setattr(_common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt: "n")
    fake = restamp_fake()
    assert run_with(cli, fake, "dns", "restamp", "--apply") == 2  # a declined confirmation, like every verb
    assert bodies(fake, "POST", f"{P}/pending/restamp") == []
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert run_with(cli, fake, "dns", "restamp", "--apply") == 0
    assert bodies(fake, "POST", f"{P}/pending/restamp") == [{"items": [KEY]}]


def test_restamp_while_dns_is_off_approves_nothing(cli, capsys):
    fake = restamp_fake({**SETTINGS, "dns": {"values": {"mode": "off"}}})
    assert run_with(cli, fake, "dns", "restamp", "--apply", "--yes") == 1
    assert "DNS management is off" in capsys.readouterr().out
    assert [p for m, p, _, _ in fake.calls if p.startswith(P)] == []


def test_restamp_apply_exits_one_when_nothing_was_applied(cli, capsys):
    run = {**RUN, "applied": 0, "skipped": 1,
           "rows": [{"item": KEY, "status": "skipped", "reason": "the live TTL differs"}]}  # fmt: skip
    fake = restamp_fake(run=run, pending=[FORMER_ROW])
    assert run_with(cli, fake, "dns", "restamp", "--apply", "--yes") == 1
    out = capsys.readouterr().out
    assert "ok: 0 applied" in out and "  skipped A      cs.<zone>: the live TTL differs" in out


def test_restamp_apply_prints_each_row_not_applied_and_exits_one_when_partly_done(cli, capsys):
    other = {**FORMER_ROW, "id": 10, "item": "00000000000000aa", "record": {**REC, "type": "AAAA",
             "name": "www.example.com", "content": "2001:db8::10"}}  # fmt: skip
    run = {**RUN, "applied": 1, "skipped": 1, "failed": 0,
           "rows": [{"item": KEY, "status": "applied", "reason": ""},
                    {"item": other["item"], "status": "skipped",
                     "reason": "no longer queued: the record or the plan changed since the list"}]}  # fmt: skip
    fake = restamp_fake(run=run, pending=[FORMER_ROW, other])
    assert run_with(cli, fake, "dns", "restamp", "--apply", "--yes") == 1
    out = capsys.readouterr().out
    assert "ok: 1 applied, 0 failed, 1 skipped" in out
    assert "  skipped AAAA   www.<zone>: no longer queued" in out and "  applied" not in out
    assert "example.com" not in out
