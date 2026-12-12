"""Remembering the zone a domain change leaves behind, and listing what it still holds (no zone writes).

Every test runs against the in-memory zone fake: no real zone is ever read or written, and each listing
asserts the fake saw no write method.
"""

from __future__ import annotations

import json
import os
import stat

import pytest
from _dns_helpers import TOKEN, Z, Zone, client, go, setup, tag
from _forward_helpers import widen

from stackhull import cli as cli_pkg
from stackhull.cli import build_parser, commands
from stackhull.core.checks import CheckContext
from stackhull.dns import doctor, old_zone, reconcile, store
from stackhull.dns.cloudflare import TOKEN_SECRET, CloudflareClient

OTHER = "example.net"


@pytest.fixture(autouse=True)
def _wide(monkeypatch):
    widen(monkeypatch)


@pytest.fixture
def rt(bundled):
    return setup(bundled)


def ctx(rt):
    return CheckContext(settings=rt.settings, docker=None, paths=rt.paths, listen_port=0, host=None,
                        secrets=rt.secrets, db=rt.db, registry=rt.registry)  # fmt: skip


def noted(rt, zone=OTHER, zid="z1"):
    store.set_state(rt.db, reconcile.PREVIOUS_ZONE, json.dumps({"zone": zone, "id": zid, "at": "2026-12-01T00:00:00Z"}))


def old_zone_with_records():
    zone = Zone()
    zone.add("a1", "A", f"nas.{OTHER}", "192.0.2.50", comment=tag("host:nas"))
    zone.add("a2", "AAAA", f"www.{OTHER}", "2001:db8::5", comment="managed by StackHull [host:www]")
    zone.add("a3", "A", f"foreign.{OTHER}", "192.0.2.77", comment="hand made")
    zone.add("a4", "TXT", OTHER, "v=spf1 -all", comment=None)
    return zone


def use_zone(monkeypatch, rt, zone):
    rt.secrets.set(TOKEN_SECRET, TOKEN, kind="token")
    monkeypatch.setattr(old_zone, "CloudflareClient", lambda token: CloudflareClient(token, opener=zone, backoff=0))


def run_cli(monkeypatch, rt, *argv):
    monkeypatch.setattr(commands._common, "is_root", lambda: True)
    monkeypatch.setattr(rt, "close", lambda: None)

    def no_api():
        raise AssertionError("old-zone must not go through the local API")

    return cli_pkg.main(["dns", "old-zone", *argv], runtime_factory=lambda: rt, client_factory=no_api)


# ------------------------------------------------------------------ remembering the zone


def test_a_cached_zone_id_keeps_the_zone_name(rt):
    go(rt, Zone())
    assert store.get_state(rt.db, reconcile.ZONE_NAME) == Z
    assert reconcile.previous_zone(rt) is None


def test_a_domain_change_stores_the_previous_zone(rt):
    go(rt, Zone())
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    got = reconcile.previous_zone(rt)
    assert (got["zone"], got["id"]) == (Z, "z1") and got["at"]
    assert store.get_state(rt.db, reconcile.ZONE_ID) == f"z-{OTHER}"
    assert store.get_state(rt.db, reconcile.ZONE_NAME) == OTHER


def test_the_note_survives_later_runs_on_the_new_zone(rt):
    go(rt, Zone())
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    go(rt, Zone())
    assert reconcile.previous_zone(rt)["zone"] == Z


def test_going_back_to_the_noted_zone_notes_the_zone_just_left(rt):
    go(rt, Zone())
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    rt.store.update("edge", {"domain": Z}, actor="operator")
    go(rt, Zone())
    assert reconcile.previous_zone(rt)["zone"] == OTHER  # the first zone is managed again: not listed as old


def test_a_chain_of_changes_notes_only_the_zone_just_left(rt):
    go(rt, Zone())
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    rt.store.update("edge", {"domain": "example.org"}, actor="operator")
    go(rt, Zone())
    got = reconcile.previous_zone(rt)
    assert (got["zone"], got["id"]) == (OTHER, f"z-{OTHER}")


def test_flipping_back_notes_the_zone_left_with_its_own_id(rt):
    go(rt, Zone())
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    rt.store.update("edge", {"domain": Z}, actor="operator")
    go(rt, Zone())
    got = reconcile.previous_zone(rt)
    assert (got["zone"], got["id"]) == (OTHER, f"z-{OTHER}")
    assert store.get_state(rt.db, reconcile.ZONE_ID) == "z1"


def test_a_note_naming_the_current_zone_is_ignored(rt):
    noted(rt, zone=Z)
    assert old_zone.note(rt) is None and old_zone.read(rt) is None
    assert doctor.check_old_zone(ctx(rt)) is None


def test_an_id_cached_before_the_name_was_kept_gets_its_name_without_a_call(rt):
    store.set_state(rt.db, reconcile.ZONE_ID, "z1")
    store.set_state(rt.db, reconcile.ZONE_KEY, reconcile._zone_key(Z))
    zone = Zone()
    assert reconcile._zone_id(rt, client(zone), Z) == "z1"
    assert zone.calls == [] and store.get_state(rt.db, reconcile.ZONE_NAME) == Z


def test_a_domain_change_with_no_remembered_name_notes_nothing(rt):
    store.set_state(rt.db, reconcile.ZONE_ID, "z1")
    store.set_state(rt.db, reconcile.ZONE_KEY, reconcile._zone_key(Z))
    rt.store.update("edge", {"domain": OTHER}, actor="operator")
    go(rt, Zone())
    assert reconcile.previous_zone(rt) is None


# ------------------------------------------------------------------ listing the old zone


def test_old_zone_lists_only_records_that_carry_our_note_and_never_writes(rt, monkeypatch):
    noted(rt)
    zone = old_zone_with_records()
    use_zone(monkeypatch, rt, zone)
    got = old_zone.read(rt)
    assert got["readable"] and sorted(r["id"] for r in got["records"]) == ["a1", "a2"]
    assert zone.writes() == [] and {c[0] for c in zone.calls} == {"GET"}


def test_old_zone_without_a_note_makes_no_call(rt, monkeypatch):
    zone = old_zone_with_records()
    use_zone(monkeypatch, rt, zone)
    assert old_zone.read(rt) is None and zone.calls == []


def test_old_zone_makes_no_call_while_dns_is_off(rt, monkeypatch, capsys):
    noted(rt, zone=OTHER, zid="zold9")
    zone = old_zone_with_records()
    use_zone(monkeypatch, rt, zone)
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    assert run_cli(monkeypatch, rt) == 0
    out = capsys.readouterr().out
    assert "zold9" in out and "off" in out and zone.calls == []


def test_the_doctor_is_silent_while_dns_is_off(rt):
    noted(rt, zone=OTHER)
    rt.store.update("dns", {"mode": "off"}, actor="operator")
    assert doctor.check_old_zone(ctx(rt)) is None


def test_old_zone_with_a_token_that_cannot_read_it_keeps_the_zone_id(rt, monkeypatch, capsys):
    import io
    import urllib.error

    noted(rt, zid="zold9")

    def deny(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 403, "no", {}, io.BytesIO(b'{"success": false, "errors": []}'))

    use_zone(monkeypatch, rt, deny)
    assert run_cli(monkeypatch, rt) == 1
    err = capsys.readouterr().err
    assert "zold9" in err and "could not read" in err and OTHER not in err


def test_old_zone_without_a_stored_token_says_so(rt, capsys, monkeypatch):
    noted(rt, zid="zold9")
    assert run_cli(monkeypatch, rt) == 1
    assert "zold9" in capsys.readouterr().err


def test_old_zone_prints_masked_names_through_the_cli(rt, monkeypatch, capsys):
    noted(rt, zone=OTHER)
    zone = old_zone_with_records()
    zone.add("a5", "MX", OTHER, f"mail.{OTHER}", comment=tag("mail"), priority=10)
    zone.add("a6", "CNAME", f"cal.{OTHER}", f"Host.{OTHER}.", comment=tag("host:cal"))
    use_zone(monkeypatch, rt, zone)
    assert run_cli(monkeypatch, rt) == 0
    out = capsys.readouterr().out
    assert "nas.<zone>" in out and "www.<zone>" in out and "foreign" not in out
    assert "mail.<zone>" in out and "host.<zone>" in out and OTHER not in out and TOKEN not in out
    assert zone.writes() == []


def test_old_zone_says_so_when_nothing_is_remembered(rt, monkeypatch, capsys):
    assert run_cli(monkeypatch, rt) == 0
    assert "no previous zone" in capsys.readouterr().out


# ------------------------------------------------------------------ export and forget


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_export_writes_an_owner_only_file_without_the_token(rt, monkeypatch, tmp_path):
    noted(rt)
    zone = old_zone_with_records()
    use_zone(monkeypatch, rt, zone)
    out = tmp_path / "old.json"
    out.write_text("stale", encoding="utf-8")
    out.chmod(0o644)
    assert run_cli(monkeypatch, rt, "--export", str(out)) == 0
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    text = out.read_text(encoding="utf-8")
    doc = json.loads(text)
    assert doc["zone"] == OTHER and sorted(r["id"] for r in doc["records"]) == ["a1", "a2"]
    assert TOKEN not in text and "token" not in text.lower()
    assert zone.writes() == []


def test_export_content_is_json_with_the_records(rt, monkeypatch, tmp_path):
    noted(rt)
    use_zone(monkeypatch, rt, old_zone_with_records())
    out = tmp_path / "old.json"
    assert run_cli(monkeypatch, rt, "--export", str(out)) == 0
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert {r["name"] for r in doc["records"]} == {f"nas.{OTHER}", f"www.{OTHER}"} and TOKEN not in out.read_text(encoding="utf-8")


def test_a_failed_export_leaves_an_existing_file_untouched(rt, tmp_path):
    out = tmp_path / "old.json"
    out.write_bytes(b"known contents\n")
    payload = {"zone": OTHER, "zone_id": "z1", "at": None,
               "records": [{"name": "x", "value": {"not", "serialisable"}}]}  # fmt: skip
    with pytest.raises(TypeError):
        old_zone.export(out, payload)
    assert out.read_bytes() == b"known contents\n"
    assert not list(tmp_path.glob(".old.json.*"))  # no stray temp file


def test_a_failed_rename_leaves_the_old_file_and_no_temp_behind(rt, monkeypatch, tmp_path):
    out = tmp_path / "old.json"
    out.write_bytes(b"known contents\n")

    def broken_replace(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "replace", broken_replace)
    payload = {"zone": OTHER, "zone_id": "z1", "at": None, "records": []}
    with pytest.raises(OSError) as caught:
        old_zone.export(out, payload)
    assert caught.value.errno == 28, "the write error surfaces unchanged"
    assert out.read_bytes() == b"known contents\n"
    assert not list(tmp_path.glob(".old.json.*")), "the temp file must not be left behind"


def test_forget_clears_the_note_and_makes_no_call(rt, monkeypatch, capsys):
    noted(rt)
    zone = old_zone_with_records()
    use_zone(monkeypatch, rt, zone)
    assert run_cli(monkeypatch, rt, "--forget") == 0
    assert reconcile.previous_zone(rt) is None and zone.calls == []
    assert "forgot" in capsys.readouterr().out


def test_the_parser_has_no_delete_flag():
    a = build_parser().parse_args(["dns", "old-zone", "--export", "f.json", "--forget"])
    assert (a.action, a.export, a.forget) == ("old-zone", "f.json", True)
    with pytest.raises(SystemExit):
        build_parser().parse_args(["dns", "old-zone", "--delete"])


# ------------------------------------------------------------------ doctor


def test_the_doctor_is_silent_without_a_note(rt):
    assert doctor.check_old_zone(ctx(rt)) is None


def test_the_doctor_warns_while_the_note_exists_and_clears_after_forget(rt, monkeypatch):
    noted(rt)
    res = doctor.check_old_zone(ctx(rt))
    assert res.id == "dns.old_zone" and res.status == "warn"
    assert OTHER not in f"{res.summary} {res.hint} {res.data}" and "dns old-zone" in res.hint
    assert run_cli(monkeypatch, rt, "--forget") == 0
    assert doctor.check_old_zone(ctx(rt)) is None
