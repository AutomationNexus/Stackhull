"""A version move's warning (a breaking change, a required migration) is shown red, never silently.

Two sources feed it. StackHull's own release notes are read locally (they ship in the wheel), so a marker line in a
section is detected. An app's notes are an upstream link StackHull never fetches, so its manifest states the warning.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from stackhull.apps.manifest import UpdateRisk, UpdateSpec
from stackhull.updates import release_notes


# --- the marker in StackHull's own release notes ---------------------------------------------------------------


@pytest.mark.parametrize(("line", "kind", "note"), [
    ("**Breaking:** the legacy endpoint is gone", "breaking", "the legacy endpoint is gone"),
    ("**Breaking change:** entries move", "breaking", "entries move"),
    ("- Migration required: the database is rewritten in place", "migration", "the database is rewritten in place"),
    ("* **Migration needed:** back up first", "migration", "back up first"),
    ("Breaking — entries move", "breaking", "entries move"),
    ("> Migration: the state root moves", "migration", "the state root moves"),
])
def test_a_marker_line_is_read_as_a_risk(line: str, kind: str, note: str):
    assert release_notes.risk(f"some ordinary line\n{line}\nmore") == (kind, note)


@pytest.mark.parametrize("text", [
    "the migration to 3.x is done by its own tool",  # the word inside a sentence is not a marker
    "Migration of data is automatic",  # no separator after the word
    "nothing to see here",
])
def test_an_ordinary_sentence_is_not_a_risk(text: str):
    assert release_notes.risk(text) is None


def test_the_first_marker_wins_and_the_sentence_is_capped():
    long = "x" * (release_notes.RISK_NOTE_CAP + 50)
    assert release_notes.risk(f"**Breaking:** {long}\n**Migration required:** second") == (
        "breaking", long[:release_notes.RISK_NOTE_CAP])


# --- the manifest's declared warning for an app ---------------------------------------------------------


def spec(**kw) -> UpdateSpec:
    return UpdateSpec(scheme="semver", series=r"^\d+\.\d+\.\d+$", **kw)


def test_the_warning_applies_to_the_move_that_crosses_it():
    s = spec(risks=(UpdateRisk(at="5.0.0", kind="breaking", note="the web API changed"),))
    assert s.risk_for("4.6.9", "5.0.0").note == "the web API changed"
    assert s.risk_for("4.6.9", "5.2.1").kind == "breaking"
    assert s.risk_for("4.6.9", "4.7.0") is None  # below the threshold
    assert s.risk_for("5.0.0", "5.0.1") is None  # already past it
    assert s.risk_for(None, "5.0.1").kind == "breaking"  # a running version it cannot read warns
    assert s.risk_for("4.6.9", None) is None  # no offer, no warning


def test_the_highest_crossed_warning_is_the_one_reported():
    s = spec(risks=(
        UpdateRisk(at="5.0.0", kind="breaking", note="first"),
        UpdateRisk(at="6.0.0", kind="migration", note="second"),
    ))
    assert s.risk_for("4.9.0", "6.1.0").note == "second"
    assert s.risk_for("5.5.0", "6.0.0").note == "second"


@pytest.mark.parametrize("bad", [
    {"at": "next", "note": "a"},
    {"at": "5.0.0", "note": "two\nlines"},
    {"at": "5.0.0", "note": ""},
    {"at": "5.0.0", "kind": "danger", "note": "a"},
])
def test_a_malformed_risk_is_refused(bad: dict[str, str]):
    with pytest.raises(ValidationError):
        UpdateRisk(**bad)


def test_duplicate_thresholds_and_too_many_risks_are_refused():
    dup = (UpdateRisk(at="5.0.0", note="a"), UpdateRisk(at="5.0.0", note="b"))
    with pytest.raises(ValidationError):
        spec(risks=dup)
    many = tuple(UpdateRisk(at=f"{i}.0.0", note="a") for i in range(11))
    with pytest.raises(ValidationError):
        spec(risks=many)


# --- what a client receives -------------------------------------------------------------------------


def test_the_update_row_carries_the_manifest_warning(monkeypatch):
    from stackhull.api.routers import updates as api_updates

    warn = spec(risks=(UpdateRisk(at="5.0.0", kind="breaking", note="the web API changed"),))
    manifest = SimpleNamespace(all_containers={"main": SimpleNamespace(update=warn)})
    monkeypatch.setattr(api_updates, "manifest_for", lambda rt, app_id: manifest)
    row = {"app_id": "qbittorrent", "container": "main", "current_tag": "4.6.9",
           "available_tag": "5.0.0", "available_version": "5.0.0"}  # fmt: skip
    assert api_updates.offer_risk(None, row) == {"kind": "breaking", "note": "the web API changed"}
    assert api_updates.offer_risk(None, {**row, "available_tag": None, "available_version": None}) is None


def test_a_real_update_row_without_current_tag_carries_the_warning(tmp_path, monkeypatch):
    """The row read from the DB has ``tag`` and no ``current_tag``; reading the latter raised IndexError (fixed)."""
    from stackhull.api.routers import updates as api_updates
    from stackhull.core.db import Database

    db = Database(tmp_path / "risk.db")
    db.migrate()
    with db.transaction() as conn:
        conn.execute("INSERT INTO updates(app_id, container, image, tag, available_digest, last_result)"
                     " VALUES ('overlay', 'main', 'example.test/overlay', '4.6.9', 'sha256:" + "a" * 64 +
                     "', 'available')")
    row = db.connection().execute("SELECT * FROM updates WHERE app_id = 'overlay'").fetchone()
    assert "tag" in row.keys() and "current_tag" not in row.keys()  # noqa: SIM118 - sqlite3.Row: `in row` tests values, not column names
    warn = spec(risks=(UpdateRisk(at="5.0.0", kind="breaking", note="the web API changed"),))
    manifest = SimpleNamespace(all_containers={"main": SimpleNamespace(update=warn)})
    monkeypatch.setattr(api_updates, "manifest_for", lambda rt, app_id: manifest)
    with db.transaction() as conn:
        conn.execute("UPDATE updates SET available_tag = '5.0.0', available_version = '5.0.0'")
    row = db.connection().execute("SELECT * FROM updates WHERE app_id = 'overlay'").fetchone()
    assert api_updates.offer_risk(None, row) == {"kind": "breaking", "note": "the web API changed"}


def test_the_self_update_notes_carry_their_marker_and_a_migration_outranks():
    from stackhull.api.routers import self_update as api_self

    rows = api_self._notes([
        release_notes.Note("1.2.0", "**Breaking:** entries move"),
        release_notes.Note("1.1.0", "plain\n**Migration required:** back up first"),
    ])
    assert rows[0]["risk"] == {"kind": "breaking", "note": "entries move"}
    assert rows[1]["risk"] == {"kind": "migration", "note": "back up first"}
    assert api_self._top_risk(rows) == {"kind": "migration", "note": "back up first"}
    assert api_self._top_risk([{"version": "1.0.0", "text": "nothing", "risk": None}]) is None
