"""The candidate parsers and the offline pick (no login, no write to a source)."""

from __future__ import annotations

import json
import sqlite3

from fakes.qbittorrent import FakeQbit

from stackhull.links.harvest import (
    Candidate,
    crossseed_candidates,
    qbit_pbkdf2,
    qbit_pick,
    servarr_db_candidates,
)

JS = """
module.exports = {
  // torrentClients: ["qbittorrent:http://never:used@commented:1"],
  torrentClients: ["qbittorrent:http://admin:p%40ss%3Aword@qbittorrent:8080", "deluge:http://x:y@d:1"],
  qbittorrentUrl: "http://legacy:old%20pw@qbittorrent:8080",
  action: (() => { throw new Error("evaluated") })(),
};
"""


def test_crossseed_parses_both_url_forms_percent_decodes_and_never_evaluates():
    got = crossseed_candidates(JS)
    assert Candidate("crossseed", "admin", "p@ss:word") in got
    assert Candidate("crossseed", "legacy", "old pw") in got
    assert all(c.username != "x" for c in got)  # other clients are not qBittorrent


def test_crossseed_drops_empty_and_env_passwords():
    text = 'torrentClients: ["qbittorrent:http://admin:@q:1", "qbittorrent:http://a:env:X@q:1"]'
    assert crossseed_candidates(text) == []


def test_missing_or_foreign_databases_give_no_candidates(tmp_path):
    other = tmp_path / "other.db"
    sqlite3.connect(other).close()
    assert servarr_db_candidates(other) == []


def servarr_db(path, rows):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE DownloadClients (Id INTEGER PRIMARY KEY, Implementation TEXT, Settings TEXT)")
    for i, (impl, settings) in enumerate(rows, 1):
        con.execute("INSERT INTO DownloadClients VALUES (?, ?, ?)", (i, impl, json.dumps(settings)))
    con.commit()
    con.close()
    return path


def test_servarr_db_credentials_come_from_a_copy(tmp_path):
    db = servarr_db(tmp_path / "sonarr.db", [
        ("QBittorrent", {"host": "qbittorrent", "username": "admin", "password": "from-sonarr"}),
        ("Transmission", {"username": "t", "password": "no"}),
        ("QBittorrent", {"username": "admin", "password": ""}),
    ])  # fmt: skip
    before = db.read_bytes()
    assert servarr_db_candidates(db) == [Candidate("servarr:1", "admin", "from-sonarr")]
    assert db.read_bytes() == before


def test_qbit_pick_returns_the_verifying_candidate_with_zero_logins():
    conf = '"' + qbit_pbkdf2("right") + '"'
    qb = FakeQbit(creds=("admin", "right"))
    cands = [Candidate("a", "admin", "wrong"), Candidate("b", "admin", "right"), Candidate("c", "admin", "right")]
    assert qbit_pick(cands, conf) == cands[1]
    assert qbit_pick([Candidate("a", "admin", "wrong")], conf) is None
    assert qbit_pick([], conf) is None
    assert qbit_pick(cands, "garbage") is None
    assert qb.logins == []
