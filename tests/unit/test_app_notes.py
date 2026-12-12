"""An app's own release notes, read from its GitHub releases on request and shown in the panel."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest
import yaml
from _api_helpers import make_api
from _lifecycle_helpers import write_app
from test_updates_check import NEW, OLD, deploy

from stackhull.apps.manifest import AppManifest
from stackhull.apps.registry import Registry
from stackhull.updates import app_notes, release_notes

REPO = "LinuxServer/docker-sonarr"
URL = f"https://api.github.com/repos/{REPO}/releases?per_page=50"


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch):
    monkeypatch.setattr(app_notes, "_CACHE", {})
    monkeypatch.setattr(app_notes, "_INFLIGHT", {})


def rel(tag, body="x", **kw):
    return {"tag_name": tag, "body": body, **kw}


class Replies:
    """Stands in for the opener: every call returns a fresh reader of the next answer (bytes or an exception)."""

    def __init__(self, *answers) -> None:
        self.answers, self.urls = list(answers), []

    def open(self, url, timeout):
        self.urls.append(url)
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, io.BytesIO) else io.BytesIO(answer)


class Status(io.BytesIO):
    """A response with an HTTP status (``io.BytesIO`` alone reads as 200)."""

    def __init__(self, body: bytes, status: int) -> None:
        super().__init__(body)
        self.status = status


# --- reading a GitHub answer --------------------------------------------------------------------------------


def test_parse_keeps_published_releases_and_drops_the_rest():
    doc = [rel("v2.1.0", "- new"), rel("v2.0.0", "", draft=True), rel("v2.0.0-rc1", "", prerelease=True),
           {"tag_name": None}, "junk", rel("nightly", "x"), rel("v2.0.0", "- stable")]  # fmt: skip
    assert [(n.version, n.text) for n in app_notes.parse(doc)] == [("v2.1.0", "- new"), ("v2.0.0", "- stable")]


def test_parse_refuses_an_answer_that_is_not_a_release_list():
    with pytest.raises(release_notes.NotesError, match="not a release list"):
        app_notes.parse({"message": "Not Found"})


def test_parse_strips_control_characters_and_caps_a_body():
    """An escape sequence in upstream notes never reaches `cs` output or the panel."""
    notes = app_notes.parse([rel("v1.0.0", "a\x1b[2Jb\x07c\n\rd" + "x" * 20000)])
    assert notes[0].text.startswith("a[2Jbc\nd") and len(notes[0].text) == app_notes.NOTE_TEXT_CAP


def test_the_leading_numbers_of_a_tag_are_its_version():
    assert app_notes._key("4.0.20.3014-ls5") == (4, 0, 20, 3014)
    assert app_notes._key("v1.2") == (1, 2, 0, 0)
    assert app_notes._key("latest") is None and app_notes._key(None) is None


def test_between_picks_the_releases_a_move_crosses_newest_first():
    notes = app_notes.parse([rel("v5.0.0"), rel("v2.1.0"), rel("v2.0.0"), rel("v1.9.0")])
    assert [n.version for n in app_notes.between(notes, "v1.9.0", "v2.1.0")] == ["v2.1.0", "v2.0.0"]
    assert [n.version for n in app_notes.between(notes, None, "v2.0.0")] == ["v2.0.0"]
    assert [n.version for n in app_notes.between(notes, "v2.1.0", "v2.1.0")] == ["v2.1.0"]  # a rebuild of one version
    assert app_notes.between(notes, "v1.9.0", "nightly") == []


def test_between_returns_every_release_a_move_crosses():
    """The caller caps what it shows; a warning in the oldest crossed release must still be readable."""
    notes = app_notes.parse([rel(f"v1.{i}.0") for i in range(9, 0, -1)])
    picked = app_notes.between(notes, "v1.1.0", "v1.9.0")
    assert [n.version for n in picked] == [f"v1.{i}.0" for i in range(9, 1, -1)]


def test_a_rebuilt_release_shows_the_one_being_installed():
    """LSIO rebuilds one upstream version (``4.0.20.3014-ls5`` onto ``-ls6``): the numbers do not move."""
    notes = app_notes.parse([rel("4.0.20.3014-ls6", "- rebuild"), rel("4.0.20.3014-ls5", "- older")])
    assert [n.version for n in app_notes.between(notes, "4.0.20.3014-ls5", "4.0.20.3014-ls6")] == ["4.0.20.3014-ls6"]
    assert [n.version for n in app_notes.between(notes, "4.0.20.3014-ls5", "4.0.20.3014")] == ["4.0.20.3014-ls6"]
    # the offer's raw tag is the exact release, even when the numeric versions are equal
    assert [n.version for n in app_notes.between(notes, "4.0.20.3014-ls5", "4.0.20.3014",
                                                 prefer="4.0.20.3014-ls5")] == ["4.0.20.3014-ls5"]  # fmt: skip


# --- reading it, once per six hours ------------------------------------------------------------------------


def test_fetch_reads_the_api_and_reuses_the_answer_for_six_hours():
    net = Replies(json.dumps([rel("v2.0.0", "- x")]).encode())
    clock = {"t": 100.0}
    notes, reason = app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    assert reason is None and [n.version for n in notes] == ["v2.0.0"]
    assert net.urls == [URL]  # the repository name alone decides the address
    clock["t"] += app_notes.CACHE_TTL - 1
    app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    assert len(net.urls) == 1
    clock["t"] += 2
    app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    assert len(net.urls) == 2


def test_refresh_asks_github_again_and_a_failure_is_cached_too():
    net = Replies(json.dumps([rel("v2.0.0")]).encode())
    app_notes.fetch(REPO, opener=net, clock=lambda: 0.0)
    app_notes.fetch(REPO, refresh=True, opener=net, clock=lambda: app_notes.REFRESH_COOLDOWN)
    assert len(net.urls) == 2
    bad = Replies(urllib.error.URLError("no route"))
    notes, reason = app_notes.fetch("owner/bad", opener=bad, clock=lambda: 0.0)
    assert notes is None and reason == "could not read the app's notes (URLError)"
    assert app_notes.fetch("owner/bad", opener=bad, clock=lambda: 0.0) == (None, reason)
    assert len(bad.urls) == 1  # an outage is not retried on every page load


def test_a_refresh_right_after_an_answer_reuses_it():
    net = Replies(json.dumps([rel("v2.0.0")]).encode())
    clock = {"t": 0.0}
    app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    clock["t"] = app_notes.REFRESH_COOLDOWN - 1
    for _ in range(5):  # a repeated click inside the cooldown spends no request
        app_notes.fetch(REPO, refresh=True, opener=net, clock=lambda: clock["t"])
    assert len(net.urls) == 1
    clock["t"] = app_notes.REFRESH_COOLDOWN
    app_notes.fetch(REPO, refresh=True, opener=net, clock=lambda: clock["t"])
    assert len(net.urls) == 2


def test_a_failed_re_read_keeps_the_good_answer():
    net = Replies(json.dumps([rel("v2.0.0", "- x")]).encode(), Status(b"", 403))
    clock = {"t": 0.0}
    app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    clock["t"] = app_notes.REFRESH_COOLDOWN
    notes, reason = app_notes.fetch(REPO, refresh=True, opener=net, clock=lambda: clock["t"])
    assert reason is None and [n.version for n in notes] == ["v2.0.0"]
    clock["t"] += app_notes.CACHE_TTL + 1  # expired: the re-read fails again, the good answer is still served
    notes, reason = app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    assert reason is None and [n.version for n in notes] == ["v2.0.0"]
    assert len(net.urls) == 3
    clock["t"] += 1  # and the failed re-read is cached like any answer: no request on the next page load
    app_notes.fetch(REPO, opener=net, clock=lambda: clock["t"])
    assert len(net.urls) == 3


def test_a_kept_answer_says_when_it_was_read_and_why_the_newer_read_failed():
    net = Replies(json.dumps([rel("v2.0.0", "- x")]).encode(), Status(b"", 403), json.dumps([rel("v2.1.0")]).encode())
    clock = {"t": 0.0}
    first = app_notes.read(REPO, opener=net, clock=lambda: clock["t"], wall=lambda: 1_700_000_000.0)
    assert first.read_at == 1_700_000_000.0 and first.stale is None
    clock["t"] = app_notes.REFRESH_COOLDOWN
    kept = app_notes.read(REPO, refresh=True, opener=net, clock=lambda: clock["t"], wall=lambda: 1_800_000_000.0)
    assert [n.version for n in kept.notes] == ["v2.0.0"] and kept.reason is None
    assert kept.read_at == 1_700_000_000.0  # when the notes shown were read, not when the read failed
    assert kept.stale == "the GitHub API's rate limit is reached; try again later"
    clock["t"] += app_notes.REFRESH_COOLDOWN
    fresh = app_notes.read(REPO, refresh=True, opener=net, clock=lambda: clock["t"], wall=lambda: 1_900_000_000.0)
    assert [n.version for n in fresh.notes] == ["v2.1.0"]
    assert fresh.stale is None and fresh.read_at == 1_900_000_000.0  # a good read clears the mark


def test_a_kept_answer_is_served_from_cache_with_its_mark_and_a_first_failure_has_none():
    net = Replies(json.dumps([rel("v2.0.0")]).encode(), Status(b"", 500))
    clock = {"t": 0.0}
    app_notes.read(REPO, opener=net, clock=lambda: clock["t"], wall=lambda: 1_700_000_000.0)
    clock["t"] = app_notes.REFRESH_COOLDOWN
    kept = app_notes.read(REPO, refresh=True, opener=net, clock=lambda: clock["t"])
    clock["t"] += 3600  # an hour later: the same kept answer, from cache, with its original read_at
    assert app_notes.read(REPO, opener=net, clock=lambda: clock["t"]) == kept
    assert len(net.urls) == 2 and kept.read_at == 1_700_000_000.0 and kept.stale
    first = app_notes.read("owner/never", opener=Replies(Status(b"", 500)), clock=lambda: 0.0)
    assert first.notes is None and first.reason and first.read_at is None and first.stale is None


def test_the_rate_limit_is_named_as_what_it_is():
    net = Replies(Status(b"", 403))
    notes, reason = app_notes.fetch(REPO, opener=net, clock=lambda: 0.0)
    assert notes is None and reason == "the GitHub API's rate limit is reached; try again later"


def test_an_answer_that_is_not_json_is_a_reason_not_a_crash():
    net = Replies(b"<html>oops</html>")
    notes, reason = app_notes.fetch(REPO, opener=net, clock=lambda: 0.0)
    assert notes is None and reason.startswith("could not read the app's notes (")


# --- the manifest field ------------------------------------------------------------------------------------


def app_yaml(repo: str | None, risks: str = "[]") -> str:
    """An app manifest with an update block; ``repo=None`` leaves the notes source out."""
    notes = "" if repo is None else f"      notes:\n        repo: {repo}\n"
    return f"""
id: a
name: A
group: manage
manifest_version: 1
containers:
  main:
    image: example.test/a
    tag: "1.0.0"
    runs_as: image
    web_port: 20101
    mounts: []
    update:
      series: '^\\d+\\.\\d+\\.\\d+$'
      risks: {risks}
{notes}exposure: {{ default: lan, allowed: [lan] }}
health: {{ http: {{ container: main, port: 1, path: / }}, timeout: 3 }}
"""


def manifest(repo: str | None, risks: str = "[]") -> AppManifest:
    return AppManifest.model_validate(yaml.safe_load(app_yaml(repo, risks)))


def test_a_manifest_names_a_repository_as_the_notes_source():
    spec = manifest(REPO).all_containers["main"].update
    assert spec.notes is not None and spec.notes.provider == "github" and spec.notes.repo == REPO
    assert manifest(None).all_containers["main"].update.notes is None


@pytest.mark.parametrize("repo", ["sonarr", "owner/", "/name", "own er/repo", "a" * 40 + "/repo", "o/ré"])
def test_the_repository_field_refuses_anything_that_is_not_owner_name(repo):
    with pytest.raises(ValueError):
        manifest(repo)


# --- the API answer ----------------------------------------------------------------------------------------


def put_row(rt, app, **kw):
    values = {"app_id": app, "container": "main", "image": f"example.test/{app}", "tag": "1.0.0",
              "current_digest": OLD, "available_digest": NEW, "checked_at": "2026-01-01T00:00:00Z",
              "last_result": "available", "available_tag": "2.0.0", "available_version": "2.0.0",
              "bump": "minor", **kw}  # fmt: skip
    with rt.db.transaction() as conn:
        conn.execute("INSERT OR REPLACE INTO updates(app_id, container, image, tag, current_digest,"
                     " available_digest, checked_at, last_result, available_tag, available_version, bump)"
                     " VALUES (:app_id, :container, :image, :tag, :current_digest, :available_digest,"
                     " :checked_at, :last_result, :available_tag, :available_version, :bump)", values)


@pytest.fixture
def api(cli, cheap_hash, tmp_path):
    root = tmp_path / "apps"
    write_app(root, "traefik")
    path = root / "traefik" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("group: manage", "group: builtin"), encoding="utf-8")
    write_app(root, "a")
    write_app(root, "b")
    api = make_api(cli, apps={})
    deploy(api.rt, "a", {"main": ("example.test/a", "1.0.0", OLD)})
    deploy(api.rt, "b", {"main": ("example.test/b", "1.0.0", OLD)})
    (root / "a" / "app.yml").write_text(app_yaml(REPO), encoding="utf-8")
    api.rt.registry = Registry.load(root)  # only "a" names a notes source
    return api


def answers(monkeypatch, *releases, reason=None, read_at=None, stale=None):
    monkeypatch.setattr(app_notes, "read", lambda repo, refresh=False: app_notes.Answer(
        None if reason else app_notes.parse(list(releases)), reason, read_at, stale))  # fmt: skip


def test_an_app_whose_definition_names_no_source_says_so(api):
    out = api.client().get("/api/updates/b/notes").json()
    assert out == {"state": "none", "reason": "this app's definition names no release-notes source",
                   "source": None, "from_version": None, "to_version": None, "notes": [], "risk": None,
                   "read_at": None, "stale": None}  # fmt: skip


def test_a_definition_that_does_not_load_says_so_instead_of_failing(api, monkeypatch):
    from stackhull.api.routers import updates as router

    def broken(rt, app_id):
        raise ValueError("generation 2 of a does not load")

    monkeypatch.setattr(router, "manifest_for", broken)
    res = api.client().get("/api/updates/a/notes")
    assert res.status_code == 200
    assert res.json()["state"] == "none" and res.json()["reason"] == "this app's definition could not be read"


def test_no_offer_means_nothing_to_read_notes_about(api):
    out = api.client().get("/api/updates/a/notes").json()
    assert out == {"state": "no_offer", "reason": None, "source": REPO, "from_version": None,
                   "to_version": None, "notes": [], "risk": None, "read_at": None, "stale": None}  # fmt: skip


def test_the_notes_for_the_offered_move_carry_their_warnings(api, monkeypatch):
    put_row(api.rt, "a")
    answers(monkeypatch, rel("2.1.0", "- more"), rel("2.0.0", "**Breaking:** the config moved"),
            rel("1.0.0", "- old"))  # fmt: skip
    out = api.client().get("/api/updates/a/notes").json()
    assert out["state"] == "ready" and out["from_version"] == "1.0.0" and out["to_version"] == "2.0.0"
    assert out["source"] == REPO and [n["version"] for n in out["notes"]] == ["2.0.0"]
    assert out["notes"][0]["risk"] == {"kind": "breaking", "note": "the config moved"}
    assert out["risk"] == {"kind": "breaking", "note": "the config moved"}


def test_notes_that_cannot_be_read_say_why(api, monkeypatch):
    put_row(api.rt, "a")
    answers(monkeypatch, reason="the GitHub API's rate limit is reached; try again later")
    out = api.client().get("/api/updates/a/notes").json()
    assert out == {"state": "unavailable", "reason": "the GitHub API's rate limit is reached; try again later",
                   "source": REPO, "from_version": None, "to_version": None, "notes": [], "risk": None,
                   "read_at": None, "stale": None}  # fmt: skip


def test_notes_kept_over_a_failed_read_say_when_they_were_read_and_why(api, monkeypatch):
    put_row(api.rt, "a")
    answers(monkeypatch, rel("2.0.0", "- x"), read_at=1_700_000_000.0,
            stale="the GitHub API's rate limit is reached; try again later")  # fmt: skip
    out = api.client().get("/api/updates/a/notes").json()
    assert out["state"] == "ready" and [n["version"] for n in out["notes"]] == ["2.0.0"]
    assert out["stale"] == "the GitHub API's rate limit is reached; try again later"
    assert out["read_at"] == "2023-11-14T22:13:20Z"


def test_kept_notes_that_do_not_cover_the_move_still_carry_the_mark(api, monkeypatch):
    put_row(api.rt, "a")
    answers(monkeypatch, rel("0.9.0", "- older"), read_at=1_700_000_000.0, stale="the GitHub API answered HTTP 500")
    out = api.client().get("/api/updates/a/notes").json()
    assert out["state"] == "none" and out["reason"] == "no published note covers this move"
    assert out["stale"] == "the GitHub API answered HTTP 500" and out["read_at"] == "2023-11-14T22:13:20Z"


def test_a_migration_in_an_older_crossed_release_still_becomes_the_warning(api, monkeypatch):
    """The display is capped at five notes, but the warning is ranked over every release the move crosses."""
    put_row(api.rt, "a", tag="1.0.0", available_tag="1.9.0", available_version="1.9.0")
    answers(monkeypatch, rel("1.9.0", "- new"), rel("1.8.0", "- x"), rel("1.7.0", "- x"), rel("1.6.0", "- x"),
            rel("1.5.0", "- x"), rel("1.4.0", "- x"), rel("1.3.0", "Migration required: the database is rewritten"))  # fmt: skip
    out = api.client().get("/api/updates/a/notes").json()
    assert out["state"] == "ready" and len(out["notes"]) == app_notes.MAX_NOTES
    assert [n["version"] for n in out["notes"]] == ["1.9.0", "1.8.0", "1.7.0", "1.6.0", "1.5.0"]
    assert out["risk"] == {"kind": "migration", "note": "the database is rewritten"}


def test_a_curated_breaking_entry_never_hides_a_migration_the_notes_carry(cli, cheap_hash, tmp_path, monkeypatch):
    """The manifest was curated before the migration appeared upstream, so the stronger warning wins."""
    root = tmp_path / "apps"
    write_app(root, "traefik")
    path = root / "traefik" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("group: manage", "group: builtin"), encoding="utf-8")
    write_app(root, "a")
    api = make_api(cli, apps={})
    deploy(api.rt, "a", {"main": ("example.test/a", "1.0.0", OLD)})
    risks = '[{at: 2.0.0, kind: breaking, note: the config moved}]'
    (root / "a" / "app.yml").write_text(app_yaml(REPO, risks), encoding="utf-8")
    api.rt.registry = Registry.load(root)
    put_row(api.rt, "a")
    answers(monkeypatch, rel("2.0.0", "Migration required: the database is rewritten"))
    out = api.client().get("/api/updates/a/notes").json()
    assert out["risk"] == {"kind": "migration", "note": "the database is rewritten"}


def test_a_manifest_risk_outranks_one_read_from_the_notes(cli, cheap_hash, tmp_path, monkeypatch):
    """The operator curated the manifest against the notes, so its kind and sentence win."""
    root = tmp_path / "apps"
    write_app(root, "traefik")
    path = root / "traefik" / "app.yml"
    path.write_text(path.read_text(encoding="utf-8").replace("group: manage", "group: builtin"), encoding="utf-8")
    write_app(root, "a")
    api = make_api(cli, apps={})
    deploy(api.rt, "a", {"main": ("example.test/a", "1.0.0", OLD)})
    risks = '[{at: 2.0.0, kind: migration, note: run cs migrate}]'
    (root / "a" / "app.yml").write_text(app_yaml(REPO, risks), encoding="utf-8")
    api.rt.registry = Registry.load(root)
    put_row(api.rt, "a")
    answers(monkeypatch, rel("2.0.0", "**Breaking:** the config moved"))
    out = api.client().get("/api/updates/a/notes").json()
    assert out["risk"] == {"kind": "migration", "note": "run cs migrate"}
    assert out["notes"][0]["risk"] == {"kind": "breaking", "note": "the config moved"}  # the note's own
