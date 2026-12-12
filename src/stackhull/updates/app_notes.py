"""An app's own release notes, read on request from its GitHub releases.

The app's definition names a repository (``update.notes.repo``); StackHull asks the GitHub releases API for it
and keeps the bodies of the releases a version move crosses, so the panel and ``cs updates notes`` carry
the notes themselves instead of a link. The read is user-triggered (a disclosure in the panel, or the
CLI), never part of the scheduled check, and it reuses the notes preview's guarantees: verified HTTPS
only, no proxy, no redirect, one overall deadline, a byte cap, control characters stripped (``clean``).
Nothing is executed and no body is ever rendered as HTML.

Only a GitHub repository address is ever requested, so the manifest cannot point StackHull at another host.
"""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Any, NamedTuple

from stackhull.updates import release_notes

API = "https://api.github.com/repos/{repo}/releases?per_page=50"
TIMEOUT = 20.0  # seconds for the whole answer (the preview's overall-deadline model)
CAP = 2 * 1024 * 1024  # bytes: an answer larger than this is refused
MAX_RELEASES = 50  # releases considered from one answer (the API's per_page)
NOTE_TEXT_CAP = 6000  # characters of one release body carried to a client
MAX_NOTES = 5  # releases a single move shows
CACHE_TTL = 6 * 3600.0  # seconds an answer (or its failure) is reused
REFRESH_COOLDOWN = 60.0  # seconds after an answer during which ``refresh`` reuses it


class Answer(NamedTuple):
    """One repository's notes as served.

    ``read_at`` is when ``notes`` were read from GitHub (a wall-clock epoch); ``stale`` names why a newer
    read failed while those older notes are served, and is ``None`` for a fresh answer.
    """

    notes: list[release_notes.Note] | None
    reason: str | None
    read_at: float | None = None
    stale: str | None = None


_CACHE: dict[str, tuple[float, Answer]] = {}
_LOCK = threading.Lock()
_INFLIGHT: dict[str, threading.Lock] = {}  # one GitHub request per repository at a time


def _key(version: str | None) -> tuple[int, ...] | None:
    """Return the leading numeric parts of a tag, padded to four (``4.0.20.3014-ls5`` -> ``(4,0,20,3014)``)."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", version or "")
    if m is None:
        return None
    parts = tuple(int(x) for x in m[1].split("."))
    return (parts + (0,) * 4)[:4]


def parse(doc: Any) -> list[release_notes.Note]:
    """Return one note per published release in a GitHub answer; drafts and pre-releases are left out."""
    if not isinstance(doc, list):
        raise release_notes.NotesError("the GitHub answer is not a release list")
    out: list[release_notes.Note] = []
    for row in doc[:MAX_RELEASES]:
        if not isinstance(row, dict) or row.get("draft") or row.get("prerelease"):
            continue
        tag, body = str(row.get("tag_name") or "").strip(), row.get("body")
        if not tag or not isinstance(body, str) or _key(tag) is None:
            continue
        out.append(release_notes.Note(tag, release_notes.clean(body)[:NOTE_TEXT_CAP]))
    return out


def between(notes: list[release_notes.Note], current: str | None, target: str | None,
            prefer: str | None = None) -> list[release_notes.Note]:  # fmt: skip
    """Return every release a move from ``current`` onto ``target`` crosses, newest first.

    The caller caps what it *shows* (``MAX_NOTES``); the whole set is returned so a warning in an older
    release the move crosses is still read, never dropped with a note that is not displayed.

    An unreadable ``current`` (a floating tag) gives the target's own release, as the StackHull notes preview does. A
    repository that rebuilds one upstream version (``4.0.20.3014-ls5`` onto ``-ls6``) has releases with the same
    leading numbers, so a move whose keys are equal gives the release being installed, not nothing: ``prefer``
    (the offer's raw tag) picks it exactly, and the highest tag wins when neither ``target`` nor ``prefer``
    matches one.
    """
    hi, lo = _key(target), _key(current)
    if hi is None:
        return []
    picked = []
    for n in notes:
        k = _key(n.version)
        if k is None:
            continue
        if (lo is not None and lo < k <= hi) or (lo is None and k == hi):
            picked.append(n)
    if not picked and lo == hi:
        same = [n for n in notes if _key(n.version) == hi]
        exact = [n for n in same if n.version in (target, prefer)]
        picked = exact[:1] or sorted(same, key=lambda n: n.version, reverse=True)[:1]
    picked.sort(key=lambda n: _key(n.version) or (), reverse=True)
    return picked


def read(repo: str, *, refresh: bool = False, opener: Any = None, clock: Any = time.monotonic,
         wall: Any = time.time) -> Answer:  # fmt: skip
    """Return one repository's notes, or the reason there are none, cached for six hours.

    ``refresh`` asks GitHub again (a user's explicit request), but not within ``REFRESH_COOLDOWN`` of the
    last answer, so a repeated click cannot spend the unauthenticated rate limit. A failure is cached too,
    so a rate limit or an outage is not retried on every page load; when the repository had a good answer
    before, that answer is kept and served instead of the failure, with the failure named in
    ``stale`` and ``read_at`` still saying when those notes were read.
    """
    with _LOCK:
        flight = _INFLIGHT.setdefault(repo, threading.Lock())
    with flight:  # single flight: concurrent requests for one repository wait for one answer
        with _LOCK:
            hit = _CACHE.get(repo)
        if hit and clock() - hit[0] < (REFRESH_COOLDOWN if refresh else CACHE_TTL):
            return hit[1]
        notes: list[release_notes.Note] | None
        try:
            raw = release_notes.read_url(API.format(repo=repo), opener=opener, timeout=TIMEOUT, cap=CAP,
                                         label="GitHub API", clock=clock)  # fmt: skip
            notes, reason = parse(json.loads(raw.decode("utf-8"))), None
        except release_notes.NotesError as exc:
            notes, reason = None, _rate_limit(str(exc))
        except Exception as exc:  # network, JSON shape: an app's notes are optional
            notes, reason = None, f"could not read the app's notes ({type(exc).__name__})"
        if notes is not None:
            answer = Answer(notes, None, wall())
        elif hit is not None and hit[1].notes is not None:  # a good answer outlives a failed re-read
            answer = Answer(hit[1].notes, None, hit[1].read_at, reason)
        else:
            answer = Answer(None, reason)
        with _LOCK:
            _CACHE[repo] = (clock(), answer)
    return answer


def fetch(repo: str, *, refresh: bool = False, opener: Any = None,
          clock: Any = time.monotonic) -> tuple[list[release_notes.Note] | None, str | None]:  # fmt: skip
    """Return ``(releases, None)`` or ``(None, reason)`` for one repository: ``read`` without its age."""
    answer = read(repo, refresh=refresh, opener=opener, clock=clock)
    return answer.notes, answer.reason


def _rate_limit(message: str) -> str:
    """Return an error message, with GitHub's unauthenticated rate limit named as what it is."""
    if "HTTP 403" in message or "HTTP 429" in message:
        return "the GitHub API's rate limit is reached; try again later"
    return message
