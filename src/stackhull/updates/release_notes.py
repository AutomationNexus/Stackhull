"""The release notes packaged in the wheel: one ``## X.Y.Z`` section per version.

The file ``updates/release_notes.md`` ships inside the package, so the running version can show what changed
between the version it replaced and itself, without any network. Before an update, ``preview`` can read the
same file out of the target's published wheel: it downloads the wheel only when asked (a "check"), from the
PyPI file host over verified TLS, capped in size and time, checks it against the sha256 PyPI publishes, and
reads one zip member into memory. Nothing is extracted to disk and nothing from the wheel is executed.

The repository is private, so no notes URL is offered (a GitHub release link would 404 for an operator).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import re
import ssl
import struct
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from importlib import resources
from typing import Any, Literal

MEMBER = "stackhull/updates/release_notes.md"  # the path inside a wheel
WHEEL_CAP = 64 * 1024 * 1024  # bytes: a wheel larger than this is not downloaded for a preview
NOTES_CAP = 256 * 1024  # bytes: a notes member larger than this is not read
TEXT_CAP = 8000  # characters of one version's notes sent to a client
PREVIEW_TIMEOUT = 30.0  # seconds for the whole download (an overall deadline, not per read)
READ_TIMEOUT = 15.0  # seconds one read may block, never past the overall deadline
MAX_ENTRIES = 5000  # a wheel's zip with more entries is refused before its central directory is parsed
FILE_HOST = "https://files.pythonhosted.org/"
_HEADING = re.compile(r"^## (\S.*?)\s*$")
_RELEASE = re.compile(r"\d+\.\d+\.\d+")
# C0 controls but tab and newline, DEL and C1: a terminal escape in the notes must not reach `cs` output.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


# A warning marker that starts a note line: "**Breaking:** ..." or "- Migration required: ...". The panel also
# bolds `warning`/`caution`/`important` lines, but only these two mean "back up and read before you update".
_RISK = re.compile(
    r"^(?:#{1,6}\s+)?(?:[-*+>]\s+)*(?:\*\*)?(breaking(?: change)?|migration(?: (?:required|needed))?)(?:\*\*)?\s*"
    r"[:—-]\s*(?:\*\*)?\s*(.+)$",
    re.IGNORECASE,
)
RISK_NOTE_CAP = 300  # characters of the marker's sentence carried to a client


class NotesError(ValueError):
    """The notes file (or a wheel's copy of it) cannot be read; the message is short and safe."""


def clean(text: str) -> str:
    r"""Return notes text with ``\r\n`` normalised and every control character removed.

    A terminal escape in upstream text must not reach ``cs`` output or the panel (this is reused for
    an app's own notes read from GitHub).
    """
    return _CONTROL.sub("", text.replace("\r\n", "\n"))


@dataclass(frozen=True)
class Note:
    """One version's section."""

    version: str
    text: str


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def parse(text: str) -> list[Note]:
    """Return the sections of ``text``, newest first; refuse a heading that is not ``X.Y.Z`` or out of order.

    Anything before the first ``## `` heading (the title, an intro) is not a section. ``###`` and deeper
    headings belong to the section they are in. Control characters (C0 but newline and tab, DEL, C1) are
    removed first, so an escape sequence in a wheel's notes never reaches a terminal (CRLF reads as a newline).
    """
    notes: list[Note] = []
    version: str | None = None
    body: list[str] = []
    for line in _CONTROL.sub("", text.replace("\r\n", "\n")).split("\n"):
        m = _HEADING.match(line)
        if m:
            if version is not None:
                notes.append(Note(version, "\n".join(body).strip()))
            version, body = m[1], []
            if not _RELEASE.fullmatch(version):
                raise NotesError(f"heading {version[:40]!r} is not a release version X.Y.Z")
            continue
        if version is not None:
            body.append(line)
    if version is not None:
        notes.append(Note(version, "\n".join(body).strip()))
    for newer, older in zip(notes, notes[1:], strict=False):
        if _key(newer.version) <= _key(older.version):
            raise NotesError(f"{older.version} follows {newer.version}: headings must be newest first")
    return notes


def risk(text: str) -> tuple[Literal["breaking", "migration"], str] | None:
    """Return the first warning marker in a version's notes as ``(kind, sentence)``, else ``None``.

    Only a line that starts with ``Breaking`` or ``Migration required`` counts (a bullet and bold are allowed),
    so the word "migration" inside a sentence is not a warning. The sentence is trimmed to ``RISK_NOTE_CAP``.
    """
    for raw in clean(text).split("\n"):
        m = _RISK.match(raw.strip())
        if m:
            kind = "migration" if m[1].lower().startswith("migration") else "breaking"
            return kind, m[2].strip()[:RISK_NOTE_CAP]
    return None


def packaged_text() -> str:
    """Return the notes file of the running package."""
    return resources.files("stackhull.updates").joinpath("release_notes.md").read_text(encoding="utf-8")


def packaged() -> list[Note]:
    """Return the running package's sections; an unreadable file is an empty list (never an error)."""
    try:
        return parse(packaged_text())
    except (OSError, NotesError, UnicodeDecodeError):
        return []


def _release_key(version: str | None) -> tuple[int, ...] | None:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", version or "")
    return tuple(int(x) for x in m.groups()) if m else None


def between(notes: list[Note], old: str | None, new: str) -> list[Note]:
    """Return the sections above ``old`` up to and including ``new``, newest first, each capped.

    An unknown ``old`` gives ``new``'s section alone. Versions compare by their ``X.Y.Z`` release part.
    """
    hi, lo = _release_key(new), _release_key(old)
    if hi is None:
        return []

    def wanted(n: Note) -> bool:
        k = _key(n.version)
        return k == hi if lo is None else lo < k <= hi

    return [Note(n.version, n.text[:TEXT_CAP]) for n in notes if wanted(n)]


# -- the preview, read out of the target's published wheel


def _wheel_row(doc: dict[str, Any]) -> dict[str, Any]:
    for f in doc.get("urls") or []:
        url, sha = str(f.get("url", "")), str((f.get("digests") or {}).get("sha256", ""))
        if (f.get("packagetype") == "bdist_wheel" and url.startswith(FILE_HOST) and url.endswith(".whl")
                and re.fullmatch(r"[0-9a-f]{64}", sha)):  # fmt: skip
            size = f.get("size")
            if isinstance(size, int) and size > WHEEL_CAP:
                raise NotesError("the wheel is larger than the preview cap")
            return f
    raise NotesError("no wheel to read the notes from")


class _RefuseRedirect(urllib.request.BaseHandler):
    """The opener's only error handler: a 3xx is "redirect refused", any other non-2xx an HTTP error."""

    def __init__(self, label: str = "file host") -> None:
        self.label = label

    def http_error_default(self, req: Any, fp: Any, code: int, msg: str, hdrs: Any) -> Any:
        """Refuse every non-2xx answer; a redirect is never followed."""
        with contextlib.suppress(Exception):
            fp.close()
        raise NotesError("redirect refused" if 300 <= code < 400 else f"the {self.label} answered HTTP {code}")


def build_opener(https: Any = None, label: str = "file host") -> urllib.request.OpenerDirector:
    """Return the preview's opener: verified HTTPS only, no proxy, no redirect, no ftp/file/data handler.

    ``https`` replaces the ``HTTPSHandler`` (tests); ``label`` names the host in an HTTP error's message.
    Any 3xx raises ``NotesError("redirect refused")``.
    """
    opener = urllib.request.OpenerDirector()
    for h in (urllib.request.ProxyHandler({}), https or urllib.request.HTTPSHandler(context=ssl.create_default_context()),
              urllib.request.HTTPErrorProcessor(), _RefuseRedirect(label)):  # fmt: skip
        opener.add_handler(h)
    return opener


def _sock(resp: Any) -> Any:
    """Return the socket under an ``http.client.HTTPResponse`` (``None`` for anything else)."""
    return getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)


def read_url(url: str, *, opener: Any = None, timeout: float = PREVIEW_TIMEOUT, cap: int = WHEEL_CAP,
             label: str = "file host", clock: Any = time.monotonic) -> bytes:  # fmt: skip
    """Read ``url`` into memory with the preview's guarantees: verified HTTPS, no proxy, no redirect, capped.

    An app's own GitHub releases are read with this, so the caps and the deadline are shared, not copied.
    """
    return _download(url, opener or build_opener(label=label), timeout=timeout, cap=cap, clock=clock, label=label)


def _download(url: str, opener: Any, timeout: float, cap: int, clock: Any = time.monotonic,
              label: str = "file host") -> bytes:  # fmt: skip
    """Read ``url`` into memory under one overall deadline (``timeout``) and the size cap.

    Each read is ``read1`` (it returns what has arrived, never waits to fill the chunk), and the socket's
    timeout is set before each read to what is left of the deadline (at most ``READ_TIMEOUT``), so a server
    that trickles a byte at a time cannot stretch the download past the deadline.
    """
    deadline, buf = clock() + timeout, io.BytesIO()
    resp = opener.open(url, timeout=min(timeout, READ_TIMEOUT))  # nosec B310 - the fixed PyPI file host, https
    if resp is None:
        raise NotesError(f"the {label} gave no answer")
    with resp:
        status = getattr(resp, "status", None) or 200
        if not 200 <= int(status) < 300:
            raise NotesError("redirect refused" if 300 <= int(status) < 400 else f"the {label} answered HTTP {status}")
        read = getattr(resp, "read1", None) or resp.read
        while True:
            left = deadline - clock()
            if left <= 0:
                raise NotesError(f"the answer from the {label} timed out")
            if (sock := _sock(resp)) is not None:
                sock.settimeout(min(left, READ_TIMEOUT))
            chunk = read(65536)
            if not chunk:
                break
            buf.write(chunk)
            if buf.tell() > cap:
                raise NotesError(f"the answer from the {label} is larger than the preview cap")
    return buf.getvalue()


def entry_count(data: bytes) -> int:
    """Return the entry count the zip's end-of-central-directory record states, before anything parses it.

    The record is in the last 64 KiB plus 22 bytes. A ZIP64 count (``0xFFFF``) is read from the ZIP64 record.
    """
    tail_at = max(0, len(data) - (65535 + 22))
    at = data.rfind(b"PK\x05\x06", tail_at)
    if at < 0 or at + 22 > len(data):
        raise NotesError("the download is not a wheel")
    (total,) = struct.unpack_from("<H", data, at + 10)
    if total != 0xFFFF:
        return int(total)
    loc = at - 20  # the ZIP64 locator sits right before the record
    if loc < 0 or data[loc:loc + 4] != b"PK\x06\x07":
        raise NotesError("the download is not a wheel")
    (rec,) = struct.unpack_from("<Q", data, loc + 8)
    if rec + 56 > len(data) or data[rec:rec + 4] != b"PK\x06\x06":
        raise NotesError("the download is not a wheel")
    (total64,) = struct.unpack_from("<Q", data, rec + 32)
    return int(total64)


def notes_from_wheel(data: bytes) -> list[Note]:
    """Return the sections of the notes member of the wheel ``data`` (in memory; nothing is extracted).

    More than ``MAX_ENTRIES`` entries is refused from the end record, before ``ZipFile`` reads the directory.
    """
    if entry_count(data) > MAX_ENTRIES:
        raise NotesError("the wheel has too many entries")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            try:
                info = z.getinfo(MEMBER)
            except KeyError:
                raise NotesError("the wheel carries no release notes") from None
            if info.file_size > NOTES_CAP:
                raise NotesError("the wheel's release notes are larger than the cap")
            with z.open(info) as f:
                raw = f.read(NOTES_CAP + 1)
    except zipfile.BadZipFile:
        raise NotesError("the download is not a wheel") from None
    if len(raw) > NOTES_CAP:
        raise NotesError("the wheel's release notes are larger than the cap")
    try:
        return parse(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise NotesError("the wheel's release notes are not UTF-8") from None


_PREVIEW: dict[str, tuple[float, list[Note] | None, str | None]] = {}
_PREVIEW_LOCK = threading.Lock()
_INFLIGHT: dict[str, threading.Lock] = {}  # one download per version at a time
PREVIEW_TTL = 3600.0  # seconds a preview (or its failure) is reused


def cached_preview(version: str, running: str) -> tuple[list[Note] | None, str | None] | None:
    """Return a preview read within the hour, as ``preview`` does, without any download; ``None``: none yet."""
    with _PREVIEW_LOCK:
        hit = _PREVIEW.get(version)
    if not hit or time.monotonic() - hit[0] >= PREVIEW_TTL:
        return None
    return (between(hit[1], running, version) if hit[1] is not None else None), hit[2]


def preview(version: str, running: str, *, release_doc: Any, opener: Any = None,
            timeout: float = PREVIEW_TIMEOUT, cap: int = WHEEL_CAP) -> tuple[list[Note] | None, str | None]:  # fmt: skip
    """Return ``(notes between running and version, None)`` or ``(None, reason)``; cached for an hour.

    ``release_doc(version)`` returns PyPI's JSON for the release (the same document the install pins its
    sha256 from). The wheel's bytes must match that sha256 before its zip is opened.
    """
    with _PREVIEW_LOCK:
        flight = _INFLIGHT.setdefault(version, threading.Lock())
    with flight:  # single flight: concurrent misses for one version wait for one download
        if (hit := cached_preview(version, running)) is not None:
            return hit
        notes: list[Note] | None
        try:
            row = _wheel_row(release_doc(version))
            data = _download(str(row["url"]), opener or build_opener(), timeout, cap)
            if hashlib.sha256(data).hexdigest() != row["digests"]["sha256"]:
                raise NotesError("the wheel does not match its published sha256")
            notes, reason = notes_from_wheel(data), None
        except NotesError as exc:
            notes, reason = None, str(exc)
        except Exception as exc:  # network, JSON shape: a preview is optional
            notes, reason = None, f"could not read the target's notes ({type(exc).__name__})"
        with _PREVIEW_LOCK:
            _PREVIEW[version] = (time.monotonic(), notes, reason)
    return (between(notes, running, version) if notes is not None else None), reason
