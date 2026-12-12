"""Harvest helpers for the pilot hooks: secrets, qBittorrent hashes, config files.

Notes
-----
Hooks may import
this module (the hook import lint allows ``stackhull.links.*``); it never touches the network.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets as _secrets
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Any, NamedTuple

from stackhull.core.secrets import SecretNotFound, generated_value
from stackhull.migrate.readonly import dryrun_tempdir, private_copy

ITERATIONS = 100_000
_BYTEARRAY = re.compile(r"^@ByteArray\(([A-Za-z0-9+/=]+):([A-Za-z0-9+/=]+)\)$")
_APIKEY = re.compile(r"<ApiKey>\s*([^<\s]*)\s*</ApiKey>")


def ensure_secret(ctx: Any, name: str, *, kind: str, existing: str | None = None) -> str:
    """Return the stored secret, else ``existing`` (adopted), else a generated one; store what is new."""
    try:
        return ctx.secrets.get(name).reveal()
    except SecretNotFound:
        pass
    if existing:
        ctx.secrets.put(name, existing)  # read from the app: its live value
        return existing
    value = generated_value(kind, 18)  # 24 URL-safe characters (32 hex for an api_key)
    ctx.secrets.put(name, value, generated=True)  # unknown until a hook applies it
    return value


def qbit_pbkdf2(password: str, salt: bytes | None = None) -> str:
    """Return qBittorrent's ``@ByteArray(<salt_b64>:<hash_b64>)`` (PBKDF2-HMAC-SHA512, 100 000 rounds)."""
    salt = salt or _secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, ITERATIONS)
    return f"@ByteArray({base64.b64encode(salt).decode()}:{base64.b64encode(digest).decode()})"


def _tautulli_parts(stored: str) -> tuple[str, str, bytes] | None:
    """Split ``PBKDF2$sha256$<rounds>$<salt_text>$<key_b64>`` into ``(rounds, salt_text, key)``; None when malformed."""
    parts = (stored or "").strip("\"' ").split("$")
    if len(parts) != 5 or parts[0] != "PBKDF2" or parts[1] != "sha256" or not parts[2].isdigit():
        return None
    try:
        want = base64.b64decode(parts[4])
    except ValueError:
        return None
    return (parts[2], parts[3], want) if want else None


def tautulli_verify(password: str, stored: str) -> bool:
    """Return whether ``stored`` is ``password``'s hash by Tautulli's own rule.

    Tautulli's ``lib/hashing_passwords.py`` feeds PBKDF2 the base64 *text* of the salt (``salt.encode()``), it never
    decodes it.
    """
    got = _tautulli_parts(stored)
    if got is None:
        return False
    rounds, salt, want = got
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), int(rounds), len(want)), want)


def tautulli_verify_legacy(password: str, stored: str) -> bool:
    """Return whether ``stored`` is the hash StackHull wrote earlier, which Tautulli itself never accepted.

    That form used the *decoded* salt bytes, so ``check_hash`` failed for the credential StackHull showed the operator.
    """
    got = _tautulli_parts(stored)
    if got is None:
        return False
    rounds, salt, want = got
    try:
        raw = base64.b64decode(salt)
    except ValueError:
        return False
    return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password.encode(), raw, int(rounds), len(want)), want)


def tautulli_pbkdf2(password: str, salt: bytes | None = None) -> str:
    """Return Tautulli's ``PBKDF2$sha256$600000$<salt_b64>$<key_b64>``, hashed the way its ``check_hash`` checks it.

    ``salt`` is raw bytes (16 random ones by default); the PBKDF2 input is its base64 text, as in Tautulli's
    ``make_hash`` (verified against v2.19.1 in a real container).
    """
    text = base64.b64encode(salt or _secrets.token_bytes(16)).decode()
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), text.encode(), 600_000, 24)
    return f"PBKDF2$sha256$600000${text}${base64.b64encode(key).decode()}"


def qbit_hash_valid(conf_value: str | None) -> bool:
    """Return whether a conf value is a well-formed ``@ByteArray(<salt>:<hash>)`` with both parts non-empty."""
    m = _BYTEARRAY.match((conf_value or "").strip().strip('"'))
    if not m:
        return False
    try:
        return all(base64.b64decode(g, validate=True) for g in m.groups())
    except (binascii.Error, ValueError):
        return False


def qbit_verify(password: str, conf_value: str) -> bool:
    """Check a password against a conf value offline (quoted or not); False when it is malformed."""
    m = _BYTEARRAY.match(conf_value.strip().strip('"'))
    if not m:
        return False
    try:
        salt, want = (base64.b64decode(g, validate=True) for g in m.groups())
    except (binascii.Error, ValueError):
        return False
    got = hashlib.pbkdf2_hmac("sha512", password.encode(), salt, ITERATIONS, len(want) or None)
    return bool(want) and hmac.compare_digest(got, want)


class ConfEditor:
    """A line-based editor for one section of a Qt ``.conf`` file: other lines keep their order."""

    def __init__(self, text: str = "", section: str = "Preferences") -> None:
        self.lines = text.splitlines()
        self.header = f"[{section}]"

    def _span(self) -> tuple[int, int] | None:
        """Return ``(first, end)`` line indexes of the section body, or ``None`` when absent."""
        start = next((i for i, ln in enumerate(self.lines) if ln.strip() == self.header), None)
        if start is None:
            return None
        end = next((i for i in range(start + 1, len(self.lines)) if self.lines[i].startswith("[")),
                   len(self.lines))  # fmt: skip
        return start + 1, end

    def get(self, key: str) -> str | None:
        """Return the raw value of ``key`` in the section, else ``None``."""
        span = self._span()
        for i in range(*span) if span else ():
            k, sep, v = self.lines[i].partition("=")
            if sep and k == key:
                return v
        return None

    def set(self, key: str, value: str) -> bool:
        """Set ``key=value`` (raw); return False when the file already says so."""
        span, line = self._span(), f"{key}={value}"
        if span is None:
            self.lines += ([""] if self.lines else []) + [self.header, line]
            return True
        first, end = span
        for i in range(first, end):
            if self.lines[i].partition("=")[0] == key:
                changed = self.lines[i] != line
                self.lines[i] = line
                return changed
        while end > first and not self.lines[end - 1].strip():
            end -= 1  # insert before the blank lines that close the section
        self.lines.insert(end, line)
        return True

    def text(self) -> str:
        """Return the file text, ending in a newline."""
        return "\n".join(self.lines) + "\n"


def servarr_config_key(xml_text: str) -> str | None:
    """Return the ``<ApiKey>`` of a Servarr ``config.xml``, or ``None`` when absent or empty."""
    m = _APIKEY.search(xml_text)
    return (m.group(1) or None) if m else None


def servarr_set_config_key(xml_text: str, key: str) -> str:
    """Return ``config.xml`` with ``<ApiKey>`` set; everything else is kept as it was."""
    if _APIKEY.search(xml_text):
        return _APIKEY.sub(lambda _m: f"<ApiKey>{key}</ApiKey>", xml_text, count=1)
    if "</Config>" in xml_text:
        return xml_text.replace("</Config>", f"  <ApiKey>{key}</ApiKey>\n</Config>", 1)
    return f"<Config>\n  <ApiKey>{key}</ApiKey>\n</Config>\n"


class Candidate(NamedTuple):
    """A possible qBittorrent WebUI login found in a consumer; ``source`` says where (never the value)."""

    source: str
    username: str
    password: str


_CROSSSEED = re.compile(
    r"""(?:\bqbittorrent:|\bqbittorrentUrl\s*[:=]\s*["'`])\s*https?://([^:@/\s'"`]*):([^@/\s'"`]*)@""")


def _usable(password: Any) -> bool:
    """Empty values and ``env:`` references are not candidates."""
    return isinstance(password, str) and bool(password.strip()) and not password.startswith("env:")


def crossseed_candidates(js_text: str) -> list[Candidate]:
    """Parse crossseed's ``config.js`` as text (never evaluated): both URL forms, percent-decoded."""
    from urllib.parse import unquote

    found = (Candidate("crossseed", unquote(u), unquote(p)) for u, p in _CROSSSEED.findall(js_text))
    return [c for c in found if _usable(c.password)]


def _select(db_path: str | Path, sql: str, params: tuple = ()) -> list[tuple]:
    """Run one SELECT on a private copy of ``db_path``; the source file is never opened as SQLite."""
    with dryrun_tempdir() as tmp:
        copy = private_copy(db_path, tmp)
        if copy is None:
            return []
        con = sqlite3.connect(copy.as_uri() + "?mode=ro", uri=True)
        try:
            con.execute("PRAGMA query_only=1")
            return [tuple(r) for r in con.execute(sql, params).fetchall()]
        except sqlite3.Error:
            return []  # a missing table or a damaged file: no candidates, not a crash
        finally:
            con.close()


def servarr_db_candidates(db_path: str | Path) -> list[Candidate]:
    """Read the qBittorrent download clients' credentials from a Servarr DB's ``Settings`` JSON."""
    out = []
    rows = _select(db_path, "SELECT Id, Settings FROM DownloadClients WHERE Implementation = 'QBittorrent' ORDER BY Id")
    for ident, settings in rows:
        try:
            body = json.loads(settings)
        except (TypeError, ValueError):
            continue
        if isinstance(body, dict) and _usable(body.get("password")):
            user = body.get("username")
            out.append(Candidate(f"servarr:{ident}", user if isinstance(user, str) else "", body["password"]))
    return out


def qbit_pick(candidates: Iterable[Candidate], conf_value: str) -> Candidate | None:
    """Return the first candidate whose password matches the conf's PBKDF2 hash; no login is ever made."""
    seen: set[tuple[str, str]] = set()
    for cand in candidates:
        key = (cand.username, cand.password)
        if key in seen:
            continue
        seen.add(key)
        if qbit_verify(cand.password, conf_value):
            return cand
    return None
