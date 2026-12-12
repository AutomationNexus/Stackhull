"""Secret values and their on-disk store: one 0600 file per secret.

This module is named ``secrets`` inside the ``core`` package. ``import secrets``
below resolves to the stdlib under absolute imports; do not "fix" it.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets  # the stdlib module, not this file
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic_core import core_schema

from stackhull.backups.keys import NAME as BACKUP_KEY_NAME
from stackhull.core import redaction
from stackhull.core.atomic import atomic_write
from stackhull.core.db import Database, now_iso
from stackhull.core.paths import StatePaths

log = logging.getLogger(__name__)

KINDS = ("api_key", "password", "token", "registry", "derived")
# Who wrote a value; NULL in the index = written before sources were recorded.
SOURCES = ("generated", "adopted", "harvested", "operator", "rotated", "derived")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,127}$")
_BAD_VALUE_CHARS = ("\0", "\r", "\n")
# the shape exportarr v2.3.0 accepts for an API key (``regex: api-key must be a 20-32 character alphanumeric
# string``); the arrs' own keys are 24 or 32 hex characters.
API_KEY_RE = re.compile(r"[A-Za-z0-9]{20,32}")


def generated_value(kind: str, nbytes: int = 32) -> str:
    """Return a fresh value for ``kind``: 32 hex characters for an ``api_key``, else a URL-safe string.

    exportarr v2.3.0 refuses at startup any API key that is not 20-32 alphanumeric, so the 43-character URL-safe
    default would make every Arr's metrics exporter crash-loop.
    """
    if kind == "api_key":
        return secrets.token_hex(16)
    return secrets.token_urlsafe(nbytes)


def api_key_conforms(value: str | None) -> bool:
    """Return whether ``value`` is one exportarr accepts: 20-32 letters or digits, nothing else."""
    return isinstance(value, str) and API_KEY_RE.fullmatch(value) is not None


class SecretNotFound(KeyError):
    """No secret has this name."""


class InvalidSecret(ValueError):
    """A secret name, kind or value is not acceptable (never includes the value)."""


class Secret:
    """A secret value; ``reveal()`` is the only way to the plaintext."""

    __slots__ = ("_name", "_value")
    __hash__ = None  # type: ignore[assignment]  # unhashable on purpose

    def __init__(self, name: str, value: str) -> None:
        self._name = name
        self._value = value

    @property
    def name(self) -> str:
        """The secret's name (not sensitive)."""
        return self._name

    def reveal(self) -> str:
        """Return the plaintext value."""
        return self._value

    def __repr__(self) -> str:
        """Show the name and a masked value."""
        return f"Secret(name={self._name!r}, value='{redaction.MASK}')"

    def __str__(self) -> str:
        """Mask the value."""
        return redaction.MASK

    def __format__(self, spec: str) -> str:
        """Mask the value in f-strings and format()."""
        return redaction.MASK

    def __eq__(self, other: object) -> bool:
        """Compare values in constant time."""
        if not isinstance(other, Secret):
            return NotImplemented
        return hmac.compare_digest(self._value.encode(), other._value.encode())

    def __reduce__(self) -> Any:
        """Refuse pickling so a secret cannot reach job params."""
        raise TypeError("Secret cannot be pickled")

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: Any) -> Any:
        """Validate as a ``Secret`` instance and serialize as the mask."""
        mask = core_schema.plain_serializer_function_ser_schema(
            lambda _s: redaction.MASK, return_schema=core_schema.str_schema()
        )
        return core_schema.is_instance_schema(cls, serialization=mask)


@dataclass(frozen=True)
class SecretMeta:
    """An index row: everything about a secret except its value."""

    name: str
    kind: str
    owner_app: str | None
    created_at: str
    rotated_at: str | None
    source: str | None = None  # SOURCES, or None (unrecorded)
    in_use: bool | None = None  # known live (True), known not (False), unknown (None)
    verified_at: str | None = None  # the last accepted/rejected login check of this value


@dataclass(frozen=True)
class VerifyReport:
    """Mismatches between ``secrets/`` and ``secrets_index`` (for ``cs doctor``)."""

    orphan_files: list[str]
    missing_files: list[str]

    @property
    def ok(self) -> bool:
        """True when files and index agree."""
        return not (self.orphan_files or self.missing_files)


_COLUMNS = "name, kind, owner_app, created_at, rotated_at, source, in_use, verified_at"


def _flag(in_use: bool | None) -> int | None:
    return None if in_use is None else int(bool(in_use))


def _meta(row: Any) -> SecretMeta:
    name, kind, owner, created, rotated, source, in_use, verified = tuple(row)
    return SecretMeta(name, kind, owner, created, rotated, source, None if in_use is None else bool(in_use),
                      verified)


def _register(name: str, value: str) -> None:
    if not redaction.register_secret_value(value):
        log.warning(
            "secret %s is shorter than %d characters; it is not scrubbed from logs",
            name,
            redaction.MIN_VALUE_LEN,
        )


class SecretStore:
    """Secret files under ``secrets/`` plus the value-free ``secrets_index``."""

    def __init__(self, paths: StatePaths, db: Database) -> None:
        self._dir = paths.secrets
        self._db = db

    def _path(self, name: str) -> Path:
        if not _NAME_RE.match(name) or ".." in name:
            raise InvalidSecret(f"invalid secret name {name!r}")
        path = self._dir / name
        if path.resolve().parent != self._dir.resolve():  # second check after the regex
            raise InvalidSecret(f"secret name {name!r} escapes the secrets directory")
        return path

    def set(
        self, name: str, value: str, *, kind: str, owner_app: str | None = None,
        source: str = "operator", in_use: bool | None = True,
    ) -> None:  # fmt: skip
        """Write the secret file, then upsert its index row (``rotated_at`` on update).

        ``source`` and ``in_use`` say who wrote the value and whether it is known to be the
        app's live credential; the default is an operator-entered value the app was given.
        """
        path = self._path(name)
        if kind not in KINDS:
            raise InvalidSecret(f"secret {name!r}: kind must be one of {', '.join(KINDS)}")
        if source not in SOURCES:
            raise InvalidSecret(f"secret {name!r}: source must be one of {', '.join(SOURCES)}")
        if not isinstance(value, str) or not value:
            raise InvalidSecret(f"secret {name!r}: value must be a non-empty string")
        if any(c in value for c in _BAD_VALUE_CHARS):
            raise InvalidSecret(f"secret {name!r}: value must not contain NUL, CR or LF")
        _register(name, value)
        try:
            previous = path.read_bytes()
        except FileNotFoundError:
            previous = None
        atomic_write(path, value.encode("utf-8"))
        try:
            now = now_iso()
            with self._db.transaction() as conn:
                conn.execute(
                    "INSERT INTO secrets_index(name, kind, owner_app, created_at, source, in_use) "
                    "VALUES (?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
                    "kind=excluded.kind, owner_app=excluded.owner_app, rotated_at=?, "
                    "source=excluded.source, in_use=excluded.in_use, verified_at=NULL",
                    (name, kind, owner_app, now, source, _flag(in_use), now),
                )
        except BaseException:
            # Undo the file write: restore the old value on a rotation, else remove.
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                atomic_write(path, previous)
            raise

    def get(self, name: str) -> Secret:
        """Read a secret, tightening a file that is wider than 0600."""
        path = self._path(name)
        try:
            raw = path.read_bytes()
            mode = stat.S_IMODE(path.stat().st_mode)
        except FileNotFoundError:
            raise SecretNotFound(name) from None
        if os.name == "posix" and mode != 0o600:
            log.warning("secret %s had mode %o; tightening to 0600", name, mode)
            os.chmod(path, 0o600)
        value = raw.decode("utf-8")
        _register(name, value)
        return Secret(name, value)

    def exists(self, name: str) -> bool:
        """Return whether the secret file exists."""
        return self._path(name).is_file()

    def delete(self, name: str) -> bool:
        """Remove the index row first, then the file; return whether anything existed."""
        path = self._path(name)
        with self._db.transaction() as conn:
            gone = conn.execute("DELETE FROM secrets_index WHERE name=?", (name,)).rowcount
        existed = path.exists()
        path.unlink(missing_ok=True)
        return bool(gone or existed)

    def generate(
        self, name: str, *, kind: str, owner_app: str | None = None, nbytes: int = 32
    ) -> Secret:
        """Create a random secret and store it (``generated``; in use: unknown until applied).

        An ``api_key`` gets ``generated_value``'s 32 hex characters (exportarr refuses any other shape); every other
        kind keeps the URL-safe form.
        """
        value = generated_value(kind, nbytes)
        self.set(name, value, kind=kind, owner_app=owner_app, source="generated", in_use=None)
        return Secret(name, value)

    def mark(self, name: str, in_use: bool, *, only_unknown_generated: bool = False) -> bool:
        """Record whether ``name`` is the app's live value; True when a row changed.

        ``only_unknown_generated`` limits the change to a value nobody has confirmed yet: a generated one
        (source ``generated``, in_use unknown) or a legacy unrecorded one never touched since it was
        first written (source NULL, rotated_at NULL, in_use unknown). A "kept" verdict never downgrades
        an adopted, harvested, operator-entered, rotated or already confirmed value.
        """
        sql = "UPDATE secrets_index SET in_use=? WHERE name=?"
        if only_unknown_generated:
            sql += (" AND in_use IS NULL AND (source='generated'"
                    " OR (source IS NULL AND rotated_at IS NULL))")
        with self._db.transaction() as conn:
            return bool(conn.execute(sql, (_flag(in_use), name)).rowcount)

    def verified(self, name: str, in_use: bool, *, if_rotated_at: Any = ...) -> bool:
        """Record a login check with the stored value: authoritative both ways, stamps ``verified_at``.

        Unlike ``mark``, a rejected login downgrades any source: the running app said no. ``if_rotated_at``
        (the ``rotated_at`` read before the check) skips the update when the value changed meanwhile.
        True when a row changed.
        """
        sql, args = "UPDATE secrets_index SET in_use=?, verified_at=? WHERE name=?", [_flag(in_use), now_iso(), name]
        if if_rotated_at is not ...:
            sql, args = sql + " AND rotated_at IS ?", [*args, if_rotated_at]
        with self._db.transaction() as conn:
            return bool(conn.execute(sql, args).rowcount)

    def meta(self, name: str) -> SecretMeta | None:
        """Return the index row of ``name``, or None."""
        row = self._db.connection().execute(f"SELECT {_COLUMNS} FROM secrets_index WHERE name=?", (name,)).fetchone()  # nosec B608 - fixed column list
        return _meta(row) if row else None

    def list(self) -> list[SecretMeta]:
        """Index rows (names and metadata only), sorted by name."""
        rows = self._db.connection().execute(f"SELECT {_COLUMNS} FROM secrets_index ORDER BY name")  # nosec B608 - fixed column list
        return [_meta(r) for r in rows]

    # Manager-owned files in ``secrets/`` that never get an index row: the backup key
    # is never a secret-store value. Its absence is not reported either (no admin yet, no key).
    NON_INDEX_FILES = frozenset({BACKUP_KEY_NAME})

    def verify(self) -> VerifyReport:
        """Report files without an index row and index rows without a file (``NON_INDEX_FILES`` excepted)."""
        files = {p.name for p in self._dir.iterdir() if p.is_file() and not p.name.startswith(".")}
        indexed = {m.name for m in self.list()}
        return VerifyReport(sorted(files - indexed - self.NON_INDEX_FILES), sorted(indexed - files))
