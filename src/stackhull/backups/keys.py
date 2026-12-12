"""The backup encryption key: ``secrets/backups.key``, 32 random bytes, mode 0600.

The key is left out of every backup set, so it never reaches the target. The recovery key is the
same 32 bytes in grouped base32; an operator saves it once and gives it back on a host that lost the key.
Saving it is an activity row naming the key id, which the doctor check reads.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import secrets
from pathlib import Path
from typing import Any

from stackhull.core import activity, redaction
from stackhull.core.atomic import atomic_write
from stackhull.core.checks import CheckContext, CheckResult, register_check

NAME = "backups.key"
SIZE = 32
MAX_FILE = 4096  # a recovery-key file is one short line
ACK_ACTION = "backups.recovery_key_saved"  # the activity log is the state, no table
CHECK_ID = "backups.recovery_key_unsaved"


def key_file(state: Path) -> Path:
    """Where the key lives under the state dir."""
    return Path(state) / "secrets" / NAME


def key_id(key: bytes) -> str:
    """Return a short fingerprint of the key (it cannot be turned back into the key); recorded in index.json."""
    return hashlib.sha256(b"cs-backup-key-id\0" + key).hexdigest()[:16]


def recovery_text(key: bytes) -> str:
    """Return the key as grouped base32 (``ABCD-EFGH-...``), for the operator to save."""
    s = base64.b32encode(key).decode("ascii").rstrip("=")
    return "-".join(s[i:i + 4] for i in range(0, len(s), 4))


def register(key: bytes) -> None:
    """Register every printable form of the key for log redaction."""
    text = recovery_text(key)
    for form in (text, text.replace("-", ""), key.hex()):
        redaction.register_secret_value(form)


def parse_recovery(text: str) -> bytes:
    """Turn a recovery key (case, spaces and dashes ignored) back into the 32 key bytes."""
    s = "".join(ch for ch in text.upper() if ch not in " -\t\r\n")
    try:
        key = base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        raise ValueError("not a valid recovery key") from None
    if len(key) != SIZE:
        raise ValueError("not a valid recovery key")
    register(key)
    return key


def read_key_file(path: Path) -> bytes:
    """Read a recovery key from a file (``--key-file``); raises ``ValueError`` or ``OSError``."""
    with open(path, "rb") as f:
        raw = f.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("not a valid recovery key")
    return parse_recovery(raw.decode("utf-8", "replace"))


def load(state: Path) -> bytes | None:
    """Return the live key, ``None`` when there is none; a damaged file raises ``ValueError``."""
    try:
        raw = key_file(state).read_bytes()
    except FileNotFoundError:
        return None
    if len(raw) != SIZE:
        raise ValueError("secrets/backups.key is damaged")
    register(raw)
    return raw


def install(state: Path, key: bytes) -> None:
    """Write ``key`` as the live key (0600, atomic)."""
    path = key_file(state)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    atomic_write(path, key)
    register(key)


def ensure(state: Path) -> bytes:
    """Return the live key, creating it on first use; two creators end with the same key."""
    key = load(state)
    if key is not None:
        return key
    path = key_file(state)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_name(f".{NAME}.{secrets.token_hex(4)}")
    atomic_write(tmp, secrets.token_bytes(SIZE))
    try:
        os.link(tmp, path)  # fails if another creator won; the file is then complete by construction
    except FileExistsError:
        pass
    finally:
        tmp.unlink(missing_ok=True)
    key = load(state)
    if key is None:
        raise ValueError("could not create secrets/backups.key")
    return key


def saved(db: Any, key: bytes) -> bool:
    """Return True once a ``backups.recovery_key_saved`` row names this key id."""
    row = db.connection().execute(
        "SELECT 1 FROM activity WHERE action = ? AND target = ? LIMIT 1", (ACK_ACTION, key_id(key))
    ).fetchone()  # fmt: skip
    return row is not None


def ack(db: Any, key: bytes, *, actor: str = "operator") -> str:
    """Record that the operator saved the recovery key; the row names the key id, never the key."""
    kid = key_id(key)
    activity.record(db, actor=actor, action=ACK_ACTION, target=kid, detail={"key_id": kid})
    return kid


def _no_admin(db: Any) -> bool:
    """Return True before the first-admin setup; imported late because ``core.auth`` imports ``core.secrets``, which imports this module."""
    from stackhull.core.auth import admin_row

    return admin_row(db) is None


def check_recovery_key_unsaved(ctx: CheckContext) -> CheckResult | None:
    """No entry while encryption is off; ``fail`` when the key file is missing or damaged, ``warn`` until the key id is acknowledged, ``ok`` after. Before the first admin exists the key is not made yet: ``warn``."""
    if not ctx.settings.backups.encrypt or ctx.paths is None or ctx.db is None:
        return None
    try:
        key = load(ctx.paths.root)
    except (OSError, ValueError) as exc:
        return CheckResult(
            CHECK_ID, "fail", f"secrets/{NAME} cannot be read ({type(exc).__name__})",
            "Copy secrets/backups.key back from a host that has it; a new key does not open the sets "
            "made with the old one.")  # fmt: skip
    if key is None and _no_admin(ctx.db):  # the key is created at /auth/setup, so none is expected yet
        return CheckResult(
            CHECK_ID, "warn", "the first-admin setup is not done yet, so the backup recovery key does not exist",
            "Complete the first-admin setup in the panel; the backup recovery key is created then.")  # fmt: skip
    if key is None:
        return CheckResult(
            CHECK_ID, "fail", f"encryption is on, but secrets/{NAME} is missing: no new set can be encrypted",
            "Copy secrets/backups.key back from a host that has it, or turn encryption off and on again "
            "to start a new key; the sets made with the old key stay unreadable.")  # fmt: skip
    kid = key_id(key)
    if saved(ctx.db, key):
        return CheckResult(CHECK_ID, "ok", f"the recovery key for {kid} was saved", data={"key_id": kid})
    return CheckResult(
        CHECK_ID, "warn", f"the recovery key for {kid} was never saved: without it an encrypted set "
        "cannot be restored on a host that lost secrets/backups.key",
        "Run `cs backup recovery-key`, store it away from this host, then `cs backup recovery-key --ack`.",
        {"key_id": kid})  # fmt: skip


register_check(CHECK_ID, check_recovery_key_unsaved, order=63, phases=["doctor"])
