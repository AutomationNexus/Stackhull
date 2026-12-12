"""The root-only local token that lets the CLI call the API."""

from __future__ import annotations

import os
import secrets

from stackhull.core.atomic import atomic_write
from stackhull.core.paths import StatePaths
from stackhull.core.redaction import register_secret_value

TOKEN_FILE = "local-token"


class LocalTokenMissing(RuntimeError):
    """The token file does not exist (the service never started in this state dir)."""


def ensure_local_token(paths: StatePaths) -> None:
    """Create the token (0600) if absent, else keep it and repair its mode; mask it in logs."""
    path = paths.root / TOKEN_FILE
    if not path.is_file() or not path.read_text(encoding="utf-8").strip():
        atomic_write(path, secrets.token_urlsafe(32).encode(), mode=0o600)
    else:
        os.chmod(path, 0o600)
    read_local_token(paths)  # registers the value for log masking


def read_local_token(paths: StatePaths) -> str:
    """Return the token for the CLI; ``LocalTokenMissing`` when there is none."""
    try:
        value = (paths.root / TOKEN_FILE).read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        value = ""
    if not value:
        raise LocalTokenMissing("the local token file does not exist")
    register_secret_value(value)
    return value
