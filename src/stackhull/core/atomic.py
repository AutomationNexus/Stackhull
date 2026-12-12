"""The one atomic file writer (S2): unique 0600 temp, fsync, replace."""

from __future__ import annotations

import os
import sys
import time
import uuid
from pathlib import Path

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _replace(src: Path, dst: Path) -> None:
    # Windows raises PermissionError while another handle has the target open.
    for attempt in range(10):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if sys.platform != "win32" or attempt == 9:
                raise
            time.sleep(0.02 * (attempt + 1))


def atomic_write(path: Path | str, data: bytes, mode: int = 0o600, *, owner: tuple[int, int] | None = None) -> None:
    """Write ``data`` to ``path`` atomically; on failure the target is untouched.

    ``owner`` (``uid, gid``) is set on the temp file before the rename, so the target never has another owner;
    it is ignored where the OS has no ``fchown``.
    """
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp-{uuid.uuid4().hex}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, mode)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            if owner is not None and hasattr(os, "fchown"):
                os.fchown(fd, *owner)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, mode)
        _replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass  # a failed cleanup must not replace the original error
        raise
    if os.name == "posix":
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
