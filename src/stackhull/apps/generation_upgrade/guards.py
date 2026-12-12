"""Shared guards of a generation upgrade: the proof that the old generation's data dir was not written.

A provider hashes the old data dir right after it stops the app and again before it restarts the old generation
on a rollback before the cutover (safety invariant 3); a different hash means the old dir changed and the
provider must not restart it (the snapshot restore applies instead).
"""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path


def tree_hash(path: Path, *, content: bool = False) -> str:
    """Return one sha256 over every path, type, size and mtime below ``path`` (symlinks are not followed).

    ``content`` hashes the file bytes instead of size and mtime (the tests; a real store is read only once).
    """
    h = hashlib.sha256()
    for p in sorted(Path(path).rglob("*")):
        st = p.lstat()
        h.update(p.relative_to(path).as_posix().encode() + b"\0" + str(stat.S_IFMT(st.st_mode)).encode())
        if stat.S_ISREG(st.st_mode):
            h.update(p.read_bytes() if content else f"{st.st_size}:{st.st_mtime_ns}".encode())
        h.update(b"\1")
    return h.hexdigest()
