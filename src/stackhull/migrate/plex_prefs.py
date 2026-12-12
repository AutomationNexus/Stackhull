"""Plex's custom-certificate preferences back to v1's values on a rollback (MIGRATION section 6).

The migration adopts v1's Plex config dir in place, so when step 6 runs Plex's ``on_cert_renew`` hook
(the cert consumer step) its ``PUT /:/prefs`` lands in v1's own ``Preferences.xml``: the
``customCertificate*`` prefs then name StackHull's ``/ssl/.../cert.pfx`` and StackHull's PFX passphrase, which v1's container
cannot read. Before v1's Plex is started again, rollback writes the three attributes back as step 0's archive
of that config dir holds them (``<run>/v1/configs/plex-<mount>.tar.gz``); an attribute v1 did not have is
removed. Every other attribute stays as Plex last wrote it.

The file is edited, not set through v1's API: v1's container is gone at that point (step 5 removed it) and an
API ``PUT`` cannot remove an attribute. Plex rewrites the file on shutdown, so it is edited only while neither
``cs-plex`` nor v1's container runs. The write is atomic (a torn or unreadable ``Preferences.xml`` would unclaim the
server) and keeps the file's mode and owner: the temp file gets both before the rename, and a failed ``fchown``
leaves the old file in place. ``customCertificateKey`` is a secret: values are never logged or put in
the ledger, only names.
"""

from __future__ import annotations

import contextlib
import os
import stat
import tarfile
import xml.etree.ElementTree as ET  # noqa: S405 - v1's own Preferences.xml and step 0's copy of it
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle.health import container_name
from stackhull.migrate.apply import Env
from stackhull.migrate.snapshot import config_archive

APP = "plex"
PREFS = "Library/Application Support/Plex Media Server/Preferences.xml"
KEYS = ("customCertificatePath", "customCertificateKey", "customCertificateDomain")
PREFS_MAX = 1 << 20  # a Preferences.xml is a few KiB; a bigger file or archive member is not read
DECL = b'<?xml version="1.0" encoding="utf-8"?>'


def _live(app: dict[str, Any]) -> tuple[str, Path] | None:
    """Return ``(mount key, path)`` of the ``Preferences.xml`` under one of Plex's v1 config mounts, or ``None``."""
    for key, host in sorted((app.get("config_mounts") or {}).items()):
        path = Path(host, *PREFS.split("/"))
        with contextlib.suppress(OSError):
            if stat.S_ISREG(os.lstat(path).st_mode):
                return key, path
    return None


def _attrs(raw: bytes) -> dict[str, str | None]:
    """Return the three attributes of a ``Preferences.xml`` (``None`` = absent); ``ET.ParseError`` when unparsable."""
    root = ET.fromstring(raw)  # noqa: S314  # nosec B314
    return {k: root.get(k) for k in KEYS}


def v1_values(env: Env, key: str) -> dict[str, str | None] | None:
    """Return the three attributes as step 0 archived them from config mount ``key``; ``None`` when unknown."""
    try:
        with tarfile.open(env.ledger.run_dir / "v1" / "configs" / config_archive(APP, key), "r:gz") as tf:
            member = tf.getmember(PREFS)
            f = tf.extractfile(member) if member.isreg() and member.size <= PREFS_MAX else None
            return _attrs(f.read()) if f is not None else None
    except (OSError, KeyError, tarfile.TarError, ET.ParseError):
        return None


def _running(env: Env, app: dict[str, Any]) -> bool:
    names = [container_name(APP, "main"), app.get("v1_container") or ""]
    return any(((env.rt.docker.inspect_container(n) or {}).get("State") or {}).get("Running") for n in names if n)


def _render(raw: bytes, want: dict[str, str | None]) -> bytes:
    """Return ``raw`` with the three attributes set to ``want`` (absent ones removed), its declaration kept."""
    root = ET.fromstring(raw)  # noqa: S314  # nosec B314
    for k, v in want.items():
        if v is None:
            root.attrib.pop(k, None)
        else:
            root.set(k, v)
    head = raw.lstrip()
    decl = head[: head.index(b"?>") + 2] if head.startswith(b"<?xml") and b"?>" in head else DECL
    return decl + b"\n" + ET.tostring(root, encoding="unicode").encode("utf-8") + b"\n"


def _todo(env: Env, why: str) -> None:
    env.ctx.log(f"plex: v1's custom certificate preferences not restored ({why})")
    env.ledger.add_checklist(
        f"plex: v1's custom certificate preferences were not restored ({why}); check Settings > Network > "
        f"Custom certificate in v1's Plex (the original Preferences.xml is in {env.ledger.run_dir / 'v1' / 'configs'})"
    )  # fmt: skip


def restore(env: Env, app: dict[str, Any]) -> bool:
    """Bring ``cs-plex`` down, then write v1's ``customCertificate*`` prefs back; return whether the file was written.

    Called by rollback's step 5 undo before v1's Plex is started again. Nothing is written when the file already
    holds v1's values; a missing archive, an unreadable file or a Plex that still runs is a checklist item, never a
    failure (v1's Plex still comes back; only its remote TLS needs a hand).
    """
    found = _live(app)
    if found is None:
        return False  # no Preferences.xml in the mount: nothing StackHull could have changed
    key, path = found
    stack = env.rt.paths.stacks / APP
    if (stack / "compose.yml").is_file():
        with contextlib.suppress(Exception):  # cutover.restore downs it again and owns that failure
            env.rt.docker.compose_down(ProjectName.for_app(APP), stack)
    if _running(env, app):
        _todo(env, "Plex is still running")
        return False
    want = v1_values(env, key)
    if want is None:
        _todo(env, "step 0's archive holds no readable Preferences.xml")
        return False
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > PREFS_MAX:
            raise OSError("not a regular Preferences.xml")
        raw = path.read_bytes()
        changed = sorted(k for k, v in _attrs(raw).items() if want[k] != v)
        if not changed:
            return False
        atomic_write(path, _render(raw, want), stat.S_IMODE(st.st_mode), owner=(st.st_uid, st.st_gid))
    except (OSError, ET.ParseError):
        _todo(env, "its Preferences.xml could not be rewritten")
        return False
    env.ctx.log(f"plex: v1's custom certificate preferences restored ({', '.join(changed)})")
    return True
