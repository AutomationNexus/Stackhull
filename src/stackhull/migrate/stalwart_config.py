"""Stalwart's StackHull-managed ``config.toml`` keys back to v1's values on a rollback (MIGRATION section 6).

The migration adopts v1's Stalwart config dir in place, so step 5's ``configure`` (and every later
reconcile of it) edits v1's own ``etc/config.toml``: it adds ``certificate.cs`` as the one default and drops
``default`` from v1's own block (``certificate.traefik``), points ``authentication.fallback-admin.secret`` at
``CS_FALLBACK_ADMIN_HASH`` (an env var v1's container does not have), sets ``server.http.use-x-forwarded`` and
the PROXY ``trusted-networks`` of three listeners. Before v1's Stalwart is started again, rollback sets exactly
those keys back as step 0's archive of that config dir holds them (``<run>/v1/configs/stalwart-<mount>.tar.gz``);
a key v1 did not have is removed. Stalwart writes its own local keys into this file at runtime (the web UI), so
the file is edited key by key and every other line stays as Stalwart last wrote it; the archive is never copied
back whole. Stalwart has no ``on_cert_renew`` hook (step 6 only restarts ``cs-stalwart``), so ``configure`` is
the only writer.

The file is edited only while neither ``cs-stalwart`` nor v1's container runs. The write is atomic, keeps the
file's owner (911:911 from the migration, which rollback leaves) and gives it v1's archived mode (``configure`` wrote it
0664). ``authentication.fallback-admin.secret`` and the certificate keys may hold secrets (an inline private key):
values are never logged or put in the ledger, only key names. A failure is a checklist item, never a
rollback failure: v1's Stalwart still comes back.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import tarfile
from pathlib import Path
from typing import Any

from stackhull.core.atomic import atomic_write
from stackhull.docker.controller import ProjectName
from stackhull.lifecycle.health import container_name
from stackhull.links.formats import toml_del, toml_get, toml_set
from stackhull.migrate.apply import Env
from stackhull.migrate.snapshot import config_archive

APP = "stalwart"
CFG = "etc/config.toml"  # apps/stalwart/hooks.py CFG
LISTENERS = ("smtp", "submissions", "imaptls")  # apps/stalwart/hooks.py PROXY_LISTENERS
FIXED = (
    *(f"server.listener.{name}.proxy.trusted-networks" for name in LISTENERS),
    "authentication.fallback-admin.user",
    "authentication.fallback-admin.secret",
    "server.http.use-x-forwarded",
    "certificate.cs.cert",
    "certificate.cs.private-key",
    "certificate.cs.default",
)
CFG_MAX = 1 << 20  # a config.toml is a few KiB; a bigger file or archive member is not read
_ID = re.compile(r"^[A-Za-z0-9_-]+$")  # a certificate id configure can edit (a bare TOML key part)


def _live(app: dict[str, Any]) -> tuple[str, Path] | None:
    """Return ``(mount key, path)`` of ``etc/config.toml`` under one of Stalwart's v1 config mounts, or ``None``."""
    for key, host in sorted((app.get("config_mounts") or {}).items()):
        path = Path(host, *CFG.split("/"))
        with contextlib.suppress(OSError):
            if stat.S_ISREG(os.lstat(path).st_mode):
                return key, path
    return None


def v1_config(env: Env, key: str) -> tuple[bytes, int] | None:
    """Return ``(bytes, mode)`` of the ``etc/config.toml`` step 0 archived from config mount ``key``; ``None`` when unknown."""
    try:
        with tarfile.open(env.ledger.run_dir / "v1" / "configs" / config_archive(APP, key), "r:gz") as tf:
            member = tf.getmember(CFG)
            f = tf.extractfile(member) if member.isreg() and member.size <= CFG_MAX else None
            return (f.read(), member.mode & 0o777) if f is not None else None
    except (OSError, KeyError, tarfile.TarError):
        return None


def managed_keys(live: str) -> list[str]:
    """Return every key ``configure`` may have changed: the fixed ones plus ``certificate.<id>.default`` of each other id.

    Only ids whose block is in the live file count: ``configure`` never removes a block, and a ``default`` set on a
    block that is gone would leave a certificate with no ``cert``.
    """
    certs = toml_get(live, "certificate")
    ids = sorted(i for i in certs if i != "cs" and _ID.match(i)) if isinstance(certs, dict) else []
    return [*FIXED, *(f"certificate.{i}.default" for i in ids)]


def _same(a: Any, b: Any) -> bool:
    return type(a) is type(b) and a == b


def _render(live: str, v1: str) -> tuple[str, list[str]]:
    """Return ``live`` with every managed key set to its value in ``v1`` (absent ones removed) and the keys changed.

    ``ValueError`` when either file is not editable TOML or a v1 value is not a flat line ``configure`` could have set.
    """
    out, changed = live, []
    for key in managed_keys(live):
        want = toml_get(v1, key)
        if _same(toml_get(out, key), want):
            continue
        out = toml_del(out, key) if want is None else toml_set(out, key, want)
        changed.append(key)
    return out, changed


def _running(env: Env, app: dict[str, Any]) -> bool:
    names = [container_name(APP, "main"), app.get("v1_container") or ""]
    return any(((env.rt.docker.inspect_container(n) or {}).get("State") or {}).get("Running") for n in names if n)


def _todo(env: Env, why: str) -> None:
    env.ctx.log(f"stalwart: v1's config.toml keys not restored ({why})")
    env.ledger.add_checklist(
        f"stalwart: v1's certificate, fallback-admin and PROXY keys in etc/config.toml were not restored ({why}); "
        f"compare them with the original config.toml in {env.ledger.run_dir / 'v1' / 'configs'} before relying on "
        f"v1's default certificate or fallback admin"
    )  # fmt: skip


def restore(env: Env, app: dict[str, Any]) -> bool:
    """Bring ``cs-stalwart`` down, then write v1's managed ``config.toml`` keys back; return whether the file was written.

    Called by rollback's step 5 undo before v1's Stalwart is started again. Nothing is written when the file already
    holds v1's values; a missing archive, an uneditable file or a Stalwart that still runs is a checklist item,
    never a failure.
    """
    found = _live(app)
    if found is None:
        return False  # no config.toml in the mount: nothing StackHull could have changed
    key, path = found
    stack = env.rt.paths.stacks / APP
    if (stack / "compose.yml").is_file():
        with contextlib.suppress(Exception):  # cutover.restore downs it again and owns that failure
            env.rt.docker.compose_down(ProjectName.for_app(APP), stack)
    if _running(env, app):
        _todo(env, "Stalwart is still running")
        return False
    found_v1 = v1_config(env, key)
    if found_v1 is None:
        _todo(env, "step 0's archive holds no readable etc/config.toml")
        return False
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > CFG_MAX:
            raise OSError("not a regular config.toml")
        raw, (v1, v1_mode) = path.read_bytes(), found_v1
        if raw == v1:
            return False
        new, changed = _render(raw.decode("utf-8", "replace"), v1.decode("utf-8", "replace"))
        if not changed:
            return False
        atomic_write(path, new.encode("utf-8"), v1_mode or stat.S_IMODE(st.st_mode), owner=(st.st_uid, st.st_gid))
    except (OSError, ValueError):
        _todo(env, "its config.toml could not be rewritten")
        return False
    env.ctx.log(f"stalwart: v1's config.toml keys restored ({', '.join(changed)})")
    return True
