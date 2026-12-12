"""Copies that never set a setuid, setgid or sticky bit.

The manager unit runs with ``RestrictSUIDSGID=yes``: its seccomp filter fails every ``chmod`` whose
mode holds ``S_ISUID`` or ``S_ISGID`` with EPERM. ``shutil.copytree``, ``copy2`` and ``copystat``
chmod the source mode onto the copy, so a setgid source dir (v1's state root, a shared-group config
dir) failed the copy inside ``cs serve`` while it passed in every test run outside the unit.

These copy file bytes and keep symlinks as symlinks (never followed). ``keep_attrs=True`` then
carries what ``copystat`` would (mtimes, xattrs such as POSIX ACLs, the ``rwx`` bits) but never the
setuid/setgid/sticky bits; ``keep_attrs=False`` leaves new dirs 0700 and new files 0600. Sockets,
fifos and device nodes are skipped.
"""

from __future__ import annotations

import errno
import os
import shutil
import stat
from typing import Any

PERM_BITS = 0o777
_XATTR_SKIP = (errno.ENOTSUP, errno.ENODATA, errno.EINVAL)


def low_mode(mode: int) -> int:
    """Return the ``rwx`` bits of ``mode``: never setuid, setgid or sticky."""
    return stat.S_IMODE(mode) & PERM_BITS


def _copy_xattrs(src: Any, dst: Any) -> None:
    """Copy the extended attributes (POSIX ACLs included) the way ``shutil`` does."""
    if not hasattr(os, "listxattr"):
        return
    try:
        names = os.listxattr(src, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in _XATTR_SKIP:
            return
        raise
    for name in names:
        try:
            os.setxattr(dst, name, os.getxattr(src, name, follow_symlinks=False), follow_symlinks=False)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, *_XATTR_SKIP):
                raise


def copy_attrs(src: Any, dst: Any) -> None:
    """Give ``dst`` the mtimes, xattrs and ``rwx`` bits of ``src`` (``copystat`` without the high bits)."""
    st = os.lstat(src)
    os.utime(dst, ns=(st.st_atime_ns, st.st_mtime_ns))
    _copy_xattrs(src, dst)
    os.chmod(dst, low_mode(st.st_mode))


def copy_file(src: Any, dst: Any, *, keep_attrs: bool = True) -> None:
    """Copy one regular file, or a symlink as a symlink; ``dst`` must not exist."""
    if os.path.islink(src):
        os.symlink(os.readlink(src), dst)
        return
    shutil.copyfile(src, dst, follow_symlinks=False)
    if keep_attrs:
        copy_attrs(src, dst)
    else:
        os.chmod(dst, 0o600)


def copy_tree(src: Any, dst: Any, *, keep_attrs: bool = True) -> None:
    """Copy the dir ``src`` to the new dir ``dst``, like ``shutil.copytree(src, dst, symlinks=True)``.

    A dir's attributes are applied after its entries, as ``copytree`` does, so a read-only source
    dir is still filled. Unlike ``copytree`` no chmod ever carries a setuid or setgid bit.
    """
    os.mkdir(dst, 0o700)
    with os.scandir(src) as it:
        entries = sorted(it, key=lambda e: e.name)
    for e in entries:
        s, d = os.path.join(src, e.name), os.path.join(dst, e.name)
        if e.is_symlink():
            os.symlink(os.readlink(s), d)
        elif e.is_dir(follow_symlinks=False):
            copy_tree(s, d, keep_attrs=keep_attrs)
        elif e.is_file(follow_symlinks=False):
            copy_file(s, d, keep_attrs=keep_attrs)
    if keep_attrs:
        copy_attrs(src, dst)
    else:
        os.chmod(dst, 0o700)
