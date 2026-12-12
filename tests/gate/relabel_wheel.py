#!/usr/bin/env python3
"""Relabel a wheel for the self-update checks: ``<V>`` becomes ``<V>+<label>``.

    relabel_wheel.py <wheel> <label> <outdir>

The input is never modified. The copy in ``<outdir>`` has the version rewritten in the ``.dist-info``
directory name, ``METADATA`` (``Version:``), the wheel filename and ``RECORD``, whose hashes and sizes are all
recomputed. Prints the output filename and its sha256, one per line. Stdlib only; ``tests/`` is not shipped.
A PEP 440 local label sorts above its base version, so ``V < V+gate1 < V+gate2``. ``gate10`` does **not**
continue that line: ``V+gate10`` sorts *below* ``V+gate9`` (segments compare as strings), so a run past
nine uses ``gate1.10`` or a numeric label. The installer (uv) needs the real wheel filename, not a
renamed copy: upload ``stackhull-<version>-py3-none-any.whl`` itself.
"""

from __future__ import annotations

import base64
import hashlib
import re
import sys
import zipfile
from pathlib import Path

NAME_RE = re.compile(r"^(?P<dist>[^-]+)-(?P<ver>[^-]+)(?P<tags>(?:-[^-]+)+)\.whl$")
LABEL_RE = re.compile(r"^[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*$")


def _record_line(path: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={digest},{len(data)}"


def relabel(wheel: Path, label: str, outdir: Path) -> Path:
    """Write ``<dist>-<V>+<label>-<tags>.whl`` into ``outdir`` and return its path."""
    if not LABEL_RE.match(label):
        raise ValueError(f"bad label: {label!r}")
    m = NAME_RE.match(wheel.name)
    if not m:
        raise ValueError(f"not a wheel filename: {wheel.name}")
    dist, old = m["dist"], m["ver"]
    if "+" in old:
        raise ValueError(f"{wheel.name} already has a local version")
    new = f"{old}+{label}"
    old_di, new_di = f"{dist}-{old}.dist-info", f"{dist}-{new}.dist-info"
    out = outdir / f"{dist}-{new}{m['tags']}.whl"
    outdir.mkdir(parents=True, exist_ok=True)
    entries: list[tuple[zipfile.ZipInfo, bytes]] = []
    with zipfile.ZipFile(wheel) as zf:
        for info in zf.infolist():
            data = zf.read(info.filename)
            name = info.filename
            if name.startswith(old_di + "/"):
                name = new_di + name[len(old_di):]
            if name == f"{new_di}/METADATA":
                text, n = re.subn(r"(?m)^Version: .*$", f"Version: {new}", data.decode("utf-8"), count=1)
                if n != 1:
                    raise ValueError("METADATA has no Version line")
                data = text.encode("utf-8")
            clone = zipfile.ZipInfo(name, info.date_time)
            clone.compress_type = zipfile.ZIP_DEFLATED
            clone.external_attr = info.external_attr
            clone.create_system = info.create_system
            entries.append((clone, data))
    record = f"{new_di}/RECORD"
    if not any(i.filename == record for i, _ in entries):
        raise ValueError("the wheel has no RECORD")
    lines = [_record_line(i.filename, d) for i, d in entries if i.filename != record]
    lines.append(f"{record},,")
    entries = [(i, ("\n".join(lines) + "\n").encode() if i.filename == record else d) for i, d in entries]
    with zipfile.ZipFile(out, "w") as zf:
        for info, data in entries:
            zf.writestr(info, data)
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: relabel_wheel.py <wheel> <label> <outdir>", file=sys.stderr)
        return 2
    try:
        out = relabel(Path(argv[0]), argv[1], Path(argv[2]))
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"relabel_wheel.py: {exc}", file=sys.stderr)
        return 1
    print(out.name)
    print(hashlib.sha256(out.read_bytes()).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
