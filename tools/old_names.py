r"""Count the product's retired names in the tracked tree.

A maintainer-side tool: read-only and offline, never imported by the package and
never shipped in the wheel. ``tests/unit/test_repo_hygiene.py`` runs it as a
ratchet against the committed baseline, so the number of retired-name hits per
file can only go down until the rename removes them.

Three kinds of hit are counted, as occurrences rather than lines:

``long``
    the retired long product name in any case, written solid or split by
    whitespace, ``_``, ``-``, ``.`` or ``/``.
``short``
    the retired two-letter tag as a whole token. Letters and digits are not
    boundaries; everything else is (``_``, ``-``, ``.``, ``/``, quotes,
    whitespace, punctuation, the start and end of the text), and so are the
    escape sequences ``\n`` ``\r`` ``\t`` ``\b`` and a ``%XX`` URL escape
    written right before the tag.
``derived``
    the explicit list in ``DERIVED``: words that glue the tag onto another word
    (a file magic, a gate client name, a lab prefix). Uppercase acronyms that
    merely start with the same two letters (CSP, CSS, CSRF, CSV, CSR, CSI) are
    not on the list and never count.

Tracked file paths are matched with the same pattern and reported on their own.

Run ``python tools/old_names.py`` for the totals (exit status 1 when the tree grew
past the baseline, so a gate can use it directly), ``--write-baseline`` to rewrite
``tools/old_names_baseline.json`` from the current tree.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
BASELINE = Path(__file__).with_name("old_names_baseline.json")
REGENERATE = "python tools/old_names.py --write-baseline"
_FIX = f"remove the new ones, or if they are intended, regenerate with: {REGENERATE}"

# They spell the retired names out, so scanning them would only count the scanner.
EXCLUDED = frozenset({
    "tools/old_names.py",
    "tools/old_names_baseline.json",
    "tests/unit/test_repo_hygiene.py",
})
LOCK_NAMES = frozenset({"uv.lock", "package-lock.json"})
SKIP_SUFFIXES = (
    ".lock",
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".avif",
    ".svg",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
)

TAG = "cs"
DERIVED = frozenset({
    "csautomations",
    "csbk1",
    "csdata",
    "csdep",
    "csfp",
    "csgate",
    "csnet",
    "cspy",
    "csrd",
    "csx",
    "cs1",
    "nocs",
})
LONG = re.compile(r"cognitive[\s_./-]*systems")
CATEGORIES = ("long", "short", "derived")
_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")
_HEX = frozenset("0123456789abcdef")


@dataclass
class Scan:
    """Content hits per file and category, plus the tracked paths that carry a retired name."""

    files: dict[str, Counter[str]] = field(default_factory=dict)
    paths: list[str] = field(default_factory=list)

    def totals(self) -> dict[str, int]:
        """Return the content-hit count per file, files without hits left out."""
        return {rel: sum(c.values()) for rel, c in sorted(self.files.items()) if sum(c.values())}

    def by_category(self) -> Counter[str]:
        """Return the content-hit count per category over the whole tree."""
        total: Counter[str] = Counter()
        for c in self.files.values():
            total.update(c)
        return total


def classify(word: str, before: str = "") -> str | None:
    """Return the category of one lowercase alphanumeric run, or ``None`` when it is no retired name.

    ``before`` is the character in front of the run; a backslash or ``%`` there marks
    the run's first one or two characters as the tail of an escape sequence.
    """
    for candidate in (word, _unescape(word, before)):
        if candidate == TAG:
            return "short"
        if candidate in DERIVED:
            return "derived"
    return None


def _unescape(word: str, before: str) -> str:
    if before == "\\" and len(word) > 1 and word[0] in "nrtb":
        return word[1:]
    if before == "%" and len(word) > 2 and word[0] in _HEX and word[1] in _HEX:
        return word[2:]
    return word


def count(text: str) -> Counter[str]:
    """Count the retired-name occurrences in ``text`` per category."""
    low = text.lower()
    hits: Counter[str] = Counter()
    if "cognitive" in low:
        hits["long"] = len(LONG.findall(low))
    # str.find plus a hand-rolled boundary check: a lookbehind regex over the whole
    # tree is several times slower and this runs in the unit tier.
    size = len(low)
    pos = low.find(TAG)
    while pos != -1:
        start, end = pos, pos + len(TAG)
        while start and low[start - 1] in _ALNUM:
            start -= 1
        while end < size and low[end] in _ALNUM:
            end += 1
        kind = classify(low[start:end], low[start - 1] if start else "")
        if kind:
            hits[kind] += 1
        pos = low.find(TAG, end)
    return +hits


def tracked(root: Path = ROOT) -> list[str]:
    """Return the repository-relative paths ``git ls-files`` reports under ``root``."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def skipped(rel: str) -> bool:
    """Tell whether ``rel`` is left out of the content scan (self, lock file, image or font)."""
    name = rel.rsplit("/", 1)[-1]
    return rel in EXCLUDED or name in LOCK_NAMES or name.lower().endswith(SKIP_SUFFIXES)


def read_text(path: Path) -> str | None:
    """Return the file as text, ``None`` when it is missing or binary; an unreadable file raises."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    if b"\0" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def scan(root: Path = ROOT, files: Iterable[str] | None = None) -> Scan:
    """Scan the content and the path of every file in ``files`` (default: the tracked tree)."""
    result = Scan()
    for rel in tracked(root) if files is None else files:
        if rel not in EXCLUDED and count(rel):
            result.paths.append(rel)
        if skipped(rel):
            continue
        text = read_text(root / rel)
        if text is None:
            continue
        hits = count(text)
        if hits:
            result.files[rel] = hits
    result.paths.sort()
    return result


def baseline_doc(result: Scan) -> dict[str, object]:
    """Build the baseline document for ``result``."""
    return {"files": result.totals(), "paths": sorted(result.paths)}


def dump(doc: Mapping[str, object]) -> str:
    """Serialise a baseline document in its stable on-disk form."""
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def load_baseline(path: Path = BASELINE) -> dict[str, object]:
    """Read a baseline document."""
    return json.loads(path.read_text(encoding="utf-8"))


def content_regressions(result: Scan, baseline: Mapping[str, Any]) -> list[str]:
    """List every file whose hit count is above its baseline (a file not in the baseline allows 0)."""
    allowed = dict(baseline.get("files") or {})
    grown = []
    for rel, now in result.totals().items():
        was = int(allowed.get(rel, 0))
        if now > was:
            grown.append(f"{rel}: {now} retired-name hits, baseline allows {was}; {_FIX}")
    return grown


def path_regressions(result: Scan, baseline: Mapping[str, Any]) -> list[str]:
    """List every tracked path that carries a retired name and is not in the baseline."""
    allowed = set(baseline.get("paths") or [])
    return [
        f"{rel}: new tracked path with a retired name, not in the baseline; {_FIX}"
        for rel in result.paths
        if rel not in allowed
    ]


def report(result: Scan, top: int) -> str:
    """Render the human summary: totals, categories, top files and path hits."""
    totals = result.totals()
    cats = result.by_category()
    lines = [
        f"content hits: {sum(totals.values())} in {len(totals)} files",
        "by category: " + ", ".join(f"{c}={cats.get(c, 0)}" for c in CATEGORIES),
        f"top {top} files:",
    ]
    ranked = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:top]
    lines += [f"  {n:6d}  {rel}" for rel, n in ranked]
    lines.append(f"path hits: {len(result.paths)}")
    lines += [f"  {rel}" for rel in result.paths]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Print the summary, or rewrite the baseline with ``--write-baseline``."""
    parser = argparse.ArgumentParser(description="Count the retired product names in the tracked tree.")
    parser.add_argument("--write-baseline", action="store_true", help=f"rewrite {BASELINE.name}")
    parser.add_argument("--top", type=int, default=15, help="how many files to list (default 15)")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root (default: this checkout)")
    args = parser.parse_args(argv)
    if args.write_baseline and args.root.resolve() != ROOT.resolve():
        parser.error("--write-baseline writes this checkout's baseline; drop --root")
    result = scan(args.root)
    if args.write_baseline:
        BASELINE.write_text(dump(baseline_doc(result)), encoding="utf-8", newline="\n")
        print(f"wrote {BASELINE}")
    print(report(result, args.top))
    baseline = load_baseline()
    grown = content_regressions(result, baseline) + path_regressions(result, baseline)
    for line in grown:
        print(line)
    return 1 if grown else 0


if __name__ == "__main__":
    sys.exit(main())
