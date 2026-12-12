"""Lint gate: keep ruff and pyright clean inside the existing pytest CI job.

This is a gate, not a workflow edit: it skips cleanly when the tools are not
installed (so a plain ``pip install -e .`` without the dev extra still passes) and
fails on any finding when they are. ``ruff`` and ``pyright`` are pinned in the dev
extra; ``test_ruff_pin_matches_installed`` guards that the pin equals what is run.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = ROOT / "pyproject.toml"


def _installed(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


def _run(*args: str, timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args], cwd=ROOT, capture_output=True, text=True, timeout=timeout
    )


def _pinned_tool(name: str) -> str:
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    specs = [
        s for s in data["project"]["optional-dependencies"]["dev"] if s.split("=")[0].strip().lower() == name
    ]
    assert len(specs) == 1, f"expected exactly one {name} pin in the dev extra, got {specs}"
    match = re.fullmatch(rf"{name}==(.+)", specs[0].strip())
    assert match, f"{name} must be pinned exactly with ==, got {specs[0]!r}"
    return match.group(1)


def _pinned_ruff() -> str:
    return _pinned_tool("ruff")


@pytest.mark.skipif(not _installed("ruff"), reason="ruff is not installed (dev extra missing)")
def test_ruff_check_is_clean() -> None:
    result = _run("-m", "ruff", "check", "src", "tests", timeout=300)
    assert result.returncode == 0, f"ruff reported findings:\n{result.stdout}{result.stderr}"


@pytest.mark.skipif(not _installed("pyright"), reason="pyright is not installed (dev extra missing)")
def test_pyright_is_clean() -> None:
    result = _run("-m", "pyright", timeout=900)
    assert result.returncode == 0, f"pyright reported errors:\n{result.stdout}{result.stderr}"


@pytest.mark.skipif(not _installed("ruff"), reason="ruff is not installed (dev extra missing)")
def test_ruff_pin_matches_installed() -> None:
    pinned = _pinned_ruff()
    result = _run("-m", "ruff", "--version", timeout=120)
    assert result.returncode == 0, result.stderr
    installed = result.stdout.split()[1]
    assert pinned == installed, (
        f"pyproject pins ruff=={pinned} but the installed ruff is {installed}; the pin must track "
        "the CI workflow's ruff pin"
    )


def test_lint_tool_pins_match_the_ci_workflow() -> None:
    """The versions CI installs are the versions the dev extra pins and this gate expects."""
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    for tool in ("ruff", "bandit"):
        pinned = _pinned_tool(tool)
        assert f"{tool}=={pinned}" in workflow, f"ci.yml does not install {tool}=={pinned}"


# Ruff reports a rule code as a family letter (or two) followed by a number. The
# `select` block names prefixes (`E4`, `E7`, `E9`) and whole families (`F`, `D`,
# `B`, `S`) or two-letter families (`UP`, `SIM`); a suppression naming anything
# else silences a rule that is not selected and is therefore misleading. Every
# directive on a line is checked, including one after an earlier directive; a
# directive that names no rule suppresses everything and is an offender. The
# leading code run is checked even when an explanation follows it. Codes may be
# separated by commas, spaces or both, as ruff reads them, and the file-level
# form (the directive after ``ruff:`` or ``flake8:``) is checked the same way.
NOQA_DIRECTIVE = re.compile(r"#\s*(?:(?:ruff|flake8)\s*:\s*)?noqa\b", re.IGNORECASE)
NOQA_CODES = re.compile(r"[A-Z]+\d+(?:(?:\s*,\s*|\s+)[A-Z]+\d+)*")
CODE_SEPARATOR = re.compile(r"[\s,]+")
RULE_CODE = re.compile(r"([A-Z]+)(\d+)")


def _noqa_codes(line: str) -> list[str | None]:
    """Each directive's rule codes; ``None`` marks a directive that names none."""
    matches = list(NOQA_DIRECTIVE.finditer(line))
    found: list[str | None] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(line)
        tail = line[match.end():end].lstrip()
        if not tail.startswith(":"):
            found.append(None)
            continue
        body = tail[1:].strip()
        codes = NOQA_CODES.match(body)
        if codes:
            found.extend(CODE_SEPARATOR.split(codes.group(0)))
        elif not body:
            found.append(None)
        # else: prose that mentions a directive, not a live one
    return found


def _selectors() -> list[str]:
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    return data["tool"]["ruff"]["lint"]["select"]


def _rule_is_selected(code: str) -> bool:
    match = RULE_CODE.fullmatch(code)
    if not match:
        return False
    letters = match.group(1)
    for selector in _selectors():
        if selector.isalpha():
            if letters == selector:
                return True
        elif code.startswith(selector):
            return True
    return False


def test_noqa_comments_name_selected_rules() -> None:
    """A `# noqa: CODE` must name a rule ruff actually checks, or it hides nothing."""
    offenders: list[str] = []
    for tree in ("src", "tests"):
        for path in sorted((ROOT / tree).rglob("*.py")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                for code in _noqa_codes(line):
                    if code is None:
                        offenders.append(f"{path.relative_to(ROOT)}:{number}: no rule named")
                    elif not _rule_is_selected(code):
                        offenders.append(f"{path.relative_to(ROOT)}:{number}: {code}")
    assert not offenders, "noqa names a rule outside ruff's select:\n" + "\n".join(offenders)


NOQA = "no" + "qa"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (f"import os  # {NOQA}: F401", ["F401"]),
        (f"import os  # {NOQA.upper()}: F401", ["F401"]),
        (f"import os  # {NOQA}: F401, S101", ["F401", "S101"]),
        (f"import os  # {NOQA}: F401 S101", ["F401", "S101"]),
        (f"import os  # {NOQA}: F401,S101 kept for the re-export", ["F401", "S101"]),
        (f"import os  # {NOQA}", [None]),
        (f"# ruff: {NOQA}: F401", ["F401"]),
        (f"# ruff: {NOQA}: F401 S101", ["F401", "S101"]),
        (f"# ruff: {NOQA}", [None]),
        (f"# flake8: {NOQA}", [None]),
        (f"x = 1  # {NOQA}: F401  # {NOQA}: S101", ["F401", "S101"]),
        (f"# the {NOQA}: comment above is prose", []),
    ],
)
def test_noqa_parser_reads_every_spelling(line: str, expected: list[str | None]) -> None:
    """Comma- and space-separated codes, bare and file-level directives, prose that only mentions one."""
    assert _noqa_codes(line) == expected


def test_ci_builds_with_the_release_build_pin() -> None:
    """The package CI builds on every PR is built by the same ``build`` the release uses."""
    workflows = ROOT / ".github" / "workflows"
    pins = {
        name: re.findall(r"build==([0-9][0-9.]*)", (workflows / name).read_text(encoding="utf-8"))
        for name in ("ci.yml", "release.yml")
    }
    assert all(pins.values()), f"each workflow must install build pinned with ==, got {pins}"
    assert pins["ci.yml"] == pins["release.yml"], f"ci.yml and release.yml pin different build versions: {pins}"


def test_release_refuses_a_tag_off_main() -> None:
    """The release verify job checks the tagged commit is on main, with the history it needs to tell."""
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    verify = workflow.split("\n  build:", 1)[0]
    assert "fetch-depth: 0" in verify
    assert 'merge-base --is-ancestor "$GITHUB_SHA"' in verify


@pytest.mark.skipif(not _installed("bandit"), reason="bandit is not installed (dev extra missing)")
def test_bandit_is_clean() -> None:
    """The bandit job CI runs must report nothing at MEDIUM or above on src."""
    result = _run("-m", "bandit", "-ll", "-r", "src", "-q", timeout=600)
    assert result.returncode == 0, f"bandit reported issues:\n{result.stdout}{result.stderr}"
