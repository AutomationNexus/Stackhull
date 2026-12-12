"""Every ``tests/gate/*.sh`` parses, and none carries a literal IP outside the documentation ranges."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "gate"
SCRIPTS = sorted(GATE.glob("*.sh"))
CRLF, LF = b"\r\n", b"\n"


def _hygiene():
    spec = importlib.util.spec_from_file_location("_hygiene_for_gate", ROOT / "tests" / "unit" / "test_repo_hygiene.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_stalwart_upgrade_gate_exists():
    assert {"m4_gate.sh", "m5_rehearsal.sh", "stalwart_upgrade_gate.sh", "stalwart_exchange_gate.sh"} <= {
        p.name for p in SCRIPTS
    }


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_bash_parses_every_gate_script(script):
    # the script goes in on stdin: a Windows path means nothing to a WSL bash
    res = subprocess.run(["bash", "-n"], input=script.read_bytes().replace(CRLF, LF), capture_output=True, check=False)
    assert res.returncode == 0, res.stderr[:300].decode(errors="replace")


def test_no_gate_script_has_a_public_ip_literal():
    h = _hygiene()
    files = [p.relative_to(ROOT).as_posix() for p in [*SCRIPTS, *GATE.glob("stalwart_*.py"), *GATE.glob("hardening_*.py")]]
    assert h._scan(ROOT, files, "v4") == []
    assert h._scan(ROOT, files, "v6") == []


def test_the_stalwart_upgrade_gate_is_sandbox_only_and_has_no_secret_on_argv():
    text = (GATE / "stalwart_upgrade_gate.sh").read_text(encoding="utf-8")
    assert 'CS_GATE_SANDBOX:-}" != 1' in text
    assert "--pwfile" in text and "--password" not in text


def test_the_stalwart_exchange_gate_is_sandbox_only_and_has_no_secret_on_argv():
    text = (GATE / "stalwart_exchange_gate.sh").read_text(encoding="utf-8")
    assert 'CS_GATE_SANDBOX:-}" != 1' in text
    assert "--pwfile" in text and "--password" not in text
    # the two pwfile variables the driver takes its secrets from
    assert "CS_GATE_USER_PWFILE" in text and "CS_GATE_ADMIN_PWFILE" in text
    # every embedded python runs isolated; the `[ -z "$PY3" ]` emptiness guard is the one line without -I
    for line in text.splitlines():
        if '"$PY3"' not in line or '[ -z "$PY3"' in line:
            continue
        assert " -I" in line, line
    assert "curl" not in text  # so no `curl -F` either
    # the refusal block comes before any use of BASH_SOURCE, so the script also works from stdin
    assert text.index('CS_GATE_SANDBOX:-}" != 1') < text.index("BASH_SOURCE")


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_the_stalwart_exchange_gate_refuses_from_stdin_without_the_sandbox_flag():
    script = (GATE / "stalwart_exchange_gate.sh").read_bytes().replace(CRLF, LF)
    env = {k: v for k, v in os.environ.items() if k != "CS_GATE_SANDBOX"}
    res = subprocess.run(["bash", "-s"], input=script, capture_output=True, check=False, env=env)
    assert res.returncode == 2, res.stderr[:300].decode(errors="replace")
    assert b"refusing: set CS_GATE_SANDBOX=1" in res.stderr


# --- the hardening gate driver ---------------------------------------------------------------------------------


def test_the_hardening_gate_is_sandbox_only_and_has_no_secret_on_argv():
    path = GATE / "hardening_gate.sh"
    assert path.is_file(), "tests/gate/hardening_gate.sh does not exist"
    text = path.read_text(encoding="utf-8")
    assert 'CS_GATE_SANDBOX:-}" != 1' in text
    assert "--password" not in text
    assert "grep -v" not in text  # a log that could hold a secret is never filtered, only not read
    # every untrusted-output parse runs isolated, and no secret is passed as a curl/form argument
    assert '"$PY3" -I' in text or "$PY3\" -I" in text
    assert "curl -F" not in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_the_hardening_gate_refuses_without_the_sandbox_flag():
    text = (GATE / "hardening_gate.sh").read_bytes().replace(CRLF, LF)
    res = subprocess.run(["bash", "-s"], input=text, capture_output=True, check=False,
                         env={**os.environ, "CS_GATE_SANDBOX": ""})
    assert res.returncode == 2, res.stderr[:300]
    assert b"CS_GATE_SANDBOX=1" in res.stderr
