"""WP-53a: ``cs auth totp status|disable`` from the host, and ``--reset-admin`` clearing the factor."""

from __future__ import annotations

import json

import pytest

from stackhull.cli import commands
from stackhull.core import auth as core

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"  # a fixture secret, never a real one


@pytest.fixture(autouse=True)
def cheap_recovery_hash(monkeypatch):
    """Recovery codes' argon2id at test size (the production parameters take ~19 MiB a hash)."""
    from argon2 import PasswordHasher

    monkeypatch.setattr(core, "_DERIVED_ARGON2",
                        PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))  # fmt: skip


def enable(rt) -> list[str]:
    """Enrol the factor the way the panel does, plus the pending secret, and return the codes."""
    codes = core.new_recovery_codes()
    core.enable_totp(rt.db, 100, codes)
    rt.secrets.set(core.TOTP_SECRET, SECRET, kind="token")
    rt.secrets.set(core.TOTP_PENDING, SECRET, kind="token")
    return codes


# -- status -------------------------------------------------------------------------------


def test_status_says_the_factor_is_off(cli, capsys):
    cli.build()
    assert cli.run("auth", "totp", "status") == 0
    assert capsys.readouterr().out == (
        "TOTP: off; cs doctor warns while the panel is published\n"
    )


def test_status_reports_the_enrolment_and_the_codes_left(cli, capsys):
    rt = cli.build()
    codes = enable(rt)
    assert core.use_recovery_code(rt.db, codes[0]) is True
    assert cli.run("auth", "totp", "status") == 0
    out = capsys.readouterr().out
    assert out.startswith("TOTP: on since ") and "recovery codes left: 9" in out
    assert core.totp_enrolled_at(rt.db) in out
    assert codes[1] not in out  # the state, never a code


def test_status_json_prints_the_api_answer(cli, capsys):
    rt = cli.build()
    enable(rt)
    assert cli.run("auth", "totp", "status", "--json") == 0
    body = json.loads(capsys.readouterr().out)
    assert set(body) == {"enabled", "enrolled_at", "recovery_codes_left"}
    assert (body["enabled"], body["recovery_codes_left"]) == (True, 10)


# -- disable ------------------------------------------------------------------------------


def test_disable_without_yes_or_a_terminal_changes_nothing(cli, capsys):
    rt = cli.build()
    enable(rt)
    assert cli.run("auth", "totp", "disable") == 2  # not a terminal and no --yes
    assert "needs --yes" in capsys.readouterr().err
    assert core.totp_enabled(rt.db) is True and core.recovery_codes_left(rt.db) == 10
    assert rt.secrets.exists(core.TOTP_SECRET)


def test_disable_asks_and_stops_on_no(cli, capsys, monkeypatch):
    rt = cli.build()
    enable(rt)
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.run("auth", "totp", "disable") == 2
    assert "nothing was changed" in capsys.readouterr().out
    assert core.totp_enabled(rt.db) is True and rt.secrets.exists(core.TOTP_SECRET)


def test_disable_with_yes_turns_the_factor_off_and_forgets_the_secrets(cli, capsys):
    rt = cli.build()
    enable(rt)
    assert cli.run("auth", "totp", "disable", "--yes") == 0
    assert capsys.readouterr().out.startswith("TOTP: off; its recovery codes are gone")
    assert core.totp_row(rt.db) is None and core.recovery_codes_left(rt.db) == 0
    assert not rt.secrets.exists(core.TOTP_SECRET) and not rt.secrets.exists(core.TOTP_PENDING)
    assert cli.run("auth", "totp", "status") == 0
    assert capsys.readouterr().out == (
        "TOTP: off; cs doctor warns while the panel is published\n"
    )


# -- the host-only recovery path (R50) -----------------------------------------------------


def test_reset_admin_clears_the_factor_too(cli, capsys):
    rt = cli.build()
    codes = enable(rt)
    core.create_challenge(rt.db)
    assert cli.run("setup", "--reset-admin", "--yes") == 0
    assert core.admin_row(rt.db) is None
    assert core.totp_row(rt.db) is None and core.recovery_codes_left(rt.db) == 0
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0
    out = capsys.readouterr().out  # the fresh setup token, and never a recovery code
    assert codes[0] not in out
    assert cli.run("auth", "totp", "status") == 0
    assert capsys.readouterr().out.startswith("TOTP: off")
