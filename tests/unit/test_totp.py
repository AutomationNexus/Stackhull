"""WP-53a: the TOTP module (RFC 6238), the replay guard, recovery codes and the two doctor checks."""

from __future__ import annotations

import base64
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from _auth_helpers import freeze
from _cli_helpers import CliHost, configure

from stackhull.core import auth as core
from stackhull.core import checks, hostchecks, totp
from stackhull.core.checks import CheckContext

SECRET = base64.b32encode(b"12345678901234567890").decode()  # RFC 6238 Appendix B, SHA-1 seed
ROOT = Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "gate" / "totp_code.py"
ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def moment(unix: int) -> datetime:
    return datetime.fromtimestamp(unix, UTC)


@pytest.fixture(autouse=True)
def cheap_recovery_hash(monkeypatch):
    """The recovery codes' argon2id at test size (the production parameters take ~19 MiB a hash)."""
    from argon2 import PasswordHasher

    monkeypatch.setattr(core, "_DERIVED_ARGON2",
                        PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))  # fmt: skip


# -- RFC 6238 Appendix B (the SHA-1 rows, truncated to 6 digits) ---------------------------


@pytest.mark.parametrize("unix,expected", [
    (59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
    (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130"),
])  # fmt: skip
def test_rfc6238_appendix_b_sha1_vectors(unix, expected):
    assert totp.code_for(SECRET, unix // totp.STEP) == expected
    assert totp.current_code(SECRET, moment(unix)) == expected


def test_the_parameters_are_rfc_6238_sha1():
    assert (totp.STEP, totp.DIGITS, totp.SECRET_BYTES) == (30, 6, 20)


def test_step_at_counts_thirty_second_steps_from_the_epoch():
    assert (totp.step_at(moment(0)), totp.step_at(moment(59)), totp.step_at(moment(60))) == (0, 1, 2)


def test_the_clock_is_read_through_core_auth_utcnow(monkeypatch):
    clock = freeze(monkeypatch)
    assert totp.step_at() == int(clock.now.timestamp()) // 30
    clock.advance(seconds=31)
    assert totp.step_at() == int(clock.now.timestamp()) // 30


def test_new_secret_is_unpadded_upper_case_base32_of_twenty_bytes():
    secret = totp.new_secret()
    assert len(secret) == 32 and secret == secret.upper() and "=" not in secret
    assert set(secret) <= ALPHABET
    assert len(totp.decode(secret)) == 20
    assert secret != totp.new_secret()


def test_decode_tolerates_spaces_case_and_padding():
    spelled = f" {SECRET[:8].lower()} {SECRET[8:16]} {SECRET[16:]}==  "
    assert totp.decode(spelled) == totp.decode(SECRET) == b"12345678901234567890"


def test_decode_never_echoes_the_value_it_rejects():
    with pytest.raises(ValueError) as exc:
        totp.decode("not-a-base32-secret-1")
    assert "not-a-base32-secret-1" not in str(exc.value)
    with pytest.raises(ValueError):
        totp.decode("  ")


# -- verification: +/-1 step, the replay guard, compare_digest -----------------------------


def test_the_neighbouring_steps_each_side_are_accepted():
    now, step = moment(1111111111), 1111111111 // 30
    for offset in (1, 0, -1):
        assert totp.match_step(SECRET, totp.code_for(SECRET, step + offset), moment=now) == step + offset


@pytest.mark.parametrize("offset", [2, -2, 5])
def test_two_steps_off_is_rejected(offset):
    now, step = moment(1111111111), 1111111111 // 30
    assert totp.match_step(SECRET, totp.code_for(SECRET, step + offset), moment=now) is None


def test_a_replayed_step_is_rejected():
    now, step = moment(1111111111), 1111111111 // 30
    code = totp.code_for(SECRET, step)
    assert totp.match_step(SECRET, code, moment=now) == step
    assert totp.match_step(SECRET, code, moment=now, last_step=step) is None
    assert totp.match_step(SECRET, code, moment=now, last_step=step + 1) is None
    assert totp.match_step(SECRET, code, moment=now, last_step=step - 1) == step


def test_the_newest_matching_step_wins():
    now, step = moment(1111111111), 1111111111 // 30
    assert totp.match_step(SECRET, totp.code_for(SECRET, step + 1), moment=now) == step + 1


@pytest.mark.parametrize("code", ["", "12345", "1234567", "abcdef", "12 34 56", "١٢٣٤٥٦"])
def test_a_malformed_code_is_rejected(code):
    assert totp.match_step(SECRET, code, moment=moment(1111111111)) is None


def test_every_candidate_is_compared_in_constant_time(monkeypatch):
    seen = []
    real = totp.hmac.compare_digest

    def spy(left, right):
        seen.append((len(left), len(right)))
        return real(left, right)

    monkeypatch.setattr(totp.hmac, "compare_digest", spy)
    now = moment(1111111111)
    assert totp.match_step(SECRET, totp.current_code(SECRET, now), moment=now) is not None
    assert seen and all(left == right == 6 for left, right in seen)


# -- the otpauth:// URI -------------------------------------------------------------------


def test_otpauth_uri_encodes_the_label_and_the_issuer():
    uri = totp.otpauth_uri(SECRET, "admin")
    assert uri == (f"otpauth://totp/Stackhull%3Aadmin?secret={SECRET}"
                   "&issuer=Stackhull&algorithm=SHA1&digits=6&period=30")  # fmt: skip
    assert "example" not in uri.lower() and "://" in uri and uri.count("://") == 1


def test_the_issuer_is_a_product_name_not_a_hostname():
    assert totp.ISSUER == "Stackhull" and "." not in totp.ISSUER


def test_the_authenticator_issuer_is_pinned_and_the_notes_say_it_stays():
    assert totp.ISSUER == "Stackhull"  # pinned: a display rename must not move an enrolled authenticator's issuer
    notes = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    _, marker, tail = notes.partition("## [Unreleased]")
    assert marker, "CHANGELOG.md has no [Unreleased] section"
    unreleased = tail.split("\n## ", 1)[0]  # bounded to that section
    line = next((text for text in unreleased.splitlines()
                 if "issuer" in text.lower() and totp.ISSUER in text), None)  # fmt: skip
    assert line is not None, "the [Unreleased] section must note that the authenticator issuer stays Stackhull"
    assert "stays" in line or "re-enrol" in line, "the [Unreleased] issuer note must say the issuer stays"


# -- recovery codes -----------------------------------------------------------------------


def test_recovery_codes_are_ten_grouped_fifty_bit_codes():
    codes = core.new_recovery_codes()
    assert len(codes) == core.RECOVERY_CODE_COUNT == 10 == len(set(codes))
    for code in codes:
        raw = code.replace("-", "")
        assert len(raw) == 10 and set(raw) <= ALPHABET and raw == raw.upper()
        assert len(raw) * 5 >= 50
        assert code == f"{raw[:5]}-{raw[5:]}"


def test_a_typed_recovery_code_is_normalised_before_hashing():
    for typed in ("abcde-fghij", " ABCDE FGHIJ ", "ABCDE-FGHIJ", "abc de-fg hij"):
        assert core.normalise_recovery_code(typed) == "ABCDEFGHIJ"
    assert core.normalise_recovery_code("ab-") == "AB"


def test_recovery_codes_are_stored_as_argon2id_hashes(cli):
    rt = cli.build()
    codes = core.new_recovery_codes()
    core.enable_totp(rt.db, 100, codes)
    stored = [row["hash"] for row in rt.db.connection().execute("SELECT hash FROM admin_recovery_codes")]
    assert len(stored) == 10 and all(h.startswith("$argon2id$") for h in stored)
    assert not any(code.replace("-", "") in h for h in stored for code in codes)


# -- the database half: enable, disable, the replay guard, challenges ----------------------


def test_enable_then_disable_forgets_everything(cli):
    rt = cli.build()
    assert core.totp_enabled(rt.db) is False and core.totp_enrolled_at(rt.db) is None
    core.enable_totp(rt.db, 100, core.new_recovery_codes())
    assert core.totp_enabled(rt.db) is True and core.totp_enrolled_at(rt.db) is not None
    assert core.totp_row(rt.db)["last_step"] == 100
    assert core.recovery_codes_left(rt.db) == 10
    core.create_challenge(rt.db)
    core.disable_totp(rt.db)
    assert core.totp_enabled(rt.db) is False and core.recovery_codes_left(rt.db) == 0
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0


def test_accept_step_is_a_compare_and_set(cli):
    rt = cli.build()
    core.enable_totp(rt.db, 100, [])
    assert core.accept_step(rt.db, 200) is True
    assert core.accept_step(rt.db, 200) is False  # a replay in the same step
    assert core.accept_step(rt.db, 199) is False  # an older step
    assert core.accept_step(rt.db, 201) is True
    assert core.totp_row(rt.db)["last_step"] == 201


def test_accept_step_refuses_while_totp_is_off(cli):
    rt = cli.build()
    assert core.accept_step(rt.db, 200) is False


def test_a_recovery_code_works_once(cli):
    rt = cli.build()
    codes = core.new_recovery_codes()
    core.enable_totp(rt.db, 100, codes)
    assert core.use_recovery_code(rt.db, codes[0]) is True
    assert core.use_recovery_code(rt.db, codes[0]) is False
    assert core.use_recovery_code(rt.db, "AAAAA-AAAAA") is False
    assert core.recovery_codes_left(rt.db) == 9


def test_a_challenge_is_unknown_when_absent_and_expires_after_five_minutes(cli, monkeypatch):
    rt, clock = cli.build(), freeze(monkeypatch)
    assert core.load_challenge(rt.db, None) is None
    assert core.load_challenge(rt.db, "never-issued") is None
    raw = core.create_challenge(rt.db)
    assert core.load_challenge(rt.db, raw) is not None
    clock.advance(minutes=4, seconds=59)
    assert core.load_challenge(rt.db, raw) is not None
    clock.advance(seconds=2)
    assert core.load_challenge(rt.db, raw) is None
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0


def test_at_most_five_live_challenges_are_kept(cli):
    rt = cli.build()
    raw = [core.create_challenge(rt.db) for _ in range(7)]
    live = [core.load_challenge(rt.db, r) is not None for r in raw]
    assert live == [False, False, True, True, True, True, True]
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 5


def test_the_fifth_wrong_code_drops_the_challenge(cli):
    rt = cli.build()
    raw = core.create_challenge(rt.db)
    assert [core.fail_challenge(rt.db, raw) for _ in range(4)] == [1, 2, 3, 4]
    assert core.fail_challenge(rt.db, raw) is None
    assert core.load_challenge(rt.db, raw) is None


def test_reset_admin_clears_the_second_factor(cli):
    rt = cli.build()
    core.enable_totp(rt.db, 100, core.new_recovery_codes())
    core.create_challenge(rt.db)
    core.reset_admin(rt.db)
    assert core.admin_row(rt.db) is None
    assert core.totp_row(rt.db) is None and core.recovery_codes_left(rt.db) == 0
    assert rt.db.connection().execute("SELECT COUNT(*) FROM login_challenges").fetchone()[0] == 0


# -- the doctor checks --------------------------------------------------------------------


def test_the_two_checks_are_registered_for_the_doctor_only():
    for check_id in (totp.TOTP_CHECK, "os.time_sync"):
        assert set(checks._REGISTRY[check_id].phases) == {"doctor"}
    orders = {name: c.order for name, c in checks._REGISTRY.items()}
    for mine in (totp.TOTP_CHECK, "os.time_sync"):
        assert orders[mine] not in {o for name, o in orders.items() if name != mine}


def test_importing_the_runtime_registers_the_totp_check():
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    code = ("import stackhull.core.runtime\n"
            "from stackhull.core import checks\n"
            "assert 'auth.totp_off_domain_mode' in checks._REGISTRY\n")  # fmt: skip
    done = subprocess.run([sys.executable, "-X", "utf8", "-c", code], capture_output=True,
                          env=env, cwd=str(ROOT), check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr.decode()


def test_totp_off_domain_mode_is_silent_without_a_domain_or_a_database(cli):
    rt = cli.build()  # no configure(): edge.domain is unset
    assert rt.settings.edge.domain in (None, "")
    assert totp.check_totp_off_domain_mode(rt.check_context) is None
    configure(rt)
    ctx = CheckContext(rt.settings, None, rt.paths, 8800, rt.host, rt.secrets, None)
    assert totp.check_totp_off_domain_mode(ctx) is None


def test_totp_off_domain_mode_warns_while_a_published_panel_has_no_factor(cli):
    rt = cli.build()
    configure(rt)
    res = totp.check_totp_off_domain_mode(rt.check_context)
    assert (res.id, res.status) == (totp.TOTP_CHECK, "warn")
    assert "no second factor" in res.summary and "example.com" in res.summary
    assert res.hint and "cs auth totp status" in res.hint
    core.enable_totp(rt.db, 100, [])
    res = totp.check_totp_off_domain_mode(rt.check_context)
    assert (res.status, res.summary) == ("ok", "TOTP is enabled for the admin login")


def test_time_sync_ok_when_timedatectl_says_yes():
    runs = {("timedatectl", "show", "-p", "NTPSynchronized", "--value"): (0, "yes\n")}
    res = hostchecks.check_time_sync(ctx(CliHost(runs=runs)))
    assert (res.id, res.status) == ("os.time_sync", "ok")


def test_time_sync_warns_when_the_clock_is_not_synchronised():
    runs = {("timedatectl", "show", "-p", "NTPSynchronized", "--value"): (0, "no\n")}
    res = hostchecks.check_time_sync(ctx(CliHost(runs=runs)))
    assert res.status == "warn" and "not NTP-synchronised" in res.summary
    assert res.hint and "30 s" in res.hint


@pytest.mark.parametrize("host", [
    SimpleNamespace(run=lambda argv: None),  # timedatectl is not installed
    SimpleNamespace(run=lambda argv: (1, "")),  # it failed
    SimpleNamespace(run=lambda argv: (0, "")),  # it answered something unexpected
])  # fmt: skip
def test_time_sync_warns_when_the_state_is_unknown(host):
    res = hostchecks.check_time_sync(ctx(host))
    assert (res.status, res.summary) == ("warn", "time synchronisation state unknown")


def ctx(host):
    return CheckContext(SimpleNamespace(media=SimpleNamespace(pgid=911)), None, None, 8800, host)


# -- the gate script ----------------------------------------------------------------------


def test_the_gate_script_computes_the_same_code_without_the_package():
    done = subprocess.run([sys.executable, "-I", "-X", "utf8", str(GATE), "--at", "59"],
                          input=SECRET.encode(), capture_output=True, check=False)  # fmt: skip
    assert done.returncode == 0, done.stderr.decode()
    out = done.stdout.decode().strip()
    assert out == "287082" == totp.code_for(SECRET, 1)
    assert SECRET.encode() not in done.stdout + done.stderr


def test_the_gate_script_refuses_an_empty_secret_or_a_bad_argument():
    empty = subprocess.run([sys.executable, "-I", "-X", "utf8", str(GATE)], input=b"",
                           capture_output=True, check=False)  # fmt: skip
    assert empty.returncode == 2 and empty.stdout == b""
    wrong = subprocess.run([sys.executable, "-I", "-X", "utf8", str(GATE), "--at", "soon"],
                           input=SECRET.encode(), capture_output=True, check=False)  # fmt: skip
    assert wrong.returncode == 2 and wrong.stdout == b""


def test_the_gate_script_is_executable_in_git():
    done = subprocess.run(["git", "ls-files", "-s", "tests/gate/totp_code.py"], cwd=str(ROOT),
                          capture_output=True, check=False)  # fmt: skip
    assert done.returncode == 0
    assert done.stdout.decode().startswith("100755"), done.stdout
