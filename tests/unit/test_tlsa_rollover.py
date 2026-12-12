"""The DANE key rollover of the mail certificate, as a timeline with a fake clock.

Synthetic keys and certificates only; example.com names.
"""

from __future__ import annotations

import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _cert_helpers import cert_runtime
from cryptography.hazmat.primitives.asymmetric import rsa

from stackhull.certs import jobs, store, swap, tlsa_keys
from stackhull.certs.store import CertStore
from stackhull.certs.verify import VerifyResult
from stackhull.core.checks import CheckResult
from stackhull.core.jobs import JobRunner
from stackhull.dns import extras
from stackhull.dns import store as dns_store
from stackhull.dns.cloudflare import LiveRecord
from stackhull.dns.desired import DesiredSet
from stackhull.dns.model import comment_for
from stackhull.dns.plan import build_plan
from stackhull.docker.fake import FakeDocker
from stackhull.lifecycle import edge

Z = "example.com"
T0 = datetime(2026, 1, 5, 12, 0, tzinfo=UTC)


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = cert_runtime(life, tmp_path, monkeypatch)
    rt.docker = FakeDocker()
    rt.runner = JobRunner(rt)
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
    monkeypatch.setattr(jobs, "dns_preflight", lambda rt_, names: [CheckResult("certs.dns", "ok", "fine")])
    monkeypatch.setattr(edge, "apply_edge", lambda ctx, **kw: None)
    monkeypatch.setattr(store, "apply_edge", lambda ctx: None)
    monkeypatch.setattr(swap, "wait_for_leaf", lambda *a, **kw: VerifyResult(True, "x", "x"))
    monkeypatch.setattr(tlsa_keys, "mail_cert", lambda rt_, **kw: "default")  # Stalwart uses the default cert
    clock = {"now": T0}
    monkeypatch.setattr(tlsa_keys, "_now", lambda: clock["now"])
    rt.clock = clock
    rt.docker.script_lego()
    yield rt
    rt.runner.stop(timeout=5)


def issue(rt):
    return rt.runner.run_inline("cert.issue", {"name": "default"}, actor="operator")


def served_spki(rt) -> str:
    return tlsa_keys.current_spki(rt, "default")


def tlsa_on(rt):
    rt.settings = rt.settings.model_copy(update={"dns": rt.settings.dns.model_copy(update={"tlsa": True})})
    dns_store.set_state(rt.db, "dnssec", "active")


def dns_run(rt):
    """What a DNS run does for the rollover: the next key exists, both pins are published and seen live."""
    tlsa_keys.ensure_next(rt, "default")
    tlsa_keys.record_live(rt, [served_spki(rt), tlsa_keys.next_spki(rt, "default")])


def logtext(rt, job):
    return "\n".join(rt.runner.read_log(job.id)[0])


def test_tlsa_off_issues_exactly_as_today(rt):
    job = issue(rt)
    assert job.status == "succeeded", job.error
    run = rt.docker.lego_runs[-1]
    assert run["csr"] is None
    assert run["argv"] == ["--log.format", "text", "run", "--accept-tos", "--email", rt.settings.certs.email,
                           "--path", "/data", "--key-type", "RSA2048", "--cert.name", "default",
                           *[a for n in jobs.required_names(rt) for a in ("--domains", n)],
                           "--http", "--http.webroot", "/webroot", "--server", "letsencrypt-staging"]  # fmt: skip
    assert "/run/cs" not in {t for _, t, _ in run["mounts"]}
    assert tlsa_keys.issue_key(rt, "default") is None
    assert not (rt.paths.root / "acme" / "tlsa").exists()  # no next key is made while TLSA is off


def test_the_full_rollover_timeline(rt):
    assert issue(rt).status == "succeeded"  # v1: lego's own key (TLSA still off)
    v1 = served_spki(rt)
    tlsa_on(rt)
    dns_run(rt)  # T0: current + next are published and seen live
    nxt = tlsa_keys.next_spki(rt, "default")
    assert nxt != v1

    # T0 + 30 min: the next pin is not live long enough -> the current key is reused through a CSR
    rt.clock["now"] = T0 + timedelta(minutes=30)
    assert tlsa_keys.issue_key(rt, "default") == "current"
    job = issue(rt)
    assert job.status == "succeeded", job.error
    assert "--csr" in rt.docker.lego_runs[-1]["argv"] and "--domains" not in rt.docker.lego_runs[-1]["argv"]
    assert CertStore(rt).active() == 2 and served_spki(rt) == v1  # same SPKI: the published pin stays valid
    assert tlsa_keys.next_spki(rt, "default") == nxt  # the next key is untouched

    # T0 + 2 h (>= max(2 x 300 s, 3600 s)): the issue moves to the next key
    rt.clock["now"] = T0 + timedelta(hours=2)
    assert tlsa_keys.issue_key(rt, "default") == "next"
    job = issue(rt)
    assert job.status == "succeeded", job.error
    assert CertStore(rt).active() == 3 and served_spki(rt) == nxt
    fresh = tlsa_keys.next_spki(rt, "default")
    assert fresh not in (None, v1, nxt)  # a fresh next key after the swap

    # the DNS plan now: the old current pin is a delete in review, the fresh next pin a create
    want = DesiredSet(records=extras.tlsa_records(rt, Z, "active"))
    live = [LiveRecord(r, i, comment_for(r)) for i, r in (("t1", extras.tlsa_record(Z, v1, "tlsa:current", 300)),
                                                          ("t2", extras.tlsa_record(Z, nxt, "tlsa:next", 300)))]
    items = sorted((i.cls, i.action, extras.pin_of(i.record)) for i in build_plan(want, live, zone=Z).items)
    assert items == sorted([("auto", "create", fresh), ("auto", "update", nxt), ("review", "delete", v1)])


def test_the_swap_guard_blocks_a_key_no_pin_covers(rt, monkeypatch):
    assert issue(rt).status == "succeeded"
    v1 = served_spki(rt)
    tlsa_on(rt)
    dns_run(rt)
    monkeypatch.setattr(tlsa_keys, "issue_key", lambda rt_, name: None)  # as if the issue made a fresh key
    job = issue(rt)
    assert job.status == "failed" and "TLSA" in (job.error or "")
    assert CertStore(rt).active() == 1 and served_spki(rt) == v1 and CertStore(rt).versions() == [1]
    acts = [r["action"] for r in rt.db.connection().execute("SELECT action FROM activity")]
    assert "dns.tlsa_hold" in acts


def test_the_swap_guard_also_holds_a_next_key_that_is_not_live_long_enough(rt):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    key = tlsa_keys.key_pem(tlsa_keys.next_key(rt, "default"))
    with pytest.raises(tlsa_keys.TlsaHold):
        tlsa_keys.check_swap(rt, "default", key)
    rt.clock["now"] = T0 + timedelta(hours=1, seconds=1)
    tlsa_keys.check_swap(rt, "default", key)  # ripe now: allowed


def test_the_guard_stays_on_while_pins_are_live_and_dnssec_is_unknown(rt):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    dns_store.set_state(rt.db, "dnssec", "unknown")
    assert not tlsa_keys.active(rt) and tlsa_keys.guarded(rt)
    assert tlsa_keys.issue_key(rt, "default") == "current"  # never a fresh key the pins do not cover
    dns_store.set_state(rt.db, "dnssec", "disabled")
    assert not tlsa_keys.guarded(rt) and tlsa_keys.issue_key(rt, "default") is None


def test_key_files_are_private_and_never_logged(rt, caplog):
    import logging

    caplog.set_level(logging.DEBUG)
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    rt.clock["now"] = T0 + timedelta(hours=2)
    job = issue(rt)
    assert job.status == "succeeded", job.error
    path = tlsa_keys.key_dir(rt, "default") / tlsa_keys.NEXT_FILE
    pem = path.read_bytes()
    assert b"PRIVATE KEY" in pem
    if os.name != "nt":  # POSIX mode bits
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    body = pem.decode().splitlines()[1]
    texts = [logtext(rt, job), caplog.text,
             *(r["detail_json"] for r in rt.db.connection().execute("SELECT detail_json FROM activity"))]
    for text in texts:
        assert "PRIVATE KEY" not in text and body not in text
    assert not list((rt.paths.root / "acme" / "run").glob("*"))  # the CSR run directory is gone


# -- the review fixes ------------------------------------------------------------------------------------------


def _rollover_to_next_without_rotate(rt, monkeypatch):
    """Swap to the next key, then fail the rotate (a crash between the swap and it has the same result)."""
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    nxt = tlsa_keys.next_spki(rt, "default")
    rt.clock["now"] = T0 + timedelta(hours=2)

    def broken_rotate(rt_, name):
        raise OSError("disk full")

    with pytest.MonkeyPatch.context() as m:
        m.setattr(tlsa_keys, "rotate", broken_rotate)
        job = issue(rt)
    return job, nxt


def test_a_stale_next_key_equal_to_the_served_one_is_replaced(rt, monkeypatch):
    job, nxt = _rollover_to_next_without_rotate(rt, monkeypatch)
    assert job.status == "succeeded", job.error  # the swap stands; a failed rotate is not a failed issue
    assert "next DNS run retries" in logtext(rt, job)
    assert served_spki(rt) == nxt and tlsa_keys.next_spki(rt, "default") == nxt  # stale: next == current
    assert [r.source for r in extras.tlsa_records(rt, Z, "active")] == ["tlsa:current"]  # no next pin

    tlsa_keys.ensure_next(rt, "default")  # what the next DNS run does
    fresh = tlsa_keys.next_spki(rt, "default")
    assert fresh not in (None, nxt)
    assert [r.source for r in extras.tlsa_records(rt, Z, "active")] == ["tlsa:current", "tlsa:next"]
    tlsa_keys.record_live(rt, [nxt, fresh])
    rt.clock["now"] += timedelta(hours=2)
    assert tlsa_keys.issue_key(rt, "default") == "next"  # the rollover moves again


def test_pins_replaces_a_stale_next_key_too(rt):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    cur = served_spki(rt)
    d = tlsa_keys.key_dir(rt, "default")
    d.mkdir(parents=True)
    (d / tlsa_keys.NEXT_FILE).write_bytes(tlsa_keys.key_pem(tlsa_keys.current_key(rt, "default")))
    got_cur, got_next = tlsa_keys.pins(rt, "default")
    assert got_cur == cur and got_next not in (None, cur)


def _break_served_key(rt):
    st = CertStore(rt)
    path = st.version_dir("default", st.active("default")) / "privkey.pem"
    path.chmod(0o600)
    path.write_bytes(b"-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n")


def test_an_unreadable_served_key_holds_the_issue_before_lego_runs(rt):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    _break_served_key(rt)
    runs = len(rt.docker.lego_runs)
    job = issue(rt)
    assert job.status == "failed" and "not readable" in (job.error or "") and "TLSA" in job.error
    assert len(rt.docker.lego_runs) == runs  # no ACME order was spent
    assert CertStore(rt).versions() == [1]
    acts = [r["action"] for r in rt.db.connection().execute("SELECT action FROM activity")]
    assert "dns.tlsa_hold" in acts
    with pytest.raises(tlsa_keys.TlsaKeyError):
        tlsa_keys.served_key(rt, "default")
    assert tlsa_keys.current_key(rt, "default") is None  # the lenient reader still says "none"


def test_the_swap_guard_holds_on_an_unreadable_served_key_or_a_malformed_new_key(rt):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)
    with pytest.raises(tlsa_keys.TlsaHold, match="not a readable private key"):
        tlsa_keys.check_swap(rt, "default", b"garbage")
    fresh = tlsa_keys.key_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    _break_served_key(rt)
    with pytest.raises(tlsa_keys.TlsaHold, match="served key"):
        tlsa_keys.check_swap(rt, "default", fresh)


def test_protected_pins_fail_closed_on_an_unreadable_next_key(rt):
    assert issue(rt).status == "succeeded"
    assert tlsa_keys.protected_pins(rt, "default") == {served_spki(rt)}  # no next key: nothing more to protect
    d = tlsa_keys.key_dir(rt, "default")
    d.mkdir(parents=True)
    (d / tlsa_keys.NEXT_FILE).write_bytes(b"not a key")
    assert tlsa_keys.next_key(rt, "default") is None
    with pytest.raises(tlsa_keys.TlsaKeyError):
        tlsa_keys.protected_pins(rt, "default")


def test_a_csr_error_is_the_jobs_normal_failure(rt, monkeypatch):
    assert issue(rt).status == "succeeded"
    tlsa_on(rt)
    dns_run(rt)

    def bad_csr(key, names):
        raise ValueError("Attribute's length must be >= 1 and <= 64")

    monkeypatch.setattr(tlsa_keys, "build_csr", bad_csr)
    runs = len(rt.docker.lego_runs)
    job = issue(rt)
    assert job.status == "failed" and "the CSR for certificate default could not be built" in (job.error or "")
    assert len(rt.docker.lego_runs) == runs


def test_a_first_name_over_64_characters_gets_no_cn():
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    long_name = "a" * 60 + ".example.com"
    csr = x509.load_pem_x509_csr(tlsa_keys.build_csr(key, (long_name, "mail.example.com")))
    assert csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME) == []
    sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert sans == [long_name, "mail.example.com"]
    short = x509.load_pem_x509_csr(tlsa_keys.build_csr(key, ("mail.example.com",)))
    assert short.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "mail.example.com"


def test_a_failed_mail_cert_lookup_holds_while_guarded_and_is_ignored_when_not(rt, monkeypatch):
    from stackhull.lifecycle import records as app_records

    assert issue(rt).status == "succeeded"
    monkeypatch.setattr(app_records, "installed_apps", lambda db: ["stalwart"])

    def lookup(rt_, *, strict=False):  # the catalog cannot render Stalwart
        if strict:
            raise tlsa_keys.TlsaKeyError("the certificate Stalwart uses could not be looked up (RenderError)")
        return None

    monkeypatch.setattr(tlsa_keys, "mail_cert", lookup)
    assert not tlsa_keys.guarded(rt)  # guard off: exactly as before, lego's own key
    assert tlsa_keys.issue_key(rt, "default") is None
    tlsa_keys.check_swap(rt, "default", b"not even read")

    tlsa_on(rt)
    tlsa_keys.record_live(rt, ["aa" * 32])  # a pin is live: the guard is on
    runs = len(rt.docker.lego_runs)
    job = issue(rt)
    assert job.status == "failed" and "mail cert lookup failed" in (job.error or "")
    assert len(rt.docker.lego_runs) == runs  # held before lego: no ACME order
    with pytest.raises(tlsa_keys.TlsaHold, match="mail cert lookup failed"):
        tlsa_keys.check_swap(rt, "default", b"x")
    acts = [r["detail_json"] for r in rt.db.connection().execute(
        "SELECT detail_json FROM activity WHERE action='dns.tlsa_hold'")]  # fmt: skip
    assert acts and all("mail cert lookup failed" in a for a in acts)
