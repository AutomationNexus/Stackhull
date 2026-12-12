"""The lego runner (argv, the one-shot's hardening, the token file, cleanup)."""

from __future__ import annotations

import logging

import pytest
from _cert_helpers import cert_runtime

from stackhull.certs import lego
from stackhull.certs.lego import LegoError, LegoRequest, lego_argv, run_lego
from stackhull.docker.fake import FakeDocker
from stackhull.docker.images import helper_image

TOKEN = "cf-test-token-0123456789-abcdef"  # obviously fake  # noqa: S105


def req(challenge="http01", staging=False, names=("cs.example.com", "app.example.com"), job_id=7):
    return LegoRequest(names, "ops@example.com", challenge, staging, "cs_net", job_id)


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = cert_runtime(life, tmp_path, monkeypatch, certs={"challenge": "http01"})
    rt.docker = FakeDocker()
    rt.secrets.set(lego.TOKEN_SECRET, TOKEN, kind="token")
    return rt


def test_http01_argv_is_v5_shaped_and_binds_no_port():
    argv = lego_argv(req())
    assert argv[:4] == ["--log.format", "text", "run", "--accept-tos"]
    assert argv[argv.index("--email") + 1] == "ops@example.com"
    assert argv[argv.index("--cert.name") + 1] == "default"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--domains"] == ["cs.example.com", "app.example.com"]
    assert argv[-3:] == ["--http", "--http.webroot", "/webroot"]
    assert "--server" not in argv
    for banned in ("--http.port", "--tls", "renew", "--reuse-key", "--dns"):
        assert banned not in argv
    assert not any(a.startswith(("--renew", "--ari")) for a in argv)


def test_dns01_wildcard_and_staging_argv():
    argv = lego_argv(req("dns01_cloudflare", True, ("example.com", "*.example.com")))
    assert argv[-4:] == ["--dns", "cloudflare", "--server", "letsencrypt-staging"]
    assert "*.example.com" in argv and "--http" not in argv and "--http.webroot" not in argv


def test_run_uses_the_pinned_image_the_unprivileged_user_and_the_network(rt):
    rt.docker.script_lego()
    out = run_lego(rt, req())
    call = next(c for c in rt.docker.calls if c.method == "run_oneshot")
    assert call.args["image_ref"] == helper_image("lego")
    assert (call.args["user"], call.args["network"], call.args["timeout"]) == ("65534:65534", "cs_net", 600)
    assert call.args["env"] == []  # an http01 run needs no env at all
    targets = {t: ro for _, t, ro in call.args["mounts"]}
    assert targets == {"/data": False, "/webroot": False}
    assert call.args["argv"][call.args["argv"].index("--path") + 1] == "/data"
    assert out.fullchain.startswith(b"-----BEGIN CERTIFICATE") and out.key.startswith(b"-----BEGIN")


def test_dns01_passes_the_token_only_as_a_read_only_file(rt, caplog):
    rt.docker.script_lego()
    caplog.set_level(logging.DEBUG)
    run_lego(rt, req("dns01_cloudflare"))
    run = rt.docker.lego_runs[0]
    assert run["env"] == {"CLOUDFLARE_DNS_API_TOKEN_FILE": "/run/cs/cf_token"}
    assert run["token"] == TOKEN
    assert not any(TOKEN in a for a in run["argv"])
    assert not any(TOKEN in v for v in run["env"].values())
    assert "/run/cs" in {t for _, t, _ in run["mounts"]}
    assert TOKEN not in caplog.text
    assert not (rt.paths.root / "acme" / "run" / "7").exists()


@pytest.mark.parametrize("script", [
    {"exit_code": 1, "stderr_tail": f"boom {TOKEN} unauthorized"},
    {"timed_out": True},
])
def test_the_token_directory_is_gone_after_failure_and_timeout(rt, script):
    rt.docker.script_lego(**script)
    with pytest.raises(LegoError) as err:
        run_lego(rt, req("dns01_cloudflare"))
    assert TOKEN not in str(err.value) and len(str(err.value)) <= 500
    assert not (rt.paths.root / "acme" / "run" / "7").exists()


def test_a_missing_token_fails_before_lego_starts(rt):
    rt.secrets.delete(lego.TOKEN_SECRET)
    with pytest.raises(LegoError, match="token is not stored"):
        run_lego(rt, req("dns01_cloudflare"))
    assert not [c for c in rt.docker.calls if c.method == "run_oneshot"]


def test_failure_messages_are_short_and_name_the_exit_code(rt):
    rt.docker.script_lego(exit_code=1, stderr_tail="x" * 2000)
    with pytest.raises(LegoError, match="lego exited 1") as err:
        run_lego(rt, req())
    assert len(str(err.value)) <= 500
    rt.docker.script_lego(timed_out=True)
    with pytest.raises(LegoError, match="timed out after 600"):
        run_lego(rt, req())


LEGO_STDOUT = (
    'time=2026-10-16T14:14:16.100Z level=INFO msg="Private key saved." filepath=/data/accounts/k.key\n'
    'time=2026-10-16T14:14:16.300Z level=WARN msg="Cleaning up failed."\n'
    'time=2026-10-16T14:14:16.405Z level=ERROR msg=Error error="obtain certificate: resolver: '
    'gate.example.com: cloudflare: [status code 403] 9109: Invalid access token%s"\n'
)


def test_the_error_is_taken_from_lego_stdout_because_v5_logs_there(rt):
    rt.docker.script_lego(exit_code=1, stdout=LEGO_STDOUT % "")
    with pytest.raises(LegoError, match="lego exited 1") as err:
        run_lego(rt, req())
    assert "9109: Invalid access token" in str(err.value)
    assert "Private key saved" not in str(err.value)


def test_stderr_only_output_is_still_reported(rt):
    rt.docker.script_lego(exit_code=1, stderr_tail="docker: image not found")
    with pytest.raises(LegoError, match="lego exited 1: docker: image not found"):
        run_lego(rt, req())


def test_a_secret_in_lego_stdout_is_redacted(rt):
    rt.docker.script_lego(exit_code=1, stdout=LEGO_STDOUT % f" {TOKEN}")
    with pytest.raises(LegoError) as err:
        run_lego(rt, req("dns01_cloudflare"))
    assert "9109: Invalid access token" in str(err.value)
    assert TOKEN not in str(err.value) and len(str(err.value)) <= 500


def test_leftover_certificates_are_deleted_before_the_run_but_accounts_stay(rt):
    acme = rt.paths.root / "acme" / "lego"
    (acme / "certificates").mkdir(parents=True)
    (acme / "certificates" / "default.crt").write_text("old")
    (acme / "archives").mkdir()
    (acme / "accounts").mkdir()
    rt.docker.script_lego(exit_code=1)  # the run fails: nothing new is written
    with pytest.raises(LegoError):
        run_lego(rt, req())
    # per certificate: this run's own copies go, another certificate's and accounts/ stay
    assert not (acme / "certificates" / "default.crt").exists()
    assert not list((acme / "archives").glob("default.*"))
    assert (acme / "archives").is_dir()
    assert (acme / "accounts").is_dir()


def test_exit_zero_without_files_is_an_error(rt):
    rt.docker.script_lego()
    rt.docker._lego_run = lambda *a: None  # lego "succeeds" but writes nothing
    with pytest.raises(LegoError, match="wrote no certificate"):
        run_lego(rt, req())


def test_clean_certificates_keeps_other_names(rt):
    acme = rt.paths.root / "acme" / "lego" / "certificates"
    acme.mkdir(parents=True)
    for f in ("default.crt", "default.key", "other.crt"):
        (acme / f).write_text("x")
    lego.clean_certificates(rt)
    assert sorted(p.name for p in acme.iterdir()) == ["other.crt"]


# -- --csr (lego v5.5.2: a ``run`` flag, mutually exclusive with --domains) ------------------------------


def _csr(names=("cs.example.com", "app.example.com")):
    from cryptography.hazmat.primitives.asymmetric import ec

    from stackhull.certs import tlsa_keys

    key = ec.generate_private_key(ec.SECP256R1())
    return key, tlsa_keys.build_csr(key, names)


def test_csr_argv_follows_run_and_drops_domains():
    from dataclasses import replace

    _, csr = _csr()
    argv = lego_argv(replace(req(), csr=csr))
    assert argv[:4] == ["--log.format", "text", "run", "--accept-tos"]
    i = argv.index("--csr")
    assert argv[i + 1] == "/run/cs/cert.csr" and i > argv.index("run")
    assert "--domains" not in argv  # v5.5.2 validation.go: --domains and --csr together is an error
    assert argv[argv.index("--cert.name") + 1] == "default"  # still names certificates/<name>.crt
    assert argv[-3:] == ["--http", "--http.webroot", "/webroot"]
    assert not any(csr.decode() in a for a in argv) and "--private-key" not in argv


def test_csr_run_mounts_the_csr_read_only_and_returns_no_key(rt):
    from dataclasses import replace

    from stackhull.dns.extras import spki_sha256

    rt.docker.script_lego()
    key, csr = _csr()
    out = run_lego(rt, replace(req(), csr=csr))
    run = rt.docker.lego_runs[0]
    assert run["csr"] == csr and run["token"] is None
    assert {t: ro for _, t, ro in run["mounts"]}["/run/cs"] is True
    assert out.key == b""  # lego never sees the key; StackHull holds it
    from cryptography import x509

    leaf = x509.load_pem_x509_certificates(out.fullchain)[0]
    assert spki_sha256(leaf.public_key()) == spki_sha256(key.public_key())
    assert not (rt.paths.root / "acme" / "run" / "7").exists()  # the CSR file is gone after the run


def test_a_failing_shred_still_removes_the_run_directory(rt, monkeypatch):
    from dataclasses import replace
    from pathlib import Path

    rt.docker.script_lego()
    _, csr = _csr()
    real_chmod, removed = Path.chmod, []

    def chmod(self, mode, **kw):
        if self.name == "cert.csr":
            raise PermissionError("read-only file system")
        return real_chmod(self, mode, **kw)

    real_rmtree = lego.shutil.rmtree
    monkeypatch.setattr(Path, "chmod", chmod)
    monkeypatch.setattr(lego.shutil, "rmtree", lambda p, **kw: (removed.append(Path(p).name), real_rmtree(p, **kw)))
    run_lego(rt, replace(req(), csr=csr))
    assert removed == ["7"]  # the shred failed, the run directory was still removed


def test_a_csr_run_without_the_named_crt_says_so(rt, monkeypatch):
    from dataclasses import replace

    rt.docker.script_lego()
    _, csr = _csr()
    real = rt.docker.run_oneshot

    def renamed(*a, **kw):  # as if lego named the CSR output after its first domain
        res = real(*a, **kw)
        out = rt.paths.root / "acme" / "lego" / "certificates"
        (out / "default.crt").rename(out / "cs.example.com.crt")
        return res

    monkeypatch.setattr(rt.docker, "run_oneshot", renamed)
    with pytest.raises(LegoError, match=r"--csr run but wrote no certificates/default\.crt.*cs\.example\.com\.crt"):
        run_lego(rt, replace(req(), csr=csr))
