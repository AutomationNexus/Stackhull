"""``migrate_v016.py`` is fetched at runtime from the pinned commit, hash-checked, never shipped.

Offline: ``_download`` is replaced and the pinned hash is pointed at the fixture stand-in, so the fetch, the check
and the loader run on a file with the upstream surface but no AGPL code.
"""

from __future__ import annotations

import hashlib
import json
import os
import warnings
from pathlib import Path
from types import SimpleNamespace

import pytest

import stackhull
from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.stalwart_upgrade import steps

STUB = Path(__file__).parents[1] / "fixtures" / "stalwart_upgrade" / "migrate_v016_stub.py"


@pytest.fixture
def stub(monkeypatch):
    data = STUB.read_bytes()
    monkeypatch.setattr(su, "MIGRATE_V016_SHA256", hashlib.sha256(data).hexdigest())
    seen = []
    monkeypatch.setattr(su, "_download", lambda url, timeout=su.DOWNLOAD_TIMEOUT: seen.append(url) or data)
    return SimpleNamespace(data=data, urls=seen)


def test_the_pin_is_a_commit_url_with_a_sha256_and_no_file_ships():
    assert len(su.MIGRATE_V016_COMMIT) == 40 and int(su.MIGRATE_V016_COMMIT, 16) >= 0
    assert len(su.MIGRATE_V016_SHA256) == 64 and int(su.MIGRATE_V016_SHA256, 16) >= 0
    assert su.MIGRATE_V016_URL == ("https://raw.githubusercontent.com/stalwartlabs/stalwart/"
                                   f"{su.MIGRATE_V016_COMMIT}/resources/scripts/migrate_v016.py")  # fmt: skip
    pkg = Path(stackhull.__file__).parent
    assert not list(pkg.rglob("migrate_v016*.py"))  # the AGPL file is not in the MIT package


def test_fetch_writes_0600_and_the_loader_restores_the_warning_filters(stub, tmp_path):
    path = su.fetch_migrate_v016(tmp_path)
    assert stub.urls == [su.MIGRATE_V016_URL] and path.read_bytes() == stub.data
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    before = warnings.filters[:]
    mod = su.load_migrate_v016(path)
    assert warnings.filters == before  # its import-time simplefilter is undone
    assert callable(mod.cmd_convert) and callable(mod.cmd_dump) and callable(mod.build_parser)
    assert su.check_download() is None


def test_a_changed_download_is_refused_before_anything_is_written(stub, tmp_path, monkeypatch):
    monkeypatch.setattr(su, "_download", lambda url, timeout=0: stub.data + b"\n# changed\n")
    with pytest.raises(su.VendoredMismatch):
        su.fetch_migrate_v016(tmp_path)
    assert list(tmp_path.iterdir()) == []
    assert "sha256" in su.check_download()


def test_the_loader_rechecks_the_file_on_disk(stub, tmp_path):
    path = su.fetch_migrate_v016(tmp_path)
    path.write_bytes(stub.data + b"\n# changed\n")
    with pytest.raises(su.VendoredMismatch):
        su.load_migrate_v016(path)
    with pytest.raises(su.VendoredMismatch):
        su.load_migrate_v016(tmp_path / "missing.py")


def test_an_unreachable_host_is_a_preflight_reason(monkeypatch):
    def down(url, timeout=0):
        raise OSError("no route")

    monkeypatch.setattr(su, "_download", down)
    assert su.check_download() == "cannot be downloaded (OSError)"


def _convert(stub, tmp_path, settings, prepare=None):
    d = steps.Dirs.at(tmp_path / "Stalwart", tmp_path)
    (d.live / "etc").mkdir(parents=True)
    (d.live / "etc" / "dkim.key").write_text("KEY-015")
    (tmp_path / "outside.key").write_text("NOT-FOR-CONVERT")
    if prepare:
        prepare(d)
    d.work.mkdir()
    su.fetch_migrate_v016(d.work)
    d.dump.mkdir()
    (d.dump / "settings.json").write_text(json.dumps(settings))
    (d.dump / "principals.json").write_text("[]")
    lines = []
    ctx = SimpleNamespace(runtime=None, step=lambda s: None, log=lines.append)
    try:
        steps.convert_dump(ctx, d)
    except steps.UpgradeError as exc:
        return d, lines, exc
    return d, lines, None


def test_a_file_macro_under_opt_stalwart_reads_the_work_copy(stub, tmp_path):
    d, lines, exc = _convert(stub, tmp_path, {"signature.a.private-key": "%{file:/opt/stalwart/etc/dkim.key}%"})
    assert exc is None
    assert json.loads((d.cli / "export.json").read_text()) == {"signature.a.private-key": "KEY-015"}
    assert "convert: converted 1 value(s)" in lines  # the stderr tail reaches the job log


@pytest.mark.parametrize("value", ["%{env:HOME}%", "%{file:/etc/passwd}%", "%{file:/opt/stalwart/../outside.key}%",
                                   "%{file:/opt/stalwartx/etc/dkim.key}%", "%{file:relative.key}%"])
def test_env_and_files_outside_the_copy_refuse_with_the_fix(stub, tmp_path, value):
    _d, _lines, exc = _convert(stub, tmp_path, {"signature.a.private-key": value})
    assert isinstance(exc, steps.UpgradeError) and "fix:" in str(exc) and "NOT-FOR-CONVERT" not in str(exc)


def test_a_symlink_out_of_the_copy_refuses(stub, tmp_path):
    def link(d):
        try:
            os.symlink(tmp_path / "outside.key", d.live / "etc" / "link.key")
        except OSError:
            pytest.skip("no symlink privilege")

    _d, _lines, exc = _convert(stub, tmp_path, {"signature.a.private-key": "%{file:/opt/stalwart/etc/link.key}%"},
                               prepare=link)  # fmt: skip
    assert isinstance(exc, steps.UpgradeError) and "outside the copy" in str(exc)


def test_the_cs_certificate_files_are_skipped_not_read(stub, tmp_path):
    d, _lines, exc = _convert(stub, tmp_path, {"certificate.cs.cert": "%{file:/opt/certs/current/fullchain.pem}%"})
    assert exc is None
    assert json.loads((d.cli / "export.json").read_text()) == {}


def test_a_leftover_v1_certificate_macro_is_skipped_and_logged_by_file_name(stub, tmp_path):
    d, lines, exc = _convert(stub, tmp_path, {"certificate.traefik.cert": "%{file:/opt/certs/example.com/cert.pem}%",
                                              "certificate.traefik.private-key": "%{file:/opt/certs/example.com/key.pem}%"})  # fmt: skip
    assert exc is None
    assert json.loads((d.cli / "export.json").read_text()) == {}
    skipped = [x for x in lines if x.startswith("skipped a certificate macro")]
    assert len(skipped) == 2 and all("example.com" not in x for x in skipped)
    assert any("(cert.pem)" in x for x in skipped) and any("(key.pem)" in x for x in skipped)


@pytest.mark.parametrize("value", ["%{file:/opt/etc/elsewhere.pem}%", "%{file:/opt/certs/../etc/passwd}%",
                                   "%{file:/opt/certsx/a.pem}%", "%{env:HOME}%"])
def test_other_macros_still_refuse_next_to_a_certificate_leftover(stub, tmp_path, value):
    _d, _lines, exc = _convert(stub, tmp_path, {"certificate.traefik.cert": "%{file:/opt/certs/example.com/cert.pem}%",
                                                "certificate.x.cert": value})  # fmt: skip
    assert isinstance(exc, steps.UpgradeError) and "fix:" in str(exc) and "/opt/certs/example.com" not in str(exc)


@pytest.mark.parametrize(("kind", "arg", "want"), [
    ("file", "/opt/certs/current/fullchain.pem", "skip"),
    ("file", "/opt/certs/example.com/cert.pem", "skip"),
    ("file", "/opt/stalwart/etc/dkim.key", "ok"),
    ("file", "/opt/etc/elsewhere.pem", "%{file:/opt/etc/elsewhere.pem}% is outside /opt/stalwart"),
    ("file", "/opt/certs/../etc/x", "%{file:/opt/certs/../etc/x}% is outside /opt/stalwart"),
    ("file", "/opt/certs", "%{file:/opt/certs}% is outside /opt/stalwart"),
    ("file", "relative.pem", "%{file:relative.pem}% is outside /opt/stalwart"),
    ("env", "HOME", "%{env:HOME}% would read the StackHull process environment"),
])  # fmt: skip
def test_the_macro_classifier_truth_table(kind, arg, want):
    assert steps.classify_macro(kind, arg) == want


def test_the_stderr_tail_is_redacted(stub, tmp_path):
    from stackhull.core import redaction

    redaction.register_secret_value("KEY-015-REDACT-ME")
    _d, lines, exc = _convert(stub, tmp_path, {"signature.a.private-key": "KEY-015-REDACT-ME"})
    assert exc is None
    assert any(line.startswith("convert: value signature.a.private-key=") for line in lines)
    assert all("KEY-015-REDACT-ME" not in line for line in lines)
