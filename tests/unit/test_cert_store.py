"""The versioned store, the PFX, ``current``, pruning and the ``_tls.yml`` provider."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from _cert_helpers import StubCtx, add_app, cert_runtime, throwaway_bundle
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

import stackhull
from stackhull.certs import store
from stackhull.certs.store import CertError, CertStore, parse_bundle
from stackhull.lifecycle import edge, records

NAMES = ("cs.example.com", "appsso.example.com")


@pytest.fixture
def rt(life, tmp_path, monkeypatch):
    rt = cert_runtime(life, tmp_path, monkeypatch)
    monkeypatch.setattr(store, "apply_edge", lambda ctx: None)
    rt.owners = []
    monkeypatch.setattr(store, "chown", lambda p, uid, gid: rt.owners.append((Path(p).name, uid, gid)))
    return rt


def issue(rt, names=NAMES, **kw):
    crt, key = throwaway_bundle(names, **kw)
    return CertStore(rt).write_version("default", crt, key, names), (crt, key)


def test_versions_count_up_and_are_never_reused(rt):
    cs = CertStore(rt)
    n1, _ = issue(rt)
    n2, _ = issue(rt)
    cs.point(StubCtx(rt), "default", n2)
    shutil.rmtree(cs.version_dir("default", n2))
    n3, _ = issue(rt)
    assert (n1, n2, n3) == (1, 2, 3)  # the row still said 2
    assert cs.versions("default") == [1, 3]


def test_a_leftover_tmp_directory_is_removed_by_the_next_write(rt):
    issue(rt)
    stale = rt.paths.root / "certs" / "default" / "v2.tmp-dead"
    stale.mkdir()
    (stale / "privkey.pem").write_bytes(b"x")
    issue(rt)
    assert not stale.exists()
    assert CertStore(rt).versions("default") == [1, 2]


def test_mismatched_key_and_missing_name_write_nothing(rt):
    crt, _ = throwaway_bundle(NAMES)
    _, other_key = throwaway_bundle(NAMES)
    cs = CertStore(rt)
    with pytest.raises(CertError, match="does not match"):
        cs.write_version("default", crt, other_key, NAMES)
    crt, key = throwaway_bundle(NAMES[:1])
    with pytest.raises(CertError, match="does not cover appsso.example.com"):
        cs.write_version("default", crt, key, NAMES)
    with pytest.raises(CertError, match="not readable"):
        cs.write_version("default", b"junk", key)
    assert cs.versions("default") == [] and not cs.root.exists()


def test_parse_bundle_describes_the_leaf_and_matches_wildcards():
    crt, key = throwaway_bundle(["example.com", "*.example.com"], staging=True)
    info = parse_bundle(crt, key, ("example.com", "a.example.com"))
    assert info.sans == ("example.com", "*.example.com") and info.staging is True
    assert info.not_after.endswith("Z") and info.serial
    assert parse_bundle(*throwaway_bundle(["a.example.com"])).staging is False
    with pytest.raises(CertError):
        parse_bundle(crt, key, ("a.b.example.com",))  # a wildcard covers one label only


def test_pfx_holds_the_key_and_the_chain_under_the_passphrase_secret(rt):
    n, (crt, key) = issue(rt)
    phrase = rt.secrets.get(store.PFX_SECRET).reveal()
    pfx = (CertStore(rt).version_dir("default", n) / "cert.pfx").read_bytes()
    k, cert, extra = pkcs12.load_key_and_certificates(pfx, phrase.encode())
    assert cert == x509.load_pem_x509_certificate(crt) and k is not None and extra == []
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(pfx, b"wrong")
    issue(rt)  # the passphrase is generated once
    assert rt.secrets.get(store.PFX_SECRET).reveal() == phrase


def test_ownership_goes_through_one_function(rt):
    issue(rt)
    assert {o[1:] for o in rt.owners} == {(0, rt.settings.media.pgid)}
    assert {"fullchain.pem", "privkey.pem", "cert.pfx", "certs", "default"} <= {o[0] for o in rt.owners}


@pytest.mark.linux
def test_key_mode_0640_root_media_group(rt):
    n, _ = issue(rt)
    cs = CertStore(rt)
    d = cs.version_dir("default", n)
    for p in (cs.root, cs.root / "default", d):
        assert oct(p.stat().st_mode & 0o777) == "0o750"
    for f in ("fullchain.pem", "privkey.pem", "cert.pfx"):
        assert oct((d / f).stat().st_mode & 0o777) == "0o640"
    assert {o[1:] for o in rt.owners} == {(0, rt.settings.media.pgid)}


@pytest.mark.linux
def test_current_is_a_relative_link_and_pruning_keeps_two_and_the_referenced(rt):
    cs = CertStore(rt)
    for _ in range(3):
        n, _ = issue(rt)
        cs.point(StubCtx(rt), "default", n)
        cs.activate("default", n)
    assert os.readlink(cs.root / "default" / "current") == "v3"
    assert cs.versions("default") == [2, 3] and cs.row("default")["status"] == "active"
    issue(rt)  # v4 and v5 are written but never pointed at: the referenced v3 must survive
    n5, _ = issue(rt)
    cs.activate("default", n5)
    assert cs.versions("default") == [3, 4, 5] and cs.active("default") == 3
    assert not list((cs.root / "default").glob(".current.*"))


def test_tls_yml_references_the_versioned_path_and_changes_with_the_version(rt):
    assert store.tls_provider(rt) == {}  # no row: Traefik keeps its self-signed certificate
    cs = CertStore(rt)
    n1, _ = issue(rt)
    cs.point(StubCtx(rt), "default", n1)
    first = store.tls_provider(rt)["dynamic/_tls.yml"]
    n2, _ = issue(rt)
    cs.point(StubCtx(rt), "default", n2)
    second = store.tls_provider(rt)["dynamic/_tls.yml"]
    doc = yaml.safe_load(second)["tls"]
    assert doc["certificates"] == [{"certFile": "/certs/default/v2/fullchain.pem",
                                    "keyFile": "/certs/default/v2/privkey.pem"}]
    assert b"/v1/" in first and b"current" not in second
    assert doc["stores"]["default"]["defaultCertificate"] == doc["certificates"][0]
    assert doc["options"]["default"]["minVersion"] == "VersionTLS12"
    assert cs.tls_paths("default", 2) == tuple(doc["certificates"][0].values())


def test_point_restores_the_row_when_the_edge_apply_fails(rt, monkeypatch):
    cs = CertStore(rt)
    n1, _ = issue(rt)
    cs.point(StubCtx(rt), "default", n1)
    n2, _ = issue(rt)
    monkeypatch.setattr(store, "apply_edge", lambda ctx: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        cs.point(StubCtx(rt), "default", n2)
    assert cs.active("default") == n1
    fresh = CertStore(rt)
    assert fresh.row("other") is None
    with pytest.raises(RuntimeError):  # a first point that fails leaves no row behind
        fresh.point(StubCtx(rt), "other", _first_version(rt, fresh))
    assert fresh.row("other") is None


def _first_version(rt, cs):
    crt, key = throwaway_bundle(NAMES)
    return cs.write_version("other", crt, key)


def test_real_apply_edge_keeps_tls_yml_and_every_entry_point_registers_the_provider(rt, monkeypatch, tmp_path):
    monkeypatch.setattr(store, "apply_edge", edge.apply_edge)  # the real one, behind the fixtures
    assert "tls" in edge._PROVIDERS
    add_app(rt, "appsso")
    n, _ = issue(rt)
    CertStore(rt).point(StubCtx(rt), "default", n)  # the real apply_edge runs inside
    tls = rt.paths.root / "traefik" / "dynamic" / "_tls.yml"
    assert b"/certs/default/v1/fullchain.pem" in tls.read_bytes()
    edge.apply_edge(StubCtx(rt))  # a second pass deletes nothing it does not own
    assert tls.exists()
    src = str(Path(stackhull.__file__).parent.parent)
    for entry in ("stackhull.core.runtime", "stackhull.cli", "stackhull.api.app"):
        code = f"import {entry}; from stackhull.lifecycle import edge; print('tls' in edge._PROVIDERS)"
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=tmp_path,
                             env={**os.environ, "PYTHONPATH": src}, check=True)
        assert out.stdout.strip() == "True", entry


def test_the_default_wildcard_carries_the_nested_client_names(rt):
    """Adguard's DoT/DoQ clients connect as <clientid>.adguard.<domain>."""
    certs = rt.settings.certs.model_copy(update={"wildcard": True, "challenge": "dns01_cloudflare"})
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    add_app(rt, "adguard", exposure="domain")
    fake = SimpleNamespace(http_host=None, routes=SimpleNamespace(http=None, tcp=[]), switch=None)
    rt.registry = SimpleNamespace(get=lambda app_id: SimpleNamespace(**{**vars(fake), "http_host": app_id}))
    cs = CertStore(rt)
    apex = rt.settings.edge.domain
    assert cs.names() == (apex, f"*.{apex}", f"*.adguard.{apex}")
    assert cs.names(skip="adguard") == (apex, f"*.{apex}")  # moving it away judged on where it goes
    off = rt.settings.certs.model_copy(update={"wildcard": False})
    rt.settings = rt.settings.model_copy(update={"certs": off})
    assert f"*.adguard.{apex}" not in cs.names()  # without the wildcard certificate there is no nested name either
    rt.settings = rt.settings.model_copy(update={"certs": certs})
    records.upsert_app(rt.db, "adguard", options={}, exposure="internal", auth_mode="sso")
    assert cs.names() == (apex, f"*.{apex}")  # no DoT/DoQ client names on internal exposure
