"""The ``cert=`` half of ``options._hash``.

``options._hash`` and ``redeploy._prepare`` both read ``lifecycle.edge.render_routes`` and pass a ``cert`` (and the
route host) into the render, so an app deployed onto a certificate dry-renders to the same hash and shows no pending
redeploy. Drop the app from ``certs.consumers`` and the dry render no longer carries the certificate, so it flips to
pending. If ``_hash`` ever stops threading ``cert=``, the first test fails (the dry render would differ from the
running one for every certificate consumer).
"""

from __future__ import annotations

import json

import pytest
from _lifecycle_helpers import StubCtx, make_runtime

from stackhull.lifecycle import alloc, options, records, redeploy

# A minimal app that uses a certificate: ``capabilities: [certs]`` plus a ``certs`` mount, so the cert name reaches
# the compose file (the mount is omitted while ``ctx.cert`` is None).
MANIFEST = """
id: certapp
name: Certapp
group: manage
manifest_version: 1
capabilities: [certs]
containers:
  main:
    image: example.com/certapp
    tag: "1"
    runs_as: image
    web_port: 28080
    mounts:
      - { kind: certs, target: /opt/certs }
exposure: { default: domain, allowed: [domain] }
auth: { default: sso, allowed: [sso] }
health: { http: { container: main, port: 28080, path: / }, timeout: 3 }
"""


@pytest.fixture
def rt(state_dir, tmp_path, monkeypatch):
    app_dir = tmp_path / "apps" / "certapp"
    app_dir.mkdir(parents=True)
    (app_dir / "app.yml").write_text(MANIFEST, encoding="utf-8")
    rt = make_runtime(state_dir, tmp_path / "apps")  # loads the registry, so it sees the app written above
    for k, v in (("config_root", str(tmp_path / "cfg")), ("data_root", str(tmp_path / "data"))):
        object.__setattr__(rt.settings.paths, k, v)  # native paths are not POSIX on Windows
    object.__setattr__(rt.settings.certs, "consumers", ["certapp"])
    monkeypatch.setattr(redeploy, "ensure_app_config_dirs", lambda *a, **k: [])
    monkeypatch.setattr(redeploy, "write_docker_config", lambda *a: None)
    records.upsert_app(rt.db, "certapp", options={}, exposure="domain", auth_mode="sso")
    records.mark_installed(rt.db, "certapp", 1)
    yield rt
    rt.db.close()


def seed_cert(rt):
    """Make the default certificate real: a certificate consumer stays on it and only a versioned row is chosen."""
    with rt.db.transaction() as conn:  # one versioned row, so ``choose_cert`` falls back to it
        conn.execute(
            "INSERT INTO certs(name, domains_json, challenge, issuer, serial, not_after, version, status,"
            " staging, updated_at) VALUES ('default',?,'http01','CA','ab','2030-01-01T00:00:00Z',1,'active',0,"
            "'2026-01-01T00:00:00Z')",
            (json.dumps(["certapp.example.com"]),),
        )


def deploy(rt):
    """Render through the real ``_prepare`` and make the result the active deployment (a redeploy, then activate)."""
    m, app = rt.registry.get("certapp"), records.get_app(rt.db, "certapp")
    active = records.active_deployment(rt.db, "certapp")
    _, dep_id = redeploy._prepare(StubCtx(rt), m, app, active, alloc.allocate_app(rt, m, app.options, app.exposure))
    if dep_id is not None:  # a changed render inserted a pending row; a reused one did not
        records.activate(rt.db, dep_id)


def test_an_unchanged_route_on_a_certificate_shows_no_pending_redeploy(rt):
    """A deployed cert consumer dry-renders to the same hash (the ``cert=`` half of ``_hash``)."""
    m = rt.registry.get("certapp")
    seed_cert(rt)
    deploy(rt)
    assert options.has_pending(rt, m) is False


def test_dropping_the_app_from_the_certificate_consumers_flips_it_to_pending(rt):
    """A cert-consumer change moves the dry render: the running deployment still carries the cert, a dry one does not."""
    m = rt.registry.get("certapp")
    seed_cert(rt)
    deploy(rt)
    assert options.has_pending(rt, m) is False  # an untouched install renders what it runs
    object.__setattr__(rt.settings.certs, "consumers", [])
    assert options.has_pending(rt, m) is True
