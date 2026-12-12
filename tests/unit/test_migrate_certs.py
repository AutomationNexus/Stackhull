"""Step 4, the certificate import from the v1 ``acme.json`` (no ACME request, no write)."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest
from _cutover_helpers import build_world

from stackhull.certs import store
from stackhull.certs.store import CertStore
from stackhull.docker.fake import throwaway_bundle
from stackhull.migrate.apply import StepError
from stackhull.migrate.steps import s04_certs

FAKE = "FAKE-SECRET-do-not-use"


def acme(path: Path, *bundles) -> None:
    """Write an ``acme.json`` with one resolver holding every ``(crt, key)`` bundle and a canary account key."""
    certs = [
        {"domain": {"main": "example.com"}, "certificate": base64.b64encode(c).decode(), "key": base64.b64encode(k).decode()}
        for c, k in bundles
    ]
    doc = {"le": {"Account": {"PrivateKey": FAKE}, "Certificates": certs}}
    path.write_text(json.dumps(doc), encoding="utf-8")


class _Store:
    """The runtime's settings store, reduced to ``update`` (step 4 carries v1's ACME settings)."""

    def __init__(self, rt):
        self.rt = rt

    def update(self, group, patch, *, actor):
        s = self.rt.settings
        self.rt.settings = s.model_copy(update={group: getattr(s, group).model_copy(update=patch)})


@pytest.fixture
def world(life, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "chown", lambda *a: None)
    if os.name == "nt":  # symlinks need a privilege here; a file holding the target is enough
        monkeypatch.setattr(store.os, "symlink", lambda src, dst: Path(dst).write_text(src))
    x = build_world(life, tmp_path, monkeypatch)
    x.rt.store = _Store(x.rt)
    (tmp_path / "le").mkdir()
    x.acme = tmp_path / "le" / "acme.json"
    x.docker.add_container("traefik", image="example.com/traefik:1", project="cognitivesystems", service="traefik",
                           inspect_extra={"Mounts": [{"Source": str(tmp_path / "le")}]})  # fmt: skip
    x.cs = CertStore(x.rt)
    return x


def run(x):
    s04_certs.STEP.do(x.env)


def test_import_from_acme_json_no_reissue(world):
    crt, key = throwaway_bundle(["example.com", "*.example.com"])
    acme(world.acme, (crt, key))
    before = world.acme.read_bytes()
    run(world)
    assert world.cs.active() == 1
    assert (world.cs.version_dir("default", 1) / "fullchain.pem").read_bytes().strip() == crt.strip()
    assert world.acme.read_bytes() == before  # acme.json is only read
    assert world.led.data["facts"]["certs"]["imported"] == 1
    assert not [c for c in world.docker.calls if c.method.startswith(("compose_", "exec", "pull"))]


def test_a_second_run_imports_nothing_new(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    run(world)
    run(world)
    assert world.cs.versions() == [1]


def test_staging_and_foreign_certs_are_skipped_and_the_latest_expiry_wins(world):
    short = throwaway_bundle(["example.com", "*.example.com"], days=30)
    longer = throwaway_bundle(["example.com", "*.example.com"], days=80)
    acme(world.acme, short, throwaway_bundle(["example.com"], staging=True), throwaway_bundle(["other.example.net"]), longer)
    run(world)
    note = world.led.data["facts"]["certs"]
    assert note["imported"] == 1 and note["skipped"] == 3
    got = (world.cs.version_dir("default", 1) / "fullchain.pem").read_bytes()
    assert got.strip() == longer[0].strip()


def test_a_stale_cert_in_an_older_resolver_never_beats_the_valid_one(world):
    """v1's resolver 0 holds an expired copy, resolver 1 the live one."""
    stale = throwaway_bundle(["example.com", "*.example.com"], days=-30)
    live = throwaway_bundle(["example.com", "*.example.com"], days=80)
    enc = base64.b64encode
    doc = {f"le{i}": {"Certificates": [{"domain": {"main": "example.com"}, "certificate": enc(c).decode(), "key": enc(k).decode()}]}
           for i, (c, k) in enumerate((stale, live))}  # fmt: skip
    world.acme.write_text(json.dumps(doc), encoding="utf-8")
    run(world)
    assert (world.cs.version_dir("default", 1) / "fullchain.pem").read_bytes().strip() == live[0].strip()


def test_no_acme_file_is_a_checklist_item(world):
    run(world)
    assert world.led.data["facts"]["certs"] == {"imported": 0, "reason": "no_acme"}
    assert any("certificates" in c for c in world.led.data["checklist"])
    assert world.cs.active() is None


def test_nothing_usable_is_a_checklist_item(world):
    acme(world.acme, throwaway_bundle(["example.com"], staging=True))
    run(world)
    assert world.led.data["facts"]["certs"]["reason"] == "none_usable"
    assert world.cs.active() is None


def test_unreadable_acme_fails_the_step(world):
    world.acme.write_text("{not json", encoding="utf-8")
    with pytest.raises(StepError) as e:
        run(world)
    assert e.value.code == "acme_unreadable"


def test_no_key_or_account_value_in_the_ledger_or_log(world):
    crt, key = throwaway_bundle(["example.com", "*.example.com"])
    acme(world.acme, (crt, key))
    run(world)
    blob = world.ctx.text + json.dumps(world.led.data)
    assert FAKE not in blob and "PRIVATE KEY" not in blob and base64.b64encode(key).decode() not in blob


def test_the_edge_is_not_installed_by_the_import(world):
    acme(world.acme, throwaway_bundle(["example.com", "*.example.com"]))
    run(world)
    assert not (world.rt.paths.stacks / "traefik").exists()
