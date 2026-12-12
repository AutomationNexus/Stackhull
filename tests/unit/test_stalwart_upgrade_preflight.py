"""Every refusal of the Stalwart upgrade preflight, each with its fix, and no mutation.

The v1-migration, not-installed and generation checks are the framework's: they are asserted here
through ``generation_upgrade.preflight.run`` with the Stalwart provider (the full P0 the API shows).
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from stackhull.apps import generations
from stackhull.apps import stalwart_upgrade as su
from stackhull.apps.generation_upgrade import preflight as gpf
from stackhull.apps.registry import Registry
from stackhull.apps.stalwart_upgrade import preflight as pf
from stackhull.apps.stalwart_upgrade.provider import PROVIDER
from stackhull.apps.stalwart_upgrade import steps as su_steps
from stackhull.core.db import Database
from stackhull.docker.images import pin_parts
from stackhull.docker.registry_client import RegistryError
from stackhull.lifecycle import records


@pytest.fixture(scope="module")
def bundled():
    return Registry.load()


class Images:
    """Registry seam: answers every pin with its own digest unless told otherwise."""

    def __init__(self):
        self.fail: dict[str, Exception] = {}
        self.moved: dict[str, str] = {}
        self.calls: list[tuple[str, str]] = []

    def resolve(self, image, tag):
        self.calls.append((image, tag))
        if image in self.fail:
            raise self.fail[image]
        digest = self.moved.get(image) or next(pin_parts(n)[2] for n in pf.PINS if pin_parts(n)[0] == image)
        return SimpleNamespace(image=image, tag=tag, digest=digest, media_type=None)


@pytest.fixture
def rt(state_dir, bundled, tmp_path, monkeypatch):
    db = Database(state_dir.db)
    db.migrate()
    cfg = tmp_path / "cfg"
    (cfg / "Stalwart" / "etc").mkdir(parents=True)
    (cfg / "Stalwart" / "etc" / "config.toml").write_text("x" * 1000)
    settings = SimpleNamespace(
        edge=SimpleNamespace(domain="example.com"),
        paths=SimpleNamespace(config_root=str(cfg)),
    )
    records.upsert_app(db, "stalwart", options={}, exposure="domain", auth_mode="app")
    records.mark_installed(db, "stalwart", 1)
    dep = records.insert_deployment(db, "stalwart", image_refs={"main": {"tag": "v0.15.5", "digest": "sha256:" + "a" * 64}},
                                    render_hash="h")  # fmt: skip
    records.activate(db, dep)
    monkeypatch.setattr(pf, "_machine", lambda: "x86_64")
    monkeypatch.setattr(pf, "_free", lambda path: 10**12)
    monkeypatch.setattr(pf.su, "check_download", lambda: None)
    monkeypatch.setattr(pf.ledger, "is_unfinalized", lambda root: False)
    yield SimpleNamespace(db=db, registry=bundled, settings=settings, paths=state_dir, images=Images())
    db.close()


def codes(rt):
    return [r.code for r in pf.preflight(rt).refusals]


def full_codes(rt):
    return [r.code for r in gpf.run(rt, PROVIDER).refusals]


def test_a_ready_host_passes_and_reports_the_sizes(rt):
    rep = pf.preflight(rt)
    assert rep.ok, rep.refusals
    assert rep.arch == "amd64" and rep.domain == "example.com"
    assert rep.data_bytes == 1000 and rep.data_dir.endswith("Stalwart")
    assert sorted(i for i, _ in rt.images.calls) == sorted(pin_parts(n)[0] for n in pf.PINS)
    d = rep.to_dict()
    assert d["ok"] is True and d["refusals"] == []


def test_every_refusal_carries_a_fix(rt, monkeypatch):
    rt.settings.edge.domain = None
    monkeypatch.setattr(pf, "_machine", lambda: "riscv64")
    rep = pf.preflight(rt)
    assert {r.code for r in rep.refusals} >= {"arch", "no_domain"}
    assert all(r.message and r.fix for r in rep.refusals)


def test_passes_without_any_setting(rt):
    assert not hasattr(rt.settings, "stalwart")  # the upgrade is always offered to a generation-0 host
    assert codes(rt) == []


def test_refuses_an_unfinalized_v1_migration(rt, monkeypatch):
    seen = []
    monkeypatch.setattr(pf.ledger, "is_unfinalized", lambda root: seen.append(root) or True)
    assert full_codes(rt) == ["migration_unfinalized"] and codes(rt) == []
    assert seen == [rt.paths.root]


def test_refuses_generation_one(rt):
    generations.set_generation(rt.db, "stalwart", 1)
    assert full_codes(rt) == ["generation"] and codes(rt) == []
    assert [r.code for r in pf.recheck(rt)] == ["generation"]  # still checked again under the job's locks
    assert "Stalwart already runs generation 1" in pf.recheck(rt)[0].message


def test_refuses_a_tag_that_is_not_015(rt):
    dep = records.insert_deployment(rt.db, "stalwart", image_refs={"main": {"tag": "v0.14.1", "digest": "sha256:" + "b" * 64}},
                                    render_hash="h")  # fmt: skip
    records.activate(rt.db, dep)
    assert codes(rt) == ["tag"]


def test_refuses_when_stalwart_is_not_installed(rt):
    records.mark_removed(rt.db, "stalwart")
    assert "not_installed" in full_codes(rt) and "not_installed" not in codes(rt)


def test_the_full_preflight_puts_the_framework_checks_first(rt, monkeypatch):
    monkeypatch.setattr(pf.ledger, "is_unfinalized", lambda root: True)
    monkeypatch.setattr(pf, "_machine", lambda: "riscv64")
    rep = gpf.run(rt, PROVIDER)
    assert [r.code for r in rep.refusals] == ["migration_unfinalized", "arch"]
    assert rep.facts == {"arch": None, "domain": "example.com"} and rep.data_bytes == 1000


@pytest.mark.parametrize("machine", ["armv7l", "riscv64", "i686"])
def test_refuses_an_architecture_without_images(rt, monkeypatch, machine):
    monkeypatch.setattr(pf, "_machine", lambda: machine)
    assert codes(rt) == ["arch"]


@pytest.mark.parametrize("machine", ["x86_64", "AMD64", "aarch64", "arm64"])
def test_accepts_amd64_and_arm64(rt, monkeypatch, machine):
    monkeypatch.setattr(pf, "_machine", lambda: machine)
    assert codes(rt) == []


def test_refuses_below_2_2_times_the_data_size(rt, monkeypatch):
    seen = []
    monkeypatch.setattr(pf, "_free", lambda path: seen.append(path) or 2199)
    rep = pf.preflight(rt)
    assert seen == [rt.settings.paths.config_root]  # the work dir's filesystem
    assert [r.code for r in rep.refusals] == ["disk"]
    assert "2200" in rep.refusals[0].message
    monkeypatch.setattr(pf, "_free", lambda path: 2200)
    assert codes(rt) == []


def test_refuses_a_missing_data_dir(rt):
    import shutil

    shutil.rmtree(rt.settings.paths.config_root)
    rep = pf.preflight(rt)
    assert [r.code for r in rep.refusals] == ["data_dir"]
    assert rt.settings.paths.config_root not in rep.refusals[0].message and "data_dir" not in rep.to_dict()


def test_refuses_registry_egress_failure_and_a_moved_tag(rt):
    repo = pin_parts("stalwart-migrate")[0]
    rt.images.fail[repo] = RegistryError("network", "down")
    rep = pf.preflight(rt)
    assert [r.code for r in rep.refusals] == ["registry"]
    assert "network" in rep.refusals[0].message
    rt.images.fail.clear()
    rt.images.moved[pin_parts("stalwart-cli")[0]] = "sha256:" + "c" * 64
    assert codes(rt) == ["registry"]


def test_refuses_a_missing_pin_and_an_unfetchable_or_changed_script(rt, monkeypatch):
    from stackhull.docker import images

    table = dict(images.HELPER_IMAGES)
    del table["stalwart-cli"]
    monkeypatch.setattr(pf, "HELPER_IMAGES", table)
    rep = pf.preflight(rt)
    assert [r.code for r in rep.refusals] == ["pin_missing"]
    assert "stalwart-cli" in rep.refusals[0].message
    monkeypatch.setattr(pf, "HELPER_IMAGES", images.HELPER_IMAGES)
    for why in ("does not match the pinned sha256", "cannot be downloaded (OSError)"):
        monkeypatch.setattr(pf.su, "check_download", lambda why=why: why)
        rep = pf.preflight(rt)
        assert [r.code for r in rep.refusals] == ["script"] and why in rep.refusals[0].message
        assert rep.refusals[0].fix


def test_refuses_without_a_mail_domain(rt):
    rt.settings.edge.domain = ""
    assert codes(rt) == ["no_domain"]


def _config(rt, text):
    (Path(pf.data_dir(rt)) / "etc" / "config.toml").write_text(text, encoding="utf-8")


def test_a_leftover_v1_certificate_macro_passes_preflight(rt):
    _config(rt, 'certificate.traefik.cert = "%{file:/opt/certs/example.com/cert.pem}%"\n'
                'certificate.cs.cert = "%{file:/opt/certs/current/fullchain.pem}%"\n'
                'certificate.cs.default = true\n')  # fmt: skip
    assert pf.preflight(rt).ok


@pytest.mark.parametrize("line", ['x.key = "%{file:/opt/etc/elsewhere.pem}%"', "x.key = '%{env:HOME}%'",
                                  'a = "%{cfg:a}%"', 'a = "%{cfg:b}%"\nb = "%{cfg:a}%"'])
def test_a_macro_the_convert_would_refuse_is_a_preflight_refusal(rt, line):
    _config(rt, line + "\n")
    rep = pf.preflight(rt)
    assert {r.code for r in rep.refusals} == {"stalwart_macro"}
    assert all(r.fix == su_steps.MACRO_FIX and "example.com" not in r.message for r in rep.refusals)
    assert not rep.ok


def test_the_config_the_0_15_hook_writes_passes_preflight(rt):
    from stackhull.apps.stalwart import hooks

    for base in ("", '[authentication.fallback-admin]\nuser = "x"\n[certificate.traefik]\n'
                     'cert = "%{file:/opt/certs/example.com/cert.pem}%"\n'):  # fmt: skip
        text = hooks._managed(base, ["172.16.0.0/12"], True, "example.com")
        assert hooks.FALLBACK_SECRET in text
        _config(rt, text)
        assert pf.preflight(rt).ok, base


def test_a_section_key_is_read_with_its_section(rt):
    _config(rt, '[x]\nkey = "%{env:HOME}%"\n[a]\nb = "%{cfg:a.b}%"\n')
    msgs = sorted(r.message for r in pf.preflight(rt).refusals)
    assert len(msgs) == 2 and "%{cfg:a.b}% is circular" in msgs[0] and "env:HOME" in msgs[1]


def test_the_fallback_admin_key_with_another_env_macro_still_refuses(rt):
    _config(rt, 'authentication.fallback-admin.secret = "%{env:HOME}%"\n')
    assert {r.code for r in pf.preflight(rt).refusals} == {"stalwart_macro"}


def test_a_cfg_macro_to_a_setting_outside_the_file_is_not_refused_by_preflight(rt):
    _config(rt, 'a = "%{cfg:lookup.default.hostname}%"\n')
    assert pf.preflight(rt).ok


def test_preflight_mutates_nothing(rt):
    def dump():
        conn = rt.db.connection()
        queries = ("SELECT * FROM apps", "SELECT * FROM deployments", "SELECT * FROM app_generations",
                   "SELECT * FROM app_generation_upgrades")
        return [tuple(r) for q in queries for r in conn.execute(q)]

    before = dump()
    pf.preflight(rt)
    pf.preflight(rt)
    gpf.run(rt, PROVIDER)
    assert dump() == before
    assert su.latest(rt.db) is None
