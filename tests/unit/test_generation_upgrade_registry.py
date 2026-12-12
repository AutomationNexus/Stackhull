"""The generation-upgrade provider registry (``apps.generation_upgrade``)."""

from __future__ import annotations

import pytest

from stackhull.apps import generation_upgrade as gu
from stackhull.apps.generation_upgrade import Provider, Refusal, Report


def make(app="fakeapp", frm=0, to=1, locks=None, **kw):
    return Provider(app=app, from_generation=frm, to_generation=to, from_label="old", to_label="new",
                    preflight=lambda rt: Report([]), upgrade=lambda ctx: None, rollback=lambda ctx: None,
                    rollback_state=lambda rt: {}, last=lambda rt: None,
                    locks=(f"app:{app}",) if locks is None else locks, update_blocks="2.0.0", **kw)  # fmt: skip


@pytest.fixture
def clean(monkeypatch):
    gu.providers()  # load the built-ins into the real registry first, then work on a copy
    monkeypatch.setattr(gu, "_PROVIDERS", dict(gu._PROVIDERS))


def test_the_builtin_stalwart_provider_is_found_without_its_router():
    from stackhull.apps.stalwart_upgrade.provider import PROVIDER

    p = gu.provider_for("stalwart", 0)
    assert p is PROVIDER and (p.app, p.from_generation, p.to_generation) == ("stalwart", 0, 1)
    assert gu.provider_for("stalwart", 1) is None and gu.provider_for("nope", 0) is None
    assert ("stalwart", 0, 1) in [(x.app, x.from_generation, x.to_generation) for x in gu.providers()]
    assert "app:stalwart" in p.locks and p.phrase == "upgrade stalwart" and p.rollback_phrase == "roll back stalwart"


def test_register_and_look_up_a_provider(clean):
    p = make()
    gu.register_generation_upgrade("fakeapp", 0, 1, p)
    assert gu.provider_for("fakeapp", 0) is p
    assert gu.providers() == sorted(gu.providers(), key=lambda x: (x.app, x.from_generation))


def test_a_duplicate_or_a_mismatched_hop_is_refused(clean):
    gu.register_generation_upgrade("fakeapp", 0, 1, make())
    with pytest.raises(ValueError, match="already registered"):
        gu.register_generation_upgrade("fakeapp", 0, 1, make())
    with pytest.raises(ValueError, match="another hop"):
        gu.register_generation_upgrade("other", 0, 1, make())


def test_a_provider_moves_one_generation_and_holds_its_app_lock():
    with pytest.raises(ValueError, match="one generation at a time"):
        make(frm=0, to=2)
    with pytest.raises(ValueError, match="app:fakeapp"):
        make(locks=("network",))


def test_default_phrases_name_the_app():
    p = make()
    assert (p.phrase, p.rollback_phrase) == ("upgrade fakeapp", "roll back fakeapp")
    assert make(phrase="go").phrase == "go"


def test_a_failed_builtin_import_is_retried(monkeypatch):
    monkeypatch.setattr(gu, "_loaded", False)
    monkeypatch.setattr(gu, "BUILTIN", ("stackhull.apps.no_such_provider_module",))
    with pytest.raises(ModuleNotFoundError):
        gu.providers()
    assert gu._loaded is False  # the next lookup tries again
    monkeypatch.setattr(gu, "BUILTIN", ())
    gu.providers()
    assert gu._loaded is True


def test_report_and_refusal_shapes():
    rep = Report([Refusal("x", "msg", "fix")], 1, 2, {"arch": "amd64"})
    assert rep.ok is False
    assert rep.to_dict() == {"ok": False, "refusals": [{"code": "x", "message": "msg", "fix": "fix"}],
                             "data_bytes": 1, "free_bytes": 2, "facts": {"arch": "amd64"}}  # fmt: skip
    err = gu.refused([Refusal("a", "one", "f1"), Refusal("b", "two", "f2")])
    assert err.code == "a" and str(err) == "one (fix: f1); two (fix: f2)"
    assert Report([]).ok
