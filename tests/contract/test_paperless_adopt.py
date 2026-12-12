"""Paperless's ``adopt`` hook returns read-only notes and writes nothing."""

from __future__ import annotations

from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App


def test_adopt_returns_four_notes_and_touches_nothing(pilot):
    env = pilot("paperless")
    before = sorted(p.name for p in env.cfg.rglob("*"))
    calls = len(env.rt.docker.calls)
    res = hookctx.run_phase(LinkCtx(env.rt), "paperless", "adopt", V1App("Paperless_webserver", "/old", {}, "sha256:0"), mode="adopt")
    assert res.ok and res.value.checklist == [] and res.value.secrets_adopted == []
    notes = res.value.notes
    assert len(notes) == 4
    assert "Redis" in notes[0] and "logged out" in notes[1] and "mount sources" in notes[2] and "admin" in notes[3]
    assert sorted(p.name for p in env.cfg.rglob("*")) == before
    assert not [c for c in env.rt.docker.calls[calls:] if c.method != "inspect_container"]
