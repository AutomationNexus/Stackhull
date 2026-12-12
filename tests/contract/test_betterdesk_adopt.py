"""Betterdesk's ``adopt`` hook says the v1 admin login stays, so the generated value is not in use."""

from __future__ import annotations

from _links_helpers import LinkCtx

from stackhull.lifecycle import hookctx
from stackhull.lifecycle.hooks import V1App


def test_adopt_marks_a_generated_password_not_in_use_and_only_that(pilot):
    env = pilot("betterdesk")
    env.rt.secrets.generate("betterdesk.admin_password", kind="password", owner_app="betterdesk")
    v1 = V1App("betterdesk", "/old", {}, "sha256:0")
    res = hookctx.run_phase(LinkCtx(env.rt), "betterdesk", "adopt", v1, mode="adopt")
    assert res.ok and res.value.secrets_adopted == []
    assert env.rt.secrets.meta("betterdesk.admin_password").in_use is False
    env.rt.secrets.set("betterdesk.admin_password", "synthetic-value-0123", kind="password", owner_app="betterdesk")
    hookctx.run_phase(LinkCtx(env.rt), "betterdesk", "adopt", v1, mode="adopt")
    assert env.rt.secrets.meta("betterdesk.admin_password").in_use is True  # an operator-entered value stays
