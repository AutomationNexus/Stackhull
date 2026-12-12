"""Stalwart 1.2 role-permission migration (marker-gated helper start) and Exchange on fresh installs.

The 1.2 shapes in the fake (``x:Exchange``, the default roles) are modelled on the release notes, not captured from
the image: they stay unverified until a real host proves them.
"""

from __future__ import annotations

import pytest
from _links_helpers import LinkCtx
from test_stalwart_hooks import MOUNTS, ZONE, fresh, helper_calls, phase, seed_marker, with_zone

from stackhull.apps.generations import set_generation
from stackhull.core import activity
from stackhull.docker.controller import MANAGED_LABEL
from stackhull.lifecycle import hookctx

from fakes.stalwart_bootstrap import FreshStalwart

MARK = "cs-role-permissions"
TAG_LABEL = "io.stackhull.tag"
ROLE_ENV = "STALWART_UPDATE_ROLE_PERMISSIONS"
PREV = {"main": "v1.1.1"}
MANUAL = ("Stalwart's default role permissions could not be migrated automatically. In Stalwart's admin UI, open Roles "
          "and add sysMailRule*, sysBlockedSender*, sysSafeSender* and sysCalendarSettings* to the User, Group and "
          "Administrator roles, and sysExchangeGet, sysExchangeUpdate, sysBrandingGet, sysBrandingUpdate and "
          "sysMessagingGateway* to Administrator; or retry the automatic step with `cs redeploy stalwart`")


def existing(env, monkeypatch, *, tag="v1.2.3", roles=False, marker=None):
    """An installed generation-1 host: cs-admin works, main runs ``tag``, the default roles are (not) current."""
    with_zone(env)
    set_generation(env.rt.db, "stalwart", 1)
    docker, net = env.rt.docker, env.rt.settings.network.name
    if net not in docker.networks:
        docker.add_network(net, subnets=["172.30.0.0/24"])
    labels = {MANAGED_LABEL: "true", **({TAG_LABEL: tag} if tag else {})}
    docker.add_container("cs-stalwart", image="example.com/stalwart:1", project="cs-stalwart", service="main",
                         labels=labels, networks=[net], inspect_extra=MOUNTS)
    fake = FreshStalwart(docker)
    fake.add("Domain", name=ZONE)
    fake.logins[f"cs-admin@{ZONE}"] = env.key("stalwart", "admin_password")
    fake.roles_current = roles
    monkeypatch.setattr(hookctx, "_transport", fake.transport)
    if marker is not None:
        seed_marker(env, marker)
    return fake


def marker(env):
    path = env.dir("stalwart") / "g1" / "etc" / MARK
    return path.read_text(encoding="utf-8").strip() if path.exists() else None


def role_helpers(env):
    return [c for c in helper_calls(env) if c.args["env"] == [ROLE_ENV]]


def rows(env, action):
    return [r for r in activity.list_recent(env.rt.db, 500) if r.action == action]


def test_a_fresh_install_enables_exchange_and_marks_the_roles_without_a_second_helper(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    res = phase(env, "configure", mode="install")
    assert res.ok, res.message
    assert fake.single["Exchange"]["enable"] is True and fake.set_calls["Exchange"] == 1
    assert marker(env) is None  # no tag label: no forward marker; the step waits for a deploy that reports its tag
    assert len(helper_calls(env)) == 1 and fake.migrations == 0  # only the bootstrap helper ran


def test_a_second_install_run_changes_nothing(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    assert phase(env, "configure", mode="install").ok
    writes = fake.writes
    assert phase(env, "configure", mode="install").ok
    assert fake.writes == writes and len(helper_calls(env)) == 1


def test_an_existing_host_without_the_marker_migrates_once_and_leaves_exchange_off(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    res = phase(env, "configure", mode="reconcile")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and fake.roles_current
    assert marker(env) == "1.2"
    assert fake.single["Exchange"]["enable"] is False and "Exchange" not in fake.set_calls  # an upgrade never enables it
    assert env.rt.docker.containers["cs-stalwart"].status == "running"
    assert not [n for n in env.rt.docker.containers if n.endswith("-bootstrap")]
    again = phase(env, "configure", mode="reconcile")
    assert again.ok and len(role_helpers(env)) == 1  # the marker makes it a one-shot


def test_a_marker_at_1_2_skips_the_helper_whatever_the_roles_look_like(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, marker="1.2\n")
    assert phase(env, "configure", mode="reconcile").ok
    assert not role_helpers(env) and fake.migrations == 0  # the Exchange probe never gates the step


def test_a_host_still_on_1_1_1_has_nothing_to_migrate(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.1.1")
    assert phase(env, "configure", mode="reconcile").ok
    assert not role_helpers(env) and marker(env) is None


def test_a_dry_run_starts_no_helper_and_writes_no_marker(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    assert phase(env, "configure", mode="reconcile", dry_run=True).ok
    assert not helper_calls(env) and marker(env) is None


def test_post_update_across_1_2_runs_the_helper_even_with_a_marker(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, marker="1.2\n")
    res = phase(env, "post_update", PREV, mode="update")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and marker(env) == "1.2"


def test_post_update_inside_1_2_or_digest_only_follows_the_marker(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, marker="1.2\n")
    for previous in ({"main": "v1.2.1"}, {}):
        assert phase(env, "post_update", previous, mode="update").ok
    assert not role_helpers(env)
    (env.dir("stalwart") / "g1" / "etc" / MARK).unlink()
    assert phase(env, "post_update", {}, mode="update").ok  # a digest-only update still repairs a missing marker
    assert len(role_helpers(env)) == 1


def test_post_update_on_generation_zero_does_nothing(pilot):
    env = pilot("stalwart")
    res = phase(env, "post_update", {"main": "v0.15.5"}, mode="update")
    assert res.ok and not helper_calls(env)


def test_a_helper_that_cannot_run_is_the_manual_fix_message_unredacted_and_never_a_loop(pilot, monkeypatch):
    """The text names no variable and no value: ``Docker.helper`` scrubs its env values, so a literal one would be cut."""
    env = pilot("stalwart")
    existing(env, monkeypatch)
    starts = []

    def broken(*a, **kw):
        starts.append(1)
        raise RuntimeError("synthetic daemon error")

    monkeypatch.setattr(env.rt.docker, "start_helper", broken)
    res = phase(env, "post_update", PREV, mode="update")
    assert not res.ok and res.message == "LinkFailed: " + MANUAL and "true" not in MANUAL and "<redacted>" not in res.message
    (row,) = rows(env, "hook.failed")
    assert row.detail["message"] == "LinkFailed: " + MANUAL and row.detail["phase"] == "post_update"  # after the real redaction path
    assert len(starts) == 1 and marker(env) is None and not rows(env, "hook.stalwart.role_migration")
    assert env.rt.docker.containers["cs-stalwart"].status == "running"
    assert not [n for n in env.rt.docker.containers if n.endswith("-bootstrap")]


def test_the_migration_logs_one_activity_row_and_a_later_run_logs_none(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    res = phase(env, "post_update", PREV, mode="update")
    assert res.ok, res.message
    assert fake.migrations == 1 and fake.roles_current and marker(env) == "1.2"
    assert env.rt.docker.containers["cs-stalwart"].status == "running"
    assert fake.single["Exchange"]["enable"] is False and "Exchange" not in fake.set_calls
    (row,) = rows(env, "hook.stalwart.role_migration")
    assert row.detail == {"ran": True}
    assert phase(env, "post_update", {"main": "v1.2.3"}, mode="update").ok  # not a crossing, marker current
    assert phase(env, "configure", mode="reconcile").ok  # the post-update request_sync
    assert fake.migrations == 1 and len(rows(env, "hook.stalwart.role_migration")) == 1


@pytest.mark.parametrize("probe", ["pre_exchange", "admin_forbidden", "ok"])
def test_the_probe_never_triggers_or_suppresses_the_step_with_a_current_marker(pilot, monkeypatch, probe):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, marker="1.2\n", roles=True)
    fake.pre_exchange = probe == "pre_exchange"
    fake.admin_roles_current = probe != "admin_forbidden"
    assert phase(env, "configure", mode="reconcile").ok
    writes = fake.writes
    assert phase(env, "configure", mode="reconcile").ok  # the second run changes nothing, whatever the probe says
    assert not role_helpers(env) and fake.migrations == 0 and fake.writes == writes


@pytest.mark.parametrize("probe", ["pre_exchange", "admin_forbidden", "ok"])
def test_the_probe_never_decides_the_step_with_an_absent_marker(pilot, monkeypatch, probe):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)  # running v1.2.3, roles stale, marker absent
    fake.pre_exchange = probe == "pre_exchange"
    if probe == "ok":
        fake.admin_roles_current = True  # the built-in admin role passes the probe on a stale store
    res = phase(env, "configure", mode="reconcile")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and marker(env) == "1.2"
    assert phase(env, "configure", mode="reconcile").ok and fake.migrations == 1  # never a loop


def test_a_stale_user_role_is_migrated_even_when_the_admin_probe_passes(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, roles=True)
    fake.user_roles_current = False  # the admin and group roles look current; the user role is stale
    assert fake.admin_roles_current and not fake.roles_current
    assert phase(env, "configure", mode="reconcile").ok
    assert fake.migrations == 1 and fake.roles_current and marker(env) == "1.2"


def test_a_g0_hop_leaves_exchange_off_and_the_step_to_the_next_reconcile(pilot, monkeypatch):
    """The cutover's install-mode configure bootstraps an existing store: it must not run (or fail on) the role step."""
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    fake.add("Domain", name=ZONE)  # the migrated store already has its domain; nobody can log in yet
    fake.roles_current = False
    res = phase(env, "configure", mode="install")
    assert res.ok, res.message
    assert len(helper_calls(env)) == 1 and not role_helpers(env) and fake.migrations == 0  # only the bootstrap
    assert fake.single["Exchange"]["enable"] is False and "Exchange" not in fake.set_calls
    assert marker(env) is None
    run_on(env, "v1.2.4")  # a deploy that reports its tag lets the next reconcile do it, once
    assert phase(env, "configure", mode="reconcile").ok
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and marker(env) == "1.2.4"
    assert phase(env, "configure", mode="reconcile").ok and fake.migrations == 1


def test_a_failing_role_step_cannot_fail_the_cutover_configure(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = fresh(env, monkeypatch)
    fake.add("Domain", name=ZONE)
    real = env.rt.docker.start_helper

    def only_the_bootstrap(name, image, **kw):
        if ROLE_ENV in (kw.get("env") or []):
            raise RuntimeError("synthetic daemon error")
        return real(name, image, **kw)

    monkeypatch.setattr(env.rt.docker, "start_helper", only_the_bootstrap)
    assert phase(env, "configure", mode="install").ok  # the step is skipped here, so it cannot break the cutover
    assert marker(env) is None


def test_post_update_says_when_there_is_nothing_to_migrate(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, marker="1.2\n")
    jctx = LinkCtx(env.rt)
    res = hookctx.run_phase(jctx, "stalwart", "post_update", {"main": "v1.2.2"}, mode="update")
    assert res.ok and not role_helpers(env)  # the marker is current: it says so and starts nothing
    assert any("already migrated; nothing to migrate" in line for line in jctx.lines)


def test_the_existing_g1_hooks_still_work_after_the_migration(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    assert phase(env, "post_update", PREV, mode="update").ok
    assert phase(env, "configure", mode="reconcile").ok
    writes = fake.writes
    assert phase(env, "configure", mode="reconcile").ok and fake.writes == writes  # nothing left to change
    assert phase(env, "verify_credentials", mode="check").ok
    assert phase(env, "dkim_records", ZONE, mode="check").ok


def test_a_rollback_then_a_re_update_reruns_the_step(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, roles=True, marker="1.2\n")
    fake.roles_current = False  # the restored 1.1.1 store has the old roles
    assert phase(env, "post_update", PREV, mode="update").ok
    assert fake.migrations == 1 and fake.roles_current


def test_the_role_helper_carries_no_credential(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch)
    assert phase(env, "configure", mode="reconcile").ok
    (call,) = role_helpers(env)
    assert call.args["env"] == [ROLE_ENV] and call.args["group_add"] == ["911"]


def break_role_helper(env, monkeypatch):
    real = env.rt.docker.start_helper

    def broken(name, image, **kw):
        if ROLE_ENV in (kw.get("env") or []):
            raise RuntimeError("synthetic daemon error")
        return real(name, image, **kw)

    monkeypatch.setattr(env.rt.docker, "start_helper", broken)


@pytest.mark.parametrize("mode", ["reconcile", "install"])
def test_a_failing_role_step_never_fails_configure_in_any_mode(pilot, monkeypatch, mode):
    """A verify that fails rolls a 0.15 upgrade back and loses mail: the step warns, records and carries on."""
    env = pilot("stalwart")
    fake = existing(env, monkeypatch)
    break_role_helper(env, monkeypatch)
    for n in range(2):  # and again: an operator-initiated retry shows the same text; a reconcile one is backed off
        jctx = LinkCtx(env.rt)
        res = hookctx.run_phase(jctx, "stalwart", "configure", mode=mode)
        assert res.ok, res.message
        tried = mode == "install" or n == 0
        assert tried == any("warning" in line and MANUAL in line for line in jctx.lines)
    failed = rows(env, "hook.stalwart.role_migration_failed")  # its own row, not the generic hook.failed
    assert len(failed) == (2 if mode == "install" else 1) and not rows(env, "hook.failed")
    assert all(r.detail["reason"] == MANUAL for r in failed)
    assert marker(env) is None and not rows(env, "hook.stalwart.role_migration")
    assert fake.single["Exchange"]["enable"] is False and "Exchange" not in fake.set_calls  # spec 5: stays off
    assert env.rt.docker.containers["cs-stalwart"].status == "running"


# ---- a release that adds permissions after 1.2.0 runs the step again ------------------------------------------


def run_on(env, tag):
    """Make the running container report ``tag``, as an in-series update does."""
    env.rt.docker.containers["cs-stalwart"].labels[TAG_LABEL] = tag


def test_an_update_from_1_2_3_to_1_2_4_runs_the_step_again_and_marks_it(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag="v1.2.4", marker="1.2\n")  # the step ran for 1.2.0 on this host
    res = phase(env, "post_update", {"main": "v1.2.3"}, mode="update")
    assert res.ok, res.message
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and fake.roles_current
    assert marker(env) == "1.2.4"
    assert phase(env, "post_update", {"main": "v1.2.3"}, mode="update").ok
    assert phase(env, "configure", mode="reconcile").ok
    assert len(role_helpers(env)) == 1 and fake.migrations == 1  # recorded: not a loop


def test_a_reconcile_never_reruns_the_step_over_an_older_marker(pilot, monkeypatch):
    """An older StackHull wrote 1.2 on every 1.2.x, so on 1.2.4 the marker may already cover the step: the nightly
    reconcile does not pause the mail server for it; a redeploy (an operator-started run) does, once."""
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag="v1.2.4", marker="1.2\n")
    jctx = LinkCtx(env.rt)
    for _ in range(2):
        assert hookctx.run_phase(jctx, "stalwart", "configure", mode="reconcile").ok
    assert not role_helpers(env) and fake.migrations == 0 and marker(env) == "1.2"
    assert any("older release" in line and "cs redeploy stalwart" in line for line in jctx.lines)
    assert phase(env, "configure", mode="redeploy").ok
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and marker(env) == "1.2.4"
    assert phase(env, "configure", mode="redeploy").ok and len(role_helpers(env)) == 1


def test_a_reconcile_still_runs_the_step_when_no_marker_exists(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag="v1.2.4")
    assert phase(env, "configure", mode="reconcile").ok
    assert len(role_helpers(env)) == 1 and fake.migrations == 1 and marker(env) == "1.2.4"


def test_a_step_run_on_1_2_3_is_marked_1_2_and_runs_again_after_the_update_to_1_2_4(pilot, monkeypatch):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag="v1.2.3")
    assert phase(env, "configure", mode="reconcile").ok
    assert marker(env) == "1.2" and fake.migrations == 1
    run_on(env, "v1.2.4")
    fake.roles_current = False  # 1.2.4 brings permissions the migrated 1.2.3 roles do not have
    assert phase(env, "post_update", {"main": "v1.2.3"}, mode="update").ok
    assert marker(env) == "1.2.4" and fake.migrations == 2 and len(role_helpers(env)) == 2


@pytest.mark.parametrize("tag", ["v1.2.4", "v1.2.5", "v1.3.0"])
def test_a_marker_for_1_2_4_is_current_on_that_release_and_later_ones(pilot, monkeypatch, tag):
    env = pilot("stalwart")
    fake = existing(env, monkeypatch, tag=tag, marker="1.2.4\n")
    assert phase(env, "post_update", {"main": "v1.2.4"}, mode="update").ok
    assert phase(env, "configure", mode="reconcile").ok
    assert not role_helpers(env) and fake.migrations == 0 and marker(env) == "1.2.4"


def test_the_old_marker_stays_current_while_the_host_still_runs_1_2_3(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.3", marker="1.2\n")
    assert phase(env, "post_update", {"main": "v1.2.2"}, mode="update").ok
    assert phase(env, "configure", mode="reconcile").ok
    assert not role_helpers(env) and marker(env) == "1.2"


def test_a_crossing_straight_to_1_2_4_marks_the_newest_step(pilot, monkeypatch):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag="v1.2.4")
    assert phase(env, "post_update", PREV, mode="update").ok
    assert len(role_helpers(env)) == 1 and marker(env) == "1.2.4"


@pytest.mark.parametrize(("tag", "start"), [(None, None), ("not-a-release", "1.2\n")])
def test_a_tag_that_cannot_be_read_waits_for_a_tag_visible_deploy(pilot, monkeypatch, tag, start):
    env = pilot("stalwart")
    existing(env, monkeypatch, tag=tag, marker=start)
    jctx = LinkCtx(env.rt)
    assert hookctx.run_phase(jctx, "stalwart", "configure", mode="reconcile").ok
    assert not role_helpers(env)  # nothing guessed: no helper start and no forward marker
    assert marker(env) == (None if start is None else "1.2")
    assert any("cannot be read" in line and "next deploy" in line for line in jctx.lines)
    run_on(env, "v1.2.4")  # the next deploy reports its tag: the step runs then, and is marked
    # with no marker a reconcile runs it; over an older marker only an operator-started run does
    assert phase(env, "configure", mode="reconcile" if start is None else "redeploy").ok
    assert len(role_helpers(env)) == 1 and marker(env) == "1.2.4"
