"""WP-70 (ADR-073, R63): a migrated host keeps its mount contract.

The dry-run proposes, the operator confirms in the ``--mounts`` answers file, step 2 writes the
confirmed declarations before any app is registered, and cutover refuses the first new container
while a named foreign guard unit is active. The manager never stops, disables or edits that unit.
Fixtures use ``/srv``-style paths, ``example.com`` and generic unit names only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest
import yaml
from v1_fixture import add_mountinfo, build_v1, set_guards

from stackhull.apps.manifest import load_manifest
from stackhull.apps.registry import Registry
from stackhull.core.db import Database
from stackhull.core.paths import StatePaths
from stackhull.core.settings import Settings
from stackhull.core.systemd import Systemd
from stackhull.lifecycle import records
from stackhull.lifecycle.alloc import desired_binds
from stackhull.migrate import apply as A
from stackhull.migrate import cutover, mount_policy
from stackhull.migrate.apply import Env, Seams, StepError
from stackhull.migrate.dryrun import Probes, run_dry_run
from stackhull.migrate.ledger import Ledger
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.steps import s02_network as S2
from stackhull.render.compose import RenderContext, render_app
from stackhull.render.files import load_templates

NAS = "nas.example.com:/export/data"
GUARDS = ("media-mount-guard.service", "mnt-example-wait.service", "plex-transcode-bind.service")
BUNDLED = Path(__file__).parents[2] / "src" / "stackhull" / "apps"


def answers(tmp_path, doc):
    path = tmp_path / "mounts.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return mount_policy.load_answers(path)


def dry(fx, tmp_path, ans=None):
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None), mount_answers=ans)  # fmt: skip
    return rep.to_dict()


def section3(doc):
    return next(s for s in doc["sections"] if s["n"] == 3)


def codes(doc):
    return [b["code"] for b in doc["blockers"]]


@pytest.fixture
def fx(tmp_path):
    fx = build_v1(Path(os.path.realpath(tmp_path)))  # WP-169 records resolved roots: no 8.3 short names
    add_mountinfo(fx, (fx.data_root.as_posix(), "nfs4", NAS))
    return fx


# ------------------------------------------------------------------ the answers file


def test_answers_parse_mounts_and_named_guards(tmp_path):
    got = answers(tmp_path, {"mounts": {"data_root": {"sentinel": "media"}, "config_root": None},
                             "foreign_guards": ["media-mount-guard.service", "media-mount-guard.service"]})  # fmt: skip
    assert got == {"mounts": {"data_root": {"sentinel": "media"}, "config_root": {}},
                   "foreign_guards": ["media-mount-guard.service"]}  # fmt: skip


@pytest.mark.parametrize("doc", [
    {"mount": {}},                                               # a typo never silently confirms nothing
    {"mounts": ["data_root"]},
    {"mounts": {"data_root": {"policy": "managed"}}},            # only the sentinel is the operator's
    {"foreign_guards": ["cognitivesystems-update.timer"]},       # the manager's own units are not foreign
    {"foreign_guards": ["media-mount-guard"]},                   # a full unit name, with its type
    {"foreign_guards": ["../../etc/x.service"]},
    "just a string",
])  # fmt: skip
def test_malformed_answers_are_refused(tmp_path, doc):
    with pytest.raises(mount_policy.AnswersError):
        answers(tmp_path, doc)


def test_an_unreadable_answers_file_is_refused(tmp_path):
    with pytest.raises(mount_policy.AnswersError):
        mount_policy.load_answers(tmp_path / "missing.yml")


# ------------------------------------------------------------------ the dry-run


def test_the_dry_run_proposes_a_dedicated_mount_and_declares_nothing_unconfirmed(fx, tmp_path):
    doc = dry(fx, tmp_path)
    lines = section3(doc)["lines"]
    assert f"mount proposal: data_root {fx.data_root.as_posix()} (nfs4 {NAS})" in lines
    assert not any(line.startswith("mount proposal: config_root") for line in lines)  # on the root fs
    assert mount_policy.LEGACY in lines
    assert doc["plan"]["mounts"] == {"declarations": {}, "foreign_guards": [], "roots": {  # WP-169
        "config_root": {"path": fx.config_root.as_posix(), "resolved": fx.config_root.as_posix(), "mount_point": "/",
                        "fstype": "ext4", "source_digest": mount_policy.source_digest("rootfs"), "exists": True},
        "data_root": {"path": fx.data_root.as_posix(), "resolved": fx.data_root.as_posix(),
                      "mount_point": fx.data_root.as_posix(), "fstype": "nfs4",
                      "source_digest": mount_policy.source_digest(NAS), "exists": True}}}  # fmt: skip
    assert NAS not in str(doc["plan"]["mounts"]["roots"])  # only the digest is stored


def test_a_confirmed_mount_with_its_sentinel_is_declared(fx, tmp_path):
    doc = dry(fx, tmp_path, answers(tmp_path, {"mounts": {"data_root": {"sentinel": "media"}}}))
    assert "mount declared: data_root required_external, sentinel media" in section3(doc)["lines"]
    assert doc["plan"]["mounts"]["declarations"] == {"data_root": {
        "path": fx.data_root.as_posix(), "policy": "required_external",
        "identity": {"fstype": "nfs4", "source": NAS}, "sentinel": "media"}}  # fmt: skip
    assert not doc["blockers"] or "mount_answer_mismatch" not in codes(doc)


def test_a_confirmed_mount_whose_sentinel_is_missing_blocks_and_creates_nothing(fx, tmp_path):
    doc = dry(fx, tmp_path, answers(tmp_path, {"mounts": {"data_root": {"sentinel": "not-here"}}}))
    assert "mount_answer_mismatch" in codes(doc)
    assert doc["plan"]["mounts"]["declarations"] == {}
    assert not (fx.data_root / "not-here").exists()


def test_confirming_a_path_the_dry_run_did_not_propose_blocks(fx, tmp_path):
    """Nothing is inferred: config_root sits on the root filesystem, so it is never proposed."""
    doc = dry(fx, tmp_path, answers(tmp_path, {"mounts": {"config_root": {}}}))
    assert "mount_answer_unknown" in codes(doc)
    assert doc["plan"]["mounts"]["declarations"] == {}


def test_an_app_bind_on_its_own_mount_is_proposed_under_its_app_key(fx, tmp_path):
    sonarr = load_manifest(BUNDLED / "sonarr" / "app.yml")
    target = next(m.target for m in sonarr.containers.main.mounts if m.kind == "config")
    src = (fx.config_root / "Sonarr").as_posix()
    add_mountinfo(fx, (fx.data_root.as_posix(), "nfs4", NAS), (src, "nfs4", "nas.example.com:/export/sonarr"))
    doc = dry(fx, tmp_path)
    key = f"app:sonarr:main:{target}"
    # the bind source (``Sonarr/config``) on the dedicated mount, never a guess from its path string
    assert f"mount proposal: {key} {src}/config (nfs4 nas.example.com:/export/sonarr)" in section3(doc)["lines"]


def test_named_guards_are_reported_and_an_active_one_warns_with_the_exact_command(fx, tmp_path):
    set_guards(fx, {"media-mount-guard.service": "active", "mnt-example-wait.service": "inactive"})
    doc = dry(fx, tmp_path, answers(tmp_path, {"foreign_guards": ["media-mount-guard.service", "mnt-example-wait.service"]}))
    s = section3(doc)
    assert "foreign guard media-mount-guard.service: ActiveState=active" in s["lines"]
    assert "foreign guard mnt-example-wait.service: ActiveState=inactive" in s["lines"]
    assert any(w.endswith("run: systemctl disable --now media-mount-guard.service") for w in s["warnings"])
    assert doc["plan"]["mounts"]["foreign_guards"] == ["media-mount-guard.service", "mnt-example-wait.service"]
    asked = [a for a in fx.ran if a[:1] == ["systemctl"] and set(a) & set(GUARDS)]
    assert asked and all(a[1] == "show" for a in asked)


# ------------------------------------------------------------------ step 2 writes before registration


class Ctx:
    def __init__(self):
        self.logs = []

    def log(self, msg):
        self.logs.append(msg)

    def step(self, name):
        pass

    def progress(self, *a, **k):
        pass

    def check_cancel(self):
        pass


@pytest.fixture
def rt(tmp_path, fx):
    from test_migrate_steps import Rt

    db = Database(tmp_path / "cs.db")
    db.migrate()
    (tmp_path / "state").mkdir()
    yield Rt(tmp_path / "state", fx.docker, db)
    db.close()


def step2(rt, fx, doc):
    doc["blockers"], doc["generated_at"] = [], datetime.now(UTC).isoformat()
    doc["plan"]["settings"] |= {"config_root": "/srv/v1/config", "data_root": "/srv/v1/storage/data"}  # POSIX only
    env = Env(rt, Ctx(), doc, Ledger.create(rt.paths.root, doc["id"]), Systemd(run=lambda a: None), fx.env, Seams())
    S2.do(env)
    return env


def test_step_2_writes_the_confirmed_declarations_before_any_app_is_registered(rt, fx, tmp_path):
    ids = [s.id for s in A.STEPS]
    assert ids.index("s2") < ids.index("s5")  # step 5's write_options is the first app registration
    doc = dry(fx, tmp_path, answers(tmp_path, {"mounts": {"data_root": {"sentinel": "media"}}}))
    step2(rt, fx, doc)
    mounts = rt.settings.paths.mounts
    assert mounts["data_root"].model_dump(mode="json", exclude_none=True) == {
        "policy": "required_external", "identity": {"fstype": "nfs4", "source": NAS}, "sentinel": "media"}  # fmt: skip
    assert all(records.get_app(rt.db, a["app_id"]) is None for a in doc["plan"]["apps"])


def test_declined_keeps_the_legacy_path(rt, fx, tmp_path):
    doc = dry(fx, tmp_path)
    step2(rt, fx, doc)
    assert dict(rt.settings.paths.mounts) == {}


# ------------------------------------------------------------------ the render


def plex_render(mounts, app="plex"):
    settings = Settings.model_validate({
        "paths": {"config_root": "/srv/cs/config", "data_root": "/srv/cs/data", "mounts": mounts},
        "network": {"v4_subnet": "172.30.0.0/24", "v4_gateway": "172.30.0.1", "v6_subnet": "2001:db8:30::/64", "v6_gateway": "2001:db8:30::1"},
        "edge": {"domain": "example.com"},
    })  # fmt: skip
    m = load_manifest(BUNDLED / app / "app.yml")
    ctx = RenderContext(settings=settings, state=StatePaths(PurePosixPath("/var/lib/stackhull")),
                        digests={k: "sha256:" + "ab" * 32 for k in m.all_containers}, rev=1, options={},
                        exposure="lan", binds=desired_binds(m, {}, "lan", settings))  # fmt: skip
    return render_app(m, ctx, load_templates(app)).compose_yaml


def services(text):
    return yaml.safe_load(text)["services"]


TRANSCODE = {"app:plex:main:/transcode": {"policy": "required_external", "identity": {"fstype": "tmpfs"}}}


def test_a_required_plex_scratch_bind_holds_only_plex():
    assert all(s["restart"] == "no" for s in services(plex_render(TRANSCODE)).values())
    for other in ("heimdall", "sonarr"):
        assert all(s["restart"] == "unless-stopped" for s in services(plex_render(TRANSCODE, other)).values())


def test_no_declarations_render_byte_identically():
    assert plex_render({}) == plex_render({"app:sonarr:main:/config": {"policy": "optional_external"}})
    assert all(s["restart"] == "unless-stopped" for s in services(plex_render({})).values())


# ------------------------------------------------------------------ the guard blocker


def guard_env(fx, guards):
    led = SimpleNamespace(items=[])
    led.add_checklist = led.items.append
    return SimpleNamespace(plan={"mounts": {"foreign_guards": guards}}, host=SimpleNamespace(run=fx.fake_run()),
                           ctx=Ctx(), ledger=led)  # fmt: skip


def test_an_active_named_guard_blocks_and_only_prints_the_command(fx):
    set_guards(fx, {"media-mount-guard.service": "active", "mnt-example-wait.service": "inactive"})
    env = guard_env(fx, ["media-mount-guard.service", "mnt-example-wait.service"])
    with pytest.raises(StepError) as exc:
        mount_policy.require_guards_off(env)
    assert exc.value.code == "foreign_guard_active"
    assert "systemctl disable --now media-mount-guard.service" in str(exc.value)
    assert env.ledger.items == ["run `systemctl disable --now media-mount-guard.service` before the cutover"]
    assert [a[:2] for a in fx.ran] == [["systemctl", "show"]] * 2


def test_an_unreadable_guard_fails_closed(fx):
    with pytest.raises(StepError):
        mount_policy.require_guards_off(guard_env(fx, ["media-mount-guard.service"]))


def test_inactive_guards_and_no_guards_pass(fx):
    set_guards(fx, {"media-mount-guard.service": "inactive", "mnt-example-wait.service": "failed"})
    mount_policy.require_guards_off(guard_env(fx, ["media-mount-guard.service", "mnt-example-wait.service"]))
    mount_policy.require_guards_off(SimpleNamespace(plan={}, host=None))


def test_cutover_blocks_before_any_v1_stop_or_new_container(life, tmp_path, monkeypatch):
    from _cutover_helpers import build_world

    x = build_world(life, tmp_path, monkeypatch)
    ran = []
    x.env.host.run = lambda argv, **_: ran.append(argv) or (0, "ActiveState=active\n")
    x.env.plan["mounts"] = {"foreign_guards": ["media-mount-guard.service"]}
    with pytest.raises(StepError):
        cutover.cutover(x.env, x.app)
    assert x.docker.calls == [] or not {"v1_stop", "compose_up", "v1_scoped_up_no_deps"} & {c.method for c in x.docker.calls}
    assert ran == [["systemctl", "show", "media-mount-guard.service", "--property=ActiveState"]]


# ------------------------------------------------------------------ host units stay the operator's


def test_finalize_leaves_the_operators_wait_and_bind_units_untouched(life, tmp_path, monkeypatch):
    from test_migrate_finalize import Ctx as FinCtx
    from test_migrate_finalize import fin

    from stackhull.core.unit import UNIT_NAME
    from _cutover_helpers import build_world

    w = build_world(life, tmp_path, monkeypatch)
    w.ctx = w.env.ctx = FinCtx(w.rt)
    w.sd = []
    w.env.systemd = Systemd(run=lambda argv: w.sd.append(argv) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    w.units, w.links, w.toml = tmp_path / "units", tmp_path / "bin", tmp_path / "cs.toml"
    w.units.mkdir(), w.links.mkdir()
    for name in ("cognitivesystems-update.service", "cognitivesystems-update.timer", UNIT_NAME, *GUARDS):
        (w.units / name).write_text(f"[Unit]\nDescription={name}\n", encoding="utf-8")
    plan = w.env.report["plan"]
    plan["units"] = [{"name": "cognitivesystems-update.service"}, {"name": "cognitivesystems-update.timer"}, {"name": UNIT_NAME}]
    plan["install_layout"] = {"kind": "pipx", "venv": "/root/.local/share/pipx/venvs/cognitivesystems", "links": []}
    plan["mounts"] = {"declarations": {}, "foreign_guards": list(GUARDS)}
    w.argv, w.backups = [], []
    w.seams = SimpleNamespace(backup=lambda e: w.backups.append(1), probes=None, free_bytes=None, qbit_login=None)
    (w.led.run_dir / "v1" / "compose").mkdir(parents=True, exist_ok=True)
    w.led.set_state("applied")
    w.env.host = SimpleNamespace(which=lambda n: "/usr/bin/" + n if n in ("pipx", "cognitivesystems") else None,
                                 manager_dirs=("/opt/stackhull",))  # fmt: skip
    fin(w)
    for name in GUARDS:
        assert (w.units / name).read_text(encoding="utf-8") == f"[Unit]\nDescription={name}\n"
    touched = [a for a in [*w.sd, *w.argv] if set(map(str, a)) & set(GUARDS)]
    assert touched == []
    assert not (w.units / "cognitivesystems-update.timer").exists()  # the recorded v1 units do go


def test_the_freeze_and_its_undo_name_only_the_recorded_v1_units(rt, fx, tmp_path):
    """Step 1 is the only step that drives systemd before finalize; it never names a guard."""
    from test_migrate_steps import DASH, UNITS, Sd

    from stackhull.migrate.steps import s01_freeze as S1

    doc = dry(fx, tmp_path, answers(tmp_path, {"foreign_guards": list(GUARDS)}))
    doc["plan"]["units"], doc["plan"]["dashboard"] = UNITS, {"kind": "unit", "unit": DASH}
    sd = Sd(active=[u["name"] for u in UNITS])
    env = Env(rt, Ctx(), doc, Ledger.create(rt.paths.root, doc["id"]), Systemd(run=sd), fx.env, Seams())
    S1.do(env)
    S1.undo(env)
    assert sd.calls and all(c[-1].startswith("cognitivesystems") for c in sd.calls)


def test_no_production_code_runs_a_mutating_systemctl_verb_on_a_named_guard():
    """The only argv the guard code builds is ``systemctl show``; ``disable`` appears only in printed text."""
    src = Path(mount_policy.__file__).read_text(encoding="utf-8")
    assert src.count('["systemctl"') == 1 and '["systemctl", "show", unit, "--property=ActiveState"]' in src
    assert '"systemctl disable --now "' in src


# ------------------------------------------------------------------ WP-69 carry items


def test_s10_undo_recreates_with_the_snapshot_env_file(life, tmp_path, monkeypatch):
    from _edge_helpers import edge_world

    from stackhull.migrate.steps import s10_removals

    x = edge_world(life, tmp_path, monkeypatch)
    snap = x.env.ledger.run_dir / "v1"
    index = json.loads((snap / "index.json").read_text("utf-8"))
    (snap / "compose").mkdir(parents=True, exist_ok=True)
    (snap / "compose" / "env-01.env").write_text("PUID=1000\n", encoding="utf-8")
    (snap / "index.json").write_text(json.dumps({**index, "env_files": {"/srv/v1/stack": "env-01.env"}}), encoding="utf-8")
    s10_removals.do(x.env)
    s10_removals.undo(x.env)
    ups = [c for c in x.docker.calls[x.mark:] if c.method == "v1_scoped_up_no_deps"]
    assert len(ups) == 2 and all(c.args["env_file"] == str(snap / "compose" / "env-01.env") for c in ups)


@pytest.mark.parametrize("module", ["stackhull.migrate.cutover", "stackhull.migrate.steps.s07b_ownership"])
def test_cutover_and_s07b_import_alone(module):
    src = str(Path(__file__).parents[2] / "src")
    path = os.pathsep.join([src, *(p for p in sys.path if p)])  # the child sees exactly the parent's import path
    res = subprocess.run([sys.executable, "-c", f"import {module}"], env={**os.environ, "PYTHONPATH": path},
                         capture_output=True, text=True, timeout=120, check=False)  # fmt: skip
    assert res.returncode == 0, res.stderr[-2000:]
