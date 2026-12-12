"""The v1 dry-run reads a drifted live host faithfully.

The drift fixture (``build_v1(drift=True)``) differs from what v1 would render: watchtower labels,
a labels-less certdumper, an htpasswd with another salt, a Vaultwarden ``ADMIN_TOKEN`` hash that
state does not hold, an unused compose file and a legacy dir. The live files are the truth.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

import pytest
from v1_fixture import _FAST_ARGON2, add_app, build_v1, set_units

from stackhull.apps.registry import Registry
from stackhull.docker.controller import Docker
from stackhull.migrate import cutover, v1_probes
from stackhull.migrate.dryrun import Probes, render_text, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.snapshot import take_snapshot

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes are not enforced on Windows")
WDIR = "com.docker.compose.project.working_dir"


def go(fx, tmp_path):
    return run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
                       state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip


def sec(rep, n):
    return rep.sections[n - 1]


def codes(rep):
    return {b["code"] for b in rep.blockers}


def tree(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def secrets_of(fx) -> list[str]:
    token = fx.drift["admin_token_hash"]
    return [*fx.canaries.all, token, token.replace("$", "$$"), fx.state["passwords"]["container_service"]]


@pytest.fixture
def fx(tmp_path):
    return build_v1(tmp_path, drift=True)


# ---------------------------------------------------------------- the whole report


def test_the_dry_run_is_ok_on_the_drift_fixture(fx, tmp_path):
    rep = go(fx, tmp_path)
    assert rep.blockers == []
    assert all(s.error is None for s in rep.sections)
    assert sec(rep, 6).data["vaultwarden_admin_token"] == "match"
    assert "vaultwarden" in rep.plan.order


def test_no_secret_reaches_text_json_or_logs(fx, tmp_path, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    rep = go(fx, tmp_path)
    text = "\n".join(render_text(rep.to_dict()))
    print(text)
    blob = "\n".join([text, json.dumps(rep.to_dict(), default=str), caplog.text, *capsys.readouterr()])
    leaked = [c for c in secrets_of(fx) if c in blob]
    assert leaked == [], f"{len(leaked)} secret values leaked"  # the count only, never the value
    assert "ADMIN_TOKEN: match" in text


# ---------------------------------------------------------------- the snapshot and rollback


def snapshot(fx, tmp_path):
    plan = go(fx, tmp_path).to_dict()["plan"]
    before = tree(fx.root)
    run = tmp_path / "run"
    run.mkdir()
    logs: list[str] = []
    idx = take_snapshot(plan, run, docker=fx.docker, registry=Registry.load(), log=logs.append)
    return plan, idx, run / "v1", before, logs


def test_snapshot_holds_byte_identical_compose_and_env_copies(fx, tmp_path):
    plan, idx, root, before, logs = snapshot(fx, tmp_path)
    index = json.loads((root / "index.json").read_text("utf-8"))
    assert index["env_files"] == idx.env_files and idx.env_files
    wdirs = {e["compose_working_dir"] for a in plan["apps"] for e in (a, *a["sidecars"])}
    wdirs |= {r["compose_working_dir"] for r in plan["removals"]["containers"]}  # rollback recreates them
    assert set(idx.env_files) == wdirs
    for wdir, name in idx.env_files.items():
        assert (root / "compose" / name).read_bytes() == Path(wdir, ".env").read_bytes()
    vw = next(a for a in plan["apps"] if a["app_id"] == "vaultwarden")
    assert b"ADMIN_TOKEN=" in (root / "compose" / idx.env_files[vw["compose_working_dir"]]).read_bytes()
    assert set(idx.compose_sources) == set(idx.compose)  # each copy names its v1 file
    for name in idx.compose:
        src = Path(idx.compose_sources[name])
        assert src.name == name.split("-", 1)[1] and (root / "compose" / name).read_bytes() == src.read_bytes()
    assert tree(fx.root) == before  # v1 is only read
    assert not any(c in "\n".join(logs) for c in secrets_of(fx))


@posix_only
def test_snapshot_env_copies_are_0600(fx, tmp_path):
    _, idx, root, _, _ = snapshot(fx, tmp_path)
    for name in idx.env_files.values():
        assert (root / "compose" / name).stat().st_mode & 0o777 == 0o600


def test_unused_compose_files_are_never_snapshotted(fx, tmp_path):
    _, idx, root, _, _ = snapshot(fx, tmp_path)
    copies = b"".join(p.read_bytes() for p in (root / "compose").iterdir())
    assert b"example.com/sonarr:0" not in copies and b"example.com/byparr:0" not in copies
    assert not any("master" in n for n in idx.compose)


def test_rollback_finds_the_snapshot_env_after_the_live_one_changes(fx, tmp_path):
    plan, idx, root, _, _ = snapshot(fx, tmp_path)
    vw = next(a for a in plan["apps"] if a["app_id"] == "vaultwarden")
    live = Path(vw["compose_working_dir"], ".env")
    want = live.read_bytes()
    live.write_text("PUID=1000\n", encoding="utf-8")  # a later re-render dropped ADMIN_TOKEN
    got = cutover.snapshot_env_file(root, vw["compose_working_dir"])
    assert got is not None and got.parent == root / "compose" and got.read_bytes() == want
    assert cutover.snapshot_env_file(root, "/nowhere") is None
    assert cutover.snapshot_env_file(tmp_path / "missing", vw["compose_working_dir"]) is None


def test_restore_passes_the_snapshot_env_file(life, tmp_path, monkeypatch):
    from _cutover_helpers import build_world

    x = build_world(life, tmp_path, monkeypatch, sidecar=True, health=500)
    snap = x.led.run_dir / "v1"
    index = json.loads((snap / "index.json").read_text("utf-8"))
    (snap / "compose" / "env-01.env").write_text("PUID=1000\n", encoding="utf-8")
    (snap / "index.json").write_text(json.dumps({**index, "env_files": {"/srv/v1/stack": "env-01.env"}}), encoding="utf-8")
    monkeypatch.setattr("stackhull.lifecycle.health.time.sleep", lambda s: None, raising=False)
    with pytest.raises(Exception):  # noqa: B017 - the gate error type is not part of this test
        cutover.cutover(x.env, x.app)
    ups = [c for c in x.docker.calls if c.method == "v1_scoped_up_no_deps"]
    assert ups and all(c.args["env_file"] == str(snap / "compose" / "env-01.env") for c in ups)


def test_v1_scoped_up_argv_carries_the_env_file(tmp_path, monkeypatch):
    g = Docker.run_oneshot.__globals__
    seen = []

    def spawn(argv, env, timeout, on_line=None, collect=None):
        seen.append(argv)
        return g["ComposeResult"](True, 0, (), 0.0)

    monkeypatch.setitem(g, "_spawn", spawn)
    f = tmp_path / "compose.yml"
    f.write_text("services:\n  web: {image: example.com/web}\n", encoding="utf-8")
    e = tmp_path / "env-01.env"
    d = Docker(client=object(), docker_bin=os.path.abspath("docker"))
    assert d.v1_scoped_up_no_deps("web", compose_file=f, project_dir=tmp_path, env_file=e).ok
    (argv,) = seen
    assert argv[1:] == [
        "compose", "--ansi", "never", "--project-name", "cognitivesystems", "--project-directory", str(tmp_path),
        "--file", str(f), "--env-file", str(e), "up", "-d", "--no-deps", "--pull", "never", "web",
    ]  # fmt: skip


# ---------------------------------------------------------------- secret provenance


def test_the_report_prints_the_winning_v1_key_and_shared_fallback(fx, tmp_path):
    rep = go(fx, tmp_path)
    s6 = sec(rep, 6)
    assert "cloudflare.dns_token: from cf_dns_token" in s6.lines
    assert "vaultwarden.admin_token: from passwords.container_service" in s6.lines
    assert "vaultwarden.admin_token" in s6.data["shared_fallback"]
    assert any(w.startswith("shared_fallback: vaultwarden.admin_token") for w in s6.warnings)
    assert not any(w.startswith("shared_fallback: cloudflare") for w in s6.warnings)


def test_a_service_key_wins_over_the_shared_default(fx, tmp_path):
    fx.state["passwords"]["svc"]["vaultwarden"] = fx.canaries()
    fx.rewrite_state()
    rep = go(fx, tmp_path)
    assert "vaultwarden.admin_token: from passwords.svc.vaultwarden" in sec(rep, 6).lines
    assert "vaultwarden.admin_token" not in sec(rep, 6).data["shared_fallback"]
    # the live hash was made from the shared default, so the token to import no longer matches it
    assert sec(rep, 6).data["vaultwarden_admin_token"] == "mismatch"


@pytest.mark.parametrize(("dotenv", "plain", "want"), [
    ("ADMIN_TOKEN='{h}'", "right", "match"),
    ("ADMIN_TOKEN={h}", "wrong", "mismatch"),
    ("ADMIN_TOKEN={h}", None, "mismatch"),
    ("ADMIN_TOKEN=$argon2id$broken", "right", "mismatch"),
    ("PUID=1000", "right", "absent"),
    ("ADMIN_TOKEN=", "right", "absent"),
    (None, "right", "absent"),
    ("ADMIN_TOKEN=CANARY-plain-token", "right", "plaintext"),
])  # fmt: skip
def test_the_probe_has_four_outcomes(dotenv, plain, want):
    h = _FAST_ARGON2.hash("right").replace("$", "$$")
    text = dotenv.format(h=h) if dotenv else None
    secret = v1_probes.Secret("t", plain) if plain else None
    assert v1_probes.vaultwarden_admin_token(text, secret) == want


def _set_live_token(fx, line: str) -> None:
    env = fx.drift["vaultwarden_env"]
    keep = [ln for ln in env.read_text("utf-8").splitlines() if not ln.startswith("ADMIN_TOKEN")]
    env.write_text("\n".join([*keep, line, ""]), encoding="utf-8")


def test_a_mismatch_is_a_blocker_without_the_value(fx, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    other = _FAST_ARGON2.hash(fx.canaries())
    fx.canaries.all.append(other)
    _set_live_token(fx, f"ADMIN_TOKEN={other}")
    rep = go(fx, tmp_path)
    assert "vaultwarden_admin_token" in codes(rep)
    assert sec(rep, 6).data["vaultwarden_admin_token"] == "mismatch" and sec(rep, 6).status == "fail"
    blob = "\n".join([*render_text(rep.to_dict()), json.dumps(rep.to_dict(), default=str), caplog.text])
    assert not [c for c in secrets_of(fx) if c in blob]


def test_a_plaintext_token_is_a_warning_and_absent_is_quiet(fx, tmp_path):
    plain = fx.canaries()
    _set_live_token(fx, f"ADMIN_TOKEN={plain}")
    rep = go(fx, tmp_path)
    assert rep.blockers == [] and sec(rep, 6).data["vaultwarden_admin_token"] == "plaintext"
    assert any("plaintext" in w for w in sec(rep, 6).warnings)
    assert plain not in "\n".join(render_text(rep.to_dict())) + json.dumps(rep.to_dict(), default=str)
    _set_live_token(fx, "")
    rep = go(fx, tmp_path)
    assert rep.blockers == [] and sec(rep, 6).data["vaultwarden_admin_token"] == "absent"


def test_the_admin_config_checklist_item_is_kept():
    assert any("admin-config-json" in str(getattr(c, "id", c)) for c in Registry.load().get("vaultwarden").checklist)


# ---------------------------------------------------------------- dormant and catalog-less records


def _install(fx, *keys: str) -> None:
    fx.state["installed"] |= {k: {} for k in keys}
    fx.rewrite_state()


def test_dormant_and_unknown_records(fx, tmp_path):
    _install(fx, "private/watchtower", "openwebui")
    rep = go(fx, tmp_path)
    rows = {(r["record"], r["kind"]): r["containers"] for r in sec(rep, 2).data["records"]}
    assert rows == {("private/watchtower", "dormant"): 0, ("private/watchtower", "unknown_record"): 0,
                    ("openwebui", "dormant"): 0}  # fmt: skip
    assert rep.plan.removals["records"] == sec(rep, 2).data["records"]
    assert rep.blockers == []
    assert not {"watchtower", "openwebui"} & {a["app_id"] for a in rep.plan.apps}  # nothing is rendered
    assert any(ln.startswith("state records with nothing to migrate") and "openwebui (dormant)" in ln for ln in sec(rep, 9).lines)


def test_an_unknown_record_with_its_container(fx, tmp_path):
    _install(fx, "private/watchtower")
    add_app(fx, "Watchtower")
    rep = go(fx, tmp_path)
    rows = [(r["record"], r["kind"], r["containers"]) for r in sec(rep, 2).data["records"]]
    assert rows == [("private/watchtower", "unknown_record", 1)]
    assert "Watchtower" in [c["container"] for c in rep.plan.removals["containers"]]  # out of set
    assert rep.blockers == []


# ---------------------------------------------------------------- unmanaged leftovers and layout


def test_unmanaged_leftovers_are_listed(fx, tmp_path):
    rep = go(fx, tmp_path)
    left = sec(rep, 9).data["unmanaged_leftovers"]
    assert left == sorted(os.path.realpath(p).replace("\\", "/") for p in
                          (fx.drift["unused"], fx.drift["legacy"] / "docker-compose.yml"))  # fmt: skip
    assert any(ln.startswith("unmanaged compose files") for ln in sec(rep, 9).lines)
    used = {f for a in rep.plan.apps for e in (a, *a["sidecars"]) for f in e["compose_files"]}
    assert not {str(fx.drift["unused"]), str(fx.drift["legacy"] / "docker-compose.yml")} & used
    assert rep.blockers == []


def test_a_v1_project_outside_install_root_is_a_blocker(fx, tmp_path):
    add_app(fx, "Radarr", workdir=fx.root / "elsewhere" / "Radarr")
    rep = go(fx, tmp_path)
    assert "v1_outside_install_root" in codes(rep)
    assert sec(rep, 9).data["outside_install_root"] == ["Radarr"] and sec(rep, 9).status == "fail"


def test_a_case_folded_config_dir_is_a_warning(fx, tmp_path):
    rep = go(fx, tmp_path)
    assert sec(rep, 9).data["case_fold"] == [{"app": "vaultwarden", "new": "Vaultwarden", "existing": ["VaultWarden"]}]
    assert any("differs only in case" in w for w in sec(rep, 9).warnings)
    assert rep.blockers == []


# ---------------------------------------------------------------- the v1 updater


def test_the_v1_updater_state_is_shown_and_never_blocks(fx, tmp_path):
    set_units(fx, {"cognitivesystems-update.service": ("failed", "static"),
                   "cognitivesystems-update.timer": ("inactive", "disabled")})  # fmt: skip
    rep = go(fx, tmp_path)
    rows = {u["name"]: (u["active"], u["enabled"]) for u in sec(rep, 2).data["v1_updater"]}
    assert rows == {"cognitivesystems-update.service": ("failed", "static"),
                    "cognitivesystems-update.timer": ("inactive", "disabled")}  # fmt: skip
    text = "\n".join(render_text(rep.to_dict()))
    assert "v1 updater cognitivesystems-update.service: failed" in text
    assert "v1 updater cognitivesystems-update.timer: inactive, disabled" in text
    assert rep.blockers == []
    verbs = {argv[1] for argv in fx.ran if argv[:1] == ["systemctl"]}
    assert verbs <= {"cat", "show", "list-units", "list-timers", "list-unit-files", "is-active", "is-enabled"}


def test_the_live_drift_is_read_not_rewritten(fx, tmp_path):
    before = tree(fx.root)
    go(fx, tmp_path)
    assert tree(fx.root) == before
    vw = fx.docker.containers["Vaultwarden"]
    assert vw.labels[WDIR].endswith("Vaultwarden")
