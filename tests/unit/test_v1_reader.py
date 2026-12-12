"""The v1 reader: discovery, state parsing, units, dashboard, layout, acme."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from v1_fixture import build_v1

from stackhull.docker.fake import FakeDocker
from stackhull.migrate import v1_reader
from stackhull.migrate.readonly import ReadOnlyDocker
from stackhull.migrate.v1_reader import (
    SECRET_MAP,
    SecretRow,
    detect_v1,
    discover_state,
    docker_registry_hosts,
    env_key_names,
    find_acme,
    read_acme,
    read_v1,
    secret_plan,
)


def codes(snap):
    return [b["code"] for b in snap.blockers]


def test_discovery_order(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    flag = tmp_path / "flag.json"
    flag.write_text("{}", encoding="utf-8")
    other = tmp_path / "unit-state.json"
    other.write_text("{}", encoding="utf-8")
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (
        0,
        f"[Service]\nExecStart=/usr/bin/python3 -m cognitivesystems update --state {other} --trigger scheduled\n",
    )
    assert discover_state(flag, fx.env) == flag
    assert discover_state(None, fx.env) == other
    del fx.outputs["systemctl cat cognitivesystems-update.service"]
    assert discover_state(None, fx.env) == fx.state_path
    assert discover_state(tmp_path / "missing.json", fx.env) is None
    fx.state_path.unlink()
    assert discover_state(None, fx.env) is None


def test_allowlisted_values_and_secret_flags(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    snap = read_v1(fx.state_path, fx.env)
    assert snap.blockers == [] and snap.schema_version == 7
    assert snap.values["domain"] == "example.com" and snap.values["puid"] == 1000
    assert snap.values["installed"] == ["Sonarr", "Traefik"]
    assert snap.values["registries"] == ["registry.example.com"]
    assert snap.values["update_scheduler"] == {"cadence": "daily"}
    assert snap.values["site"]["network"]["trusted_proxy_cidrs"] == [
        "172.30.0.0/24",
        "2001:db8:30::/80",
    ]
    assert snap.secret_flags["cf_dns_token"] is True
    assert snap.secret_flags["passwords.svc.private/sonarr"] is True
    assert snap.secret_flags["api_keys.crossseed"] is True
    assert snap.unknown_keys == []
    assert not any(
        c in json.dumps([snap.values, snap.secret_flags]) for c in fx.canaries.all
    )


def test_unknown_key_is_name_only_and_warns(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    fx.state["mystery"] = {"inner": "CANARY-X"}
    fx.rewrite_state()
    snap = read_v1(fx.state_path, fx.env)
    assert snap.unknown_keys == ["mystery"]
    assert snap.secret_flags["mystery.inner"] is True
    assert any("mystery" in w for w in snap.warnings)
    assert "CANARY-X" not in repr(snap)


def test_schema_mismatch_is_a_blocker(tmp_path):
    fx = build_v1(tmp_path, schema=6, containers=False)
    assert "v1_schema" in codes(read_v1(fx.state_path, fx.env))


def test_unreadable_state_raises_without_content(tmp_path):
    bad = tmp_path / "s.json"
    bad.write_text("{not json CANARY-Z", encoding="utf-8")
    with pytest.raises(ValueError) as err:
        read_v1(bad)
    assert "CANARY-Z" not in str(err.value)


@pytest.mark.parametrize("rel", ["mgr", "mgr/sub", ""])
def test_state_root_collision(tmp_path, rel):
    fx = build_v1(tmp_path, containers=False)
    mgr = tmp_path / "v1" / "mgr"
    state = (
        mgr / "sub" / "state.json"
        if rel == "mgr/sub"
        else (mgr / "state.json" if rel else fx.root)
    )
    if rel:
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps({"schema_version": 7}), encoding="utf-8")
    else:  # the state root contains the manager dir
        state = fx.root / "state.json"
        state.write_text(json.dumps({"schema_version": 7}), encoding="utf-8")
        mgr.mkdir(exist_ok=True)
    assert "state_root_collision" in codes(read_v1(state, fx.env))


def test_default_path_is_no_collision(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    assert "state_root_collision" not in codes(read_v1(fx.state_path, fx.env))
    real = replace(fx.env, manager_dirs=v1_reader.MANAGER_DIRS)
    assert "state_root_collision" not in codes(read_v1(fx.state_path, real))


def test_env_keys_and_docker_config(tmp_path):
    fx = build_v1(tmp_path)
    wd = Path(
        fx.docker.inspect_container("Sonarr")["Config"]["Labels"][
            "com.docker.compose.project.working_dir"
        ]
    )
    names = env_key_names(wd)
    assert names == ["PUID", "TOKEN_SONARR"] and env_key_names(tmp_path / "none") == []
    assert docker_registry_hosts(fx.env) == (["registry.example.com"], False)
    cfg = fx.root / "dockercfg.json"
    cfg.write_text(json.dumps({"auths": {}, "credsStore": "pass"}), encoding="utf-8")
    assert docker_registry_hosts(fx.env) == ([], True)
    cfg.unlink()
    assert docker_registry_hosts(fx.env) == ([], False)


def test_acme_reads_certificate_only(tmp_path, monkeypatch):
    fx = build_v1(tmp_path)
    decoded = []
    real = base64.b64decode
    monkeypatch.setattr(
        v1_reader.base64,
        "b64decode",
        lambda v, *a, **k: decoded.append(v) or real(v, *a, **k),
    )
    mounts = fx.docker.inspect_container("Traefik")["Mounts"]
    path = find_acme(mounts)
    assert path.name == "lets_encrypt_ssl.json"
    (cert,) = read_acme(path)
    assert (
        cert["main"] == "example.com"
        and cert["sans"] == ["*.example.com"]
        and cert["staging"] is False
    )
    assert cert["resolver"] == "le" and cert["not_after"].startswith("20")
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert decoded == [doc["le"]["Certificates"][0]["certificate"]]
    assert not any(c in json.dumps(cert) for c in fx.canaries.all)


def test_find_acme_in_a_mounted_dir(tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    (d / "acme.json").write_text("{}", encoding="utf-8")
    assert find_acme([{"Source": str(d)}]) == d / "acme.json"
    assert find_acme([{"Source": str(tmp_path / "none")}]) is None


SS_UNIT = 'LISTEN 0 128 127.0.0.1:8800 0.0.0.0:* users:(("python3",pid=4242,fd=5))\n'


def _proc(fx, pid, text):
    d = fx.root / "proc" / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "cgroup").write_text(text, encoding="utf-8")


def test_dashboard_unit_process_none(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    assert v1_reader.dashboard(fx.env) == {"kind": "none"}
    fx.outputs["ss -Htlnp"] = (0, SS_UNIT)
    _proc(fx, 4242, "0::/system.slice/cognitivesystems-web.service\n")
    assert v1_reader.dashboard(fx.env) == {
        "kind": "unit",
        "unit": "cognitivesystems-web.service",
    }
    _proc(fx, 4242, "0::/user.slice/session-3.scope\n")
    assert v1_reader.dashboard(fx.env) == {"kind": "process", "pid": 4242}
    assert v1_reader.listeners(fx.env) == [(8800, 4242)]


def _venv(tmp_path, base, *, cfg=True, version="0.1.5"):
    v = tmp_path / base
    (v / "bin").mkdir(parents=True)
    (v / "bin" / "python").write_text("", encoding="utf-8")
    (v / "bin" / "cognitivesystems").write_text("", encoding="utf-8")
    meta = (
        v
        / "lib"
        / "python3.12"
        / "site-packages"
        / f"cognitivesystems-{version}.dist-info"
    )
    meta.mkdir(parents=True)
    (meta / "METADATA").write_text(
        f"Name: cognitivesystems\nVersion: {version}\n", encoding="utf-8"
    )
    if cfg:
        (v / "pyvenv.cfg").write_text("home = /usr\n", encoding="utf-8")
    return v


@pytest.mark.parametrize(
    "base,cfg,kind",
    [
        ("pipx/venvs/cognitivesystems", True, "pipx"),
        ("opt-venv", True, "venv"),
        ("plain", False, "other"),
    ],
)
def test_install_layout_kinds(tmp_path, base, cfg, kind):
    fx = build_v1(tmp_path, containers=False)
    v = _venv(tmp_path, base, cfg=cfg)
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (
        0,
        f"ExecStart={v / 'bin' / 'python'} -m cognitivesystems update\n",
    )
    env = replace(fx.env, bin_dirs=(v / "bin",))
    lay = v1_reader.install_layout(env)
    assert lay["kind"] == kind and lay["version"] == "0.1.5"
    assert lay["links"] == [str(v / "bin" / "cognitivesystems")] and lay["venv"] == str(
        v
    )


@pytest.mark.skipif(os.name != "posix", reason="symlinks need privileges on Windows")
def test_install_layout_venv_python_symlinked_to_base_interpreter(tmp_path):
    # pipx's bin/python links to the system interpreter; resolving it lost the venv (seen in a real-host dry run)
    fx = build_v1(tmp_path, containers=False)
    v = _venv(tmp_path, "pipx/venvs/cognitivesystems")
    base = tmp_path / "usr" / "bin" / "python3.13"
    base.parent.mkdir(parents=True)
    base.write_text("", encoding="utf-8")
    (v / "bin" / "python").unlink()
    (v / "bin" / "python").symlink_to(base)
    link = tmp_path / "local" / "bin" / "cognitivesystems"
    link.parent.mkdir(parents=True)
    link.symlink_to(v / "bin" / "cognitivesystems")
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (
        0,
        f"ExecStart={v / 'bin' / 'python'} -m cognitivesystems update\n",
    )
    lay = v1_reader.install_layout(replace(fx.env, bin_dirs=(link.parent,)))
    assert lay["kind"] == "pipx" and lay["version"] == "0.1.5"
    assert lay["venv"] == str(v) and lay["links"] == [str(link)]


@pytest.mark.skipif(os.name != "posix", reason="symlinks need privileges on Windows")
def test_install_layout_venv_behind_an_aliased_parent_dir(tmp_path):
    # ExecStart names the venv through an alias (/home -> /var/home); the shim resolves to the real
    # path: both must land on one venv or the link is dropped
    fx = build_v1(tmp_path, containers=False)
    v = _venv(tmp_path, "real/pipx/venvs/cognitivesystems")
    (tmp_path / "alias").symlink_to(tmp_path / "real")
    via = tmp_path / "alias" / "pipx" / "venvs" / "cognitivesystems"
    link = tmp_path / "local" / "bin" / "cognitivesystems"
    link.parent.mkdir(parents=True)
    link.symlink_to(v / "bin" / "cognitivesystems")
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (
        0,
        f"ExecStart={via / 'bin' / 'python'} -m cognitivesystems update\n",
    )
    lay = v1_reader.install_layout(replace(fx.env, bin_dirs=(link.parent,)))
    assert lay["venv"] == os.path.realpath(v) and lay["links"] == [str(link)]


def test_install_layout_skips_the_managers_own_install(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    v = _venv(tmp_path, "v1/mgr/venv")
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (
        0,
        f"ExecStart={v / 'bin' / 'python'} -m x\n",
    )
    assert v1_reader.install_layout(fx.env)["venv"] is None


def test_install_layout_falls_back_to_path_lookup(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    v = _venv(tmp_path, "viapath")
    del fx.outputs["systemctl cat cognitivesystems-update.service"]
    env = replace(fx.env, which=lambda _: str(v / "bin" / "cognitivesystems"))
    assert v1_reader.install_layout(env)["version"] == "0.1.5"


def test_units_listing_finds_a_disabled_timer_through_its_unit_file(tmp_path):
    """Host B's disabled, unreferenced timer and its static service are not loaded units."""
    fx = build_v1(tmp_path, containers=False)
    fx.outputs["systemctl list-units --all --plain --no-legend cognitivesystems*"] = (
        0, "cognitivesystems.service loaded active running x\n",
    )
    fx.outputs["systemctl list-timers --all --plain --no-legend cognitivesystems*"] = (0, "")
    fx.outputs["systemctl list-unit-files --plain --no-legend cognitivesystems*"] = (
        0,
        "cognitivesystems-update.service static -\ncognitivesystems-update.timer disabled enabled\n"
        "cognitivesystems.service enabled enabled\ncognitivesystems-job@.service static -\n",
    )
    for name, (a, e) in {"cognitivesystems-update.service": ("inactive", "static"),
                         "cognitivesystems-update.timer": ("inactive", "disabled")}.items():  # fmt: skip
        fx.outputs[f"systemctl show {name} --property=ActiveState,UnitFileState"] = (
            0, f"ActiveState={a}\nUnitFileState={e}\n",
        )
    units = {u["name"]: (u["active"], u["enabled"]) for u in v1_reader.read_units(fx.env)}
    assert units == {
        "cognitivesystems-update.service": ("inactive", "static"),
        "cognitivesystems-update.timer": ("inactive", "disabled"),
        "cognitivesystems.service": ("unknown", "unknown"),
    }  # the template unit file is not a unit


def test_units_listing(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    fx.outputs["systemctl list-units --all --plain --no-legend cognitivesystems*"] = (
        0,
        "cognitivesystems-update.service loaded inactive dead x\n",
    )
    fx.outputs["systemctl list-timers --all --plain --no-legend cognitivesystems*"] = (
        0,
        "Mon 2026 1h Sun 2026 2h ago cognitivesystems-update.timer cognitivesystems-update.service\n",
    )
    fx.outputs[
        "systemctl show cognitivesystems-update.timer --property=ActiveState,UnitFileState"
    ] = (0, "ActiveState=active\nUnitFileState=enabled\n")
    units = v1_reader.read_units(fx.env)
    assert [u["name"] for u in units] == [
        "cognitivesystems-update.service",
        "cognitivesystems-update.timer",
    ]
    assert units[1] == {
        "name": "cognitivesystems-update.timer",
        "active": "active",
        "enabled": "enabled",
    }
    assert units[0]["active"] == "unknown"


def test_detect_v1_three_signals_and_clean_host(tmp_path):
    fx = build_v1(tmp_path, containers=False)
    clean = replace(fx.env, run=lambda *a, **k: None, home=tmp_path / "nohome")
    assert detect_v1(ReadOnlyDocker(FakeDocker()), clean) is None
    assert detect_v1(None, clean) is None
    assert (
        detect_v1(None, replace(clean, home=fx.home)).state_path == fx.state_path
    )  # default state
    unit = replace(
        clean,
        run=lambda argv, **k: (
            (0, "ExecStart=/x/python -m a\n") if argv[1] == "cat" else None
        ),
    )
    assert detect_v1(None, unit) is not None  # update unit
    full = build_v1(tmp_path / "b")
    got = detect_v1(ReadOnlyDocker(full.docker), replace(clean))
    assert got is not None and got.project_present is True  # compose project label


def test_secret_map_rows():
    assert [r.new_name for r in SECRET_MAP] == [
        "cloudflare.dns_token",
        "crossseed.api_key",
        "wg-easy.password",
        "portainer.admin_password",
        "paperless.admin_password",
        "code-server.password",
        "vaultwarden.admin_token",
        "sftpgo.admin_password",
    ]
    rows = (
        SecretRow(
            "x.pw",
            (
                "passwords.svc.private/x",
                "passwords.svc.x",
                "passwords.container_service",
            ),
        ),
    )
    assert secret_plan(
        {"passwords.svc.x": True, "passwords.container_service": True}, rows
    ) == [{"v1_key": "passwords.svc.x", "new_name": "x.pw", "present": True}]
    assert secret_plan({}, rows)[0] == {
        "v1_key": "passwords.svc.private/x",
        "new_name": "x.pw",
        "present": False,
    }
    plan = secret_plan({"cf_dns_token": True})
    assert len(plan) == 8 and plan[0]["present"] is True and plan[1]["present"] is False
    assert not any("derived" in r.new_name for r in SECRET_MAP)


# ---------------------------------------------------------------- retired_v1 (a finalized migration's leftover)


def _ledger(root, name, state, state_root=..., version=1):
    run = root / "migration" / name
    run.mkdir(parents=True)
    facts = {} if state_root is ... else {"finalize": {"state_root": state_root}}
    (run / "ledger.json").write_text(
        json.dumps({"version": version, "run_id": name, "state": state, "facts": facts}), encoding="utf-8"
    )
    return run


def _leftover(tmp_path):
    """A v1 host with only its state file left: no update unit (systemctl ran and said so), no containers."""
    fx = build_v1(tmp_path, containers=False)
    fx.outputs.clear()
    fx.outputs["systemctl cat cognitivesystems-update.service"] = (1, "")
    v1 = detect_v1(FakeDocker(), fx.env)
    assert v1 is not None and v1.state_path == fx.state_path and not v1.project_present
    return fx, v1


def _finalized(tmp_path, fx, root="mgr", name="20260101T000000Z-aaaa"):
    return _ledger(tmp_path / root, name, "finalized", str(fx.state_path.parent))


def test_a_finalized_ledger_retires_the_leftover(tmp_path):
    fx, v1 = _leftover(tmp_path)
    run = _finalized(tmp_path, fx)
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "nope", tmp_path / "mgr"]) == run


def test_the_target_host_shape_is_retired(tmp_path):
    """Finalized ledger in the default root, marker == the leftover dir, no update unit, 0 containers, and the
    predecessor product's own cognitivesystems.service still around (it must not block)."""
    fx, v1 = _leftover(tmp_path)
    v1 = replace(v1, units=[{"name": "cognitivesystems.service", "active": "active", "enabled": "enabled"}])
    run = _finalized(tmp_path, fx, root="default")
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "configured", tmp_path / "default"]) == run


@pytest.mark.parametrize("marker", [..., None, 5, ""])
def test_a_finalized_ledger_without_a_usable_marker_does_not_retire_it(tmp_path, marker):
    fx, v1 = _leftover(tmp_path)
    _ledger(tmp_path / "mgr", "20260101T000000Z-aaaa", "finalized", marker)
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


def test_the_state_file_is_never_read(tmp_path, monkeypatch):
    import builtins
    import io

    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    target = os.path.normcase(os.path.abspath(fx.state_path))

    def hits(p):
        try:
            return os.path.normcase(os.path.abspath(os.fspath(p))) == target
        except TypeError:  # a file descriptor
            return False

    def wrap(real):
        def guarded(p, *a, **k):
            if hits(p):
                raise AssertionError("the v1 state file was opened")
            return real(p, *a, **k)

        return guarded

    def wrap_method(real):
        def guarded(self, *a, **k):
            if hits(self):
                raise AssertionError("the v1 state file was read")
            return real(self, *a, **k)

        return guarded

    def boom(*a, **k):
        raise AssertionError("read_v1 must not run")

    monkeypatch.setattr(builtins, "open", wrap(builtins.open))
    monkeypatch.setattr(io, "open", wrap(io.open))
    monkeypatch.setattr(os, "open", wrap(os.open))
    monkeypatch.setattr(Path, "read_text", wrap_method(Path.read_text))
    monkeypatch.setattr(Path, "read_bytes", wrap_method(Path.read_bytes))
    monkeypatch.setattr(Path, "open", wrap_method(Path.open))
    monkeypatch.setattr(v1_reader, "read_v1", boom)
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is not None
    with pytest.raises(AssertionError):  # the guard really bites
        fx.state_path.read_text()
    with pytest.raises(AssertionError):
        open(fx.state_path, "rb")


def test_an_update_unit_keeps_it_detected(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    unit = replace(fx.env, run=lambda argv, **k: (0, "ExecStart=/x/python -m a\n") if argv[1] == "cat" else None)
    assert v1_reader.retired_v1(v1, unit, [tmp_path / "mgr"]) is None


def test_a_systemctl_that_cannot_run_fails_closed(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    timed_out = replace(fx.env, run=lambda argv, **k: None)  # run_readonly gives None for a timeout or no binary
    assert v1_reader.retired_v1(v1, timed_out, [tmp_path / "mgr"]) is None


def test_a_docker_error_fails_closed(tmp_path):
    fx, _ = _leftover(tmp_path)
    _finalized(tmp_path, fx)

    class Broken:
        def list_containers(self, *a, **k):
            raise OSError("daemon unreachable")

    v1 = detect_v1(Broken(), fx.env)
    assert v1 is not None and v1.probe_failed and not v1.project_present
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


def test_a_compose_project_keeps_it_detected(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    assert v1_reader.retired_v1(replace(v1, project_present=True), fx.env, [tmp_path / "mgr"]) is None


def test_a_ledger_for_another_state_root_does_not_retire_it(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _ledger(tmp_path / "mgr", "20260101T000000Z-aaaa", "finalized", str(tmp_path / "elsewhere"))
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


def test_a_ledger_in_one_root_only_retires_the_dir_it_finalized(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _ledger(tmp_path / "a", "20260101T000000Z-aaaa", "finalized", str(tmp_path / "other-state"))
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "a", tmp_path / "b"]) is None
    run = _finalized(tmp_path, fx, root="b")
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "a", tmp_path / "b"]) == run


def test_an_applied_but_not_finalized_ledger_does_not_retire_it(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _ledger(tmp_path / "mgr", "20260101T000000Z-aaaa", "applied", str(fx.state_path.parent))
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


def test_only_the_newest_ledger_counts(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    _ledger(tmp_path / "mgr", "20260202T000000Z-bbbb", "running")
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


@pytest.mark.parametrize("junk", ["{not json", "[]", json.dumps({"version": 99, "state": "finalized"})])
def test_a_corrupt_or_foreign_version_newest_ledger_does_not_retire_it(tmp_path, junk):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)  # an older, valid finalized ledger must not be used instead
    newer = tmp_path / "mgr" / "migration" / "20260202T000000Z-bbbb"
    newer.mkdir(parents=True)
    (newer / "ledger.json").write_text(junk, encoding="utf-8")
    assert v1_reader.retired_v1(v1, fx.env, [tmp_path / "mgr"]) is None


def test_no_state_path_or_no_v1_is_not_retired(tmp_path):
    fx, v1 = _leftover(tmp_path)
    _finalized(tmp_path, fx)
    assert v1_reader.retired_v1(None, fx.env, [tmp_path / "mgr"]) is None
    assert v1_reader.retired_v1(replace(v1, state_path=None), fx.env, [tmp_path / "mgr"]) is None
