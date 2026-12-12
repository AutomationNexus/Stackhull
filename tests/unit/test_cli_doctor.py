"""``cs doctor``, its JSON shape and the one ``--fix``."""

from __future__ import annotations

import json
import secrets
from pathlib import Path

import pytest
from _cli_helpers import CliHost

from stackhull.cli import commands
from stackhull.core.checks import CheckResult
from stackhull.net.preflight import SYSCTL_DROPIN

ACCEPT_RA = "/proc/sys/net/ipv6/conf/eth0/accept_ra"


class RaHost(CliHost):
    """An uplink configured by RA with accept_ra=1; ``sysctl -w`` flips it to 2."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.files[ACCEPT_RA] = "1\n"

    def ip_json(self, *args):
        return [] if "addr" in args else [{"dst": "default", "dev": "eth0", "protocol": "ra"}]

    def run(self, argv):
        if argv[:2] == ["sysctl", "-w"]:
            self.files[ACCEPT_RA] = "2\n"
        return super().run(argv)


def doctor_json(cli, capsys, *extra):
    code = cli.run("doctor", "--json", *extra)
    return code, json.loads(capsys.readouterr().out)


def test_doctor_lists_the_net_and_storage_checks(cli, capsys):
    cli.build()
    code, data = doctor_json(cli, capsys)
    ids = [c["id"] for c in data["checks"]]
    for prefix in ("docker.", "ipv6.", "net.", "storage."):
        assert any(i.startswith(prefix) for i in ids), prefix
    for wanted in ("docker.daemon", "ipv6.accept_ra", "net.default_network", "storage.hardlink",
                   "storage.same_device", "storage.layout"):  # fmt: skip
        assert wanted in ids
    assert code == 1  # the default network does not exist yet


ROOTFS = "22 1 0:20 / / ext4 rw shared:1 - ext4 rootfs rw\n"


def _external_data(cli, table, base):
    """A runtime whose data root is declared ``required_external`` and the host table ``table``."""
    host = CliHost()
    host.files["/proc/self/mountinfo"] = table
    rt = cli.build(host=host)
    rt.store.update(
        "paths",
        {"config_root": f"{base}/config", "data_root": f"{base}/data",
         "mounts": {"data_root": {"policy": "required_external",
                                  "identity": {"fstype": "nfs4"}}}},
        actor="operator",
    )  # fmt: skip
    return rt


def test_doctor_json_fails_the_mountpoint_check_when_the_mount_is_absent(cli, capsys):
    """Acceptance C at the CLI: a missing required mount is a FAIL in ``cs doctor --json``."""
    base = f"/srv/check-{secrets.token_hex(4)}"
    _external_data(cli, ROOTFS, base)  # only ``/`` covers base/data: a directory, not the mount
    _, data = doctor_json(cli, capsys)
    row = next(c for c in data["checks"] if c["id"] == "storage.mountpoint")
    assert row["status"] == "fail"
    assert f"{base}/data" in row["summary"] and "required_external" in row["summary"]
    assert "mount the declared filesystem there" in row["summary"]
    assert row["data"]["declared"]["data_root"]["state"] == "absent"


def test_doctor_json_passes_the_mountpoint_check_when_the_mount_matches(cli, capsys):
    base = f"/srv/check-{secrets.token_hex(4)}"
    mounted = ROOTFS + f"36 35 0:32 / {base}/data rw shared:3 - nfs4 srv.example.com:/export rw\n"
    _external_data(cli, mounted, base)
    _, data = doctor_json(cli, capsys)
    row = next(c for c in data["checks"] if c["id"] == "storage.mountpoint")
    assert row["status"] == "ok"
    assert row["data"]["declared"]["data_root"]["state"] == "matched"


def test_doctor_lists_the_os_and_state_checks(cli, capsys):
    cli.build()
    _, data = doctor_json(cli, capsys)
    ids = [c["id"] for c in data["checks"]]
    for wanted in ("os.systemd", "os.arch", "os.root", "os.kernel", "state.perms", "state.secrets"):
        assert wanted in ids


def test_doctor_json_shape(cli, capsys):
    cli.build()
    _, data = doctor_json(cli, capsys)
    assert set(data) == {"version", "checks", "summary"}
    assert set(data["checks"][0]) == {"id", "status", "summary", "hint", "data", "link"}
    counts = {s: sum(c["status"] == s for c in data["checks"]) for s in ("ok", "warn", "fail")}
    assert data["summary"] == counts


def test_doctor_text_format(cli, capsys, monkeypatch):
    cli.build()
    fake = [CheckResult("a.ok", "ok", "fine", "ignored hint"),
            CheckResult("b.warn", "warn", "careful", "do this"),
            CheckResult("c.fail", "fail", "broken", "fix that")]  # fmt: skip
    monkeypatch.setattr(commands.doctor, "run_checks", lambda ctx, phase, ids=None: fake)
    assert cli.run("doctor") == 1
    assert capsys.readouterr().out.splitlines() == [
        "ok    a.ok  fine", "warn  b.warn  careful", "      do this",
        "fail  c.fail  broken", "      fix that", "1 ok, 1 warn, 1 fail",
    ]  # fmt: skip


def test_doctor_exit_codes(cli, monkeypatch):
    cli.build()
    ok = [CheckResult("a.ok", "ok", "fine"), CheckResult("b.warn", "warn", "careful")]
    monkeypatch.setattr(commands.doctor, "run_checks", lambda ctx, phase, ids=None: ok)
    assert cli.run("doctor") == 0  # warnings do not fail doctor


def test_fix_prints_the_plan_and_applies_with_yes(cli, capsys):
    host = RaHost()
    cli.build(host=host)
    assert cli.run("doctor", "--fix", "ipv6.accept_ra", "--yes") == 0
    out = capsys.readouterr().out
    assert SYSCTL_DROPIN in out and "net.ipv6.conf.eth0.accept_ra = 2" in out
    assert "ok  ipv6.accept_ra" in out
    assert host.written[SYSCTL_DROPIN][0] == "net.ipv6.conf.eth0.accept_ra = 2\n"
    assert ["sysctl", "-w", "net.ipv6.conf.eth0.accept_ra=2"] in host.ran


def test_fix_non_interactive_without_yes_is_exit_2_and_changes_nothing(cli, capsys):
    host = RaHost()
    cli.build(host=host)
    assert cli.run("doctor", "--fix", "ipv6.accept_ra") == 2
    assert host.written == {} and host.files[ACCEPT_RA] == "1\n"
    assert "--yes" in capsys.readouterr().err


@pytest.mark.parametrize(("answer", "code", "applied"), [("y", 0, True), ("n", 2, False)])
def test_fix_interactive_asks(cli, monkeypatch, capsys, answer, code, applied):
    host = RaHost()
    cli.build(host=host)
    monkeypatch.setattr(commands._common, "interactive", lambda: True)
    monkeypatch.setattr("builtins.input", lambda prompt="": print(prompt, end="") or answer)
    assert cli.run("doctor", "--fix", "ipv6.accept_ra") == code
    assert "Apply? [y/N]" in capsys.readouterr().out
    assert bool(host.written) is applied


def test_fix_when_nothing_to_fix(cli, capsys):
    cli.build()  # no RA uplink
    assert cli.run("doctor", "--fix", "ipv6.accept_ra", "--yes") == 0
    assert "nothing to fix" in capsys.readouterr().out


def test_fix_as_non_root_host_is_exit_1(cli, capsys):
    host = RaHost(uid=1000)  # the host probe says non-root, whatever the CLI believes
    cli.build(host=host)
    assert cli.run("doctor", "--fix", "ipv6.accept_ra", "--yes") == 1
    assert "run as root" in capsys.readouterr().err
    assert host.written == {}


# ---------------------------------------------------------------- the retired-v1 preflight


def _preflight(monkeypatch, capsys, retired):
    from types import SimpleNamespace

    from stackhull.cli.commands import doctor as doctor_mod
    from stackhull.docker.fake import FakeDocker
    from stackhull.migrate.v1_reader import V1Install

    v1 = V1Install(Path("/root/cognitivesystems/state/state.json"), None, [], False, {})
    monkeypatch.setattr(doctor_mod, "run_checks", lambda *a, **k: [])
    monkeypatch.setattr(commands._common, "make_docker", FakeDocker)
    monkeypatch.setattr(commands._common, "make_host_env", lambda: object())
    monkeypatch.setattr(commands._common, "detect_v1", lambda *a, **k: v1)
    monkeypatch.setattr(commands._common, "retired_v1", lambda *a, **k: Path("/x/migration/run") if retired else None)

    def boom(*a, **k):
        raise AssertionError("read_v1 must not run for a retired v1")

    monkeypatch.setattr(doctor_mod, "read_v1", boom if retired else lambda *a, **k: SimpleNamespace(blockers=[]))
    code = doctor_mod.doctor_preflight(SimpleNamespace(json=True))
    return code, capsys.readouterr().out


def test_preflight_shows_a_retired_v1_as_an_ok_leftover(monkeypatch, capsys):
    code, out = _preflight(monkeypatch, capsys, True)
    assert code == 0
    assert "v1.detected" not in out
    check = {c["id"]: c for c in json.loads(out)["checks"]}["v1.leftover_state"]
    assert check["status"] == "ok"
    assert "a finalized v1 migration left" in check["summary"]
    assert "delete it by hand when you are sure" in check["summary"]


def test_preflight_still_warns_for_a_live_v1(monkeypatch, capsys):
    code, out = _preflight(monkeypatch, capsys, False)
    ids = {c["id"]: c for c in json.loads(out)["checks"]}
    assert ids["v1.detected"]["status"] == "warn" and "v1.leftover_state" not in ids
