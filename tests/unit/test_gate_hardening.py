"""The hardening gate probe (``tests/gate/hardening_probe.py``) and driver, offline.

The probe is imported by path and fed canned output of the tools the gate runs (``ss``, ``docker inspect``,
``nmap -oG``); the ``jobs`` / ``activity`` OP runs against a temporary SQLite file built with the real column
sets from ``core/migrations/0020_core.sql`` (activity) and ``0080_lifecycle.sql`` (jobs). Nothing here touches
Docker, a socket or a real host.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
GATE = ROOT / "tests" / "gate"
CRLF, LF = b"\r\n", b"\n"


def _load(name: str):
    path = GATE / f"{name}.py"
    assert path.is_file(), f"{path.relative_to(ROOT)} does not exist"
    spec = importlib.util.spec_from_file_location(f"_gate_hardening_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


STATIC = ("entryPoints:\n  ping:\n    address: :8082\n  smtp:\n    address: :25\n  web:\n    address: :80\n"
          "  websecure:\n    address: :443\n")
CS_TOML = 'port = 8800\nstate_dir = "/var/lib/stackhull"\n'
SS_OK = """\
tcp   LISTEN 0      4096         0.0.0.0:80            0.0.0.0:*    users:(("docker-proxy",pid=11,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:443           0.0.0.0:*    users:(("docker-proxy",pid=12,fd=4))
tcp   LISTEN 0      4096         0.0.0.0:25            0.0.0.0:*    users:(("traefik",pid=13,fd=7))
tcp   LISTEN 0      4096         0.0.0.0:22            0.0.0.0:*    users:(("sshd",pid=14,fd=3))
tcp   LISTEN 0      4096         127.0.0.1:8800        0.0.0.0:*    users:(("python3",pid=15,fd=6))
"""
SS_BAD = SS_OK + """\
tcp   LISTEN 0      4096         0.0.0.0:42069         0.0.0.0:*    users:(("docker-proxy",pid=16,fd=4))
tcp   LISTEN 0      4096            [::]:2222             [::]:*    users:(("docker-proxy",pid=17,fd=4))
"""


def test_the_two_gate_files_exist():
    assert (GATE / "hardening_gate.sh").is_file()
    assert (GATE / "hardening_probe.py").is_file()


def test_listen_check_allows_the_rendered_entrypoints_sshd_and_the_daemon_port(tmp_path):
    probe = _load("hardening_probe")
    static = tmp_path / "static.yml"
    static.write_text(STATIC, encoding="utf-8")
    toml = tmp_path / "cs.toml"
    toml.write_text(CS_TOML, encoding="utf-8")
    lines = probe.listen_check(SS_OK.splitlines(), static_path=static, config_path=toml, allow=[])
    assert lines == [], lines
    # a TCP mail entrypoint (25) is allowed: it is in the rendered static config, not a hard-coded list
    assert "25" in probe.static_ports(static)


def test_listen_check_flags_a_wildcard_port_and_an_ipv6_wildcard(tmp_path):
    probe = _load("hardening_probe")
    static = tmp_path / "static.yml"
    static.write_text(STATIC, encoding="utf-8")
    toml = tmp_path / "cs.toml"
    toml.write_text(CS_TOML, encoding="utf-8")
    lines = probe.listen_check(SS_BAD.splitlines(), static_path=static, config_path=toml, allow=[])
    assert sum(line.startswith("UNEXPECTED ") for line in lines) == 2, lines
    assert any("42069" in line and "docker-proxy" in line for line in lines), lines
    assert any("2222" in line for line in lines), lines


def test_listen_check_honours_an_allow_extra(tmp_path):
    probe = _load("hardening_probe")
    static = tmp_path / "static.yml"
    static.write_text(STATIC, encoding="utf-8")
    toml = tmp_path / "cs.toml"
    toml.write_text(CS_TOML, encoding="utf-8")
    lines = probe.listen_check(SS_BAD.splitlines(), static_path=static, config_path=toml,
                               allow=["tcp/2222", "42069"])
    assert [line for line in lines if "UNEXPECTED" in line] == [], lines


INSPECT = [
    {"Name": "/cs-sonarr", "HostConfig": {"PidsLimit": 1024, "SecurityOpt": ["no-new-privileges:true"]},
     "State": {"Health": {"Status": "healthy"}}},
    {"Name": "/cs-immich", "HostConfig": {"PidsLimit": 0, "SecurityOpt": []},
     "State": {"Health": {"Status": "healthy"}}},
    {"Name": "/cs-qbittorrent", "HostConfig": {"PidsLimit": 1024, "SecurityOpt": ["no-new-privileges:true"]},
     "State": {"Health": {"Status": "unhealthy"}}},
]


def test_inspect_hardening_reports_a_missing_default_and_a_missing_no_new_privileges():
    probe = _load("hardening_probe")
    docs = [d for d in INSPECT if d["Name"] == "/cs-sonarr"]
    assert probe.inspect_hardening(docs, opt_outs={}, default_pids=1024) == ([], False)
    # drop no-new-privileges from sonarr: flagged; qBittorrent's unhealthy state: flagged
    broken = [json.loads(json.dumps(d)) for d in INSPECT if d["Name"] != "/cs-immich"]
    broken[0]["HostConfig"]["SecurityOpt"] = []
    lines, bad = probe.inspect_hardening(broken, opt_outs={}, default_pids=1024)
    assert bad is True
    assert any("cs-sonarr" in line and "no-new-privileges" in line for line in lines), lines
    assert any("cs-qbittorrent" in line and "unhealthy" in line for line in lines), lines


def test_inspect_hardening_honours_a_per_manifest_opt_out():
    probe = _load("hardening_probe")
    docs = [d for d in INSPECT if d["Name"] == "/cs-immich"]
    without = probe.inspect_hardening(docs, opt_outs={}, default_pids=1024)
    assert without[1] is True
    with_opt_out = probe.inspect_hardening(docs, opt_outs={"cs-immich": {
        "pids_limit": None, "no_new_privileges": False}}, default_pids=1024)
    assert with_opt_out == ([], False)


def _db(tmp_path: pathlib.Path) -> pathlib.Path:
    """A database with the real ``jobs`` and ``activity`` columns (migrations 0080 and 0020)."""
    path = tmp_path / "cs.db"
    con = sqlite3.connect(path)
    con.executescript("""
CREATE TABLE jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    app_id TEXT,
    params_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK (status IN
        ('queued','running','succeeded','failed','cancelled','interrupted')),
    progress INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    actor TEXT NOT NULL CHECK (actor IN ('operator','scheduler','system')),
    error TEXT,
    log_path TEXT NOT NULL
);
CREATE TABLE activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL CHECK (actor IN ('operator','scheduler','system')),
    action TEXT NOT NULL,
    target TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}'
);
""")
    con.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, log_path) VALUES "
                "('links.sync', NULL, 'succeeded', '2026-12-05T10:00:00Z', 'operator', 'jobs/1.log')")
    con.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, log_path) VALUES "
                "('app.redeploy', 'sonarr', 'failed', '2026-12-05T10:01:00Z', 'operator', 'jobs/2.log')")
    con.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, error, log_path) VALUES "
                "('net.grant_expire', NULL, 'succeeded', '2026-12-05T10:03:00Z', 'scheduler', NULL, 'jobs/3.log')")
    con.execute("INSERT INTO jobs (kind, app_id, status, created_at, actor, error, log_path) VALUES "
                "('net.grant_expire', NULL, 'failed', '2026-12-05T10:04:00Z', 'scheduler', "
                "'lock app:sonarr held 5.0s', 'jobs/4.log')")
    con.execute("INSERT INTO activity (ts, actor, action, target) VALUES "
                "('2026-12-05T10:02:00Z', 'system', 'vpn.self_heal', NULL)")
    con.commit()
    con.close()
    return path


def test_jobs_reads_a_kind_since_a_timestamp(tmp_path):
    probe = _load("hardening_probe")
    db = _db(tmp_path)
    rows, ok = probe.jobs(db, kind="links.sync", since="2026-12-05T09:59:00Z", statuses=["succeeded"])
    assert ok is True
    assert any("links.sync" in line and "succeeded" in line for row in rows for line in [row]), rows
    rows, ok = probe.jobs(db, kind="links.sync", since="2026-12-05T09:59:00Z", statuses=["failed"])
    assert ok is False, rows
    rows, ok = probe.jobs(db, kind="app.redeploy", since="2026-12-05T10:02:00Z")
    assert (rows, ok) == ([], False)  # the timestamp bound excludes it


DOCTOR = {"checks": [
    {"id": "apps.containers_running", "status": "ok", "data": {}},
    {"id": "apps.pending_redeploy", "status": "warn",
     "data": {"apps": ["sonarr", "radarr"], "reasons": {"sonarr": "image drift"}}},
]}


def test_pending_returns_the_check_and_the_apps_it_names():
    probe = _load("hardening_probe")
    check, apps = probe.pending(DOCTOR)
    assert apps == ["sonarr", "radarr"]
    assert json.loads(check)["data"]["reasons"] == {"sonarr": "image drift"}


def test_pending_is_the_pass_state_when_the_check_is_absent():
    # drift.check_apps_pending_redeploy returns None and the doctor omits the check: nothing to redeploy
    probe = _load("hardening_probe")
    check, apps = probe.pending({"checks": [{"id": "apps.containers_running"}]})
    assert (json.loads(check), apps) == ({}, [])


def test_pending_op_reads_the_doctor_body_on_stdin():
    # the driver must feed the probe the original JSON body, never a jx repr of a nested value
    py = shutil.which("python") or sys.executable
    res = subprocess.run([py, "-I", str(GATE / "hardening_probe.py"), "pending"],
                         input=json.dumps(DOCTOR).encode(), capture_output=True, check=False)
    assert res.returncode == 0, res.stderr[:300]
    out = res.stdout.decode()
    assert "PENDING " in out and '"sonarr"' in out, out
    assert "APPS sonarr radarr" in out, out
    assert out.strip().splitlines()[-1] == "VERDICT PASS"


def test_pending_op_fails_on_an_unreadable_body():
    # an empty/HTML body is a failed API call, never a silent "nothing pending" pass
    py = shutil.which("python") or sys.executable
    for body in (b"", b"<html>502 Bad Gateway</html>"):
        res = subprocess.run([py, "-I", str(GATE / "hardening_probe.py"), "pending"],
                             input=body, capture_output=True, check=False)
        assert res.returncode == 1, (body, res.stdout, res.stderr[:300])
        assert res.stdout.decode().strip() == "VERDICT FAIL", res.stdout


def test_activity_counts_rows_since_a_timestamp(tmp_path):
    probe = _load("hardening_probe")
    db = _db(tmp_path)
    count, ok = probe.activity(db, action="vpn.self_heal", since="2026-12-05T10:00:00Z")
    assert (count, ok) == (1, True)
    assert probe.activity(db, action="vpn.self_heal", since="2026-12-05T10:03:00Z") == (0, False)


def test_the_jobs_connection_is_read_only(tmp_path):
    probe = _load("hardening_probe")
    db = _db(tmp_path)
    con = probe.connect_ro(db)
    with pytest.raises(sqlite3.OperationalError):
        con.execute("DELETE FROM jobs")
    con.close()


def test_namespace_ok_stale_gone():
    probe = _load("hardening_probe")
    tunnel = {"Id": "c0ffee", "Name": "/cs-vpn-gluetun"}
    members = {
        "ok-one": {"HostConfig": {"NetworkMode": "container:c0ffee"}},
        "ok-by-name": {"HostConfig": {"NetworkMode": "container:cs-vpn-gluetun"}},
        "stale": {"HostConfig": {"NetworkMode": "container:deadbeef"}},
        "gone": {"HostConfig": {"NetworkMode": "bridge"}},
    }
    lines, ok = probe.namespace(tunnel, members)
    states = {line.split()[1]: line.split()[2] for line in lines}
    assert states == {"ok-one": "ok", "ok-by-name": "ok", "stale": "stale", "gone": "gone"}, lines
    assert ok is False


def test_namespace_compares_started_at_with_the_tunnel():
    probe = _load("hardening_probe")

    def doc(started: str, status: str = "running") -> dict:
        return {"HostConfig": {"NetworkMode": "container:c0ffee"},
                "State": {"Status": status, "StartedAt": started}}

    tunnel = {"Id": "c0ffee", "Name": "/cs-vpn-gluetun",
              "State": {"Status": "running", "StartedAt": "2026-12-05T22:00:00.5Z"}}
    members = {
        "before": doc("2026-12-05T21:59:59.999999999Z"),
        "after": doc("2026-12-05T22:00:01Z"),
        "stopped": doc("2026-12-05T22:00:01Z", "exited"),
    }
    lines, ok = probe.namespace(tunnel, members)
    states = {line.split()[1]: line.split()[2] for line in lines}
    assert states == {"after": "ok", "before": "stale", "stopped": "down"}, lines
    assert ok is False
    lines, ok = probe.namespace(tunnel, {"after": members["after"]})
    assert ok is True, lines


NMAP = """\
# Nmap 7.94 scan initiated Thu Dec  5 10:00:00 2026 as: nmap -oG - -Pn -p- 192.0.2.10
Host: 192.0.2.10 (gate.example.com)\tStatus: Up
Host: 192.0.2.10 (gate.example.com)\tPorts: 25/closed/tcp/////, 80/open/tcp//http///, 443/open/tcp//https///, 42069/closed/tcp/////\tIgnored State: filtered (65530)
# Nmap done at Thu Dec  5 10:00:30 2026 -- 1 IP address (1 host up) scanned in 30.00 seconds
"""
NMAP_BAD = NMAP.replace("42069/closed/tcp/////", "42069/open/tcp/////")


def test_scan_parse_accepts_the_manifest_port_list_closed_and_the_edge_open():
    probe = _load("hardening_probe")
    lines, ok = probe.scan_parse(NMAP, expect_closed=["2222", "25", "42069"], expect_open=["80", "443"])
    assert ok is True, lines
    lines, ok = probe.scan_parse(NMAP_BAD, expect_closed=["2222", "42069"], expect_open=["80", "443"])
    assert ok is False
    assert any("42069" in line and "open" in line for line in lines), lines
    lines, ok = probe.scan_parse(NMAP, expect_closed=[], expect_open=["8080"])
    assert ok is False
    assert any("8080" in line for line in lines), lines


def test_the_probe_help_exits_zero():
    py = shutil.which("python") or sys.executable
    res = subprocess.run([py, "-I", str(GATE / "hardening_probe.py"), "--help"], capture_output=True, check=False)
    assert res.returncode == 0, res.stderr[:300]


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_the_driver_refuses_without_the_sandbox_flag():
    text = (GATE / "hardening_gate.sh").read_bytes().replace(CRLF, LF)
    res = subprocess.run(["bash", "-s"], input=text, capture_output=True, check=False,
                         env={**os.environ, "CS_GATE_SANDBOX": ""})
    assert res.returncode == 2, res.stderr[:300]
    assert b"CS_GATE_SANDBOX=1" in res.stderr


def test_every_docker_and_cs_call_in_the_driver_is_bounded():
    text = (GATE / "hardening_gate.sh").read_text(encoding="utf-8")
    offenders = []
    for n, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        if not code.strip():
            continue
        runs = (any(tok in code for tok in ("docker exec", "docker inspect", "docker ps", "docker restart"))
                or '"$CS"' in code)
        if runs and "timeout " not in code:
            offenders.append(f"{n}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)  # a wedged docker or cs call never hangs the gate


def test_the_outer_scan_and_the_delegated_gate_are_bounded_too():
    text = (GATE / "hardening_gate.sh").read_text(encoding="utf-8")
    assert "timeout 900 $SCAN nmap" in text
    assert 'timeout 3600 bash "$SCRIPT_DIR/$f"' in text


def test_a_delegated_gate_exit_code_is_never_a_silent_pass():
    # the child's exit 1/2 is its verdict even when it printed no FAIL line
    text = (GATE / "hardening_gate.sh").read_text(encoding="utf-8")
    assert '[ "$rc" != 0 ] && [ "$fails" -eq 0 ]' in text
    assert "fails=1" in text


def test_vpn_self_heal_never_passes_namespace_over_zero_members():
    # a transient empty docker ps would otherwise make the probe's now-empty member set a vacuous PASS
    text = (GATE / "hardening_gate.sh").read_text(encoding="utf-8")
    assert '"${n_now:-0}" -ge 1' in text


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_an_unknown_step_name_exits_2_before_any_step_runs():
    text = (GATE / "hardening_gate.sh").read_bytes().replace(CRLF, LF)
    # the variables go in with the script itself: a bash that is a Windows launcher would not forward the environment
    exports = b"export CS_GATE_SANDBOX=1 CS_GATE_STEPS=baseline,A3\n"
    res = subprocess.run(["bash", "-s"], input=exports + text, capture_output=True, check=False)
    assert res.returncode == 2, res.stderr[:300]
    assert b"unknown step name(s) in CS_GATE_STEPS: A3" in res.stderr
    assert b"valid steps:" in res.stderr
    assert res.stdout == b""


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_a_space_separated_step_list_is_refused_not_silently_empty():
    text = (GATE / "hardening_gate.sh").read_bytes().replace(CRLF, LF)
    exports = b"export CS_GATE_SANDBOX=1 CS_GATE_STEPS='baseline listeners'\n"
    res = subprocess.run(["bash", "-s"], input=exports + text, capture_output=True, check=False)
    assert res.returncode == 2, res.stderr[:300]
    assert b"unknown step name(s) in CS_GATE_STEPS: baseline listeners" in res.stderr
    assert res.stdout == b""


@pytest.mark.skipif(shutil.which("bash") is None, reason="no bash on this host")
def test_an_empty_entry_in_the_step_list_is_ignored():
    text = (GATE / "hardening_gate.sh").read_bytes().replace(CRLF, LF)
    exports = b"export CS_GATE_SANDBOX=1 CS_GATE_STEPS=baseline,,listeners\nunset CS_GATE_CS\n"
    res = subprocess.run(["bash", "-s"], input=exports + text, capture_output=True, check=False)
    assert b"unknown step name" not in res.stderr
    assert b"CS_GATE_CS" in res.stderr  # got past the step check to the first required setting


def test_the_delegated_gates_do_not_inherit_this_gates_step_list():
    text = (GATE / "hardening_gate.sh").read_text(encoding="utf-8")
    assert 'env -u CS_GATE_STEPS timeout 3600 bash "$SCRIPT_DIR/$f"' in text
