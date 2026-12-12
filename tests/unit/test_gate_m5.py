"""Static checks on the WP-41 M5 gate tooling: ``tests/gate/m5_rehearsal.sh`` and ``relabel_wheel.py``.

Nothing here runs the gate. The wheel is synthetic and built in ``tmp_path``.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tests" / "gate" / "m5_rehearsal.sh"
RELABEL = ROOT / "tests" / "gate" / "relabel_wheel.py"
TEXT = SCRIPT.read_text(encoding="utf-8")

_spec = importlib.util.spec_from_file_location("relabel_wheel", RELABEL)
assert _spec and _spec.loader
relabel_wheel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relabel_wheel)


def _record_line(path: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
    return f"{path},sha256={digest},{len(data)}"


def _make_wheel(directory: Path, version: str = "1.2.3") -> Path:
    di = f"stackhull-{version}.dist-info"
    files = {
        "stackhull/__init__.py": b"x = 1\n",
        f"{di}/METADATA": f"Metadata-Version: 2.1\nName: stackhull\nVersion: {version}\n".encode(),
        f"{di}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    lines = [_record_line(n, d) for n, d in files.items()] + [f"{di}/RECORD,,"]
    files[f"{di}/RECORD"] = ("\n".join(lines) + "\n").encode()
    wheel = directory / f"stackhull-{version}-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return wheel


def test_relabel_rewrites_every_version_carrier(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path)
    before = wheel.read_bytes()
    out = relabel_wheel.relabel(wheel, "gate1", tmp_path / "out")
    assert out.name == "stackhull-1.2.3+gate1-py3-none-any.whl"
    assert wheel.read_bytes() == before
    with zipfile.ZipFile(out) as zf:
        names = zf.namelist()
        assert not any("1.2.3.dist-info" in n for n in names)
        di = "stackhull-1.2.3+gate1.dist-info"
        assert f"{di}/METADATA" in names
        assert "Version: 1.2.3+gate1" in zf.read(f"{di}/METADATA").decode()
        record = zf.read(f"{di}/RECORD").decode().splitlines()
        listed = {line.split(",")[0]: line for line in record}
        assert set(listed) == set(names)
        for name in names:
            if name == f"{di}/RECORD":
                assert listed[name] == f"{name},,"
            else:
                assert listed[name] == _record_line(name, zf.read(name))


def test_relabel_cli_prints_name_and_sha(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    wheel = _make_wheel(tmp_path)
    assert relabel_wheel.main([str(wheel), "gate2", str(tmp_path / "o")]) == 0
    name, sha = capsys.readouterr().out.split()
    assert name.endswith("+gate2-py3-none-any.whl")
    assert sha == hashlib.sha256((tmp_path / "o" / name).read_bytes()).hexdigest()
    assert relabel_wheel.main([str(wheel), "bad label", str(tmp_path / "o")]) == 1


def test_local_labels_order_above_base() -> None:
    assert Version("1.2.3") < Version("1.2.3+gate1") < Version("1.2.3+gate2")


def test_image_constants_are_digest_pinned() -> None:
    images = re.findall(r'^[A-Z0-9_]*IMAGE="([^"]+)"', TEXT, re.M)
    assert images
    for img in images:
        assert re.search(r"@sha256:[0-9a-f]{64}$", img), img


def test_ip_literals_are_synthetic() -> None:
    for lit in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w])", TEXT):
        ip = ipaddress.IPv4Address(lit)
        assert ip in ipaddress.ip_network("127.0.0.0/8") or ip.is_private, lit
    for lit in re.findall(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f]{0,4}(?![\w:])", TEXT):
        if lit.strip(":") == "" and lit != "::1":
            continue  # a bare `::` is not an address
        try:
            ip6 = ipaddress.IPv6Address(lit)
        except ValueError:
            continue
        assert ip6 == ipaddress.IPv6Address("::1") or ip6 in ipaddress.ip_network("2001:db8::/32"), lit


def _script_phases() -> list[str]:
    m = re.search(r"^PHASES=\(([^)]*)\)", TEXT, re.M)
    assert m
    return m.group(1).split()


def _dispatch_phases() -> list[str]:
    return [m.replace("_", "-") for m in re.findall(r"^phase_(\w+)\(\)", TEXT, re.M)]


def test_phase_list_and_dispatch_agree() -> None:
    expected = "clean-vm isolation baseline bootstrap dryrun apply rollback reapply finalize post-reboot evidence".split()
    assert _script_phases() == expected
    assert _dispatch_phases() == expected


def _function_body(name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{(.*?)^\}}", TEXT, re.M | re.S)
    assert m, name
    return m.group(1)


def test_every_phase_after_isolation_calls_the_interlock_first() -> None:
    later = _script_phases()[2:]
    assert later
    for phase in later:
        body = _function_body("phase_" + phase.replace("-", "_")).strip()
        assert body.startswith(f"interlock {phase};"), phase
    assert "exit 2" in _function_body("interlock")
    assert "/etc/machine-id" in TEXT


def test_script_never_touches_the_v1_project() -> None:
    code = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"compose\b[^\n]*(?:-p|--project-name)[ =]cognitivesystems", code)
    assert "--remove-orphans" not in code
    assert not re.search(r"\bcompose\b[^\n]*\bdown\b|\bdocker\s+(?:compose\s+)?down\b", code)
    assert not re.search(r"docker\s+network\s+(?:rm|remove|prune)", code)


def test_no_literal_secret_assignment() -> None:
    pat = re.compile(r"(CS_GATE_QBIT_PASSWORD|CS_E2E_ADMIN_PASSWORD|token|password)=[^\"$<]")
    assert [ln for ln in TEXT.splitlines() if pat.search(ln)] == []


def test_files_are_lf_and_script_never_traces() -> None:
    assert b"\r" not in SCRIPT.read_bytes()
    assert b"\r" not in RELABEL.read_bytes()
    assert not re.search(r"^\s*set\s+-\w*x", TEXT, re.M)


# --- WP-41b: baseline, bootstrap, dryrun and evidence ------------------------------------------------------

PART_B_CHECKS = (
    "base.v1_inventory base.apps_state base.edge boot.port_conflict boot.install boot.no_shadow boot.v1_untouched "
    "dry.v1_branch dry.rerun_no_token dry.report dry.read_only dry.paths_baseline dry.reviewed dry.summary evidence.masked"
).split()


def _helper(name: str) -> str:
    m = re.search(rf"^read -r -d '' {name} <<'PYEOF' \|\| true\n(.*?)\nPYEOF$", TEXT, re.M | re.S)
    assert m, name
    return m.group(1)


def _run(name: str, *args: str, stdin: str = "", env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        [sys.executable, "-I", "-c", _helper(name), *args],
        input=stdin, capture_output=True, text=True, check=True, env=env,
    )  # fmt: skip
    return proc.stdout


def test_part_b_checks_are_present_and_the_stubs_are_gone() -> None:
    for check in PART_B_CHECKS:
        assert re.search(rf"\b(?:ok|verdict|bad) {re.escape(check)}\b", TEXT), check
    for phase in ("baseline", "bootstrap", "dryrun", "evidence"):
        assert f"stub_phase {phase}" not in TEXT
    assert "stub_phase" not in TEXT and "not_implemented" not in TEXT  # part c replaced the last stubs


def _report(**over: object) -> dict[str, object]:
    rep: dict[str, object] = {
        "blockers": [],
        "plan": {
            "apps": [{"app_id": "sonarr", "v1_container": "sonarr-v1"}],
            "network": {"enable_ipv6": True},
            "removals": {"containers": [{"container": "dozzle", "kind": "out_of_set", "kept_dirs": []}]},
            "links": [{"app": "sonarr", "kind": "notification", "name": "rarrnomore", "rename": "rarrnomore-old"}],
        },
        "sections": [
            {"n": 1, "data": {"dashboard": {"kind": "unit"}}},
            {"n": 2, "data": {"containers": [{"container": "sonarr-v1", "kind": "app"}, {"container": "dozzle", "kind": "out_of_set"}]}},
            {"n": 3, "data": {"apps": {"sonarr": {"paths": [{"path": "/tv", "result": "ok"}, {"path": "/old", "result": "warn"}]}}}},
            {"n": 4, "data": {"stalwart_trusted_networks": {"v1": ["10.0.0.0/8"], "rendered": [], "added": [], "ok": True}}},
            {"n": 8, "data": {"roots": [{"label": "data", "entries": 12, "wrong": 3}]}},
            {"n": 10, "data": {"total_s": 90}},
        ],
    }  # fmt: skip
    rep.update(over)
    return rep


def test_dry_run_report_evaluator(tmp_path: Path) -> None:
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_report()), encoding="utf-8")
    out = _run("DRYRPT_PY", "check", str(f), "true", "unit")
    assert "BAD" not in out and "apps=1 out_of_set=1 paths=2 warn=1" in out
    assert _run("DRYRPT_PY", "paths", str(f)).splitlines() == ["sonarr-v1\t/tv", "sonarr-v1\t/old"]
    summary = _run("DRYRPT_PY", "summary", str(f))
    assert "sonarr-v1 -> sonarr" in summary and "out-of-set: dozzle" in summary
    assert "data: 12, 3" in summary and "estimated downtime: 90 s" in summary
    bad = _report(blockers=[{"code": "v1_dashboard_process"}])
    f.write_text(json.dumps(bad), encoding="utf-8")
    assert "BAD 1 blockers (v1_dashboard_process)" in _run("DRYRPT_PY", "check", str(f), "true", "unit")
    assert "EnableIPv6" in _run("DRYRPT_PY", "check", str(f), "false", "unit")


def test_torrent_comparator(tmp_path: Path) -> None:
    a, b = tmp_path / "a.tsv", tmp_path / "b.tsv"
    a.write_text("h1\t/s\t/s/x\t1.0000\tstalledUP\nh2\t/s\t/s/y\t0.5000\tdownloading\n", encoding="utf-8")
    b.write_text("h1\t/s\t/s/x\t1.0000\tuploading\nh2\t/s\t/s/y\t0.5000\tdownloading\n", encoding="utf-8")
    assert _run("TORRCMP_PY", str(a), str(b)) == ""
    b.write_text("h1\t/s\t/s/x\t1.0000\tmissingFiles\nh3\t/s\t/s/z\t0.1000\terror\n", encoding="utf-8")
    out = _run("TORRCMP_PY", str(a), str(b))
    assert "hash set differs (-1 +1)" in out and "newly missingFiles or error" in out


def test_evidence_counter_prints_counts_only(tmp_path: Path) -> None:
    ev = tmp_path / "e.md"
    ev.write_text("host gate-b at 203.0.113.9 and 2001:db8::5 and 10.0.0.4, domain example.org\n", encoding="utf-8")
    env = {"GATE_MASK_DOMAIN": "example.org", "GATE_MASK_HOST": "gate-b"}
    out = _run("EVCOUNT_PY", str(ev), env=env).strip()
    assert out == "domain=1 hosts=1 ipv4=0 ipv6=0"  # 203.0.113.9 is documentation space, so not global
    ev.write_text("8.8.8.8 and 2606:4700::1111\n", encoding="utf-8")
    assert _run("EVCOUNT_PY", str(ev), env=env).strip() == "domain=0 hosts=0 ipv4=1 ipv6=1"


def test_router_host_extractor() -> None:
    labels = {"traefik.http.routers.a.rule": "Host(`a.example.com`) || Host(`b.example.com`)", "other": "Host(`c.example.com`)"}
    assert _run("ROUTERS_PY", stdin=json.dumps([{"Config": {"Labels": labels}}])).split() == ["a.example.com", "b.example.com"]


def test_evidence_and_secret_handling_never_print_values() -> None:
    body = _function_body("phase_evidence")
    assert "mask >" in body and "grep -c -F -f" in body and "grep -v" not in body
    assert "shred_rm \"$TMP/secret-values\"" in body
    assert 'cat "$ev"' in body and body.index("verdict evidence.masked") > body.index('cat "$ev"')  # the body prints only when clean
    code = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"grep\s+-v[^\n]*(?:secret|\.pw|\.user)", code)
    uses = [ln for ln in _function_body("phase_bootstrap").splitlines() if '"$tok"' in ln]
    assert uses and all(">/dev/tty" in ln for ln in uses)  # the setup token goes to the terminal only


def test_credentials_are_read_by_file_not_argv() -> None:
    body = _function_body("qb_login")
    assert 'username@$TMP/qb.user' in body and 'password@$TMP/qb.pw' in body
    assert "shred_rm \"$TMP/qb.user\" \"$TMP/qb.pw\"" in body
    assert "X-Api-Key: %s" in _function_body("arr_key") and ">\"$TMP/key.$1\"" in _function_body("arr_key")
    assert "shred_rm" in _function_body("scrub_secrets") and "scrub_secrets" in _function_body("cleanup_phase")


def test_v1_stack_is_only_inspected() -> None:
    code = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
    for verb in ("restart", "stop", "start", "kill", "rm", "pause", "update", "prune", "create"):
        assert not re.search(rf"\bdocker\s+(?:container\s+)?{verb}\b", code), verb
    assert not re.search(r"\bsystemctl\s+(?:restart|stop|start|disable|enable|mask|reload)\b[^\n]*stackhull-", code)


# --- WP-41c: apply, rollback, reapply, finalize, post-reboot and the V1-V24 battery -----------------------------

CODE = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
PART_C_PHASES = ("apply", "rollback", "reapply", "finalize", "post_reboot")


def _emitted_check_names() -> set[str]:
    names = set(re.findall(r"\b(?:ok|bad|verdict|vone) ([a-z][a-z_0-9]*\.[a-z_0-9]+)\b", CODE))
    for m in re.finditer(r"^\s*battery (\w+)", CODE, re.M):
        names |= {f"{m.group(1)}.V{i}" for i in range(1, 25)}
    return names


def test_the_gate_emits_its_checks_and_no_stub_phase_is_left() -> None:
    emitted = _emitted_check_names()
    assert len(emitted) >= 124, len(emitted)
    assert "stub_phase" not in TEXT


def test_the_battery_is_written_once_with_24_distinct_names() -> None:
    m = re.search(r"^VNAMES=\(([^)]*)\)", TEXT, re.M)
    assert m
    names = m.group(1).split()
    assert len(names) == 24 and len(set(names)) == 24
    for n in names:
        assert re.search(rf"^v_{n}\(\)", TEXT, re.M), n
    assert len(re.findall(r"^v_\w+\(\)", TEXT, re.M)) == 24
    assert "battery apply" in CODE and "battery reapply" in CODE
    assert '"$1.V${i}"' in _function_body("battery")
    for check, name in (("fin.apps_healthy", "apps_healthy"), ("fin.doctor", "doctor"), ("pr.links", "links"), ("pr.ports", "ports")):
        assert f"vone {check} {name}" in CODE


def test_part_c_phases_call_the_interlock_and_append_timings() -> None:
    for ph in PART_C_PHASES:
        body = _function_body(f"phase_{ph}").strip()
        assert body.startswith(f"interlock {ph.replace('_', '-')};"), ph
    for label in ("apply.run", "rollback.run", "reapply.run", "finalize.run", "pr.boot_to_health"):
        assert re.search(rf"\b(?:mig_do|tm) {re.escape(label)} ", CODE), label


def test_part_c_only_uses_the_documented_v1_changing_commands() -> None:
    migrate = set(re.findall(r'"\$CS" migrate "?--([a-z-]+)', CODE))
    assert migrate <= {"apply", "rollback", "finalize", "dry-run", "status"}
    assert 'migrate "--$2"' in _function_body("mig_do")
    fns = [f"phase_{ph}" for ph in PART_C_PHASES] + re.findall(r"^(v_\w+)\(\)", TEXT, re.M)
    part_c = "\n".join(_function_body(fn) for fn in fns)
    assert not re.search(r"\bdocker\s+compose\s+(?:up|stop|start|restart|rm|kill|pause)\b", part_c)
    assert not re.search(r"\bsystemctl\s+(?:restart|stop|start|disable|enable|mask|reload|daemon-reload)\b", part_c)
    assert "--move-panel-port" not in CODE  # finalize stays non-interactive; the move is offered, not taken


def test_part_c_never_prints_a_secret() -> None:
    body = _function_body("v_secrets_leak")
    assert "grep -c -F -f" in body and 'shred_rm "$TMP/secret-values"' in body and "grep -v" not in body
    for fn in ("v_secrets_leak", "v_doctor", "v_links", "v_state_perms"):
        assert not re.search(r"cat\s+[^|\n]*(?:secret|\.pw|\.user|key\.)", _function_body(fn)), fn
    assert not re.search(r"\becho\b[^\n]*(?:\$tok|\$pw|\$key|api_?key|X-Api-Key)", CODE, re.I)
    assert not re.search(r"grep\s+-v[^\n]*(?:secret|\.pw|\.user)", CODE)


def test_restore_state_feeds_every_part_c_phase() -> None:
    for ph in PART_C_PHASES + ("dryrun",):
        assert "restore_state" in _function_body(f"phase_{ph}"), ph


def test_migration_status_helper() -> None:
    st = {
        "state": "applied", "run_id": "r1", "edge_downtime_s": 12.5,
        "steps": [
            {"id": "s7a", "state": "done", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:00:30+00:00"},
            {"id": "s9", "state": "failed", "error": "boom"},
        ],
        "ownership": {"data": {"changed": 5, "seen": 9}, "cfg": {"changed": 2, "seen": 2}},
        "apps": [{"app_id": "sonarr", "state": "migrated"}],
        "kept_data": {"containers": {"x": ["/cfg/x"]}, "orphan_config_dirs": ["old"], "left_behind": ["/data/lb"]},
    }  # fmt: skip
    doc = json.dumps(st)
    assert _run("MIG_PY", "state", stdin=doc).strip() == "applied"
    assert _run("MIG_PY", "runid", stdin=doc).strip() == "r1"
    assert _run("MIG_PY", "downtime", stdin=doc).strip() == "12.5"
    assert _run("MIG_PY", "owned", stdin=doc).strip() == "7"
    assert _run("MIG_PY", "steps", stdin=doc).strip() == "BAD step s9 is failed (boom)"
    assert _run("MIG_PY", "steps", stdin=json.dumps({"steps": []})).startswith("BAD the status lists no steps")
    summary = _run("MIG_PY", "summary", stdin=doc)
    assert "INFO step 7a 30.0 s" in summary and "INFO app sonarr migrated" in summary and "data changed 5 of 9" in summary
    assert sorted(_run("MIG_PY", "kept", "/cfg", stdin=doc).replace("\\", "/").splitlines()) == ["/cfg/old", "/cfg/x", "/data/lb"]


def test_links_helper() -> None:
    rows = [
        {"consumer": "a", "provider": "b", "capability": "c", "mode": "auto", "status": "ok"},
        {"consumer": "plex", "provider": "q", "capability": "d", "mode": "manual", "status": "checklist", "error": "plex-signin"},
    ]
    out = _run("LNK_PY", "list", stdin=json.dumps(rows))
    assert "BAD" not in out and "a manual step" in out and "INFO links: 2" in out
    rows.append({"consumer": "a", "provider": "e", "capability": "f", "mode": "auto", "status": "pending"})
    assert "BAD link a->e f (auto) is pending" in _run("LNK_PY", "list", stdin=json.dumps(rows))
    sync = _run("LNK_PY", "sync", stdin=json.dumps({"links": rows[:2], "writes_total": 0}))
    assert "WRITES 0" in sync
    conflict = [{"consumer": "a", "provider": "b", "capability": "c", "mode": "auto", "status": "conflict"}]
    assert "is conflict" in _run("LNK_PY", "list", stdin=json.dumps(conflict))


def test_link_names_helper(tmp_path: Path) -> None:
    base, new, tk = tmp_path / "b.tsv", tmp_path / "n.tsv", tmp_path / "t.tsv"
    base.write_text("sonarr\tnotification\trarrnomore\nsonarr\tclient\tqbit\nradarr\tclient\tqbit\n", encoding="utf-8")
    tk.write_text("radarr\tclient\tqbit\tqbit-cs\n", encoding="utf-8")
    new.write_text("sonarr\tclient\tqbit\nradarr\tclient\tqbit-cs\n", encoding="utf-8")
    assert _run("LNAMES_PY", str(base), str(new), str(tk)) == ""
    new.write_text("sonarr\tclient\tqbit\nradarr\tclient\tqbit\nsonarr\tnotification\trarrnomore\n", encoding="utf-8")
    out = _run("LNAMES_PY", str(base), str(new), str(tk))
    assert "expected names are missing" in out and "still carry an old name" in out and "rarrnomore entry is still there" in out


@pytest.mark.skipif(sys.platform == "win32", reason="needs POSIX modes and ownership")
def test_state_perms_helper(tmp_path: Path) -> None:
    import os

    root = tmp_path / "state"
    root.mkdir(mode=0o700)
    (root / "cs.db").write_text("x", encoding="utf-8")
    (root / "cs.db").chmod(0o600)
    root.chmod(0o700)
    gid = os.getgid()
    out = _run("PERMS_PY", str(root), str(gid))
    assert "CHECKED 2" in out
    if os.geteuid() == 0:
        assert "BAD" not in out
    (root / "cs.db").chmod(0o644)
    assert "BAD cs.db is 0644" in _run("PERMS_PY", str(root), str(gid))


def test_dry_run_report_tables_for_part_c(tmp_path: Path) -> None:
    rep = _report()
    plan = rep["plan"]
    assert isinstance(plan, dict)
    plan["apps"] = [
        {"app_id": "sonarr", "v1_container": "sonarr-v1", "image": "img@sha256:" + "a" * 64,
         "static_ips": {"net": {"v4": "10.0.0.5", "v6": "2001:db8::5"}}},
    ]  # fmt: skip
    plan["settings"] = {"config_root": "/cfg", "data_root": "/data"}
    plan["v1_state_path"] = "/srv/v1/state.json"
    rep["sections"] = [*rep["sections"], {"n": 9, "data": {"orphan_config_dirs": ["old"], "left_behind": ["/data/lb"]}}]  # type: ignore[misc]
    f = tmp_path / "r.json"
    f.write_text(json.dumps(rep), encoding="utf-8")
    assert _run("DRYRPT_PY", "map", str(f)).strip() == "sonarr-v1\tsonarr"
    assert _run("DRYRPT_PY", "settings", str(f)).strip() == "/cfg\t/data\t/srv/v1"
    assert _run("DRYRPT_PY", "ips", str(f)).splitlines() == ["sonarr\tnet\tv4\t10.0.0.5", "sonarr\tnet\tv6\t2001:db8::5"]
    assert _run("DRYRPT_PY", "images", str(f)).strip() == "sonarr\timg@sha256:" + "a" * 64
    assert _run("DRYRPT_PY", "takeovers", str(f)).strip() == "sonarr\tnotification\trarrnomore\trarrnomore-old"
    assert _run("DRYRPT_PY", "kept", str(f)).replace("\\", "/").splitlines() == ["/cfg/old", "/data/lb"]


def test_doctor_probe_fails_without_the_ipv6_egress_proof() -> None:
    ok = {"checks": [
        {"id": "ipv6.probe.musl", "status": "ok", "data": {"egress": True, "first_family": "v6"}},
        {"id": "ipv6.probe.glibc", "status": "ok", "data": {"egress": True, "first_family": "v6"}},
        {"id": "cert.expiry", "status": "warn"},
    ]}  # fmt: skip
    out = _run("DOCFAIL_PY", "probe", stdin=json.dumps(ok))
    assert "BAD" not in out and "INFO warn cert.expiry" in out
    # WP-126: v4 first is `ok` under v6_mode ula (probe_v6.classify, D20 addendum); V2 follows the product's verdict
    ok["checks"][1]["data"] = {"egress": True, "first_family": "v4"}  # type: ignore[index]
    out = _run("DOCFAIL_PY", "probe", stdin=json.dumps(ok))
    assert "BAD" not in out and "INFO ipv6.probe.glibc: v4 first" in out
    ok["checks"][1]["status"] = "warn"  # type: ignore[index]  # v4 first under nat66 / routed
    assert "BAD ipv6.probe.glibc: status warn" in _run("DOCFAIL_PY", "probe", stdin=json.dumps(ok))
    ok["checks"][1].update(status="ok", data={"egress": False, "first_family": "v6"})  # type: ignore[index, union-attr]
    assert "BAD ipv6.probe.glibc" in _run("DOCFAIL_PY", "probe", stdin=json.dumps(ok))
    del ok["checks"][0]  # type: ignore[union-attr]
    assert "BAD ipv6.probe.musl: status None" in _run("DOCFAIL_PY", "probe", stdin=json.dumps(ok))
    assert "INFO" not in _run("DOCFAIL_PY", stdin=json.dumps({"checks": [{"id": "x", "status": "pass"}]}))


def test_clean_vm_layout_keeps_state_private() -> None:
    """Check 6: the state dir is private; /etc is root-owned and not group/other-writable (0755/0644 is by design)."""
    body = _function_body("phase_clean_vm")
    assert 'find "$STATE" -perm /077' in body and "= 700" in body
    assert 'find "$ETC" -perm /022' in body and 'find "$ETC" ! -user root' in body
    assert not re.search(r'find "\$STATE" "\$ETC"|find "\$ETC"[^\n]*-perm /077', body)


def test_doctor_parser_fails_short_when_there_is_no_json() -> None:
    for text in ("", "line 235: cs: cannot execute: required file not found\n", "{}"):
        proc = subprocess.run(
            [sys.executable, "-I", "-c", _helper("DOCFAIL_PY")],
            input=text, capture_output=True, text=True, check=False,
        )  # fmt: skip
        assert proc.returncode == 1 and proc.stderr.strip() == "no doctor JSON", text
        assert "Traceback" not in proc.stderr


# --- WP-110: host B run 1 follow-ups ------------------------------------------------------------------------


def test_qb_login_accepts_204_or_200_ok() -> None:
    body = _function_body("qb_login")
    assert "-w '%{http_code}'" in body and '-o "$TMP/qb.out"' in body
    assert '[ "$out" = 204 ]' in body and '[ "$out" = 200 ] && grep -q \'^Ok\' "$TMP/qb.out"' in body
    assert '[ "$out" = "Ok." ]' not in body
    assert "shred_rm" in _function_body("scrub_secrets") and "qb.*" in _function_body("scrub_secrets")


def test_install_args_are_parsed_word_split_into_every_install_and_empty_by_default() -> None:
    assert re.search(r'^WHEEL="".* INSTALL_ARGS=""$', TEXT, re.M)
    assert "| --install-args)" in TEXT and '--install-args) INSTALL_ARGS="$2" ;;' in TEXT
    assert "#   --install-args " in TEXT  # in the usage text
    body = _function_body("run_install")
    assert re.search(r'"\$@" \$INSTALL_ARGS >"\$TMP/install.out"', body)  # unquoted: word-split
    assert 'info "install.sh extra flags: $(install_arg_names)"' in body
    installs = re.findall(r'bash "\$INSTALL_SH" --wheel "\$w"', TEXT)
    assert len(installs) == 1  # every install goes through run_install
    assert len(re.findall(r"^\s*run_install ", TEXT, re.M)) >= 5


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_install_arg_names_print_flag_names_only() -> None:
    fn = re.search(r"^install_arg_names\(\) \{.*?^\}", TEXT, re.M | re.S)
    assert fn

    def names(args: str) -> str:
        script = f'{fn.group(0)}\nINSTALL_ARGS="{args}"\ninstall_arg_names\n'
        # bytes on stdin: text mode would turn LF into CRLF on Windows, and no argv quoting either
        return subprocess.run(["bash", "-s"], input=script.encode(), capture_output=True, check=True).stdout.decode()

    assert names("--offline --find-links /opt/kit/wheels --python=/opt/py/bin/python3") == "--offline --find-links --python"
    assert names("") == "none"


def test_router_host_extractor_skips_traefik_enable_false() -> None:
    off = {"traefik.enable": " False ", "traefik.http.routers.x.rule": "Host(`x.example.com`)"}
    on = {"traefik.enable": "true", "traefik.http.routers.y.rule": "Host(`y.example.com`)"}
    bare = {"traefik.http.routers.z.rule": "Host(`z.example.com`)"}
    docs = [{"Config": {"Labels": off}}, {"Config": {"Labels": on}}, {"Config": {"Labels": bare}}]
    assert _run("ROUTERS_PY", stdin=json.dumps(docs)).split() == ["y.example.com", "z.example.com"]


def test_port_conflict_expects_a_pass_when_v1_has_no_dashboard() -> None:
    m = re.search(r"# 29 boot\.port_conflict.*?verdict boot\.port_conflict", TEXT, re.S)
    assert m
    block = m.group(0)
    assert 'if [ "$(state_get V1_DASH)" = none ]; then' in block
    none_branch, held_branch = block.split("else", 1)
    assert '[ "$r" -eq 0 ] ||' in none_branch
    assert '[ "$r" -ne 0 ] ||' in held_branch and "grep -q 8800" in held_branch
    assert "a path was created" in block.split("\n    fi\n", 1)[1]  # still checked either way


def _check(tmp_path: Path, rep: dict[str, object]) -> str:
    f = tmp_path / "r.json"
    f.write_text(json.dumps(rep), encoding="utf-8")
    return _run("DRYRPT_PY", "check", str(f), "true", "unit")


def _with(rep: dict[str, object], n: int, data: dict[str, object]) -> dict[str, object]:
    rep["sections"] = [s if s["n"] != n else {"n": n, "data": data} for s in rep["sections"]]  # type: ignore[index, union-attr]
    return rep


def test_dry_run_check_counts_a_listed_leftover_as_a_removal(tmp_path: Path) -> None:
    rows = [{"container": "sonarr-v1", "kind": "app"}, {"container": "dozzle", "kind": "out_of_set"},
            {"container": "Redis", "kind": "leftover"}]  # fmt: skip
    rep = _with(_report(), 2, {"containers": rows})
    rep["plan"]["removals"]["containers"].append({"container": "Redis", "kind": "leftover", "kept_dirs": []})  # type: ignore[index]
    out = _check(tmp_path, rep)
    assert "BAD" not in out and "out_of_set=2" in out and "leftover=1" in out
    rep["plan"]["removals"]["containers"].pop()  # type: ignore[index]
    assert "BAD 1 containers are neither mapped nor a listed removal (of 3)" in _check(tmp_path, rep)
    rows.append({"container": "odd", "kind": "unknown"})
    assert "BAD" in _check(tmp_path, _with(_report(), 2, {"containers": rows}))


def test_dry_run_check_accepts_only_derived_stalwart_additions(tmp_path: Path) -> None:
    v4, v6 = "172.30.0.0/24", "2001:db8:30::/80"
    net = {"derived_trusted_proxy_cidrs": [v4, v6]}
    same = {"v1": [], "rendered": [v4, v6], "added": [v4, v6], "ok": True}
    assert "BAD" not in _check(tmp_path, _with(_report(), 4, {"network": net, "stalwart_trusted_networks": same}))
    wide = {"v1": [], "rendered": [v4, v6, "10.0.0.0/8"], "added": [v4, v6, "10.0.0.0/8"], "ok": True}
    out = _check(tmp_path, _with(_report(), 4, {"network": net, "stalwart_trusted_networks": wide}))
    assert "BAD the Stalwart trusted-networks" in out and "1 added outside" in out
    short = {"v1": ["10.8.0.0/16"], "rendered": [v4, v6], "added": [v4, v6], "ok": False}
    assert "BAD the Stalwart" in _check(tmp_path, _with(_report(), 4, {"network": net, "stalwart_trusted_networks": short}))


def _inspect(name: str = "/CrossSeed", status: str = "running", started: str = "2026-01-01T00:00:00Z",
             restarts: int = 0, env: str = "TZ=UTC", health: str | None = None) -> dict[str, object]:  # fmt: skip
    st: dict[str, object] = {"Status": status, "StartedAt": started}
    if health:
        st["Health"] = {"Status": health}
    return {"Name": name, "Image": "sha256:" + "a" * 64, "RestartCount": restarts, "State": st,
            "Config": {"Image": "example/crossseed:6", "Env": [env]}, "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
            "Mounts": [{"Source": "/srv/b", "Destination": "/b"}, {"Source": "/srv/a", "Destination": "/a"}]}  # fmt: skip


def test_inventory_drops_the_volatile_run_state_but_keeps_config_image_and_mounts() -> None:
    base = _run("INV_PY", "inv", stdin=json.dumps([_inspect()]))
    looped = _run("INV_PY", "inv", stdin=json.dumps([_inspect(status="restarting", started="2026-01-01T00:05:00Z", restarts=7)]))
    assert base == looped and base.startswith("C /CrossSeed example/crossseed:6 sha256:")
    assert len(base.split()) == 5 and "UTC" not in base  # env values only hashed
    assert _run("INV_PY", "inv", stdin=json.dumps([_inspect(env="TZ=Europe/Berlin")])) != base
    moved = _inspect()
    moved["Mounts"] = [{"Source": "/srv/c", "Destination": "/a"}]
    assert _run("INV_PY", "inv", stdin=json.dumps([moved])) != base
    assert _run("INV_PY", "state", stdin=json.dumps([_inspect(health="healthy")])).split() == [
        "S", "/CrossSeed", "running", "healthy", "0", "2026-01-01T00:00:00Z",
    ]  # fmt: skip


def test_states_compare_warns_on_a_restart_loop_and_fails_on_a_foreign_start(tmp_path: Path) -> None:
    def states(name: str, *docs: dict[str, object]) -> str:
        f = tmp_path / name
        f.write_text(_run("INV_PY", "state", stdin=json.dumps(list(docs))), encoding="utf-8")
        return str(f)

    a = states("a", _inspect(), _inspect(name="/Sonarr"))
    b = states("b", _inspect(status="restarting", started="2026-01-01T00:05:00Z", restarts=7),
               _inspect(name="/Sonarr", started="2026-01-01T00:09:00Z"))  # fmt: skip
    out = _run("INV_PY", "cmp", a, b).splitlines()
    assert out[0].startswith("WARN /CrossSeed run state running/-/restarts 0 -> restarting/-/restarts 7")
    assert out[1] == "BAD /Sonarr started again with restart count 0"
    assert _run("INV_PY", "cmp", a, a) == ""


def test_run_state_consumers_read_the_states_file() -> None:
    base = _function_body("phase_baseline")
    assert '"$WORK/base.states"' in base and "WARN v1 containers not running at baseline" in base
    assert "lines rb C | awk" not in TEXT and not re.search(r"\$1 == \"C\" && \$6", TEXT)
    assert '"$WORK/base.states" "$WORK/rb.states"' in TEXT
    m = re.search(r"# 36 dry\.read_only.*?verdict dry\.read_only", TEXT, re.S)
    assert m and "states_cmp base dry" in m.group(0)
    assert 'v1_inspect | pyrun "$INV_PY" state' in _function_body("snap_inv")


# --- WP-111: v1 sidecar containers (host B run 2: BetterDesk_server of app betterdesk) ------------------------


def _sidecar_report(side_app: str = "betterdesk", listed: bool = True) -> dict[str, object]:
    rep = _report()
    plan = rep["plan"]
    assert isinstance(plan, dict)
    sides = [{"v1_container": "BetterDesk_server"}] if listed else []
    plan["apps"] = [*plan["apps"], {"app_id": "betterdesk", "v1_container": "BetterDesk_console", "sidecars": sides}]
    rows = [{"container": "sonarr-v1", "kind": "app", "app_id": "sonarr"},
            {"container": "dozzle", "kind": "out_of_set", "app_id": None},
            {"container": "BetterDesk_console", "kind": "app", "app_id": "betterdesk"},
            {"container": "BetterDesk_server", "kind": "sidecar", "app_id": side_app}]  # fmt: skip
    return _with(rep, 2, {"containers": rows})


def test_dry_run_check_maps_a_sidecar_of_a_planned_app(tmp_path: Path) -> None:
    out = _check(tmp_path, _sidecar_report())
    assert "BAD" not in out and "apps=2" in out and "sidecar=1" in out
    # the sidecar of an app that is not in the plan is not mapped (nothing would stop it at apply)
    assert "BAD 1 containers are neither mapped nor a listed removal (of 4)" in _check(tmp_path, _sidecar_report("paperless"))
    # nor is one the plan's app does not list under its sidecars
    assert "BAD 1 containers are neither mapped nor a listed removal (of 4)" in _check(tmp_path, _sidecar_report(listed=False))


def test_dry_run_summary_lists_the_sidecars(tmp_path: Path) -> None:
    f = tmp_path / "r.json"
    f.write_text(json.dumps(_sidecar_report()), encoding="utf-8")
    summary = _run("DRYRPT_PY", "summary", str(f))
    assert "sidecars (v1 container -> app id):\n  BetterDesk_server -> betterdesk\n" in summary
    assert _run("DRYRPT_PY", "map", str(f)).splitlines() == ["sonarr-v1\tsonarr", "BetterDesk_console\tbetterdesk"]


def _bash_fn(name: str) -> str:
    m = re.search(rf"^{name}\(\) \{{(?:[^\n]*; \}}$|.*?^\}})", TEXT, re.M | re.S)
    assert m, name
    return m.group(0)


def _bash(script: str) -> str:
    # bytes on stdin: text mode would turn LF into CRLF on Windows
    return subprocess.run(["bash", "-s"], input=script.encode(), capture_output=True, check=True).stdout.decode()


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_app_cid_picks_the_main_container_not_a_sidecar() -> None:
    # a migrated app's sidecar (cs-betterdesk-server) carries the same app label as its main container
    stub = r"""docker() {
    case "$*" in
        *label=io.stackhull.service=betterdesk*) echo main1 ;;
        *label=io.stackhull.app=betterdesk*) printf 'side1\nmain1\n' ;;
        *label=io.stackhull.app=solo*) echo solo1 ;;
    esac
}
"""
    out = _bash(stub + _bash_fn("app_cid") + "\napp_cid betterdesk; echo; app_cid solo; echo\n")
    assert out.splitlines() == ["main1", "solo1"]
    assert 'app_cid "$1"' in _bash_fn("v1_cid")  # the migrated fallback of every snap_apps reader


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v24_compares_only_the_main_container_with_the_v1_digest() -> None:
    # WP-40: only main is pinned to the replaced v1 container's digest; a sidecar uses its manifest image
    stub = r"""W=""
TMP="$(mktemp -d)"
printf 'betterdesk\tbd@sha256:aaa\n' >"$TMP/images.tsv"
printf 'betterdesk\tBetterDesk_server\tsrv@sha256:bbb\n' >"$TMP/sideimages.tsv"
I=""
info() { I="${I}$*;"; }
pyrun() { cat >/dev/null; echo cs-betterdesk; }
docker() {
    local svc img
    case "$1" in
        compose) echo '[]' ;;
        ps) printf 'c1\nc2\n' ;;
        inspect)
            case "$4" in c1) svc=betterdesk img="$MAIN_IMG" ;; *) svc=betterdesk-server img="$SIDE_IMG" ;; esac
            case "$3" in *io.stackhull.service*) printf '%s %s\n' "$svc" "$img" ;; *) printf '%s\n' "$img" ;; esac ;;
    esac
}
"""

    def v24(main: str, side: str) -> str:
        run = f'MAIN_IMG="{main}"; SIDE_IMG="{side}"\nv_projects_digests\nrm -rf -- "$TMP"\nprintf "%s|%s" "$W" "$I"\n'
        return _bash(stub + _bash_fn("v_projects_digests") + "\n" + run)

    assert v24("bd@sha256:aaa", "srv@sha256:bbb") == "|"
    assert v24("bd@sha256:ccc", "srv@sha256:bbb") == "betterdesk: the digest differs from the replaced v1 container; |"
    drift = "WARN betterdesk-server: runs an image no v1 sidecar of betterdesk ran (the manifest image);"
    assert v24("bd@sha256:aaa", "srv:latest") == "betterdesk: the image is not pinned by digest; |" + drift
    # a sidecar on another image than BetterDesk_server ran is named, not failed (its data is what a rollback reads)
    assert v24("bd@sha256:aaa", "srv@sha256:ddd") == "|" + drift


# --- WP-126: the battery follows the spec (V2, V4, V7, V14, V16, V21, V24) ----------------------------------------


def _heredoc(name: str) -> str:
    m = re.search(rf"^read -r -d '' {name} <<'PYEOF' \|\| true\n.*?\nPYEOF$", TEXT, re.M | re.S)
    assert m, name
    return m.group(0)


def test_v21_takeover_kinds_map_to_the_arr_resource_names(tmp_path: Path) -> None:
    from stackhull.migrate.steps import s08_links

    m = re.search(r"^RESOURCES = (\{.*\})$", _helper("LNAMES_PY"), re.M)
    assert m and json.loads(m.group(1)) == s08_links.RESOURCES  # the gate's copy equals the product's
    base, new, tk = tmp_path / "b.tsv", tmp_path / "n.tsv", tmp_path / "t.tsv"
    base.write_text("sonarr\tdownloadclient\tqbit\nsonarr\tnotification\tplex\n", encoding="utf-8")
    tk.write_text("sonarr\tdownload_clients\tqbit\tqbit-v1\nsonarr\tnotifications\tplex\tplex-v1\n", encoding="utf-8")
    new.write_text("sonarr\tdownloadclient\tqbit-v1\nsonarr\tnotification\tplex-v1\n", encoding="utf-8")
    assert _run("LNAMES_PY", str(base), str(new), str(tk)) == ""
    new.write_text("sonarr\tdownloadclient\tqbit\nsonarr\tnotification\tplex-v1\n", encoding="utf-8")
    assert "1 expected names are missing" in _run("LNAMES_PY", str(base), str(new), str(tk))


def test_links_helper_accepts_a_deferred_link() -> None:
    deferred = "deferred: the consumer runs its v1 image until its upgrade (MIGRATION section 9)"
    rows = [{"consumer": "sonarr", "provider": "qbittorrent", "capability": "dl", "mode": "auto", "status": "pending",
             "error": deferred}]  # fmt: skip
    out = _run("LNK_PY", "list", stdin=json.dumps(rows))
    assert "BAD" not in out and "is deferred" in out
    rows[0]["error"] = "something else"
    assert "BAD link sonarr->qbittorrent dl (auto) is pending" in _run("LNK_PY", "list", stdin=json.dumps(rows))


def _posix_py() -> str:
    # the first python that bash can start (a Store-installed python is not visible to a child bash)
    for cand in (Path(sys.executable).as_posix(), "python3", "python"):
        if subprocess.run(["bash", "-s"], input=f'"{cand}" -I -c pass\n'.encode(), capture_output=True).returncode == 0:
            return cand
    pytest.skip("no python that bash can start")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v4_reads_the_sync_json_whatever_the_exit() -> None:
    def v4(doc: str, rc: int) -> str:
        # the doc is inlined: a Store python's temp files are not visible to a child bash
        script = "\n".join([
            "set -uo pipefail", f'PY3="{_posix_py()}"', 'TMP="$(mktemp -d)"', _heredoc("LNK_PY"),
            _bash_fn("pyrun"), _bash_fn("links_sync"), _bash_fn("v_links_resync_zero_write"),
            "CS=cs_stub; cs_stub() {", "cat <<'JSON'", doc, "JSON", f"return {rc}; }}", "starts() { echo same; }",
            'W=""; v_links_resync_zero_write >/dev/null; rm -rf -- "$TMP"; printf "%s" "$W"',
        ])  # fmt: skip
        return _bash(script + "\n")

    row = {"consumer": "a", "provider": "b", "capability": "c", "mode": "auto", "status": "ok"}
    assert v4(json.dumps({"links": [row], "writes_total": 0}), 0) == ""
    bad = {**row, "status": "error"}
    # exit 1 by design (cli/commands/links.py): an auto link is not ok, and the JSON is still judged
    assert v4(json.dumps({"links": [bad], "writes_total": 0}), 1) == "link a->b c is error;"
    assert v4(json.dumps({"links": [], "writes_total": 2}), 0) == "the sync reported writes; "
    assert v4("", 1) == "cs links sync --json is unreadable; "


def test_v7_skips_the_data_top_and_the_apps_not_running_as_911() -> None:
    body = _function_body("v_ownership")
    assert '[ "$l" != data ] || [ "$r" != "$top" ] || depth=1' in body and 'find "$r" -mindepth "$depth"' in body
    assert 'grep -qx "RUNAS ${l}" "$TMP/mani.txt"' in body and "manifest_facts ||" in body


def test_v7_reports_the_cs_managed_secret_files_without_counting_them() -> None:
    # WP-74: a hook-written secret (hookctx Files.render secret=True) is root:<pgid> 0640 by design
    from stackhull.lifecycle import hookctx

    src = Path(hookctx.__file__).read_text(encoding="utf-8")
    assert "0o640 if secret" in src and "self._uid if cfg and not secret else 0, self._gid" in src
    body = _function_body("v_ownership")
    assert 'sec=(-type f -user 0 -group "$OWN" -perm 0640)' in body  # a regular file, root:911, exactly 0640
    finds = re.findall(r'n="\$\(find "\$r" -mindepth "\$depth" (.*?) 2>/dev/null \|', body)
    assert finds == ['"${sec[@]}"', '! \\( "${sec[@]}" \\) \\( ! -user "$OWN" -o ! -group "$OWN" \\)']  # listed; counted
    assert 'info "${l}: ${n} CS-managed secret files are root:${OWN} 0640"' in body


def test_manifest_facts_helper_reads_runs_as_and_sso_from_the_manifests() -> None:
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    ids = ["adguard", "snappymail", "profilarr", "bazarr", "chrome", "plex", "sonarr"]
    proc = subprocess.run([sys.executable, "-c", _helper("MANI_PY"), *ids], capture_output=True, text=True, check=True, env=env)
    lines = set(proc.stdout.splitlines())
    assert {"RUNAS adguard", "RUNAS snappymail", "RUNAS profilarr"} <= lines
    assert not any(ln.startswith("RUNAS") and ln.split()[1] in ("bazarr", "chrome", "plex", "sonarr") for ln in lines)
    # WP-261i: an app with its own login defaults to ``app``; only an app without one defaults to Stackhull SSO
    assert {"SSO chrome chrome"} <= lines
    assert "SSO adguard adguard" in lines  # the named exception: its default is the sign-in with the DNS client paths bypassed
    assert not any(ln.startswith(("SSO plex", "SSO snappymail")) for ln in lines)
    assert not any(ln.startswith(("SSO bazarr", "SSO sonarr", "SSO profilarr")) for ln in lines)


_EDGE_STUB = r"""difftxt() { grep '^[<>]' | cut -c1-90 | head -n 4 | tr '\n' '|'; }
edge_diff() { diff <(awk "$1" "$WORK/base.edge") <(awk "$1" "$WORK/$2.edge") | difftxt; }
info() { :; }
manifest_facts() { printf 'SSO bazarr bazarr\n' >"$TMP/mani.txt"; }
WORK="$(mktemp -d)"; TMP="$WORK"; ETC="$WORK"; DOMAIN="example.com"; SE_WHY=""
printf '[edge]\npanel_host = "panel"\n' >"$ETC/cs.toml"
"""


def _edge(fn: str, sp: str, base: str, now: str) -> str:
    script = _EDGE_STUB + _bash_fn(fn) + "\n" + (
        f"printf '{base}' >\"$WORK/base.edge\"; printf '{now}' >\"$WORK/{sp}.edge\"\n"
        f'SP={sp}; W=""; {fn} >/dev/null; rm -rf -- "$WORK"; printf "%s" "$W"\n'
    )  # fmt: skip
    return _bash(script)


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v14_holds_the_consumer_ports_to_the_edge_leaf() -> None:
    base = r"E plex.example.com AA 2xx -\nE bazarr.example.com AA 2xx -\nK plex 32400 P1\nK stalwart 465 none\n"
    assert _edge("v_certs_served", "apply", base, base.replace("P1", "AA")) == ""
    assert _edge("v_certs_served", "apply", base, base) == "plex 32400 does not serve the imported leaf the edge serves; "
    assert _edge("v_certs_served", "apply", base, base.replace("P1", "none")) == "plex 32400 no longer serves TLS; "
    assert _edge("v_certs_served", "rb", base, base) == ""  # a restored v1 serves its baseline serials
    assert _edge("v_certs_served", "rb", base, base.replace("P1", "AA")).startswith("<")
    moved = base.replace("P1", "AA").replace("bazarr.example.com AA", "bazarr.example.com BB")
    assert _edge("v_certs_served", "apply", base, moved).startswith("<")  # the router serials stay the baseline's


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v16_expects_the_sso_redirect_on_sso_apps_only() -> None:
    base = r"E bazarr.example.com AA 2xx -\nE plex.example.com AA 2xx -\n"
    sso = r"E bazarr.example.com AA 3xx panel.example.com\nE plex.example.com AA 2xx -\n"
    assert _edge("v_edge_routes", "apply", base, sso) == ""
    assert _edge("v_edge_routes", "apply", base, sso.replace("panel.example", "other.example")) == "bazarr.example.com 2xx -> 3xx|"
    plex = r"E bazarr.example.com AA 2xx -\nE plex.example.com AA 3xx panel.example.com\n"
    assert _edge("v_edge_routes", "apply", base, plex) == "plex.example.com 2xx -> 3xx|"  # plex's auth default is app
    assert _edge("v_edge_routes", "rb", base, sso).startswith("<")  # a restored v1 answers as at the baseline
    five = r"E bazarr.example.com AA 5xx -\nE plex.example.com AA 2xx -\n"
    assert _edge("v_edge_routes", "apply", base, five).endswith("Traefik answers 5xx; ")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v24_holds_traefik_to_the_helper_image_pin() -> None:
    stub = r"""W=""
TMP="$(mktemp -d)"
printf 'traefik\tdocker.io/v1/traefik@sha256:v1v1\n' >"$TMP/images.tsv"
: >"$TMP/sideimages.tsv"
info() { :; }
helper_ref() { [ -n "$PIN" ] && echo "$PIN"; }
pyrun() { cat >/dev/null; echo cs-traefik; }
docker() {
    case "$1" in
        compose) echo '[]' ;;
        ps) echo c1 ;;
        inspect) printf 'traefik %s\n' "$IMG" ;;
    esac
}
"""

    def v24(img: str, pin: str) -> str:
        run = f'IMG="{img}"; PIN="{pin}"\nv_projects_digests\nrm -rf -- "$TMP"\nprintf "%s" "$W"\n'
        return _bash(stub + _bash_fn("v_projects_digests") + "\n" + run)

    pin = "docker.io/library/traefik:v3@sha256:pin"
    assert v24(pin, pin) == ""
    assert v24("docker.io/v1/traefik@sha256:v1v1", pin) == "traefik: the digest differs from the replaced v1 container; "
    assert v24("docker.io/library/traefik:v3", pin) == (
        "traefik: the image is not pinned by digest; traefik: the digest differs from the replaced v1 container; "
    )
    assert v24(pin, "") == "traefik: the helper-image pin is unreadable; "


# --- WP-131: host B run 4, the checks that judged the gate instead of the spec (V7, V10, check 82) ---------------


def _line(name: str) -> str:
    """A one-line bash function or assignment of the script, verbatim."""
    m = re.search(rf"^{name}(?:\(\) \{{|=).*$", TEXT, re.M)
    assert m, name
    return m.group(0)


def _v10(port: str, base: str, now: str, pfilt: str | None = None) -> str:
    # pfilt None: the script's own PFILT (the battery); '' is rb.ports
    pf = _line("PFILT") if pfilt is None else f"PFILT='{pfilt}'"
    script = "\n".join([
        'WORK="$(mktemp -d)"', f"PORT={port}", pf, 'SP=apply; W=""',
        f"printf '{base}' >\"$WORK/base.inventory\"", f"printf '{now}' >\"$WORK/apply.inventory\"",
        'ss() { printf \'tcp LISTEN 0 4096 127.0.0.1:%s 0.0.0.0:*\\n\' "$PORT"; }',
        _line("lines"), _line("difftxt"), _bash_fn("inv_diff"), _bash_fn("v_ports"),
        'v_ports; rm -rf -- "$WORK"; printf "%s" "$W"',
    ])  # fmt: skip
    return _bash(script + "\n")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v10_expects_the_panel_port_listener_on_any_address_and_flags_any_other() -> None:
    base = r"L tcp 0.0.0.0:8800\nL tcp 0.0.0.0:22\n"
    # run 4: the manager's listener on v1's bridge gateway on a non-8800 panel port (WP-122)
    assert _v10("8810", base, r"L tcp 0.0.0.0:22\nL tcp 192.0.2.1:8810\n") == ""
    assert _v10("8810", base, r"L tcp 0.0.0.0:22\nL tcp [2001:db8::1]:8810\n") == ""
    assert _v10("8800", base, r"L tcp 0.0.0.0:22\nL tcp 192.0.2.1:8800\n") == ""
    other = _v10("8810", base, r"L tcp 0.0.0.0:22\nL tcp 192.0.2.1:8810\nL tcp 0.0.0.0:9999\n")
    assert other.startswith("the listener set changed: > L tcp 0.0.0.0:9999")
    # with a non-8800 panel port, v1's dashboard still on 8800 is not the expected listener
    assert "> L tcp 0.0.0.0:8800" in _v10("8810", base, r"L tcp 0.0.0.0:22\nL tcp 0.0.0.0:8800\n")
    assert "< L tcp 0.0.0.0:22" in _v10("8810", base, r"L tcp 192.0.2.1:8810\n")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_rb_ports_stays_strict_after_a_rollback() -> None:
    assert re.search(r"^    PFILT='' vone rb\.ports ports ", TEXT, re.M)
    base = r"L tcp 0.0.0.0:8800\nL tcp 0.0.0.0:22\n"
    assert _v10("8810", base, base, pfilt="") == ""  # v1 holds 8800 again; loopback is left out by INV_SKIP
    left = _v10("8810", base, r"L tcp 0.0.0.0:8800\nL tcp 0.0.0.0:22\nL tcp 192.0.2.1:8810\n", pfilt="")
    assert left.startswith("the listener set changed: > L tcp 192.0.2.1:8810")


def _ownership_list(path: Path, rows: list[dict[str, object]]) -> Path:
    import gzip

    with gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in rows))
    return path


def test_rb_ownership_accepts_911_or_the_recorded_owner_and_fails_any_other(tmp_path: Path) -> None:
    root = tmp_path / "cfg"
    root.mkdir()
    (root / "a.txt").write_text("x", encoding="utf-8")
    st = os.lstat(root / "a.txt")
    me = f"{st.st_uid}:{st.st_gid}"

    def check(own: str, uid: int, gid: int, owned: str = "3") -> str:
        rows = [{"root": str(root), "path": p, "uid": uid, "gid": gid} for p in (".", "a.txt", "gone.txt")]
        return _run("RBOWN_PY", str(_ownership_list(tmp_path / "l.jsonl.gz", rows)), own, owned)

    # still at the D19 owner (the test's own uid:gid stands in for 911:911)
    out = check(me, 4343, 4343)
    assert "BAD" not in out
    assert out.endswith(f"INFO listed 3 (the apply changed 3): 2 at {me}, 0 back at the recorded owner, 1 gone\n")
    # re-chowned by the v1 entrypoint to the owner the apply recorded (lsio PUID 0, BetterDesk root, Wizarr 1000)
    out = check("4242:4242", st.st_uid, st.st_gid)
    assert "BAD" not in out and "0 at 4242:4242, 2 back at the recorded owner" in out
    # any other owner fails, with counts and owners only, never a path
    out = check("4242:4242", 4343, 4343)
    want = f"BAD 2 of 3 listed paths are owned neither 4242:4242 nor by their recorded previous owner ({me} x2)\n"
    assert out.startswith(want)
    assert str(root) not in out and "a.txt" not in out
    empty = _run("RBOWN_PY", str(_ownership_list(tmp_path / "e.jsonl.gz", [])), "911:911", "5")
    assert empty.startswith("BAD the ownership path list is empty, the apply changed 5\n")
    (tmp_path / "bad.gz").write_bytes(b"not gzip")
    assert _run("RBOWN_PY", str(tmp_path / "bad.gz"), "911:911", "1").startswith("BAD the ownership path list is unreadable")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_rb_ownership_fails_without_the_list_and_reads_the_current_run() -> None:
    script = "\n".join(['RBW=""', _bash_fn("rb_owned"), 'rb_owned /nonexistent/ownership-paths.jsonl.gz; printf "%s" "$RBW"'])
    assert _bash(script + "\n") == "no ownership path list in the run dir; "
    assert 'rb_owned "$STATE/migration/$(mig runid)/ownership-paths.jsonl.gz"' in _function_body("rb_v1_works")
    assert '"${OWN}:${OWN}" "$(mig owned)"' in _function_body("rb_owned")
    assert 'find "$id0" -user' not in TEXT  # the old count of 911 paths against `mig owned` is gone


def _mount(dest: str, rw: bool = True, kind: str = "bind") -> dict[str, object]:
    return {"Type": kind, "Source": "/srv/config/x" + dest, "Destination": dest, "RW": rw}


def test_rb_probe_skips_read_only_binds() -> None:
    def probes(*mounts: dict[str, object]) -> list[str]:
        doc = _inspect()
        doc["Mounts"] = list(mounts)
        return _run("INV_PY", "probes", stdin=json.dumps([doc])).splitlines()

    # CrossSeed: /torrents is read-only by design, so the probe goes to the first rw bind after it
    assert probes(_mount("/config"), _mount("/torrents", rw=False), _mount("/cross-seed")) == ["/config", "/cross-seed"]
    assert probes(_mount("/config"), _mount("/torrents", rw=False)) == ["/config"]
    assert probes(_mount("/config", rw=False), _mount("/data")) == ["/data"]
    assert probes(_mount("/cache", kind="volume"), _mount("/media")) == ["/config", "/media"]  # /config: test -d decides
    assert 'pyrun "$INV_PY" probes' in _function_body("rb_v1_works")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_rb_v1_user_holds_each_container_to_its_baseline_puid_pgid() -> None:
    def env_doc(name: str, *env: str) -> str:
        doc = _inspect(name="/" + name)
        doc["Config"] = {"Image": "example/app:1", "Env": ["TZ=UTC", *env]}
        return json.dumps([doc])

    base = env_doc("Wizarr", "PUID=1000", "PGID=1000")
    ids = _run("INV_PY", "ids", stdin=base)
    assert ids == "P Wizarr 1000 1000\n" and "UTC" not in ids  # no other env value is printed

    def user(now: str, container: str = "Wizarr") -> str:
        script = "\n".join([
            "set -uo pipefail", f'PY3="{_posix_py()}"', 'WORK="$(mktemp -d)"', _heredoc("INV_PY"), _bash_fn("pyrun"),
            f"printf '{ids.strip()}\\n' >\"$WORK/base.ids\"", "docker() {", "cat <<'JSON'", now, "JSON", "}",
            _bash_fn("rb_v1_user"), f'out="$(rb_v1_user {container})"; rm -rf -- "$WORK"; printf "%s" "$out"',
        ])  # fmt: skip
        return _bash(script + "\n")

    assert user(base) == ""  # Wizarr's v1 1000 matches its baseline: not held to 0
    assert user(env_doc("Wizarr", "PUID=0", "PGID=0")) == "Wizarr runs as PUID/PGID 0 0, the baseline had 1000 1000; "
    assert user(env_doc("Wizarr")) == "Wizarr runs as PUID/PGID - -, the baseline had 1000 1000; "
    assert user(env_doc("Sonarr", "PUID=0"), "Sonarr") == "Sonarr: no baseline PUID/PGID; "
    assert 'v1_inspect | pyrun "$INV_PY" ids | LC_ALL=C sort >"$WORK/$1.ids"' in _function_body("snap_inv")
    assert "does not run as 0:0" not in TEXT


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_own_scope_keeps_the_mounted_trees_of_a_root_only() -> None:
    def scope(root: str, *sources: str) -> list[str]:
        src = "\\n".join(sources)
        run = f"f=\"$(mktemp)\"; printf '{src}\\n' >\"$f\"; own_scope '{root}' \"$f\"; rm -f -- \"$f\"\n"
        return _bash(_bash_fn("own_scope") + "\n" + run).splitlines()

    r = "/srv/config/sftpgo"
    mounts = (f"{r}/var/lib/sftpgo", f"{r}/srv/sftpgo", f"{r}/srv/sftpgo/data", "/var/run/docker.sock", "/srv/config/sftpgo2")
    assert scope(r, *mounts) == [f"{r}/srv/sftpgo", f"{r}/var/lib/sftpgo"]  # nested and sibling-prefix sources dropped
    assert scope(r, f"{r}/a-x", f"{r}/a", f"{r}/a/b") == [f"{r}/a", f"{r}/a-x"]
    assert scope("/srv/data", "/srv/data", "/srv/data/media") == ["/srv/data"]  # the root itself is mounted
    assert scope("/srv/data/media", "/srv/data") == ["/srv/data/media"]  # a source above the root holds all of it
    assert scope(r, "/srv/config/chrome/config") == []


_V7_STUB = r"""set -uo pipefail
R="$(readlink -f "$(mktemp -d)")"; TMP="$R/tmp"; OWN=911; W=""; I=""
mkdir -p "$TMP" "$R/config/sftpgo/var/lib/sftpgo" "$R/config/sftpgo/srv/sftpgo" "$R/config/chrome/config" "$R/data/media"
: >"$R/config/chrome/users.htpasswd"; : >"$TMP/mani.txt"
printf 'sftpgo\t%s\t3\nchrome\t%s\t1\ndata\t%s\t1\n' "$R/config/sftpgo" "$R/config/chrome" "$R/data" >"$TMP/roots.tsv"
info() { I="${I}$*;"; }
manifest_facts() { :; }
docker() {
    case "$1" in
        ps) echo c1 ;;
        inspect) printf '%s\n' "$R/config/sftpgo/var/lib/sftpgo" "$R/config/sftpgo/srv/sftpgo" "$R/config/chrome/config" "$R/data" /etc/localtime ;;
    esac
}
NOTOWN="$R/notown"
printf '%s\n' "$R/config/sftpgo/var" "$R/config/sftpgo/var/lib" "$R/config/sftpgo/srv" "$R/config/chrome/users.htpasswd" "$R/data" >"$NOTOWN"
find() { # the paths at or below $1 (itself only at -mindepth 0) that the fixture lists as not 911:911
    local x
    [ "$4" = '!' ] || return 0
    while IFS= read -r x; do
        { [ "$x" = "$1" ] && [ "$3" = 0 ]; } || [ "${x#"$1"/}" != "$x" ] || continue
        printf '%s\n' "$x"
    done <"$NOTOWN"
}
"""


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_v7_skips_an_intermediate_v1_dir_but_fails_a_root_owned_file_inside_a_mounted_root() -> None:
    # run 4: SFTPGo's var, var/lib and srv, and Chrome's users.htpasswd, sit above or beside what the v2 apps mount
    def v7(*extra: str) -> str:
        add = "".join(f'printf \'%s\\n\' "$R/{p}" >>"$NOTOWN"\n' for p in extra)
        fns = "\n".join(_bash_fn(n) for n in ("v2_sources", "own_scope", "v_ownership"))
        return _bash(_V7_STUB + fns + "\n" + add + 'v_ownership; rm -rf -- "$R"; printf "%s" "$W"\n')

    assert v7() == ""  # the intermediate dirs, the v1-only file and data_root's top keep their v1 owner
    assert v7("config/sftpgo/var/lib/sftpgo/sftpgo.db") == "sftpgo: 1 paths are not owned 911:911; "
    assert v7("config/sftpgo/srv/sftpgo") == "sftpgo: 1 paths are not owned 911:911; "  # a mounted root itself
    assert v7("data/media/film.mkv") == "data: 1 paths are not owned 911:911; "
    assert 'v2_sources >"$TMP/own.sources" ||' in _function_body("v_ownership")


def test_rb_certs_served_holds_stalwarts_managed_keys_to_the_baseline_hash(tmp_path: Path) -> None:
    """WP-138: MAILCFG_PY hashes the keys configure manages; a restored file hashes like v1's, Stackhull's does not."""
    from test_migrate_stalwart_config import V1, V1_SECRET, cs_of

    from stackhull.migrate.stalwart_config import _render

    def sha(raw: bytes) -> str:
        f = tmp_path / "config.toml"
        f.write_bytes(raw)
        out = _run("MAILCFG_PY", str(f)).strip()
        assert re.fullmatch(r"[0-9a-f]{16}", out) and V1_SECRET not in out
        return out

    cs = cs_of(V1)
    restored, _ = _render(cs.decode(), V1.decode())
    assert sha(cs) != sha(V1) == sha(restored.encode())
    assert sha(V1) == sha(V1.replace(b'hostname = "mail.example.com"', b'hostname = "mx.example.com"'))  # not managed
    assert 'verdict rb.certs_served "${W}$(app_diff hash:mailcfg base rb)"' in CODE
    assert "mailcfg_sha256" in _function_body("snap_apps")


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize(
    ("states", "polls", "said"),
    [
        ("running/healthy", 0, ""),  # healthy at once: no wait
        ("running/starting running/starting running/healthy", 2, ""),  # run 5: vaultwarden starting after boot
        ("running/starting running/unhealthy", 1, ""),  # unhealthy: V1 judges at once, no more waiting
        ("exited/-", 0, ""),  # exited: no wait at all
        ("running/starting", 60, "apps still starting after 300 s: vw"),  # bounded
    ],
)
def test_pr_apps_healthy_waits_only_while_an_app_is_starting(states: str, polls: int, said: str) -> None:
    """Run-5 gate timing (WP-138): apps_settle waits up to its bound while a container is running/starting."""
    stub = rf"""TMP="$(mktemp -d)"
printf 'x\tvw\n' >"$TMP/map.tsv"
printf '%s\n' {states} >"$TMP/seq"
info() {{ echo "$*"; }}
sleep() {{ SECONDS=$((SECONDS + $1)); echo poll >>"$TMP/polls"; }}
app_states() {{ local l; l="$(head -n 1 "$TMP/seq")"; [ "$(wc -l <"$TMP/seq")" -gt 1 ] && sed -i 1d "$TMP/seq"; echo "$l"; }}
"""
    tail = 'SECONDS=0\napps_settle 300\necho "polls=$(cat "$TMP/polls" 2>/dev/null | wc -l)"\n'
    out = _bash(_bash_fn("apps_settle") + "\n" + stub + tail)
    lines = out.splitlines()
    assert lines[-1] == f"polls={polls}" and "".join(lines[:-1]).strip() == said
    assert "apps_settle 300" in _function_body("phase_post_reboot")
    assert 's="$(app_states "$id")"' in _function_body("v_apps_healthy")


def test_prowlarr_indexer_proxies_are_in_the_arr_names_list(tmp_path: Path) -> None:
    """WP-139: the cf-solver takeover's rename is in the names lists, so an undo that misses it fails check 72."""
    assert re.search(r'^\s*\[ "\$app" = prowlarr \] && kinds="\$kinds applications indexerProxy"', TEXT, re.M)
    base, new, tk = tmp_path / "b.tsv", tmp_path / "n.tsv", tmp_path / "t.tsv"
    base.write_text("prowlarr\tindexerProxy\tFlareSolverr\n", encoding="utf-8")
    tk.write_text("prowlarr\tindexer_proxies\tFlareSolverr\tFlareSolverr (CS)\n", encoding="utf-8")
    new.write_text("prowlarr\tindexerProxy\tFlareSolverr (CS)\n", encoding="utf-8")
    assert _run("LNAMES_PY", str(base), str(new), str(tk)) == ""  # V21: renamed as listed
    new.write_text("prowlarr\tindexerProxy\tFlareSolverr\n", encoding="utf-8")
    assert "1 expected names are missing" in _run("LNAMES_PY", str(base), str(new), str(tk))


# --- WP-186: host B run 12 follow-ups -----------------------------------------------------------------------


def test_qb_login_waits_out_a_webui_flood_but_not_a_refusal() -> None:
    body = _function_body("qb_login")
    assert "CS_GATE_QBIT_SETTLE:-240" in body and "while :; do" in body and "sleep 10" in body
    # a real refusal or a ban ends at once (retrying a wrong password would earn a ban)
    assert '[ "$out" = 200 ] || [ "$out" = 403 ]' in body
    # the credential files are shredded on both the success and the refusal path
    assert body.count('shred_rm "$TMP/qb.user" "$TMP/qb.pw"') == 2
    assert "--retry 6 --retry-delay 10 --retry-connrefused" in _function_body("snap_apps")


def test_kept_data_skips_only_the_count_of_scratch_dirs() -> None:
    body = _function_body("v_kept_data")
    assert body.index('is gone; ') < body.index('kept_scratch "$d" && continue') < body.index("find \"$d\"")
    scratch = _function_body("kept_scratch")
    assert "[Tt]ranscode" in scratch and "return 1" in scratch
