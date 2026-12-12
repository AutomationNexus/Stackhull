"""The dry-run report and plan (WP-16 part a2): sections, blockers, plan hash, read-only."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import uuid
from types import SimpleNamespace

import pytest
from v1_fixture import V4, V6, acme_file, add_app, build_v1, registry_without

from stackhull.apps.registry import Registry
from stackhull.docker.fake import throwaway_bundle
from stackhull.migrate import dryrun, readonly
from stackhull.migrate.dryrun import Probes, plan_hash, render_text, run_dry_run
from stackhull.migrate.readonly import ReadOnlyDocker

READ_METHODS = {
    "list_containers", "inspect_container", "inspect_image", "network_inspect",
    "version", "info", "list_images", "list_networks",
}  # fmt: skip


def go(fx, tmp_path, **kw):
    probes = kw.pop("probes", None) or Probes(statvfs=None)
    return run_dry_run(
        fx.state_path, ReadOnlyDocker(fx.docker), fx.env, Registry.load(),
        state_dir=tmp_path / "mgr" / "state", probes=probes, **kw,
    )  # fmt: skip


def section(rep, n):
    return rep.sections[n - 1]


def codes(rep):
    return {b["code"] for b in rep.blockers}


def test_report_shape_and_sections(tmp_path):
    rep = go(build_v1(tmp_path), tmp_path)
    assert rep.stored is False and rep.report_version == 1
    assert [s.n for s in rep.sections] == list(range(1, 11))
    assert all(s.status != "deferred" and s.deferred_to is None for s in rep.sections)
    assert len(rep.reminders) == 4
    assert rep.plan_hash == plan_hash(rep.plan)
    assert rep.to_dict()["plan"]["order"] == rep.plan.order


def test_plan_apps_sidecars_and_mounts(tmp_path):
    fx = build_v1(tmp_path)
    plan = go(fx, tmp_path).plan
    apps = {a["app_id"]: a for a in plan.apps}
    assert set(apps) == {"traefik", "sonarr", "qbittorrent", "paperless", "heimdall"}
    sonarr = apps["sonarr"]
    assert sonarr["project"] == sonarr["container"] == "cs-sonarr"
    assert sonarr["aliases"] == ["sonarr", "Sonarr"]
    assert sonarr["static_ips"]["cognitivesystems"] == {"ipv4": "172.30.0.20"}
    assert sonarr["image_pinned"] and "@sha256:" in sonarr["image"]
    assert list(sonarr["config_mounts"].values()) == [str(fx.config_root / "Sonarr")]
    assert [x["v1_container"] for x in apps["paperless"]["sidecars"]] == ["Paperless_tika"]
    assert apps["paperless"]["sidecars"][0]["image_pinned"] is False
    assert apps["heimdall"]["was_running"] is False
    assert apps["traefik"]["ports"] == ["127.0.0.1:443->443/tcp"]
    assert plan.order[0] == "qbittorrent" and plan.order[-1] == "traefik"
    removed = {c["container"]: c["kind"] for c in plan.removals["containers"]}
    assert removed == {
        "Rarrnomore": "out_of_set", "SomethingElse": "out_of_set",
        "Redis": "leftover", "Traefik_cert_dumper": "leftover",
    }  # fmt: skip
    assert plan.network["subnets"] == ["172.30.0.0/24", "2001:db8:30::/80"]


@pytest.mark.parametrize("extras", [False, True])
def test_only_read_methods_touch_docker(tmp_path, extras):
    fx = build_v1(tmp_path, extras=extras)
    go(fx, tmp_path)
    assert fx.docker.calls
    assert {c.method for c in fx.docker.calls} <= READ_METHODS


def tree_hash(top):
    h = hashlib.sha256()
    for here, dirs, files in sorted(os.walk(top)):
        for name in sorted([*dirs, *files]):
            path = os.path.join(here, name)
            st = os.lstat(path)
            h.update(f"{os.path.relpath(path, top)}|{st.st_mode}|{st.st_mtime_ns}".encode())
            if name in files:
                with open(path, "rb") as f:
                    h.update(f.read())
    return h.hexdigest()


@pytest.mark.parametrize("extras", [False, True])
def test_dryrun_never_runs_compose(tmp_path, monkeypatch, extras):
    def refuse(*a, **k):
        raise AssertionError(f"subprocess outside HostEnv.run: {a!r}")

    for name in ("run", "Popen", "check_output", "call"):
        monkeypatch.setattr(subprocess, name, refuse)
    fx = build_v1(tmp_path, extras=extras)
    go(fx, tmp_path)
    assert fx.ran
    for argv in fx.ran:
        assert "compose" not in argv
        assert any(p.fullmatch(" ".join(argv)) for p in readonly._ALLOWED), argv


@pytest.mark.parametrize("extras", [False, True])
def test_dryrun_leaves_v1_tree_unchanged(tmp_path, extras):
    fx = build_v1(tmp_path, extras=extras)
    before = tree_hash(fx.root)
    go(fx, tmp_path)
    assert tree_hash(fx.root) == before
    assert not (tmp_path / "mgr").exists()


def test_reminder_text_is_outside_the_plan_hash(tmp_path, monkeypatch):
    fx = build_v1(tmp_path)
    a = go(fx, tmp_path)
    monkeypatch.setattr(dryrun, "OPERATOR_PRECONDITION", tuple(f"{m} (reworded)" for m in dryrun.OPERATOR_PRECONDITION))
    b = go(fx, tmp_path)
    assert [r["message"] for r in a.reminders] != [r["message"] for r in b.reminders]
    assert a.plan_hash == b.plan_hash


def test_manager_port_collision_warns(tmp_path):
    fx = build_v1(tmp_path)
    fx.outputs["ss -Htlnp"] = (0, 'LISTEN 0 128 127.0.0.1:8801 *:* users:(("nginx",pid=77,fd=6))')
    rep = go(fx, tmp_path, manager_port=8801)
    assert any("port 8801 (the manager's) is held by pid 77" in w for w in section(rep, 1).warnings)
    assert "v1_dashboard_process" not in codes(rep)


def test_plan_hash_is_stable_and_ignores_volatile_fields(tmp_path):
    fx = build_v1(tmp_path)
    a, b = go(fx, tmp_path), go(fx, tmp_path)
    assert a.id != b.id and a.plan_hash == b.plan_hash
    changed = go(fx, tmp_path)
    changed.plan.order.reverse()
    assert plan_hash(changed.plan) != a.plan_hash


def test_manifest_missing_is_a_blocker_per_unmapped_app(tmp_path):
    fx = build_v1(tmp_path)
    add_app(fx, "Autobrr")  # a recognised app; its manifest is taken out of the registry (all v1 names are mapped by WP-28c)
    rep = run_dry_run(fx.state_path, ReadOnlyDocker(fx.docker), fx.env, registry_without("autobrr"),
                      state_dir=tmp_path / "mgr" / "state", probes=Probes(statvfs=None))  # fmt: skip
    missing = {b["message"] for b in rep.blockers if b["code"] == "manifest_missing"}
    assert any("autobrr" in m for m in missing) and not any("paperless" in m for m in missing)
    assert not any("paperless" in m for m in missing) and not any("heimdall" in m for m in missing)
    assert section(rep, 2).status == "fail"


def test_digestless_image_warns_and_keeps_id(tmp_path):
    rep = go(build_v1(tmp_path), tmp_path)
    assert any("Paperless_tika" in w and "digest" in w for w in section(rep, 2).warnings)


def test_trusted_proxy_cidr_mismatch_blocks(tmp_path):
    fx = build_v1(tmp_path)
    fx.state["site"]["network"]["trusted_proxy_cidrs"].append("10.9.0.0/16")
    fx.rewrite_state()
    rep = go(fx, tmp_path)
    assert "traefik_trusted_ips" in codes(rep)
    assert section(rep, 4).status == "fail"
    block = next(b for b in rep.blockers if b["code"] == "traefik_trusted_ips")
    assert "10.9.0.0/16" in block["message"] and block["hint"]


def test_trusted_cidrs_as_v1_profile_comma_string(tmp_path):
    # v1's homeserver profile ships trusted_proxy_cidrs as one comma string (M2 gate dry-run)
    fx = build_v1(tmp_path)
    net = fx.state["site"]["network"]
    net["trusted_proxy_cidrs"] = ", ".join(net["trusted_proxy_cidrs"])
    fx.rewrite_state()
    rep = go(fx, tmp_path)
    assert "traefik_trusted_ips" not in codes(rep)
    assert section(rep, 4).data["traefik_trusted_ips"]["v1"] == [V4, V6]
    assert rep.plan.v1_values["trusted_proxy_cidrs"] == [V4, V6]
    net["trusted_proxy_cidrs"] += ",10.9.0.0/16"
    fx.rewrite_state()
    block = next(b for b in go(fx, tmp_path).blockers if b["code"] == "traefik_trusted_ips")
    assert f"v1 has {V4}, {V6}, 10.9.0.0/16;" in block["message"]


@pytest.mark.parametrize(
    "value,want",
    [
        (" 10.1.0.0/16 , ,10.2.0.0/16,", ["10.1.0.0/16", "10.2.0.0/16"]),
        ([" 10.1.0.0/16 ", "", None], ["10.1.0.0/16"]),
        ("  ", []),
        (None, []),
        (5, []),
        ({"10.1.0.0/16": 1}, []),
    ],
)
def test_cidr_list_shapes(value, want):
    assert dryrun._cidr_list(value) == want


def test_matching_trusted_cidrs_pass(tmp_path):
    rep = go(build_v1(tmp_path), tmp_path)
    assert "traefik_trusted_ips" not in codes(rep)
    assert section(rep, 4).data["traefik_trusted_ips"]["ok"] is True


def test_stalwart_trusted_networks_read_from_config(tmp_path):
    fx = build_v1(tmp_path)
    from v1_fixture import add_app

    cfg = fx.config_root / "Stalwart"
    cfg.mkdir()
    (cfg / "config.toml").write_text('[proxy]\ntrusted-networks = ["10.8.0.0/16"]\n', encoding="utf-8")
    add_app(fx, "Stalwart", mounts=((cfg, "/opt/stalwart"),))
    rep = go(fx, tmp_path)
    assert rep.plan.v1_values["stalwart_trusted_networks"] == ["10.8.0.0/16"]
    assert "stalwart_trusted_networks" in codes(rep)


def test_firewall_rules_listed_and_unreadable_is_a_warning(tmp_path):
    fx = build_v1(tmp_path)
    fx.outputs["iptables -S"] = (0, "-P INPUT DROP\n-A FORWARD -s 172.30.0.0/24 -j ACCEPT\n")
    rep = go(fx, tmp_path)
    s4 = section(rep, 4)
    assert s4.data["firewall_rules"] == ["iptables: -A FORWARD -s 172.30.0.0/24 -j ACCEPT"]
    assert any("INPUT policy is DROP" in w for w in s4.warnings)
    assert any("ip6tables" in w for w in s4.warnings)


def test_docker_version_failure_blocks(tmp_path):
    fx = build_v1(tmp_path)
    fx.docker.set_versions(engine="20.10.0")
    rep = go(fx, tmp_path)
    assert "docker_version" in codes(rep)


def test_disk_space_blocker_and_ok(tmp_path):
    fx = build_v1(tmp_path)
    tiny = SimpleNamespace(f_bavail=1, f_frsize=1)
    huge = SimpleNamespace(f_bavail=10**9, f_frsize=4096)
    assert "disk_space" in codes(go(fx, tmp_path, probes=Probes(statvfs=lambda _: tiny)))
    assert "disk_space" not in codes(go(fx, tmp_path, probes=Probes(statvfs=lambda _: huge)))


def test_hardlinks_split_blocks_on_different_devices(tmp_path):
    fx = build_v1(tmp_path)
    devs = {"torrents": 1, "media": 2}
    probes = Probes(statvfs=None, dev=lambda p: devs[os.path.basename(p)])
    rep = go(fx, tmp_path, probes=probes)
    assert "hardlinks_split" in codes(rep)
    assert section(rep, 1).status == "fail"


def test_dashboard_process_blocks(tmp_path):
    fx = build_v1(tmp_path)
    (fx.root / "proc" / "4242").mkdir(parents=True)
    rep0 = go(fx, tmp_path)
    fx.outputs["ss -Htlnp"] = (0, 'LISTEN 0 128 127.0.0.1:8800 *:* users:(("python3",pid=4242,fd=3))')
    rep = go(fx, tmp_path)
    assert section(rep, 1).data["dashboard"] == {"kind": "process", "pid": 4242}
    assert "v1_dashboard_process" in codes(rep)
    assert rep.plan.dashboard == {"kind": "process"}  # the pid stays out of the plan
    fx.outputs["ss -Htlnp"] = (0, 'LISTEN 0 128 127.0.0.1:8800 *:* users:(("python3",pid=4343,fd=3))')
    assert go(fx, tmp_path).plan_hash == rep.plan_hash != rep0.plan_hash


def test_du_excludes_keep_a_leading_dot(tmp_path):
    for rel in (".cache/a", "logs/b", "keep/c"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(b"x" * 10)
    size, cut = dryrun._du(tmp_path, (".cache", "logs"), float("inf"), lambda: 0.0)
    assert (size, cut) == (10, False)


def test_truncated_estimate_is_a_lower_bound_warning(tmp_path):
    fx = build_v1(tmp_path)
    rep = go(fx, tmp_path, probes=Probes(statvfs=None, scan_seconds=-1.0))
    assert any("lower bound" in w for w in section(rep, 1).warnings)
    assert rep.snapshot_estimate_overestimate is False


def test_collector_failure_becomes_an_error_section(tmp_path, monkeypatch):
    def boom(ctx, s):
        raise RuntimeError("do not leak this")

    monkeypatch.setattr(dryrun, "_s9", boom)
    rep = go(build_v1(tmp_path), tmp_path)
    s9 = section(rep, 9)
    assert s9.status == "error" and s9.error == "RuntimeError"
    assert "do not leak this" not in json.dumps(rep.to_dict())
    assert section(rep, 2).status != "error"


def test_removals_section_lists_orphans_and_left_behind(tmp_path):
    fx = build_v1(tmp_path)
    (fx.config_root / "Orphaned").mkdir()
    scratch = fx.data_root.parent / "transcode"
    scratch.mkdir()
    (scratch / "session.ts").write_bytes(b"v1 scratch")
    s9 = section(go(fx, tmp_path), 9)
    assert s9.data["orphan_config_dirs"] == ["Orphaned"]
    assert s9.data["left_behind"] == [str(scratch)]
    assert (fx.config_root / "Orphaned").is_dir()
    # WP-63: the v1 transcode scratch path is reported, never moved or copied into the new tree
    assert (scratch / "session.ts").read_bytes() == b"v1 scratch"
    assert not [p for p in (tmp_path / "mgr").rglob("*") if p.name == "transcode"]


def test_downtime_lines_are_estimates_in_order(tmp_path):
    rep = go(build_v1(tmp_path), tmp_path)
    s10 = section(rep, 10)
    assert s10.data["estimate"] is True
    assert [r["app"] for r in s10.data["apps"]] == rep.plan.order
    assert all("(estimate)" in ln for ln in s10.lines)


def test_render_text_blockers_first_and_reminders(tmp_path):
    fx = build_v1(tmp_path)
    text = "\n".join(render_text(go(fx, tmp_path).to_dict()))
    assert text.index("Blockers (") < text.index("1. Host & preconditions")
    assert text.index("10. Downtime and order") < text.index("Reminders")
    assert "stored: false" in text and "set up the manager first" in text
    assert "crossseed split" not in text  # WP-28c made section 7 whole: nothing is deferred to WP-28 any more
    assert text.count("operator") == 0 and "snapshot or full backup" in text


@pytest.mark.linux
def test_ownership_scan_counts_per_owner_and_samples(tmp_path):
    fx = build_v1(tmp_path)
    (fx.data_root / "media" / "a.mkv").write_text("x")
    (fx.data_root / "media" / "b.mkv").write_text("yy")
    os.link(fx.data_root / "media" / "a.mkv", fx.data_root / "media" / "hard.mkv")
    rep = go(fx, tmp_path)
    data = next(r for r in section(rep, 8).data["roots"] if r["label"] == "data")
    uid = f"{os.getuid()}:{os.getgid()}"
    assert data["owners"][uid] == data["entries"]
    assert data["entries"] == 4  # torrents, media, a, b: the hardlink counts once
    assert data["wrong"] == (0 if uid == "911:911" else 4)
    assert len(data["samples"]) <= 20 and not data["truncated"]


@pytest.mark.linux
def test_ownership_scan_stops_at_its_time_budget(tmp_path):
    fx = build_v1(tmp_path)
    for i in range(600):
        (fx.data_root / "media" / f"f{i}").write_text("x")
    ticks = iter(range(0, 10**6, 100))
    probes = Probes(statvfs=None, clock=lambda: float(next(ticks)), scan_seconds=1.0)
    rep = go(fx, tmp_path, probes=probes)
    assert section(rep, 8).data["truncated"] is True
    assert any("lower bound" in w for w in section(rep, 8).warnings)


@pytest.mark.linux
@pytest.mark.parametrize(("owners", "blocked"), [({"0:0": 3}, False), ({"65534:65534": 3}, True)])
def test_root_squash_from_owner_evidence(tmp_path, monkeypatch, owners, blocked):
    fx = build_v1(tmp_path)
    (fx.root / "proc").mkdir(exist_ok=True)
    real = os.path.realpath(fx.data_root)
    (fx.root / "proc" / "mounts").write_text(f"nas.example.test:/export {real} nfs4 rw 0 0\n")
    scan = dryrun.owner_scan
    monkeypatch.setattr(dryrun, "owner_scan", lambda roots, probes: [
        dict(r, owners=owners) if r["label"] == "data" else r for r in scan(roots, probes)])  # fmt: skip
    rep = go(fx, tmp_path)
    assert ("root_squash" in codes(rep)) is blocked
    assert any("keeps owner 0" in ln for ln in section(rep, 1).lines) is not blocked


@pytest.mark.linux
def test_root_squash_needs_no_evidence_to_stay_a_warning(tmp_path):
    fx = build_v1(tmp_path)
    (fx.root / "proc").mkdir(exist_ok=True)
    real = os.path.realpath(fx.data_root)
    (fx.root / "proc" / "mounts").write_text(f"nas.example.test:/export {real} nfs4 rw 0 0\n")
    rep = go(fx, tmp_path)
    assert "root_squash" not in codes(rep)
    assert any("root squash" in w for w in section(rep, 1).warnings) or os.getuid() == 0


# ---------------------------------------------------------------- part b1: sections 2 (adguard), 3, 5, 6, 7


def fake_http(routes, seen):
    """A transport answering ``routes`` ({path: json}); records every ``(method, url, headers)``."""

    def get(url, headers, timeout):
        seen.append(("GET", url, dict(headers)))
        path = "/" + url.split("/", 3)[3]
        return (200, json.dumps(routes[path]).encode()) if path in routes else (404, b"")

    return get


def edit_db(path, sql, args=()):
    conn = sqlite3.connect(path)
    conn.execute(sql, args)
    conn.commit()
    conn.close()


def test_adguard_web_port_3000_is_ok_and_another_port_blocks(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    assert "adguard_web_port" not in codes(go(fx, tmp_path))
    (fx.config_root / "AdGuard" / "AdGuardHome.yaml").write_text("http:\n  address: 0.0.0.0:8080\n", encoding="utf-8")
    rep = go(fx, tmp_path)
    blocker = next(b for b in rep.blockers if b["code"] == "adguard_web_port")
    assert blocker["section"] == 2
    assert blocker["hint"] == "AdGuard's web UI is on port 8080; set it to 3000 in AdGuard first"


def _no_manifest(monkeypatch, *apps):
    """Pretend these apps have no pack yet, whatever the bundled catalog ships."""
    real = dryrun._Ctx.manifest
    monkeypatch.setattr(dryrun._Ctx, "manifest", lambda self, app: None if app in apps else real(self, app))


def test_path_continuity_ok_deferred_and_warn(tmp_path, monkeypatch):
    _no_manifest(monkeypatch, "sonarr", "qbittorrent", "crossseed", "bazarr", "radarr", "whisparr")
    fx = build_v1(tmp_path, extras=True)
    edit_db(fx.config_root / "Sonarr" / "sonarr.db", "INSERT INTO RootFolders VALUES ('/mnt/elsewhere/tv')")
    s3 = section(go(fx, tmp_path), 3)
    sonarr = s3.data["apps"]["sonarr"]
    assert {p["path"]: p["result"] for p in sonarr["paths"]} == {
        "/data/media/tv": "deferred", "/homeserver/data/media/tv": "ok", "/mnt/elsewhere/tv": "warn",
    }  # fmt: skip
    assert sonarr["deferred_to"] == "apply"
    assert s3.data["apps"]["qbittorrent"]["deferred_to"] == "apply"
    assert s3.data["apps"]["crossseed"]["deferred_to"] == "apply"
    assert any("/mnt/elsewhere/tv is on no v1 mount" in w for w in s3.warnings)
    assert "path_continuity" not in codes(go(fx, tmp_path))


def test_path_continuity_blocks_when_a_manifest_lacks_the_mount(tmp_path, monkeypatch):
    man = SimpleNamespace(
        containers=SimpleNamespace(main=SimpleNamespace(mounts=[SimpleNamespace(target="/config", kind="config")], mounts_from=())),
        http_host="sonarr", snapshot=SimpleNamespace(exclude=()), health=SimpleNamespace(timeout=60),
    )  # fmt: skip
    real = dryrun._Ctx.manifest
    monkeypatch.setattr(dryrun._Ctx, "manifest", lambda self, app: man if app == "sonarr" else None if app in ("qbittorrent", "crossseed") else real(self, app))
    rep = go(build_v1(tmp_path, extras=True), tmp_path)
    fails = [b for b in rep.blockers if b["code"] == "path_continuity"]
    assert fails and all(b["section"] == 3 for b in fails)
    assert "/data/media/tv" in fails[0]["message"]


def test_path_continuity_counts_a_mounts_from_target(tmp_path):
    """WP-110: crossseed's torrentDir sits on qbittorrent's BT_backup, which the pack mounts via mounts_from."""
    fx = build_v1(tmp_path)
    c = fx.config_root
    (c / "CrossSeed").mkdir()
    (c / "CrossSeed" / "config.js").write_text(
        'module.exports = {\n  dataDirs: ["/homeserver/data/torrents"],\n  torrentDir: "/torrents",\n};\n', encoding="utf-8"
    )
    backup = c / "Qbittorrent" / "config" / "qBittorrent" / "BT_backup"
    backup.mkdir(parents=True, exist_ok=True)
    add_app(fx, "CrossSeed", mounts=((c / "CrossSeed", "/config"), (backup, "/torrents"), (fx.data_root, "/homeserver/data")))
    rep = go(fx, tmp_path)
    paths = {p["path"]: p["result"] for p in section(rep, 3).data["apps"]["crossseed"]["paths"]}
    assert paths["/torrents"] == "ok"
    assert not [b for b in rep.blockers if b["code"] == "path_continuity" and "crossseed" in b["message"]]


def test_edge_pairing_changed_host_and_each_unmappable_form(tmp_path):
    fx = build_v1(tmp_path)
    r = "traefik.http.routers."
    add_app(fx, "Tautulli", labels={r + "t.rule": "Host(`tautulli.example.com`)"})
    add_app(fx, "Jackett", labels={r + "j.rule": "Host(`jack.example.com`)"})
    add_app(fx, "Wizarr", labels={r + "w.rule": "Host(`wizarr.example.com`) && PathPrefix(`/x`)"})
    add_app(fx, "Plex", labels={r + "p.rule": "HostRegexp(`{h:.+}`)"})
    add_app(fx, "Stash", labels={r + "s.rule": "Host(`stash.example.com`)", r + "s.middlewares": "auth@docker",
                                 "traefik.http.middlewares.auth.basicauth.users": "x"})  # fmt: skip
    add_app(fx, "Ollama", labels={r + "o.rule": "Host(`ollama.example.com`)"})
    rep = go(fx, tmp_path)
    routers = {x["router"]: x for x in section(rep, 5).data["routers"]}
    assert routers["t"]["mappable"] and not routers["t"]["host_changed"]
    assert routers["j"]["mappable"] and routers["j"]["host_changed"]
    assert {k: routers[k]["reason"] for k in "wpso"} == {
        "w": "rule is not a single Host()", "p": "rule is not a single Host()",
        "s": "custom middleware", "o": "router on an out-of-set container",
    }  # fmt: skip
    assert rep.plan.edge["mappings"] == section(rep, 5).data["routers"]
    warns = "\n".join(section(rep, 5).warnings)
    assert "host jack.example.com changes" in warns and "router o cannot be mapped" in warns


def test_certs_are_listed_and_expiry_within_14_days_warns(tmp_path):
    fx = build_v1(tmp_path)
    # WP-189: a resolver step 4 can carry; without one the section warns that the certificate cannot renew
    fx.docker.containers["Traefik"].inspect_extra["Args"] = [
        "--certificatesresolvers.le.acme.httpchallenge.entrypoint=web", "--certificatesresolvers.le.acme.email=ops@example.com"]
    s5 = section(go(fx, tmp_path), 5)
    assert [c["main"] for c in s5.data["certs"]] == ["example.com"] and s5.status == "ok", s5.warnings
    assert s5.data["acme"]["derived"] == {"challenge": "http01", "email": "set", "staging": False}
    assert "ops@example.com" not in " ".join(s5.lines) + str(s5.data)
    acme_file(fx.config_root / "Traefik" / "lets_encrypt_ssl.json", fx.canaries, days=5, staging=True)
    s5 = section(go(fx, tmp_path), 5)
    assert s5.status == "warn" and s5.data["certs"][0]["staging"] is True
    assert any("cert example.com expires in" in w and "does not re-issue" in w for w in s5.warnings)


def test_the_acme_settings_follow_the_managers_current_settings_and_a_failure_only_warns(tmp_path, monkeypatch):
    """WP-189 review: plan against the manager's certs settings; a failure to read v1's ACME never aborts s5."""
    from stackhull.core.settings import CertsSettings
    from stackhull.migrate import cert_settings

    fx = build_v1(tmp_path)
    mine = CertsSettings(challenge="dns01_cloudflare", email="ops@example.com")
    s5 = section(go(fx, tmp_path, certs=mine), 5)
    assert "challenge" not in s5.data["acme"]["derived"] and "email" not in s5.data["acme"]["derived"]
    assert "challenge=kept (dns01_cloudflare), email=kept (already set)" in " ".join(s5.lines)
    assert not [w for w in s5.warnings if "Networking → Domain & certs" in w]

    def boom(*a, **k):
        raise KeyError("x")

    monkeypatch.setattr(cert_settings, "dry_run", boom)
    s5 = section(go(fx, tmp_path), 5)
    assert s5.status == "warn" and s5.data["acme"] == {"error": "KeyError"}
    assert any("v1's ACME settings could not be read (KeyError)" in w for w in s5.warnings)


def _acme_resolvers(path, *resolvers):
    """Write an ``acme.json`` with one resolver per ``[(names, days)]`` list; the first name is the main domain."""
    doc = {}
    for i, certs in enumerate(resolvers):
        entries = []
        for names, days in certs:
            crt, _ = throwaway_bundle(names, days=days)
            entries.append({"domain": {"main": names[0], "sans": names[1:]},
                            "certificate": base64.b64encode(crt).decode(), "key": "x"})  # fmt: skip
        doc[f"le{i}"] = {"Account": {}, "Certificates": entries}
    path.write_text(json.dumps(doc), encoding="utf-8")


def _cert_warnings(tmp_path, *resolvers):
    fx = build_v1(tmp_path / uuid.uuid4().hex[:8])
    _acme_resolvers(fx.config_root / "Traefik" / "lets_encrypt_ssl.json", *resolvers)
    s5 = section(go(fx, tmp_path), 5)
    return s5, [w for w in s5.warnings if w.startswith("cert ")]


def test_a_stale_duplicate_shadowed_by_a_valid_cert_does_not_warn(tmp_path):
    """WP-142: resolver 0 holds an expired copy, resolver 1 the live one."""
    s5, warns = _cert_warnings(tmp_path, [(["example.com"], -30)], [(["example.com"], 90)])
    assert warns == [] and len(s5.data["certs"]) == 2
    assert any("a stale duplicate" in x for x in s5.lines)


def test_only_an_expired_or_near_expiry_cert_still_warns(tmp_path):
    assert len(_cert_warnings(tmp_path, [(["example.com"], -30)])[1]) == 1
    assert len(_cert_warnings(tmp_path, [(["example.com"], 5)])[1]) == 1
    # a valid cert for another name does not cover this one
    assert len(_cert_warnings(tmp_path, [(["example.com"], -30)], [(["other.example.net"], 90)])[1]) == 1


def test_a_wildcard_cert_covers_a_stale_name_and_a_near_expiry_duplicate_is_not_enough(tmp_path):
    assert _cert_warnings(tmp_path, [(["app.example.com"], -3)], [(["example.com", "*.example.com"], 90)])[1] == []
    assert len(_cert_warnings(tmp_path, [(["example.com"], -3)], [(["example.com"], 5)])[1]) == 2


def test_secrets_section_reports_key_status_never_values(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    (fx.config_root / "Tautulli" / "config.ini").write_text("[General]\napi_key = \n", encoding="utf-8")
    (fx.config_root / "Jackett" / "ServerConfig.json").write_text("{not json", encoding="utf-8")
    (fx.config_root / "Plex" / "Preferences.xml").unlink()
    s6 = section(go(fx, tmp_path), 6)
    keys = s6.data["keys"]
    assert keys["tautulli"] == "missing" and keys["jackett"] == "unreadable" and keys["plex"] == "unreadable"
    assert all(keys[a] == "present" for a in ("sonarr", "radarr", "prowlarr", "bazarr", "crossseed", "autobrr", "seerr", "qbittorrent"))  # fmt: skip
    assert s6.status == "warn" and "tautulli: key missing" in s6.warnings
    assert s6.data["state_secrets"] and set(s6.data["state_secrets"][0]) == {"v1_key", "new_name", "present"}


def test_files_are_found_below_the_top_dir_as_v1_mounts_them(tmp_path):
    # v1 binds <config_root>/<App>/config to /config (M2 gate); the keys were all "unreadable"
    fx = build_v1(tmp_path, extras=True)
    c = fx.config_root
    (c / "Radarr" / "config").mkdir()
    (c / "Radarr" / "config.xml").rename(c / "Radarr" / "config" / "config.xml")
    (c / "Qbittorrent" / "config").mkdir()
    (c / "Qbittorrent" / "qBittorrent").rename(c / "Qbittorrent" / "config" / "qBittorrent")
    for name in ("Radarr", "Qbittorrent"):
        fx.docker.containers[name].inspect_extra["Mounts"][0]["Source"] = str(c / name / "config")
    s6 = section(go(fx, tmp_path), 6)
    assert s6.data["keys"]["radarr"] == "present" and s6.data["keys"]["qbittorrent"] == "present"
    assert s6.data["qbittorrent"]["result"] == "verified"


def test_qbit_candidates_are_checked_offline(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    res = section(go(fx, tmp_path), 6).data["qbittorrent"]
    assert res == {"result": "verified", "source": "crossseed", "deferred_to": "apply"}
    from v1_fixture import qbit_conf

    (fx.config_root / "Qbittorrent" / "qBittorrent" / "qBittorrent.conf").write_text(qbit_conf("other"), encoding="utf-8")
    s6 = section(go(fx, tmp_path), 6)
    assert s6.data["qbittorrent"]["result"] == "no_match"
    warn = next(w for w in s6.warnings if "no qbittorrent credential candidate matches" in w)
    assert "before the apply, record it with `cs credentials set qbittorrent webui_password --current`" in warn
    assert "if the apply stops at step 5 on the 401, record it then and resume" in warn  # WP-132
    assert "step 3" not in warn


def test_crossseed_config_js_that_is_not_static_warns(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    (fx.config_root / "CrossSeed" / "config.js").write_text(
        "module.exports = { apiKey: process.env.KEY, dataDirs: [`${X}/d`] };\n", encoding="utf-8")  # fmt: skip
    s6 = section(go(fx, tmp_path), 6)
    assert any("non-literal values: apiKey, dataDirs" in w for w in s6.warnings)
    (fx.config_root / "CrossSeed" / "config.js").write_text("require('child_process').exec('x')", encoding="utf-8")
    assert any("could not be parsed statically" in w for w in section(go(fx, tmp_path), 6).warnings)


def test_links_are_classified_and_the_rest_is_deferred(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    edit_db(fx.config_root / "Sonarr" / "sonarr.db", "INSERT INTO Notifications VALUES ('Discord', 'Discord', ?)",
            ('{"url": "http://elsewhere.example.com/hook"}',))  # fmt: skip
    rep = go(fx, tmp_path)
    s7 = section(rep, 7)
    by = {x["name"]: x for x in rep.plan.links if x["app"] == "sonarr"}
    assert by["Webhook - Rarrnomore"]["class"] == "remove"
    assert by["qBittorrent"]["class"] == "takeover" and by["qBittorrent"]["rename"] == "Qbittorrent (CS)"
    assert by["Plex"]["class"] == "takeover"
    assert by["Discord"]["class"] == "untouched" and by["Discord"]["rename"] is None
    assert any(x["app"] == "bazarr" and x["class"] == "takeover" for x in rep.plan.links)
    assert "deferred" not in s7.data
    assert s7.data["files"]["crossseed_config_js"]["parses"] is True
    assert all(s.status != "deferred" for s in rep.sections)


def test_app_api_is_read_with_get_and_headers_only(tmp_path):
    fx = build_v1(tmp_path, extras=True)
    seen = []
    routes = {
        "/api/v3/rootfolder": [{"path": "/data/media/anime", "accessible": True}],
        "/api/v3/downloadclient": [{"name": "qb", "implementation": "QBittorrent", "fields": [
            {"name": "host", "value": "qbittorrent"}, {"name": "port", "value": 8080},
            {"name": "password", "value": "SHOULD-NOT-PASS"}]}],
        "/api/v3/notification": [],
        "/library/sections": {"MediaContainer": {"Directory": [{"title": "TV", "Location": [{"path": "/data/media/tv"}]}]}},
    }  # fmt: skip
    rep = go(fx, tmp_path, probes=Probes(statvfs=None, http=fake_http(routes, seen)))
    assert seen and {m for m, _, _ in seen} == {"GET"}
    keys = set(fx.keys.values())
    assert all(not any(k in url for k in keys) for _, url, _ in seen)
    sonarr_calls = [h for _, u, h in seen if "/api/v3/" in u and ":8989" in u]
    assert sonarr_calls and all(h["X-Api-Key"] == fx.keys["sonarr"] for h in sonarr_calls)
    assert any(h.get("X-Plex-Token") == fx.keys["plex"] for _, _, h in seen)
    s3 = section(rep, 3)
    assert [p["path"] for p in s3.data["apps"]["sonarr"]["paths"]] == ["/data/media/anime"]
    assert [p["path"] for p in s3.data["apps"]["plex"]["paths"]] == ["/data/media/tv"]
    assert "SHOULD-NOT-PASS" not in json.dumps(rep.to_dict())


def test_v1_routes_to_apps_v2_keeps_internal_get_an_info_line(tmp_path):
    """WP-117: step 6 does not probe these, so the operator learns it before the apply."""
    fx = build_v1(tmp_path)
    r = "traefik.http.routers."
    add_app(fx, "CrossSeed", labels={r + "c.rule": "Host(`crossseed.example.com`)"})
    add_app(fx, "FlareSolverr", labels={r + "f.rule": "Host(`flaresolverr.example.com`)"})
    add_app(fx, "Tautulli", labels={r + "t.rule": "Host(`tautulli.example.com`)"})
    s5 = section(go(fx, tmp_path), 5)
    for app in ("crossseed", "flaresolverr"):
        line = f"v1 served {app} on a hostname; after the migration it is internal-only"
        assert line in s5.lines and line not in s5.warnings
    assert not any("v1 served tautulli" in x for x in s5.lines)  # domain by default: step 6 probes it


def test_a_router_to_an_internal_only_app_is_listed_as_unmappable(tmp_path):
    """WP-117: crossseed and flaresolverr cannot keep a hostname; plex (lan default, domain allowed) can."""
    fx = build_v1(tmp_path)
    r = "traefik.http.routers."
    add_app(fx, "CrossSeed", labels={r + "c.rule": "Host(`crossseed.example.com`)"})
    add_app(fx, "FlareSolverr", labels={r + "f.rule": "Host(`flaresolverr.example.com`)"})
    add_app(fx, "Plex", labels={r + "p.rule": "Host(`plex.example.com`)"})
    s5 = section(go(fx, tmp_path), 5)
    routers = {x["router"]: x for x in s5.data["routers"]}
    assert {k: routers[k]["reason"] for k in "cf"} == {"c": "the app is internal-only in v2", "f": "the app is internal-only in v2"}
    assert routers["p"]["mappable"]
    assert "router c cannot be mapped: the app is internal-only in v2" in s5.warnings
    assert not any("v1 served plex" in x for x in s5.lines)


def test_prowlarrs_v1_flaresolverr_proxy_is_listed_as_a_takeover(tmp_path):
    """WP-139: the dry-run lists the proxy step 8's cf-solver link renames, and the counts include it."""
    fx = build_v1(tmp_path, extras=True)
    add_app(fx, "FlareSolverr")
    db = sqlite3.connect(str(fx.config_root / "Prowlarr" / "prowlarr.db"))
    db.execute("CREATE TABLE IndexerProxies (Name TEXT, Implementation TEXT, Settings TEXT)")
    db.executemany("INSERT INTO IndexerProxies VALUES (?, ?, ?)", [
        ("FlareSolverr", "FlareSolverr", '{"host": "http://flaresolverr:8191/", "requestTimeout": 60}'),
        ("Socks", "Socks5", '{"host": "proxy.example.com", "port": 1080}'),
        ("FS slow", "FlareSolverr", '{"host": "http://flaresolverr:8191", "requestTimeout": 120}')])  # fmt: skip
    db.commit()
    db.close()
    rep = go(fx, tmp_path)
    by = {x["name"]: x for x in rep.plan.links if x["app"] == "prowlarr" and x["kind"] == "indexer_proxies"}
    assert (by["FlareSolverr"]["class"], by["FlareSolverr"]["rename"]) == ("takeover", "FlareSolverr (CS)")
    assert by["Socks"]["class"] == "untouched"
    assert (by["FS slow"]["class"], by["FS slow"]["rename"]) == ("takeover", None)  # WP-140: retargeted, name kept
    n = sum(x["class"] == "takeover" for x in rep.plan.links)
    assert f"takeover: {n} link(s)" in section(rep, 7).lines
