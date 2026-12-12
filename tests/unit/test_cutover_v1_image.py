"""WP-116: an app cut over at its v1 digest keeps v1's image repository and (opted in) v1's user until its first update."""

from __future__ import annotations

import json

import pytest
import yaml
from _lifecycle_helpers import StubCtx
from _render_helpers import ROOT, ctx, digest
from _update_helpers import NEW, OLD

from stackhull.apps.manifest import V1_LABEL, ManifestError, load_manifest, parse_manifest
from stackhull.apps.registry import Registry
from stackhull.core.checks import CheckContext
from stackhull.lifecycle import drift, health, hookctx, login_guard, records
from stackhull.lifecycle.hooks import LINK_DEFERRED, LinkDeferred
from stackhull.links.reconcile import _map
from stackhull.lifecycle.redeploy import redeploy_app
from stackhull.render.compose import RenderError, render_app, v1_image_fields

V1_REPO = "example.org/oldorg/web"


def bundled(app):
    return load_manifest(ROOT / f"src/stackhull/apps/{app}/app.yml")


def main_of(m, **over):
    d = yaml.safe_load(render_app(m, ctx(digests={k: digest(k) for k in m.all_containers}, **over), {}).compose_yaml)
    return d["services"][m.id]


# --- render: with and without the field, on the v1 image and off it ---------------------------------------------


@pytest.mark.parametrize("app", ["profilarr"])
def test_the_evidenced_apps_opt_in(app):
    assert bundled(app).v1.cutover.runs_as == "v1"


def test_off_the_v1_image_the_manifest_runs_as_applies():
    assert main_of(bundled("profilarr"))["user"] == "911:911"


@pytest.mark.parametrize(("v1_user", "want"), [("0:0", "0:0"), ("", None), ("1000:1000", "1000:1000")])
def test_on_the_v1_image_main_runs_as_v1s_user(v1_user, want):
    assert main_of(bundled("profilarr"), v1_user=v1_user).get("user") == want


def test_absent_field_ignores_a_recorded_v1_user():
    m = bundled("maintainerr")  # uid, no v1.cutover
    refs = {"main": {"repo": m.containers.main.image, "tag": "3", "digest": digest("main"), "v1": True, "v1_user": "0:0"}}
    fields = v1_image_fields(m, refs)
    assert fields == {"adopted_v1": True, "repos": {}, "v1_user": None, "v1_line": False}  # same line: links run as usual
    assert main_of(m, **fields)["user"] == "911:911"


def test_maintainerr_renders_v1s_repository_at_its_v1_digest():
    m = bundled("maintainerr")
    refs = {"main": {"repo": "ghcr.io/jorenn92/maintainerr", "tag": "3", "digest": digest("main"), "v1": True}}
    c = main_of(m, **v1_image_fields(m, refs))
    assert c["image"] == f"ghcr.io/jorenn92/maintainerr@{digest('main')}" and c["user"] == "911:911"
    assert c["labels"][V1_LABEL] == "true"  # v1's repository is an older line: its links are deferred


def test_profilarr_renders_v1s_docker_hub_repository_and_user():
    m = bundled("profilarr")
    refs = {"main": {"repo": "santiagosayshey/profilarr", "tag": "2", "digest": digest("main"), "v1": True, "v1_user": "0:0"}}
    c = main_of(m, **v1_image_fields(m, refs))
    assert c["image"] == f"santiagosayshey/profilarr@{digest('main')}" and c["user"] == "0:0"


def test_an_unmarked_ref_contributes_nothing():
    m = bundled("profilarr")
    refs = {"main": {"repo": "santiagosayshey/profilarr", "tag": "2", "digest": digest("main"), "v1_user": "0:0"}}
    assert v1_image_fields(m, refs) == {"adopted_v1": False, "repos": {}, "v1_user": None, "v1_line": False}


@pytest.mark.parametrize("over", [{"repos": {"main": "Bad Repo"}}, {"repos": {"nope": "example.org/x"}},
                                  {"v1_user": "0:0; rm"}, {"v1_user": "$(id)"}])  # fmt: skip
def test_malformed_v1_inputs_are_refused(over):
    with pytest.raises(RenderError):
        main_of(bundled("profilarr"), **over)


# --- the manifest field -------------------------------------------------------------------------------------------

BASE = """
id: x
name: X
group: manage
manifest_version: 1
containers:
  main: {image: example.com/x, tag: "1", runs_as: uid, web_port: 8080}
exposure: {default: lan, allowed: [lan]}
health: {http: {container: main, port: 8080, path: /}}
"""


def v1_block(cutover):
    return BASE + f"v1: {{container_names: [X], cutover: {cutover}}}\n"


@pytest.mark.parametrize("value", ["image", "uid", "root", "0:0", True])
def test_unknown_cutover_runs_as_values_are_refused(value):
    with pytest.raises(ManifestError, match="runs_as"):
        parse_manifest(v1_block(f"{{runs_as: {json.dumps(value)}}}"))


@pytest.mark.parametrize(("cutover", "needle"), [
    ("{skip_hooks: [harvest]}", "skip_hooks"), ("{skip_hooks: [link_arr_tv]}", "skip_hooks"),
    ("{}", "v1.cutover: empty"), ("{runs_as: v1, other: 1}", "other"),
    ("{health: {docker: {container: main}}}", "aimed at 'main'"),
    ("{health: {tcp: {container: side, port: 1}}}", "aimed at 'main'"),
])  # fmt: skip
def test_bad_cutover_blocks_are_refused(cutover, needle):
    with pytest.raises(ManifestError, match=needle):
        parse_manifest(v1_block(cutover))


def test_cutover_needs_a_v1_container():
    with pytest.raises(ManifestError, match="needs v1.container_names"):
        parse_manifest(BASE + "v1: {cutover: {runs_as: v1}}\n")
    assert parse_manifest(v1_block("{runs_as: v1}")).v1.cutover.runs_as == "v1"
    assert parse_manifest(BASE + "v1: {container_names: [X]}\n").v1.cutover is None


# --- lifecycle: a redeploy keeps it, an update moves off it, the update rollback returns it ------------------------


def cut_over(upd, tmp_path, cutover):
    """``web`` (runs_as uid) with ``v1.cutover`` as the cutover leaves it: v1's repository and user 0:0 at OLD."""
    rt = upd.rt
    yml = tmp_path / "apps" / "web" / "app.yml"
    text = yml.read_text(encoding="utf-8").replace("runs_as: image", "runs_as: uid")
    yml.write_text(text + f"v1: {{ container_names: [Web], cutover: {cutover} }}\n", encoding="utf-8")
    rt.registry = Registry.load(tmp_path / "apps")
    dep = records.active_deployment(rt.db, "web")
    refs = {**dep.image_refs, "main": {**dep.image_refs["main"], "repo": V1_REPO, "v1": True, "v1_user": "0:0"}}
    with rt.db.transaction() as conn:
        conn.execute("UPDATE deployments SET image_refs_json = ? WHERE id = ?", (json.dumps(refs), dep.id))
    redeploy_app(StubCtx(rt), "web")
    upd.main = lambda: yaml.safe_load((upd.stack / "compose.yml").read_text(encoding="utf-8"))["services"]["web"]
    upd.media = f"{rt.settings.media.puid}:{rt.settings.media.pgid}"
    rt.docker.calls.clear()
    return upd


@pytest.fixture
def v1web(upd, tmp_path):
    return cut_over(upd, tmp_path, "{ runs_as: v1 }")


def test_a_redeploy_on_the_v1_digest_keeps_the_image_and_user(v1web):
    for _ in range(2):  # the first redeploy re-renders onto the cutover state; the second reuses it
        c = v1web.main()
        assert (c["image"], c["user"]) == (f"{V1_REPO}@{OLD}", "0:0")
        ref = records.active_deployment(v1web.rt.db, "web").image_refs["main"]
        assert (ref["repo"], ref["digest"], ref["v1"], ref["v1_user"]) == (V1_REPO, OLD, True, "0:0")
        redeploy_app(StubCtx(v1web.rt), "web")


def test_the_update_moves_to_the_manifest_repository_and_runs_as(v1web):
    rec = v1web.run()  # FakeRegistry only knows example.com/web:1: a check against V1_REPO would raise
    assert rec.status == "succeeded", rec.error
    assert [c.args["ref"] for c in v1web.rt.docker.calls if c.method == "pull_image"] == [f"example.com/web@{NEW}"]
    c = v1web.main()
    assert (c["image"], c["user"]) == (f"example.com/web@{NEW}", v1web.media)
    ref = records.active_deployment(v1web.rt.db, "web").image_refs["main"]
    assert ref == {"repo": "example.com/web", "tag": "1", "digest": NEW, "adopted": True}  # the aliases stay (WP-119)
    redeploy_app(StubCtx(v1web.rt), "web")  # off the v1 digest a redeploy never returns to v1's user
    assert v1web.main()["user"] == v1web.media


def test_a_failed_update_rolls_back_to_the_v1_image_and_user(v1web):
    v1web.script_gate("probe failed", True)
    rec = v1web.run()
    assert rec.status == "failed" and "rolled back" in (rec.error or "")
    c = v1web.main()
    assert (c["image"], c["user"]) == (f"{V1_REPO}@{OLD}", "0:0")
    assert v1web.rt.docker.inspect_container("cs-web")["Config"]["Image"] == f"{V1_REPO}@{OLD}"
    ref = records.active_deployment(v1web.rt.db, "web").image_refs["main"]
    assert (ref["repo"], ref.get("v1"), ref.get("v1_user")) == (V1_REPO, True, "0:0")
    redeploy_app(StubCtx(v1web.rt), "web")  # the rolled-back app is still on v1's digest: still v1's user
    assert v1web.main()["user"] == "0:0"


def test_doctor_lists_an_app_on_its_v1_image_until_the_update(v1web):
    def check():
        return drift.check_apps_v1_image(CheckContext(settings=None, docker=None, paths=None, listen_port=0,
                                                      host=None, db=v1web.rt.db, registry=v1web.rt.registry))  # fmt: skip

    res = check()
    assert res.status == "ok" and res.data["apps"] == [{"app": "web", "repo": V1_REPO, "links_deferred": True,
                                                        "user": "0:0"}]  # fmt: skip
    assert ("web runs its v1 image as v1's user (0:0) until its first update; its links run after that update"
            in res.summary)  # fmt: skip
    assert v1web.run().status == "succeeded"
    assert check() is None


# --- scope 8: the v1 runtime (a v1-line image under a manifest written for the new line) ----------------------------


def test_profilarr_accepts_the_v1_lines_401_and_skips_no_hook():
    cut = bundled("profilarr").v1.cutover
    assert (cut.health.http.path, cut.health.http.expect, cut.skip_hooks) == ("/api/v1/health", (200, "3xx", 401), ())


@pytest.mark.parametrize(("app", "repo", "v1", "want"), [
    ("profilarr", "santiagosayshey/profilarr", True, True),  # a cutover and another repository
    ("profilarr", None, True, True),  # a cutover (runs_as) on the manifest's repository
    ("maintainerr", "ghcr.io/jorenn92/maintainerr", True, True),  # another repository, no cutover
    ("maintainerr", None, True, False),  # same line: nothing at runtime changes
    ("profilarr", "santiagosayshey/profilarr", False, False),  # not on the adopted v1 image
])  # fmt: skip
def test_the_v1_label_marks_a_v1_line_main_only(app, repo, v1, want):
    m = bundled(app)
    refs = {"main": {"repo": repo or m.containers.main.image, "tag": "2", "digest": digest("main"), "v1": v1}}
    labels = main_of(m, **v1_image_fields(m, refs))["labels"]
    assert (labels.get(V1_LABEL) == "true") is want and V1_LABEL not in main_of(m)["labels"]


@pytest.fixture
def v1rt(upd, tmp_path, monkeypatch):
    """``web`` cut over with a tcp probe and hook skips, its own http probe answering 401 (profilarr's v1 line)."""
    port = upd.rt.registry.get("web").health.http.port
    upd.server.status = 401  # the manifest's probe expects 200: only the cutover probe passes
    monkeypatch.setattr(login_guard, "LAST", {})
    return cut_over(upd, tmp_path, f"{{ runs_as: v1, health: {{ tcp: {{ container: main, port: {port} }}, timeout: 3 }}, "
                                   "skip_hooks: [configure, login_check] }")


def web(rt):
    return rt.registry.get("web")


def test_on_the_v1_image_the_cutover_probe_gates(v1rt):
    rt = v1rt.rt  # the fixture's redeploy already passed its gate on the tcp probe against a 401
    assert rt.docker.inspect_container("cs-web")["Config"]["Labels"][V1_LABEL] == "true"
    assert health.v1_cutover(rt, web(rt)) is not None and health.probe_once(web(rt), rt).ok


def test_the_update_drops_the_runtime_override(v1rt):
    rt = v1rt.rt
    v1rt.server.status = 200
    assert v1rt.run().status == "succeeded"
    assert V1_LABEL not in v1rt.main()["labels"] and health.v1_cutover(rt, web(rt)) is None
    v1rt.server.status = 401
    assert not health.probe_once(web(rt), rt).ok  # the manifest's own probe again
    assert hookctx._v1_skipped(rt, "web", "configure") is None
    assert hookctx._v1_skipped(rt, "web", "link_arr_tv") is None  # the links run again
    assert login_guard.login_state(StubCtx(rt), "web") != "deferred"


def test_the_update_rollback_returns_the_runtime_override(v1rt):
    rt = v1rt.rt
    v1rt.script_gate("probe failed", True)
    assert v1rt.run().status == "failed"
    assert health.v1_cutover(rt, web(rt)) is not None and health.probe_once(web(rt), rt).ok


def test_a_skip_list_cannot_name_links():
    yml = (ROOT / "src/stackhull/apps/profilarr/app.yml").read_text(encoding="utf-8")
    with pytest.raises(ManifestError):
        parse_manifest(yml.replace("runs_as: v1\n", "runs_as: v1\n    skip_hooks: [links]\n", 1))


def test_skipped_and_deferred_hooks_on_the_v1_image(v1rt, monkeypatch):
    rt, ran = v1rt.rt, []

    class Loader:  # every phase has a hook that would fail on the v1 line
        def function(self, app_id, phase):
            return lambda *a: ran.append(phase)

        def timeout(self, app_id, phase):
            return 5.0

    monkeypatch.setattr(hookctx, "loader_for", lambda registry: Loader())
    res = hookctx.run_phase(StubCtx(rt), "web", "configure")
    assert (res.ok, res.status, ran) == (True, "skipped", [])
    link = hookctx.run_phase(StubCtx(rt), "web", "link_arr_tv")
    assert isinstance(link.error, LinkDeferred) and _map(link, "web") == ("deferred", LINK_DEFERRED)
    unlink = hookctx.run_phase(StubCtx(rt), "web", "unlink_arr_tv")
    assert isinstance(unlink.error, LinkDeferred) and not unlink.ok and ran == []  # unlink hooks defer too
    ran.clear()
    assert hookctx._v1_skipped(rt, "web", "post_install") is None and ran == []  # not listed: it runs


def test_the_login_check_waits_for_the_upgrade(v1rt):
    assert login_guard.login_state(StubCtx(v1rt.rt), "web") == "deferred"
    res = login_guard.check_login(CheckContext(settings=None, docker=None, paths=None, listen_port=0, host=None,
                                               db=v1rt.rt.db, registry=v1rt.rt.registry))  # fmt: skip
    assert res.status == "ok" and res.data["deferred"] == ["web"] and login_guard.DEFERRED in res.summary


# --- scope 7: the dry-run's info line -----------------------------------------------------------------------------


@pytest.mark.parametrize(("app", "kind", "name", "ref", "moves_to"), [
    ("maintainerr", "app", "Maintainerr", "ghcr.io/jorenn92/maintainerr", "ghcr.io/maintainerr/maintainerr"),
    ("profilarr", "app", "Profilarr", "santiagosayshey/profilarr", "ghcr.io/dictionarry-hub/profilarr"),
    ("traefik", "app", "Traefik", "traefik", None),  # docker.io/library/traefik: the same repository
    ("paperless", "sidecar", "Paperless_tika", "example.org/old/tika", "docker.io/apache/tika"),
    ("paperless", "sidecar", "Paperless_gotenberg", "gotenberg/gotenberg", None),
    ("paperless", "sidecar", "Paperless_other", "example.org/old/other", None),  # no manifest key for it
])  # fmt: skip
def test_the_dry_run_names_a_repository_change_at_the_first_update(app, kind, name, ref, moves_to):
    from stackhull.migrate.dryrun import _repo_change

    line = _repo_change(bundled(app), {"kind": kind, "name": name}, f"{ref}@{digest('main')}")
    assert line == (f"{name}: repository changes at first update: {ref} → {moves_to}" if moves_to else None)
